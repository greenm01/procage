//! Questions against a Linux plan.
//!
//! Landlock allows a right when any rule on the path or a directory above it
//! grants it, and every right the ruleset does not handle. On tier T1 the
//! mounts deny over that: masks (hide), read-only binds (protect) and the
//! covers of the data-driven classes, which exist only for paths found at
//! spawn. On tier T2 hidden paths are kept out by granting their siblings
//! as listed at spawn.

use alloc::collections::BTreeMap;
use alloc::vec::Vec;

use super::macos::subpath;
use super::{Context, Decider, Decision, Op, Verdict};
use crate::glob::Glob;
use crate::linux::{AccessFs, ClassPaths, GlobDeny, LinuxPlan, Mount, RuleTarget};
use crate::lower::{Tier, plain};
use crate::path::AbsPath;
use crate::policy::{Access, FsRule, FsTarget, Policy};

/// The caveat of a class cover on T1.
pub const SPAWN_COVER: &str = "covered only if it existed at spawn: class paths are \
    mounted over as found then, and names under writable trees by a walk";

/// The caveat of a piecewise hide on T2 (see the lowering's note).
pub const PIECEWISE: &str = "the tree around the hidden path is granted entry by entry as \
    listed at spawn: entries added later are denied";

/// The caveat of an allow glob.
pub const GLOB_AT_SPAWN: &str = "the glob is looked up at spawn: a file that matches later gets \
    no access, and a directory only gives access to what is in it with a glob that ends in /**";

/// The caveat of a protect or hide glob.
pub const GLOB_DENIED_AT_SPAWN: &str = "the glob is looked up at spawn: what matches later is \
    not covered";

pub(super) fn right(op: &Op) -> AccessFs {
    match op {
        Op::Read => AccessFs::READ_FILE,
        Op::Write => AccessFs::WRITE_FILE,
        Op::Exec | Op::Other(_) => AccessFs::EXECUTE,
    }
}

/// The right `op` needs on a file with `mode`: reading a directory lists
/// it, writing to one makes a file in it.
fn needed(op: &Op, mode: u32) -> AccessFs {
    const S_IFMT: u32 = 0o170_000;
    const S_IFDIR: u32 = 0o040_000;
    match op {
        Op::Read if mode & S_IFMT == S_IFDIR => AccessFs::READ_DIR,
        Op::Write if mode & S_IFMT == S_IFDIR => AccessFs::MAKE_REG,
        op => right(op),
    }
}

#[derive(Debug, Clone)]
pub(super) struct Model {
    plan: LinuxPlan,
    policy: Policy,
    /// The policy's read, write and exec rules on a path, by path.
    allows: BTreeMap<AbsPath, Vec<FsRule>>,
    /// The control files of git directories, anywhere.
    git: Vec<Glob>,
}

/// Whether `glob` matches `path` or a directory above it.
fn matches_above(glob: &Glob, path: &[u8]) -> bool {
    let mut at = glob.start();
    let mut names = path
        .strip_prefix(b"/")
        .unwrap_or(path)
        .split(|&b| b == b'/')
        .filter(|n| !n.is_empty());
    loop {
        if glob.matches_at(&at) {
            return true;
        }
        let Some(name) = names.next() else {
            return false;
        };
        at = glob.enter(&at, name);
    }
}

fn bytes(p: &AbsPath) -> &[u8] {
    p.as_bytes()
}

fn joined(base: &[u8], rel: &str) -> Vec<u8> {
    let mut out = base.to_vec();
    if out != b"/" {
        out.push(b'/');
    }
    out.extend_from_slice(rel.as_bytes());
    out
}

impl Model {
    pub(super) fn new(policy: &Policy, plan: LinuxPlan) -> Model {
        let mut allows: BTreeMap<AbsPath, Vec<FsRule>> = BTreeMap::new();
        for rule in &policy.fs {
            if let (
                Access::Read | Access::Write | Access::Exec,
                FsTarget::Subpath(p) | FsTarget::Literal(p),
            ) = (rule.access, plain(&rule.target))
            {
                allows.entry(p).or_default().push(rule.clone());
            }
        }
        let git = crate::presets::HANDOFF_GIT_CONTROL
            .iter()
            .filter_map(|p| Glob::new(&alloc::format!("/**/{p}/**")).ok())
            .collect();
        Model {
            plan,
            policy: policy.clone(),
            allows,
            git,
        }
    }

    fn t1(&self) -> bool {
        self.plan.tier == Tier::T1
    }

    /// The path a rule target stands for in this spawn.
    fn target_path<'a>(&self, target: &'a RuleTarget, context: &'a Context) -> Option<&'a [u8]> {
        match target {
            RuleTarget::Path(p) | RuleTarget::WriteFile(p) | RuleTarget::PathIfExists(p) => {
                Some(bytes(p))
            }
            RuleTarget::Grant(name) => context.grant(name.as_str()).map(bytes),
            // Known only at spawn; explain answers for every other path.
            RuleTarget::ExpandGlob(_) | RuleTarget::Program => None,
        }
    }

    /// The trees around `path` that the T1 walk searches for class names:
    /// of every rule that grants writing there.
    fn writable<'a>(
        &'a self,
        path: &'a [u8],
        context: &'a Context,
    ) -> impl Iterator<Item = Vec<u8>> + 'a {
        self.plan
            .landlock
            .rules
            .iter()
            .filter(|r| r.access.contains(AccessFs::WRITE_FILE))
            .filter_map(move |r| match &r.target {
                RuleTarget::ExpandGlob(g) => g
                    .matches(path)
                    .then(|| g.root().map(|p| p.as_bytes().to_vec()))?,
                target => self
                    .target_path(target, context)
                    .filter(|w| subpath(path, w))
                    .map(<[u8]>::to_vec),
            })
    }

    /// Whether a class covers `path` (homes, system paths, and on T1 the
    /// names found under writable trees).
    fn class_covers(&self, class: &ClassPaths, path: &[u8], context: &Context) -> bool {
        let home = context.homes.iter().any(|h| {
            class
                .home
                .iter()
                .any(|rel| subpath(path, &joined(bytes(h), rel)))
        });
        let system = class.system.iter().any(|p| subpath(path, bytes(p)));
        let writable = self.t1() && self.writable(path, context).next().is_some();
        // `d/name` at or above `path`: found by the walk, or above the root
        // of the writable tree. A name that holds worktrees is covered whole
        // where the walk finds it, so one inside a wider tree is too.
        let anywhere = writable
            && (class.named(path).is_some()
                || self.writable(path, context).any(|w| {
                    class.worktrees.iter().any(|dir| {
                        let name = dir.split('/').next().unwrap_or(dir);
                        path.get(w.len()..).is_some_and(|below| {
                            below.split(|&b| b == b'/').any(|c| c == name.as_bytes())
                        })
                    })
                }));
        // The git structure the T1 walk covers: control files of submodule
        // and worktree git directories under a writable tree.
        let git = writable && class.pin_git && self.git.iter().any(|g| g.matches(path));
        home || system || anywhere || git
    }

    /// The policy rule a mount or sibling list comes from.
    fn rule_for(&self, path: &AbsPath, access: Access) -> Decider {
        self.rule_where(|r| {
            r.access == access
                && matches!(
                    plain(&r.target),
                    FsTarget::Subpath(p) | FsTarget::Literal(p) if p == *path
                )
        })
    }

    fn rule_where(&self, is: impl Fn(&FsRule) -> bool) -> Decider {
        let rule = self.policy.fs.iter().find(|r| is(r));
        rule.cloned().map_or(Decider::Layer, Decider::Rule)
    }

    /// The policy rule a glob's covers come from.
    pub(super) fn deny_rule(&self, deny: &GlobDeny) -> Decider {
        let access = if deny.hide {
            Access::Hide
        } else {
            Access::Protect
        };
        self.rule_where(|r| {
            r.access == access && matches!(&r.target, FsTarget::Glob(g) if *g == deny.glob)
        })
    }

    /// Who an allowing Landlock rule on `path` with `access` comes from.
    pub(super) fn origin(&self, target: &RuleTarget, need: AccessFs) -> Decider {
        let p = match target {
            RuleTarget::Grant(name) => return Decider::Grant(name.clone()),
            RuleTarget::ExpandGlob(g) => {
                let handled = self.plan.landlock.handled_fs;
                return self.rule_where(|r| {
                    matches!(&r.target, FsTarget::Glob(own) if own == g)
                        && crate::linux::rights(r.access, handled).contains(need)
                });
            }
            RuleTarget::Program => return Decider::Setting("exec"),
            RuleTarget::Path(p) | RuleTarget::WriteFile(p) | RuleTarget::PathIfExists(p) => p,
        };
        let handled = self.plan.landlock.handled_fs;
        let fs: Option<&FsRule> = self.allows.get(p).and_then(|rules| {
            rules
                .iter()
                .find(|r| crate::linux::rights(r.access, handled).contains(need))
        });
        if let Some(rule) = fs {
            return Decider::Rule(rule.clone());
        }
        if let Some(layer) = &self.policy.linux
            && layer.landlock_extra.iter().any(|(q, _)| q == p)
        {
            return Decider::Layer;
        }
        if self.policy.ipc.posix_shm && p.as_bytes() == b"/dev/shm" {
            return Decider::Setting("ipc.posix_shm");
        }
        if self.policy.ipc.unix_sockets.contains(p) {
            return Decider::Setting("ipc.unix_sockets");
        }
        Decider::Base(self.policy.base)
    }

    pub(super) fn decide(&self, op: &Op, path: &AbsPath, mode: u32, context: &Context) -> Verdict {
        let mut need = needed(op, mode);
        // Executing opens the file for reading too: with execution left
        // unhandled (`Exec::Any`), that is what decides.
        if *op == Op::Exec && !self.plan.landlock.handled_fs.contains(need) {
            need = AccessFs::READ_FILE;
        }
        let writes = *op == Op::Write;
        let p = path.as_bytes();
        let denied = |by, caveat| Verdict {
            decision: Decision::Denied,
            by,
            caveat,
        };
        // Covers deny over every Landlock rule.
        for class in &self.plan.classes {
            let applies = class.hide || writes;
            let covered = self.t1() || class.hide;
            if applies && covered && self.class_covers(class, p, context) {
                let caveat = if self.t1() { SPAWN_COVER } else { PIECEWISE };
                return denied(Decider::HardDeny(class.class), Some(caveat));
            }
        }
        for mount in &self.plan.mounts {
            match mount {
                Mount::Mask(m) if subpath(p, bytes(m)) => {
                    return denied(self.rule_for(m, Access::Hide), None);
                }
                Mount::ReadOnlyBind(m) if writes && subpath(p, bytes(m)) => {
                    return denied(self.rule_for(m, Access::Protect), None);
                }
                _ => {}
            }
        }
        for deny in &self.plan.deny_globs {
            if (deny.hide || writes) && matches_above(&deny.glob, p) {
                return denied(self.deny_rule(deny), Some(GLOB_DENIED_AT_SPAWN));
            }
        }
        for hidden in &self.plan.hide_by_siblings {
            if subpath(p, bytes(hidden)) {
                return denied(self.rule_for(hidden, Access::Hide), Some(PIECEWISE));
            }
        }
        let mut best: Option<(Decider, Option<&'static str>)> = None;
        for rule in &self.plan.landlock.rules {
            if !rule.access.contains(need) {
                continue;
            }
            let (root, caveat) = match &rule.target {
                RuleTarget::ExpandGlob(g) => {
                    if !g.matches(p) {
                        continue;
                    }
                    (None, Some(GLOB_AT_SPAWN))
                }
                target => match self.target_path(target, context) {
                    Some(root) if subpath(p, root) => (Some(root), None),
                    _ => continue,
                },
            };
            let caveat = caveat.or_else(|| {
                // A tree split around a hidden path on T2.
                let split = root.is_some_and(|root| {
                    self.hidden_piecewise(context)
                        .any(|h| subpath(&h, root) && h.as_slice() != root)
                });
                split.then_some(PIECEWISE)
            });
            let by = self.origin(&rule.target, need);
            let rank = |d: &Decider| match d {
                Decider::Rule(_) => 0,
                Decider::Grant(_) => 1,
                Decider::Layer => 2,
                Decider::Setting(_) => 3,
                _ => 4,
            };
            if best.as_ref().is_none_or(|(b, _)| rank(&by) < rank(b)) {
                best = Some((by, caveat));
            }
        }
        // On T2 a tree around a hidden path is granted entry by entry, so
        // whether it can be listed, or files made in it, depends on whether
        // the hidden path was there at spawn.
        let in_pieces = |need| need == AccessFs::READ_DIR || need == AccessFs::MAKE_REG;
        match best {
            Some(_)
                if in_pieces(need) && self.hidden_piecewise(context).any(|h| subpath(&h, p)) =>
            {
                Verdict::not_modelled()
            }
            Some((by, caveat)) => Verdict {
                decision: Decision::Allowed,
                by,
                caveat,
            },
            None => denied(Decider::Default, None),
        }
    }

    /// The paths hidden piecewise on T2: hide rules and the hidden classes'
    /// paths in the homes and on the system.
    fn hidden_piecewise<'a>(&'a self, context: &'a Context) -> impl Iterator<Item = Vec<u8>> + 'a {
        let t2 = !self.t1();
        let rules = self
            .plan
            .hide_by_siblings
            .iter()
            .map(|p| p.as_bytes().to_vec());
        let classes = self
            .plan
            .classes
            .iter()
            .filter(move |c| t2 && c.hide)
            .flat_map(move |c| {
                let homes = context
                    .homes
                    .iter()
                    .flat_map(move |h| c.home.iter().map(move |rel| joined(bytes(h), rel)));
                homes.chain(c.system.iter().map(|p| p.as_bytes().to_vec()))
            });
        rules.chain(classes)
    }
}
