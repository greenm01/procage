//! Glob rules at spawn.
//!
//! Landlock and mounts know files, not patterns, so the plan's globs are
//! looked up when a run starts: from the directory before each one's first
//! wildcard, without following a link. What an allow rule finds gets a
//! Landlock rule; what a protect or hide rule finds is covered (T1) or kept
//! out (T2). What matches later gets neither.

use std::collections::{BTreeMap, BTreeSet};
use std::ffi::OsStr;
use std::os::unix::ffi::OsStrExt;
use std::path::{Path, PathBuf};

use procage_policy::linux::{GlobAt, RuleTarget};
use procage_policy::{AbsPath, Glob, LinuxPlan};

use super::classes;
use crate::SpawnError;

/// What the globs of a plan match now.
#[derive(Debug, Default)]
pub(super) struct Matches {
    /// By allow glob: files, and directories where the glob ends in `/**`.
    allowed: BTreeMap<Glob, BTreeSet<PathBuf>>,
    /// By protect or hide glob: files, links and directories.
    denied: BTreeMap<Glob, BTreeSet<PathBuf>>,
    /// Directories of the caller's that a protect or hide glob reaches and
    /// that cannot be listed.
    pub(super) closed: BTreeSet<PathBuf>,
}

impl Matches {
    /// What the allow rule on `glob` gives access to.
    pub(super) fn allowed(&self, glob: &Glob) -> impl Iterator<Item = &PathBuf> {
        self.allowed.get(glob).into_iter().flatten()
    }

    /// What the protect or hide rule on `glob` applies to.
    pub(super) fn denied(&self, glob: &Glob) -> impl Iterator<Item = &PathBuf> {
        self.denied.get(glob).into_iter().flatten()
    }
}

/// The directory the search for `glob` starts in.
pub(super) fn root(glob: &Glob) -> PathBuf {
    glob.root().map_or_else(
        || PathBuf::from("/"),
        |p: AbsPath| PathBuf::from(OsStr::from_bytes(p.as_bytes())),
    )
}

/// One glob on its way through a tree.
struct Search<'a> {
    glob: &'a Glob,
    deny: bool,
    found: BTreeSet<PathBuf>,
}

/// Looks up every glob of `plan`, visiting at most `limit` entries in all.
/// Globs that start in the same directory share one walk.
pub(super) fn look_up(plan: &LinuxPlan, limit: usize) -> Result<Matches, SpawnError> {
    let allow = plan.landlock.rules.iter().filter_map(|r| match &r.target {
        RuleTarget::ExpandGlob(g) => Some((g, false)),
        _ => None,
    });
    let deny = plan.deny_globs.iter().map(|d| (&d.glob, true));
    let globs: BTreeSet<(&Glob, bool)> = allow.chain(deny).collect();
    let mut by_root: BTreeMap<PathBuf, Vec<Search<'_>>> = BTreeMap::new();
    for (glob, deny) in globs {
        by_root.entry(root(glob)).or_default().push(Search {
            glob,
            deny,
            found: BTreeSet::new(),
        });
    }
    let mut out = Matches::default();
    let mut left = limit;
    for (root, mut searches) in by_root {
        walk(&root, &mut searches, &mut left, limit, &mut out.closed)?;
        for s in searches {
            let to = if s.deny {
                &mut out.denied
            } else {
                &mut out.allowed
            };
            to.insert(s.glob.clone(), s.found);
        }
    }
    Ok(out)
}

/// The searches still alive in a directory, by index, and how far each got.
type Live = Vec<(usize, GlobAt)>;

fn walk(
    root: &Path,
    searches: &mut [Search<'_>],
    left: &mut usize,
    limit: usize,
    closed: &mut BTreeSet<PathBuf>,
) -> Result<(), SpawnError> {
    use std::io::ErrorKind;
    // The root was resolved when the cage was made. A link on it now was put
    // there since: a protect or hide rule would look in the wrong place.
    if searches.iter().any(|s| s.deny)
        && let Some(link) = super::spawn::link_on(root)
        && !super::spawn::magic(root)
    {
        return Err(SpawnError::MountMoved {
            path: root.to_path_buf(),
            link: Some(link),
        });
    }
    let mut live: Live = Vec::new();
    for (i, s) in searches.iter_mut().enumerate() {
        let names = root.as_os_str().as_bytes().split(|&b| b == b'/');
        let at = names
            .filter(|n| !n.is_empty())
            .fold(s.glob.start(), |at, name| s.glob.enter(&at, name));
        live.extend(arrive(s, i, at, root, Kind::Dir));
    }
    let mut stack = vec![(root.to_path_buf(), live)];
    while let Some((dir, live)) = stack.pop() {
        if live.is_empty() {
            continue;
        }
        let entries = match std::fs::read_dir(&dir) {
            Ok(entries) => entries,
            Err(e) if matches!(e.kind(), ErrorKind::NotFound | ErrorKind::NotADirectory) => {
                continue;
            }
            Err(e) if e.kind() == ErrorKind::PermissionDenied => {
                if live.iter().any(|(i, _)| searches[*i].deny)
                    && let Some(dir) = classes::unlisted(dir)?
                {
                    closed.insert(dir);
                }
                continue;
            }
            Err(error) => return Err(SpawnError::Path { path: dir, error }),
        };
        for entry in entries.flatten() {
            *left = left.checked_sub(1).ok_or_else(|| SpawnError::Walk {
                root: root.to_path_buf(),
                limit,
            })?;
            let name = entry.file_name();
            let mut next: Live = Vec::new();
            let mut seen: Option<(PathBuf, Kind)> = None;
            for (i, at) in &live {
                let at = searches[*i].glob.enter(at, name.as_bytes());
                if at.is_dead() {
                    continue;
                }
                if seen.is_none() {
                    // Gone since it was listed.
                    let Ok(kind) = entry.file_type() else { break };
                    let kind = if kind.is_dir() {
                        Kind::Dir
                    } else if kind.is_symlink() {
                        Kind::Link
                    } else {
                        Kind::Other
                    };
                    seen = Some((entry.path(), kind));
                }
                let Some((path, kind)) = &seen else { break };
                next.extend(arrive(&mut searches[*i], *i, at, path, *kind));
            }
            // What is below `/proc` is another process's or the kernel's:
            // only a glob that starts there looks into it.
            if let Some((path, Kind::Dir)) = seen
                && !next.is_empty()
                && path != Path::new("/proc")
            {
                stack.push((path, next));
            }
        }
    }
    Ok(())
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Kind {
    Dir,
    Link,
    Other,
}

/// Notes `path` where the search matches it. Returns the search again where
/// it goes on below `path`.
fn arrive(
    s: &mut Search<'_>,
    i: usize,
    at: GlobAt,
    path: &Path,
    kind: Kind,
) -> Option<(usize, GlobAt)> {
    if at.is_dead() {
        return None;
    }
    if s.glob.matches_at(&at) {
        let whole = s.deny || s.glob.is_tree();
        // A link gives no access: where it leads has a path of its own.
        let taken = match kind {
            Kind::Dir => whole,
            Kind::Link => s.deny,
            Kind::Other => true,
        };
        if taken {
            s.found.insert(path.to_path_buf());
        }
        if whole {
            return None;
        }
    }
    (kind == Kind::Dir).then_some((i, at))
}

/// The covers of the plan's protect and hide globs on tier T1.
pub(super) fn covers(plan: &LinuxPlan, matches: &Matches) -> Vec<(PathBuf, classes::Cover)> {
    let mut out: Vec<_> = plan
        .deny_globs
        .iter()
        .flat_map(|d| {
            let cover = if d.hide {
                classes::Cover::Hide
            } else {
                classes::Cover::ReadOnly
            };
            matches.denied(&d.glob).map(move |p| (p.clone(), cover))
        })
        .collect();
    out.extend(
        matches
            .closed
            .iter()
            .map(|p| (p.clone(), classes::Cover::Hide)),
    );
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use procage_policy::{Access, FsRule, FsTarget, LowerOptions, Plan, Policy, Target, Tier};

    fn scratch(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("procage-globs-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::canonicalize(dir).unwrap()
    }

    fn plan(rules: &[(Access, String)]) -> LinuxPlan {
        let mut p = Policy::default();
        for (access, text) in rules {
            let glob = Glob::new(text).unwrap();
            p.fs.push(FsRule::new(*access, FsTarget::Glob(glob)));
        }
        let target = Target::Linux {
            tier: Tier::T1,
            landlock_abi: 6,
        };
        let options = LowerOptions::default().accept_spawn_snapshot();
        match procage_policy::lower(&p, target, &options).unwrap() {
            Plan::Linux(plan) => plan,
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn globs_find_what_they_match_and_nothing_through_links() {
        let dir = scratch("find");
        let outside = scratch("outside");
        std::fs::write(outside.join("x.rs"), "").unwrap();
        for d in ["a/b", "a/dir.rs/in", "gen/one", "deep/gen/two"] {
            std::fs::create_dir_all(dir.join(d)).unwrap();
        }
        for f in [
            "top.rs",
            "a/b/x.rs",
            "a/b/x.c",
            "a/dir.rs/in/y.rs",
            "gen/one/z.c",
        ] {
            std::fs::write(dir.join(f), "").unwrap();
        }
        std::os::unix::fs::symlink(&outside, dir.join("way")).unwrap();
        std::os::unix::fs::symlink(outside.join("x.rs"), dir.join("link.rs")).unwrap();
        let glob = |rel: &str| format!("{}/{rel}", dir.display());
        let found = |access, rel: &str| -> Vec<String> {
            let text = glob(rel);
            let plan = plan(&[(access, text.clone())]);
            let matches = look_up(&plan, 1000).unwrap();
            let g = Glob::new(&text).unwrap();
            let of = if access == Access::Hide {
                matches.denied(&g).collect::<Vec<_>>()
            } else {
                matches.allowed(&g).collect()
            };
            of.into_iter()
                .map(|p| p.strip_prefix(&dir).unwrap().display().to_string())
                .collect()
        };
        // A directory whose name matches gives nothing, but is searched.
        assert_eq!(
            found(Access::Read, "**/*.rs"),
            ["a/b/x.rs", "a/dir.rs/in/y.rs", "top.rs"]
        );
        // Hidden, it is hidden whole; so is what a link leads to.
        assert_eq!(
            found(Access::Hide, "**/*.rs"),
            ["a/b/x.rs", "a/dir.rs", "link.rs", "top.rs"]
        );
        assert_eq!(found(Access::Read, "**/gen/**"), ["deep/gen", "gen"]);
        assert_eq!(found(Access::Read, "*"), ["top.rs"]);
        // One walk for all of them, and one limit.
        let both = plan(&[
            (Access::Read, glob("**/*.rs")),
            (Access::Hide, glob("**/*.c")),
        ]);
        let entries = 16;
        assert!(look_up(&both, entries).is_ok());
        assert!(matches!(
            look_up(&both, entries - 1),
            Err(SpawnError::Walk { limit, .. }) if limit == entries - 1
        ));
        let _ = std::fs::remove_dir_all(dir);
        let _ = std::fs::remove_dir_all(outside);
    }
}
