//! Path resolution: every policy path to the spelling the kernel matches.
//!
//! macOS reaches `/tmp`, `/etc` and `/var` through symlinks into `/private`,
//! and the data volume through firmlinks. The Sandbox kernel extension
//! matches the resolved path, so a rule written with another spelling never
//! matches. Each path is resolved here before lowering, and every rewrite is
//! recorded.
//!
//! The child still opens paths in the spelling its caller uses, and looking
//! up `/tmp/x` needs permission to read the symlink `/tmp` itself. So every
//! symlink a policy path passes through, and the root symlinks `/tmp`, `/var`
//! and `/etc` (for grants bound later), get `file-read-metadata`: the link,
//! not what it points to.

use std::ffi::OsStr;
use std::io;
use std::os::unix::ffi::{OsStrExt, OsStringExt};
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};

use procage_policy::seatbelt::{Effect, Filter, Layer, Operation, Rule};
use procage_policy::{AbsPath, Access, FsTarget, Glob, Policy};

use super::{PathRewrite, sys};
use crate::CageError;

const DATA_VOLUME: &[u8] = b"/System/Volumes/Data";

/// The symlinks at the root of a macOS system volume.
const ROOT_LINKS: &[&str] = &["/etc", "/tmp", "/var"];

/// The symlinks a lookup of `path` passes through, in the spelling the
/// kernel sees each of them (with the components before it resolved).
fn links_on(path: &Path) -> Vec<PathBuf> {
    let mut links = Vec::new();
    let mut current = PathBuf::from("/");
    for component in path.components().skip(1) {
        let next = current.join(component);
        match std::fs::symlink_metadata(&next) {
            Ok(meta) if meta.file_type().is_symlink() => {
                links.push(next.clone());
                match std::fs::canonicalize(&next) {
                    Ok(resolved) => current = resolved,
                    Err(_) => break,
                }
            }
            Ok(_) => current = next,
            Err(_) => break,
        }
    }
    links
}

fn as_path(p: &AbsPath) -> &Path {
    Path::new(OsStr::from_bytes(p.as_bytes()))
}

fn same_file(a: &Path, b: &Path) -> bool {
    match (std::fs::metadata(a), std::fs::metadata(b)) {
        (Ok(a), Ok(b)) => a.dev() == b.dev() && a.ino() == b.ino(),
        _ => false,
    }
}

/// The firmlink-visible spelling of a resolved path under the data volume.
fn visible(resolved: PathBuf) -> PathBuf {
    let bytes = resolved.as_os_str().as_bytes();
    if let Some(rest) = bytes.strip_prefix(DATA_VOLUME)
        && rest.first() == Some(&b'/')
    {
        let candidate = PathBuf::from(OsStr::from_bytes(rest));
        if same_file(&candidate, &resolved) {
            return candidate;
        }
    }
    resolved
}

/// Resolves the longest existing leading part of `path` and keeps the rest
/// byte-exact.
pub(crate) fn resolve(path: &AbsPath) -> io::Result<AbsPath> {
    let mut existing = as_path(path).to_path_buf();
    let mut rest: Vec<Vec<u8>> = Vec::new();
    let resolved = loop {
        match std::fs::canonicalize(&existing) {
            Ok(resolved) => break resolved,
            Err(e) if e.kind() == io::ErrorKind::NotFound => {
                let name = existing
                    .file_name()
                    .map(|n| n.as_bytes().to_vec())
                    .ok_or(e)?;
                rest.push(name);
                existing.pop();
            }
            Err(e) => return Err(e),
        }
    };
    let mut out = visible(resolved).into_os_string().into_vec();
    for name in rest.iter().rev() {
        if out != b"/" {
            out.push(b'/');
        }
        out.extend_from_slice(name);
    }
    AbsPath::new(out).map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))
}

/// Resolves an existing path completely (for grants).
pub(crate) fn resolve_existing(path: &Path) -> io::Result<AbsPath> {
    let resolved = visible(std::fs::canonicalize(path)?);
    AbsPath::new(resolved.into_os_string().into_vec())
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))
}

/// Refuses an allow at `path` when the volume of its longest existing
/// prefix tells names apart by case: Seatbelt matches every path case- and
/// normalization-insensitively, so it would also allow the case variants,
/// which are other files there. Denies need no check: covering the variants
/// too only denies more.
pub(crate) fn exact_allow(path: &AbsPath) -> Result<(), CageError> {
    let mut existing = as_path(path).to_path_buf();
    while std::fs::symlink_metadata(&existing).is_err() {
        if !existing.pop() {
            return Ok(());
        }
    }
    let c = std::ffi::CString::new(existing.into_os_string().into_vec()).map_err(|e| {
        CageError::Path {
            path: as_path(path).to_path_buf(),
            error: io::Error::new(io::ErrorKind::InvalidInput, e),
        }
    })?;
    // A file system with no answer (devfs: `/dev/tty…`) has names the
    // kernel fixes, so the child cannot create a case variant there.
    if sys::case_sensitive(&c) == Some(true) {
        return Err(CageError::CaseSensitive {
            path: as_path(path).to_path_buf(),
        });
    }
    Ok(())
}

fn exact_allow_target(target: &FsTarget) -> Result<(), CageError> {
    match target {
        FsTarget::Literal(p) | FsTarget::Subpath(p) => exact_allow(p),
        FsTarget::Glob(g) => g.root().map_or(Ok(()), |p| exact_allow(&p)),
        _ => Err(CageError::Unsupported(crate::Unsupported::Setting {
            setting: "a file target this backend does not know",
        })),
    }
}

/// `glob` with the directory before its first wildcard resolved.
pub(crate) fn resolve_glob(glob: &Glob) -> Result<Glob, CageError> {
    let failed = |error| CageError::Path {
        path: PathBuf::from(glob.as_str()),
        error,
    };
    let Some(root) = glob.root() else {
        return Err(failed(io::ErrorKind::InvalidInput.into()));
    };
    let resolved = resolve(&root).map_err(failed)?;
    if resolved == root {
        return Ok(glob.clone());
    }
    glob.under(&resolved).ok_or_else(|| {
        failed(io::Error::new(
            io::ErrorKind::InvalidData,
            "its directory resolves to a path that is not UTF-8",
        ))
    })
}

/// The homes: every directory under `/Users` (a home may be a link to where
/// it is kept) and the caller's `$HOME`, resolved.
pub(crate) fn homes() -> Vec<PathBuf> {
    let mut out: Vec<PathBuf> = std::fs::read_dir("/Users")
        .map(|entries| entries.flatten().map(|e| e.path()).collect())
        .unwrap_or_default();
    out.extend(std::env::var_os("HOME").map(PathBuf::from));
    let mut out: Vec<PathBuf> = out
        .into_iter()
        .filter(|p| p.is_absolute() && std::fs::metadata(p).is_ok_and(|m| m.is_dir()))
        .filter_map(|p| Some(visible(std::fs::canonicalize(p).ok()?)))
        .filter(|p| p != Path::new("/"))
        .collect();
    out.sort();
    out.dedup();
    out
}

/// Adds to `policy` what the classes' patterns cannot say. The kernel
/// compares the path a file really has, and the patterns name entries of
/// `/Users/<name>`: an entry that is a link (`~/.ssh` or `~/.zshrc` kept in
/// a dotfiles directory) is denied where it leads, and the entries of a home
/// elsewhere are denied one by one. The names the trust-handoff class has in
/// every directory are looked up in the homes and at the top of the writable
/// trees; a link deeper down is not looked for.
pub(crate) fn add_class_targets(policy: &mut Policy, homes: &[PathBuf]) {
    use procage_policy::{FsRule, HardDenyClass, presets};
    let mut found = Vec::new();
    let mut missing = crate::audit::Missing::default();
    // The patterns cover an entry that is where it is named (`named`).
    let mut add = |access, dir: &Path, name: &str, named: bool| {
        if named && missing.is(dir, name) {
            return;
        }
        let spelled = dir.join(name);
        let Ok(path) = AbsPath::new(spelled.as_os_str().as_bytes()) else {
            return;
        };
        if let Ok(real) = resolve(&path)
            && !(named && real.as_bytes().eq_ignore_ascii_case(path.as_bytes()))
        {
            found.push(FsRule::new(access, FsTarget::Subpath(real)));
        }
    };
    for (class, access, names) in [
        (HardDenyClass::Secrets, Access::Hide, presets::SECRETS_HOME),
        (
            HardDenyClass::TrustHandoff,
            Access::Protect,
            presets::HANDOFF_HOME,
        ),
        (
            HardDenyClass::Persistence,
            Access::Protect,
            presets::PERSISTENCE_HOME,
        ),
    ] {
        if policy.waive.contains(&class) {
            continue;
        }
        for home in homes {
            let known = home.parent() == Some(Path::new("/Users"));
            for name in names {
                add(access, home, name, known);
            }
        }
    }
    if !policy.waive.contains(&HardDenyClass::TrustHandoff) {
        let trees = policy.fs.iter().filter_map(|r| match &r.target {
            FsTarget::Subpath(p) if r.access == Access::Write => {
                Some(Path::new(std::ffi::OsStr::from_bytes(p.as_bytes())))
            }
            _ => None,
        });
        for dir in homes.iter().map(PathBuf::as_path).chain(trees) {
            for name in presets::HANDOFF_ANYWHERE {
                add(Access::Protect, dir, name, true);
            }
        }
    }
    for rule in found {
        if !policy.fs.contains(&rule) {
            policy.fs.push(rule);
        }
    }
}

struct Resolver {
    rewrites: Vec<PathRewrite>,
    links: Vec<AbsPath>,
}

impl Resolver {
    fn path(&mut self, p: &AbsPath) -> Result<AbsPath, CageError> {
        let resolved = resolve(p).map_err(|error| CageError::Path {
            path: as_path(p).to_path_buf(),
            error,
        })?;
        if resolved != *p {
            self.record(p.to_string(), resolved.to_string());
            self.links_of(as_path(p));
        }
        Ok(resolved)
    }

    fn links_of(&mut self, path: &Path) {
        for link in links_on(path) {
            if let Ok(link) = AbsPath::new(link.into_os_string().into_vec())
                && !self.links.contains(&link)
            {
                self.links.push(link);
            }
        }
    }

    fn glob(&mut self, g: &Glob) -> Result<Glob, CageError> {
        let resolved = resolve_glob(g)?;
        if resolved != *g {
            self.record(g.as_str().into(), resolved.as_str().into());
            if let Some(root) = g.root() {
                self.links_of(as_path(&root));
            }
        }
        Ok(resolved)
    }

    fn record(&mut self, from: String, to: String) {
        let rewrite = PathRewrite { from, to };
        if !self.rewrites.contains(&rewrite) {
            self.rewrites.push(rewrite);
        }
    }
}

/// The policy with every macOS-relevant path resolved, and the rewrites.
pub(crate) fn resolve_policy(policy: &Policy) -> Result<(Policy, Vec<PathRewrite>), CageError> {
    let mut r = Resolver {
        rewrites: Vec::new(),
        links: Vec::new(),
    };
    let mut out = policy.clone();
    for rule in &mut out.fs {
        rule.target = match &rule.target {
            FsTarget::Literal(p) => FsTarget::Literal(r.path(p)?),
            FsTarget::Subpath(p) => FsTarget::Subpath(r.path(p)?),
            FsTarget::Glob(g) => FsTarget::Glob(r.glob(g)?),
            _ => {
                return Err(CageError::Unsupported(crate::Unsupported::Setting {
                    setting: "a file target this backend does not know",
                }));
            }
        };
    }
    for rule in &out.fs {
        if matches!(rule.access, Access::Read | Access::Write | Access::Exec) {
            exact_allow_target(&rule.target)?;
        }
    }
    for p in &mut out.ipc.unix_sockets {
        *p = r.path(p)?;
        exact_allow(p)?;
    }
    // The workdir is checked against the rules (which are resolved), so it
    // is resolved too; the command starts in the spelling the caller wrote.
    if let Some(w) = &mut out.workdir {
        *w = r.path(w)?;
    }
    if let Some(layer) = &mut out.seatbelt {
        for rule in &mut layer.rules {
            for filter in &mut rule.filters {
                *filter = match &*filter {
                    Filter::Literal(p) => Filter::Literal(r.path(p)?),
                    Filter::Subpath(p) => Filter::Subpath(r.path(p)?),
                    Filter::UnixSocket(p) => Filter::UnixSocket(r.path(p)?),
                    Filter::Glob(g) => Filter::Glob(r.glob(g)?),
                    other => other.clone(),
                };
                if rule.effect == Effect::Allow {
                    match &*filter {
                        Filter::Literal(p) | Filter::Subpath(p) | Filter::UnixSocket(p) => {
                            exact_allow(p)?;
                        }
                        Filter::Glob(g) => {
                            if let Some(p) = g.root() {
                                exact_allow(&p)?;
                            }
                        }
                        _ => {}
                    }
                }
            }
        }
    }
    for link in ROOT_LINKS {
        let link = AbsPath::new(*link).map_err(|e| CageError::Path {
            path: PathBuf::from(*link),
            error: io::Error::new(io::ErrorKind::InvalidInput, e),
        })?;
        if std::fs::symlink_metadata(as_path(&link)).is_ok_and(|m| m.file_type().is_symlink())
            && !r.links.contains(&link)
        {
            r.links.push(link);
        }
    }
    // The directories above the run's temporary directory: a shell's
    // `cd "$TMPDIR"` and `ls -la` look at each.
    let tmpdir = policy
        .grants
        .iter()
        .any(|g| g.name.as_str() == procage_policy::TMPDIR_GRANT);
    if tmpdir && let Ok(root) = std::fs::canonicalize(std::env::temp_dir()) {
        let above = root
            .ancestors()
            .filter_map(|p| AbsPath::new(p.as_os_str().as_bytes()).ok());
        r.links.extend(above);
    }
    r.links.sort();
    r.links.dedup();
    let rule = Rule::new(
        Effect::Allow,
        vec![Operation::FileReadMetadata],
        r.links.into_iter().map(Filter::Literal).collect(),
    );
    if !rule.filters.is_empty() {
        out.seatbelt
            .get_or_insert_with(Layer::default)
            .rules
            .push(rule);
    }
    Ok((out, r.rewrites))
}
