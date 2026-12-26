//! The data-driven hard-deny classes at spawn.
//!
//! Landlock cannot deny inside a tree it allows. On tier T1 the paths of the
//! classes in force that exist at spawn are covered by mounts: secrets are
//! hidden, trust-handoff and persistence paths become read-only, and every
//! `.git` directory under a writable tree is pinned (a mountpoint cannot be
//! renamed or removed), with its `modules` and `worktrees` directories and
//! the git directories below them; the control files of each git directory
//! (`config`, `config.worktree`, `commondir`, `hooks`) become read-only. On
//! tier T2 nothing can be masked, so a grant whose path reaches a class
//! path is refused.
//!
//! The lowering knows homes as `/home/*` and `/root`. Homes elsewhere (the
//! caller's `$HOME`, or homes added through the cage options) are checked
//! here.

use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};

use procage_policy::linux::{ClassPaths, may_overlap};
use procage_policy::{
    CapabilityGap, Construct, Degradation, GapKind, Glob, HardDenyClass, LinuxPlan, LowerOptions,
    Target, Tier,
};

use crate::{CageError, SpawnError};

/// How a class path is covered on T1.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) enum Cover {
    /// Bind the path over itself (`.git`), so it cannot be renamed.
    Pin,
    /// Bind the path over itself read-only.
    ReadOnly,
    /// An empty, inaccessible mount over the path.
    Hide,
}

/// The homes: `/root`, every directory under `/home`, the caller's `$HOME`
/// and `extra`, canonicalised, without duplicates.
pub(crate) fn homes(extra: &[PathBuf]) -> Vec<PathBuf> {
    let mut out = vec![PathBuf::from("/root")];
    if let Ok(entries) = std::fs::read_dir("/home") {
        out.extend(
            entries
                .flatten()
                .map(|e| e.path())
                // A home may be a link to where it is kept.
                .filter(|p| std::fs::metadata(p).is_ok_and(|m| m.is_dir())),
        );
    }
    if let Some(home) = std::env::var_os("HOME").map(PathBuf::from)
        && home.is_absolute()
    {
        out.push(home);
    }
    out.extend(extra.iter().cloned());
    let mut out: Vec<PathBuf> = out
        .into_iter()
        .map(|p| std::fs::canonicalize(&p).unwrap_or(p))
        .filter(|p| p != Path::new("/"))
        .collect();
    out.sort();
    out.dedup();
    out
}

/// Whether the lowering already knows `home` (`/root` or `/home/<name>`).
fn known(home: &Path) -> bool {
    home == Path::new("/root") || home.parent() == Some(Path::new("/home"))
}

/// The patterns of `class` in homes the lowering does not know.
fn extra_patterns(class: &ClassPaths, homes: &[PathBuf]) -> Vec<String> {
    homes
        .iter()
        .filter(|h| !known(h))
        .flat_map(|h| {
            class
                .home
                .iter()
                .map(move |rel| format!("{}/{rel}", h.to_string_lossy()))
        })
        .collect()
}

/// The note for hiding by piecewise grants on tier T2 (as the lowering's).
const PIECEWISE: &str = "the trees around the hidden path are granted entry by entry as listed \
    at spawn: entries added later on the way are denied, the directories on the way cannot be \
    listed, and the hidden path's metadata stays visible";

/// Whether access with write rights (`writes`) or any access reaches a path
/// of `class` matching `patterns`.
fn reaches(class: &ClassPaths, patterns: &[String], path: &Path, writes: bool) -> bool {
    (class.hide || writes)
        && patterns
            .iter()
            .any(|p| may_overlap(p, path.as_os_str().as_encoded_bytes()))
}

/// Whether a rule on `glob` reaches a path of `class` in a home the lowering
/// does not know.
fn glob_reaches(class: &ClassPaths, homes: &[PathBuf], glob: &Glob, writes: bool) -> bool {
    (class.hide || writes)
        && homes
            .iter()
            .filter(|h| !known(h))
            .any(|h| match h.to_str() {
                Some(home) => class.home.iter().any(|rel| {
                    let pattern = format!("{}/{rel}", Glob::escape(home));
                    procage_policy::linux::glob_reaches(glob, &pattern)
                }),
                None => true,
            })
}

/// The capability gaps (or, when allowed, degradations) for rules of `plan`
/// (on paths, and on globs) that reach class paths in homes the lowering
/// does not know.
pub(crate) fn home_gaps(
    plan: &mut LinuxPlan,
    rules: &[(PathBuf, bool)],
    globs: &[(Glob, bool)],
    homes: &[PathBuf],
    options: &LowerOptions,
    target: Target,
) -> Result<(), CageError> {
    let mut gaps = Vec::new();
    for class in &plan.classes {
        let patterns = extra_patterns(class, homes);
        let glob = |write: bool| {
            globs
                .iter()
                .any(|(g, w)| (*w || !write) && glob_reaches(class, homes, g, *w))
        };
        if !rules.iter().any(|(p, w)| reaches(class, &patterns, p, *w)) && !glob(false) {
            continue;
        }
        let construct = Construct::of_class(class.class);
        // T1 masks; T2 hides piecewise, which a write rule defeats.
        let written = rules
            .iter()
            .any(|(p, w)| *w && reaches(class, &patterns, p, true))
            || glob(true);
        let note = match plan.tier {
            Tier::T1 => {
                Some("paths that exist at spawn are masked; paths created later are not covered")
            }
            Tier::T2 if class.hide && !written => Some(PIECEWISE),
            _ => None,
        };
        if let Some(note) = note
            && options.allow_degrade.contains(&construct)
        {
            if !plan.degradations.iter().any(|d| d.construct == construct) {
                plan.degradations
                    .push(Degradation::new(construct, target, note));
            }
            continue;
        }
        gaps.push(CapabilityGap::new(
            construct,
            target,
            if note.is_some() {
                GapKind::Approximation
            } else {
                GapKind::Unsupported
            },
            Some(class.class.to_string()),
        ));
    }
    plan.degradations.sort();
    if gaps.is_empty() {
        Ok(())
    } else {
        gaps.sort();
        Err(CageError::Lower(procage_policy::LowerError::Gaps(gaps)))
    }
}

/// The class a grant bound to `path` would reach (tier T2).
pub(crate) fn grant_reaches(
    classes: &[ClassPaths],
    homes: &[PathBuf],
    path: &Path,
    writes: bool,
) -> Option<HardDenyClass> {
    classes.iter().find_map(|class| {
        let mut patterns = class.patterns();
        patterns.extend(extra_patterns(class, homes));
        reaches(class, &patterns, path, writes).then_some(class.class)
    })
}

/// What is at a path, following links.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Found {
    /// Something is.
    Present,
    /// Nothing is, or nothing the child could ever reach: a dangling link
    /// (no mount can cover it, and its target does not exist yet), or a
    /// directory on the way that another user closed.
    Absent,
    /// A directory of the caller's own on the way cannot be searched. The
    /// child runs as its owner and can open it again, so it is no proof of
    /// absence: the directory itself is kept out.
    Closed(PathBuf),
}

/// Looks for `path`, telling "not there" from "cannot look".
pub(crate) fn find(path: &Path) -> Result<Found, SpawnError> {
    use std::io::ErrorKind;
    match std::fs::metadata(path) {
        Ok(_) => Ok(Found::Present),
        Err(e) if e.kind() == ErrorKind::PermissionDenied => {
            Ok(match closed_on(path, &mut { MAX_LINKS }) {
                Some(dir) if owned(&dir) => Found::Closed(dir),
                _ => Found::Absent,
            })
        }
        Err(e)
            if matches!(e.kind(), ErrorKind::NotFound | ErrorKind::NotADirectory)
                || e.raw_os_error() == Some(libc::ELOOP) =>
        {
            Ok(Found::Absent)
        }
        Err(error) => Err(SpawnError::Path {
            path: path.to_path_buf(),
            error,
        }),
    }
}

/// The directory to keep out because `dir` cannot be listed: what it holds
/// is unknown, and its owner, whom the child runs as, can open it again.
/// `None` for another user's.
pub(crate) fn unlisted(dir: PathBuf) -> Result<Option<PathBuf>, SpawnError> {
    Ok(match find(&dir)? {
        Found::Closed(above) => Some(above),
        Found::Present if owned(&dir) => Some(dir),
        Found::Present | Found::Absent => None,
    })
}

/// The links the kernel follows in one path.
const MAX_LINKS: usize = 40;

/// Whether the caller owns `dir`, and so may change its mode.
fn owned(dir: &Path) -> bool {
    use std::os::unix::fs::MetadataExt;
    std::fs::metadata(dir).is_ok_and(|m| m.uid() == super::sys::ids().0)
}

/// The first directory on the way to `path`, links followed, that cannot be
/// searched.
fn closed_on(path: &Path, links: &mut usize) -> Option<PathBuf> {
    let denied = |e: &std::io::Error| e.kind() == std::io::ErrorKind::PermissionDenied;
    let mut at = PathBuf::from("/");
    let mut rest = path.components();
    while let Some(component) = rest.next() {
        let dir = at.clone();
        at.push(component);
        match std::fs::symlink_metadata(&at) {
            Err(e) if denied(&e) => return Some(dir),
            Err(_) => return None,
            Ok(m) if m.file_type().is_symlink() => {
                *links = links.checked_sub(1)?;
                let target = std::fs::read_link(&at).ok()?;
                return closed_on(&dir.join(target).join(rest.as_path()), links);
            }
            Ok(_) => {}
        }
    }
    None
}

/// Adds `cover` on `path` when something is there, or hides the closed
/// directory that keeps the caller from looking.
fn cover_found(
    path: PathBuf,
    cover: Cover,
    out: &mut Vec<(PathBuf, Cover)>,
) -> Result<(), SpawnError> {
    match find(&path)? {
        Found::Present => out.push((path, cover)),
        Found::Closed(dir) => out.push((dir, Cover::Hide)),
        Found::Absent => {}
    }
    Ok(())
}

/// Pins for every directory between a writable path and one of `targets`,
/// as the parent resolves them now. Only a mountpoint itself cannot be
/// renamed: without them the child moves a directory above the target away
/// and makes the path anew.
pub(crate) fn anchors(targets: &[PathBuf], writable: &[PathBuf]) -> Vec<(PathBuf, Cover)> {
    let writable: HashSet<&Path> = writable.iter().map(PathBuf::as_path).collect();
    let mut out: Vec<(PathBuf, Cover)> = targets
        .iter()
        .filter_map(|t| std::fs::canonicalize(t).ok())
        .flat_map(|t| t.ancestors().skip(1).map(PathBuf::from).collect::<Vec<_>>())
        .filter(|a| a.ancestors().skip(1).any(|w| writable.contains(w)))
        .map(|a| (a, Cover::Pin))
        .collect();
    out.sort();
    out.dedup();
    out
}

/// Whether a write rule on `path` names a file a class in force keeps
/// read-only: nothing is to be created for it.
pub(crate) fn names(classes: &[ClassPaths], path: &Path) -> bool {
    use std::os::unix::ffi::OsStrExt;
    let bytes = path.as_os_str().as_bytes();
    classes
        .iter()
        .any(|class| class.named(bytes).is_some() || (class.pin_git && git_place(path).1.is_some()))
}

/// The T1 mounts for `classes`: home paths in every home, system paths, and
/// the names and `.git` directories found under the `writable` paths, or
/// that a writable path is or lies inside.
///
/// The walk never follows symbolic links and visits at most `limit`
/// entries in all; a matched entry that is a link is mounted through,
/// which protects its target.
pub(crate) fn t1_covers(
    classes: &[ClassPaths],
    homes: &[PathBuf],
    writable: &[PathBuf],
    limit: usize,
) -> Result<Vec<(PathBuf, Cover)>, SpawnError> {
    let mut out = Vec::new();
    let mut names: Vec<(&str, Cover)> = Vec::new();
    let mut pin_git = false;
    for class in classes {
        for root in writable {
            use std::os::unix::ffi::OsStrExt;
            let bytes = root.as_os_str().as_bytes();
            if let Some(end) = class.named(bytes) {
                let entry = PathBuf::from(std::ffi::OsStr::from_bytes(&bytes[..end]));
                out.push((entry, Cover::ReadOnly));
            }
        }
        let cover = if class.hide {
            Cover::Hide
        } else {
            Cover::ReadOnly
        };
        for home in homes {
            for rel in &class.home {
                cover_found(home.join(rel), cover, &mut out)?;
            }
        }
        for p in &class.system {
            use std::os::unix::ffi::OsStrExt;
            let p = PathBuf::from(std::ffi::OsStr::from_bytes(p.as_bytes()));
            cover_found(p, cover, &mut out)?;
        }
        names.extend(class.anywhere.iter().map(|n| (n.as_str(), cover)));
        pin_git |= class.pin_git;
    }
    // The homes' and the system's paths have one place each, so what lies
    // above them is kept in place. A name in any directory has none: the
    // child can always make another directory and the name in it.
    let fixed: Vec<PathBuf> = out.iter().map(|(p, _)| p.clone()).collect();
    out.extend(anchors(&fixed, writable));
    if !names.is_empty() || pin_git {
        // By their first component: one lookup for each entry of the walk.
        let mut firsts: Names<'_> = HashMap::new();
        for &(name, cover) in &names {
            let first = name.split('/').next().unwrap_or(name);
            firsts.entry(first).or_default().push((name, cover));
        }
        let mut visited = 0usize;
        for root in writable {
            let mut place = Place::Tree;
            if pin_git {
                let (at, control) = git_place(root);
                place = at;
                out.extend(control.map(|path| (path, Cover::ReadOnly)));
            }
            if root.is_dir() {
                walk(root, place, &firsts, pin_git, limit, &mut visited, &mut out)?;
            }
        }
    }
    out.sort();
    out.dedup();
    Ok(out)
}

/// Where the walk is, relative to git's structure.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Place {
    /// An ordinary directory.
    Tree,
    /// A git directory: `.git`, or one below `modules` or `worktrees`.
    Git,
    /// `modules` or `worktrees` of a git directory, or a directory below
    /// `modules` on the way to a submodule's git directory.
    Holder,
    /// Any other directory inside a git directory (refs, logs, …).
    Data,
}

/// Whether `dir` holds a regular file `HEAD` (not following links).
fn has_head(dir: &Path) -> bool {
    std::fs::symlink_metadata(dir.join("HEAD")).is_ok_and(|m| m.is_file())
}

/// Where a writable `root` itself lies in git's structure, and the control
/// file or `.git` file it is or lies inside, which stays read-only.
fn git_place(root: &Path) -> (Place, Option<PathBuf>) {
    let mut place = Place::Tree;
    let mut at = PathBuf::new();
    for component in root.components() {
        at.push(component);
        let name = component.as_os_str().to_str().unwrap_or("");
        place = match place {
            Place::Tree if name == ".git" => {
                if std::fs::symlink_metadata(&at).is_ok_and(|m| m.is_file()) {
                    return (Place::Data, Some(at));
                }
                Place::Git
            }
            Place::Git if procage_policy::presets::GIT_CONTROL_NAMES.contains(&name) => {
                return (Place::Data, Some(at));
            }
            Place::Git if matches!(name, "modules" | "worktrees") => Place::Holder,
            Place::Git => Place::Data,
            Place::Holder if has_head(&at) => Place::Git,
            other => other,
        };
    }
    (place, None)
}

/// Class names at any depth, by their first component.
type Names<'a> = HashMap<&'a str, Vec<(&'a str, Cover)>>;

fn walk(
    root: &Path,
    place: Place,
    names: &Names<'_>,
    pin_git: bool,
    limit: usize,
    visited: &mut usize,
    out: &mut Vec<(PathBuf, Cover)>,
) -> Result<(), SpawnError> {
    let too_big = || SpawnError::Walk {
        root: root.to_path_buf(),
        limit,
    };
    let mut stack = vec![(root.to_path_buf(), place)];
    while let Some((dir, place)) = stack.pop() {
        let entries = match std::fs::read_dir(&dir) {
            Ok(entries) => entries,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
            Err(e) if e.kind() == std::io::ErrorKind::PermissionDenied => {
                out.extend(unlisted(dir)?.map(|d| (d, Cover::Hide)));
                continue;
            }
            Err(error) => return Err(SpawnError::Path { path: dir, error }),
        };
        for entry in entries.flatten() {
            *visited += 1;
            if *visited > limit {
                return Err(too_big());
            }
            let name = entry.file_name();
            // A name that is not UTF-8 is no class's, but is entered.
            let name = name.to_str().unwrap_or("");
            for &(n, cover) in names.get(name).into_iter().flatten() {
                let candidate = dir.join(n);
                let found = out.len();
                cover_found(candidate, cover, out)?;
                // `.cargo` in `.cargo/config.toml`: the rest of the name
                // is only as fixed as its first directories.
                if found < out.len() && !n.starts_with(".git/") {
                    let mut at = dir.clone();
                    let mut parts = n.split('/').peekable();
                    while let Some(part) = parts.next()
                        && parts.peek().is_some()
                    {
                        at.push(part);
                        out.push((at.clone(), Cover::Pin));
                    }
                }
            }
            let Ok(kind) = entry.file_type() else {
                continue;
            };
            // Most entries are files no class names.
            if !kind.is_dir() && place == Place::Tree && name != ".git" {
                continue;
            }
            let path = entry.path();
            let next = if !pin_git {
                Some(Place::Tree)
            } else {
                match place {
                    Place::Tree if name == ".git" => {
                        if kind.is_dir() {
                            out.push((path.clone(), Cover::Pin));
                        } else if kind.is_file() {
                            // A `gitdir:` file points git elsewhere; keep it.
                            out.push((path.clone(), Cover::ReadOnly));
                        }
                        Some(Place::Git)
                    }
                    Place::Tree => Some(Place::Tree),
                    Place::Git => {
                        if procage_policy::presets::GIT_CONTROL_NAMES.contains(&name)
                            && (kind.is_file() || kind.is_dir())
                        {
                            out.push((path.clone(), Cover::ReadOnly));
                        }
                        match name {
                            // Object stores can be huge and hold nothing a
                            // tool runs.
                            "objects" => None,
                            "modules" | "worktrees" if kind.is_dir() => {
                                out.push((path.clone(), Cover::Pin));
                                Some(Place::Holder)
                            }
                            _ => Some(Place::Data),
                        }
                    }
                    // A git directory, or the way to one (a submodule name
                    // with a slash): neither may be swapped.
                    Place::Holder if kind.is_dir() => {
                        out.push((path.clone(), Cover::Pin));
                        Some(if has_head(&path) {
                            Place::Git
                        } else {
                            Place::Holder
                        })
                    }
                    Place::Holder | Place::Data => Some(Place::Data),
                }
            };
            if kind.is_dir()
                && let Some(next) = next
            {
                stack.push((path, next));
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use procage_policy::presets::linux_class_paths;

    fn scratch(name: &str) -> PathBuf {
        let dir =
            std::env::temp_dir().join(format!("procage-classes-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::canonicalize(dir).unwrap()
    }

    #[test]
    fn covers_homes_names_and_git() {
        let home = scratch("home");
        std::fs::create_dir_all(home.join(".ssh")).unwrap();
        std::fs::create_dir_all(home.join(".config/systemd/user")).unwrap();
        let ws = scratch("ws");
        std::fs::create_dir_all(ws.join(".git/hooks")).unwrap();
        std::fs::create_dir_all(ws.join(".git/objects/aa")).unwrap();
        std::fs::write(ws.join(".git/commondir"), "").unwrap();
        std::fs::create_dir_all(ws.join(".git/modules/lib/hooks")).unwrap();
        std::fs::create_dir_all(ws.join(".git/modules/lib/refs/heads")).unwrap();
        std::fs::write(ws.join(".git/modules/lib/HEAD"), "").unwrap();
        std::fs::write(ws.join(".git/modules/lib/config"), "").unwrap();
        std::fs::write(ws.join(".git/modules/lib/refs/heads/config"), "").unwrap();
        std::fs::create_dir_all(ws.join(".git/modules/a/b")).unwrap();
        std::fs::write(ws.join(".git/modules/a/b/HEAD"), "").unwrap();
        std::fs::write(ws.join(".git/modules/a/b/commondir"), "").unwrap();
        std::fs::create_dir_all(ws.join(".git/worktrees/wt")).unwrap();
        std::fs::write(ws.join(".git/worktrees/wt/HEAD"), "").unwrap();
        std::fs::write(ws.join(".git/worktrees/wt/commondir"), "").unwrap();
        std::fs::create_dir_all(ws.join("wt")).unwrap();
        std::fs::write(ws.join("wt/.git"), "gitdir: ../.git/worktrees/wt").unwrap();
        std::fs::create_dir_all(ws.join(".husky")).unwrap();
        std::fs::create_dir_all(ws.join("sub/.vscode")).unwrap();
        std::fs::write(ws.join("sub/.bashrc"), "").unwrap();
        std::fs::write(ws.join("src.rs"), "").unwrap();
        let classes: Vec<_> = [
            HardDenyClass::Secrets,
            HardDenyClass::TrustHandoff,
            HardDenyClass::Persistence,
        ]
        .into_iter()
        .filter_map(linux_class_paths)
        .collect();
        let covers = t1_covers(
            &classes,
            std::slice::from_ref(&home),
            std::slice::from_ref(&ws),
            1000,
        )
        .unwrap();
        for (path, cover) in [
            (home.join(".ssh"), Cover::Hide),
            (home.join(".config/systemd/user"), Cover::ReadOnly),
            (ws.join(".git"), Cover::Pin),
            (ws.join(".git/hooks"), Cover::ReadOnly),
            (ws.join("sub/.vscode"), Cover::ReadOnly),
            (ws.join("sub/.bashrc"), Cover::ReadOnly),
            (ws.join(".git/commondir"), Cover::ReadOnly),
            (ws.join(".git/modules"), Cover::Pin),
            (ws.join(".git/modules/lib"), Cover::Pin),
            (ws.join(".git/modules/lib/config"), Cover::ReadOnly),
            (ws.join(".git/modules/lib/hooks"), Cover::ReadOnly),
            (ws.join(".git/modules/a"), Cover::Pin),
            (ws.join(".git/modules/a/b"), Cover::Pin),
            (ws.join(".git/modules/a/b/commondir"), Cover::ReadOnly),
            (ws.join(".git/worktrees"), Cover::Pin),
            (ws.join(".git/worktrees/wt"), Cover::Pin),
            (ws.join(".git/worktrees/wt/commondir"), Cover::ReadOnly),
            (ws.join("wt/.git"), Cover::ReadOnly),
            (ws.join(".husky"), Cover::ReadOnly),
        ] {
            assert!(
                covers.contains(&(path.clone(), cover)),
                "{path:?} {covers:?}"
            );
        }
        assert!(!covers.iter().any(|(p, _)| p.ends_with("src.rs")));
        // A branch named like a control file is data, not a control file.
        assert!(
            !covers
                .iter()
                .any(|(p, _)| p.ends_with("refs/heads/config") || p.ends_with("refs/heads")),
            "{covers:?}"
        );
        assert!(matches!(
            t1_covers(&classes, &[], std::slice::from_ref(&ws), 3),
            Err(SpawnError::Walk { limit: 3, .. })
        ));
        let _ = std::fs::remove_dir_all(home);
        let _ = std::fs::remove_dir_all(ws);
    }

    /// A write rule on a class's own path, or inside it, does not lift the
    /// class; an agent's worktree is an ordinary workspace.
    #[test]
    fn a_writable_path_that_is_the_classs_own_is_covered() {
        let ws = scratch("own");
        for dir in [
            ".vscode/x",
            ".git/hooks",
            ".git/modules/lib/refs",
            ".claude/worktrees/w",
        ] {
            std::fs::create_dir_all(ws.join(dir)).unwrap();
        }
        for file in [
            ".envrc",
            ".git/modules/lib/HEAD",
            ".git/modules/lib/config",
            ".git/config.worktree",
        ] {
            std::fs::write(ws.join(file), "").unwrap();
        }
        let classes = [linux_class_paths(HardDenyClass::TrustHandoff).unwrap()];
        for (root, cover) in [
            (".envrc", Some(".envrc")),
            (".vscode", Some(".vscode")),
            (".vscode/x", Some(".vscode")),
            (".git/hooks", Some(".git/hooks")),
            (".git/config.worktree", Some(".git/config.worktree")),
            (".git/modules/lib/config", Some(".git/modules/lib/config")),
            (".git/modules/lib", Some(".git/modules/lib/config")),
            (".git/modules/lib/refs", None),
            (".claude/worktrees/w", None),
            (".claude", Some(".claude")),
        ] {
            let covers = t1_covers(&classes, &[], &[ws.join(root)], 1000).unwrap();
            let found: Vec<_> = covers.iter().map(|(p, _)| p.clone()).collect();
            match cover {
                Some(c) => assert!(
                    covers.contains(&(ws.join(c), Cover::ReadOnly)),
                    "{root}: {found:?}"
                ),
                None => assert!(covers.is_empty(), "{root}: {found:?}"),
            }
        }
        assert!(names(&classes, &ws.join("sub/.envrc")));
        assert!(!names(&classes, &ws.join("sub/main.rs")));
        let _ = std::fs::remove_dir_all(ws);
    }

    #[test]
    fn the_walk_does_not_follow_links() {
        let outside = scratch("outside");
        std::fs::create_dir_all(outside.join(".vscode")).unwrap();
        let ws = scratch("links");
        std::os::unix::fs::symlink(&outside, ws.join("link")).unwrap();
        let classes: Vec<_> = linux_class_paths(HardDenyClass::TrustHandoff)
            .into_iter()
            .collect();
        let covers = t1_covers(&classes, &[], std::slice::from_ref(&ws), 1000).unwrap();
        assert!(covers.is_empty(), "{covers:?}");
        let _ = std::fs::remove_dir_all(outside);
        let _ = std::fs::remove_dir_all(ws);
    }

    #[test]
    fn grants_reaching_a_class_are_found() {
        let secrets: Vec<_> = linux_class_paths(HardDenyClass::Secrets)
            .into_iter()
            .collect();
        let homes = [PathBuf::from("/srv/me")];
        assert_eq!(
            grant_reaches(&secrets, &homes, Path::new("/srv/me"), false),
            Some(HardDenyClass::Secrets)
        );
        assert_eq!(
            grant_reaches(&secrets, &homes, Path::new("/home/u"), false),
            Some(HardDenyClass::Secrets)
        );
        assert_eq!(
            grant_reaches(&secrets, &homes, Path::new("/srv/me/ws"), true),
            None
        );
    }
}
