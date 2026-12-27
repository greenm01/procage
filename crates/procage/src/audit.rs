//! Audits of what path rules cannot stop.
//!
//! **Link check (before every spawn, on by default).** A hard link gives a
//! file a second name, and path rules see names: a protected or hidden file
//! with another name in a writable or readable tree can be written or read
//! through it (escape class R-08). The other name may lie anywhere, but the
//! file itself shows it: its link count is above one. So before each spawn
//! procage examines the protected and hidden targets of the policy and the
//! existing files of the secrets, trust-handoff and persistence classes, and
//! with [`LinkAudit::Refuse`] (the default) refuses the spawn when one has
//! more than one name, or a literal target has become a symbolic link.
//! [`LinkAudit::Report`] lists them instead; [`LinkAudit::Off`] skips the
//! check. A subtree named with `CageOptions::with_link_exemption` is not
//! examined for protected files (a store whose files are never rewritten in
//! place, such as `.git/objects`, which a local clone hard-links); hidden
//! files are examined everywhere. Hard links to a protected or hidden file
//! cannot be made during a run: Seatbelt refuses to link a file the child
//! cannot write, Landlock links across directories only between writable
//! trees, and on Linux tier T1 protected and hidden targets are separate
//! mounts.
//!
//! **Handoff audit (after the run, opt-in).** Trust handoff is a program
//! outside the sandbox later running or following what the child wrote (R-07).
//! Where a path rule cannot hold (a file that did not exist at spawn on Linux,
//! a symbolic link the host follows), detection can: with the handoff audit,
//! procage notes the trust-handoff files, symbolic links and git directories
//! of the writable trees before the run and lists, after it, what was
//! created or changed. A git directory is found by name (`.git`) or by
//! layout (a `HEAD` file beside `objects` and `refs` directories, or beside
//! a `commondir` file), whatever its name (R-40); its control files
//! (`config`, `config.worktree`, `commondir`, the entries of `hooks`) and a
//! `.git` file are watched like trust-handoff files. The harness decides
//! what to do with them.
//!
//! Both walks stay on the device they start on, never follow a symbolic link
//! and stop at the cage's walk limit; a result past the limit, or with an
//! entry that could not be read, is incomplete, never clean. Nothing is
//! kept between spawns: a link made since the last spawn shows in the file,
//! not in its directory, so every spawn walks every target again. On macOS
//! the link check reads each directory's entries with their link counts in
//! batches (`getattrlistbulk`) and finds exactly what reading them one by
//! one finds.

// Plain parsing, built everywhere so it is fuzzed on every host.
#[doc(hidden)]
pub mod bulk;

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};

use procage_policy::linux::ClassPaths;

/// What the link check does with a protected file that has another name.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[non_exhaustive]
pub enum LinkAudit {
    /// Refuse the spawn (the default).
    #[default]
    Refuse,
    /// Spawn, and list the findings in [`Audit::links`].
    Report,
    /// Do not check.
    Off,
}

/// A protected, hidden or class file with another name.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[non_exhaustive]
pub struct LinkFinding {
    /// The file, as the policy or the class names it.
    pub path: PathBuf,
    /// Its link count.
    pub links: u64,
    /// The literal target is a symbolic link (not followed).
    pub symbolic: bool,
}

impl fmt::Display for LinkFinding {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.symbolic {
            write!(f, "{} is a symbolic link", Escaped(&self.path))
        } else {
            write!(f, "{} has {} names", Escaped(&self.path), self.links)
        }
    }
}

/// What a run changed that an unsandboxed program may later trust.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[non_exhaustive]
pub enum HandoffKind {
    /// A trust-handoff file that did not exist before the run.
    Created,
    /// A trust-handoff file the run changed.
    Modified,
    /// A symbolic link created (or retargeted) by the run, with its target
    /// as written (not resolved).
    Link {
        /// The link's target.
        target: PathBuf,
    },
    /// A git directory created by the run: a `.git` directory, or any
    /// directory with git's layout (a `HEAD` file beside `objects` and
    /// `refs` directories, or beside a `commondir` file), whatever its
    /// name. Host git run inside it, or pointed at it by a `.git` file,
    /// loads its `config` and runs its `hooks`.
    Repository,
}

/// One thing the run left behind.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[non_exhaustive]
pub struct HandoffFinding {
    /// Where.
    pub path: PathBuf,
    /// What.
    pub kind: HandoffKind,
}

impl fmt::Display for HandoffFinding {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let path = Escaped(&self.path);
        match &self.kind {
            HandoffKind::Created => write!(f, "{path} created"),
            HandoffKind::Modified => write!(f, "{path} modified"),
            HandoffKind::Link { target } => write!(f, "{path} -> {}", Escaped(target)),
            HandoffKind::Repository => write!(f, "{path}: repository created"),
        }
    }
}

/// A run's audits.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct Audit {
    /// The link check's mode.
    pub mode: LinkAudit,
    /// Link findings (with [`LinkAudit::Report`]; a refused spawn has none).
    pub links: Vec<LinkFinding>,
    /// Whether the link check examined everything.
    pub links_complete: bool,
    /// Entries the link check examined.
    pub links_visited: usize,
    /// The subtrees the link check did not examine for protected files
    /// (see `CageOptions::with_link_exemption`).
    pub links_exempt: Vec<PathBuf>,
    /// What the run left behind, with the handoff audit.
    pub handoff: Option<Vec<HandoffFinding>>,
    /// Whether both handoff walks examined everything, and the run had
    /// ended before the second.
    pub handoff_complete: bool,
    /// Entries the handoff walks examined.
    pub handoff_visited: usize,
}

/// A path with control characters escaped, for messages.
struct Escaped<'a>(&'a Path);

impl fmt::Display for Escaped<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        for c in self.0.to_string_lossy().chars() {
            if c.is_control() {
                write!(f, "{}", c.escape_default())?;
            } else {
                write!(f, "{c}")?;
            }
        }
        Ok(())
    }
}

/// Class entries the link check leaves out: large application data
/// (browser profiles) and folders macOS guards with privacy consent (Mail,
/// Messages, Safari, Cookies), which a walk on every spawn would slow down or
/// prompt for. The credential files of the classes are always examined.
const SKIPPED: &[&str] = &[
    ".config/BraveSoftware",
    ".config/chromium",
    ".config/google-chrome",
    ".config/microsoft-edge",
    ".mozilla",
    "Library/Application Support",
    "Library/Cookies",
    "Library/Mail",
    "Library/Messages",
    "Library/Safari",
];

/// Finds names that do not exist with one `lstat` per directory on the way.
/// Most class entries are such names, and resolving each costs far more.
#[derive(Default)]
pub(crate) struct Missing(std::collections::HashMap<PathBuf, bool>);

impl Missing {
    /// Whether `name` below `dir`, which is resolved, does not exist and no
    /// link is on the way to it: it is then its own real path. `false` also
    /// where that cannot be told.
    pub(crate) fn is(&mut self, dir: &Path, name: &str) -> bool {
        let mut path = dir.to_path_buf();
        for component in Path::new(name).components() {
            path.push(component);
            let there = match self.0.get(&path) {
                Some(there) => *there,
                None => {
                    let there = match std::fs::symlink_metadata(&path) {
                        Err(e) if e.kind() == std::io::ErrorKind::NotFound => false,
                        Ok(m) if !m.file_type().is_symlink() => true,
                        _ => return false,
                    };
                    self.0.insert(path.clone(), there);
                    there
                }
            };
            if !there {
                return true;
            }
        }
        false
    }
}

/// The class paths to examine: each entry of `rels` in every home, except
/// [`SKIPPED`], and `system`, whether or not they exist yet.
pub(crate) fn class_paths(
    homes: &[PathBuf],
    rels: &[&str],
    system: &[PathBuf],
    hidden: bool,
) -> Vec<(PathBuf, bool)> {
    let mut missing = Missing::default();
    // Where a link leads: the walk itself follows none.
    let real = |p: PathBuf| std::fs::canonicalize(&p).unwrap_or(p);
    let mut out: Vec<PathBuf> = system.iter().cloned().map(real).collect();
    for home in homes {
        for rel in rels {
            if SKIPPED.iter().any(|s| rel.starts_with(s)) {
                continue;
            }
            let path = home.join(rel);
            out.push(if missing.is(home, rel) {
                path
            } else {
                real(path)
            });
        }
    }
    out.sort();
    out.dedup();
    out.into_iter().map(|p| (p, hidden)).collect()
}

/// The directory a search for what `glob` matches starts in.
fn glob_root(glob: &procage_policy::Glob) -> PathBuf {
    use std::os::unix::ffi::OsStrExt;
    glob.root().map_or_else(
        || PathBuf::from("/"),
        |p| PathBuf::from(std::ffi::OsStr::from_bytes(p.as_bytes())),
    )
}

/// What the link check examines, built once per cage.
#[derive(Debug, Clone, Default)]
pub(crate) struct Targets {
    /// Literal protect and hide targets, and whether each is hidden.
    literal: Vec<(PathBuf, bool)>,
    /// Protect and hide subpaths: every file below.
    trees: Vec<(PathBuf, bool)>,
    /// The class paths: every file below, except in cache directories.
    classes: Vec<(PathBuf, bool)>,
    /// Protect and hide globs: the fixed prefix to walk and the pattern.
    globs: Vec<(PathBuf, procage_policy::Glob, bool)>,
    /// The caller's uid: a directory another user owns that the caller
    /// cannot search is skipped (see [`walk_skipping`]).
    caller: Option<u32>,
    /// Subtrees not examined for protected files.
    exempt: Vec<PathBuf>,
}

impl Targets {
    /// The targets of `policy` (resolved), plus `class_paths` (the class
    /// files and directories that exist in the homes, and the system ones).
    pub(crate) fn new(
        policy: &procage_policy::Policy,
        class_paths: Vec<(PathBuf, bool)>,
        caller: u32,
    ) -> Targets {
        use procage_policy::{Access, FsTarget};
        use std::os::unix::ffi::OsStrExt;
        let to_path = |b: &[u8]| PathBuf::from(std::ffi::OsStr::from_bytes(b));
        let mut t = Targets {
            classes: class_paths,
            caller: Some(caller),
            ..Targets::default()
        };
        for rule in &policy.fs {
            if !matches!(rule.access, Access::Protect | Access::Hide) {
                continue;
            }
            let hidden = rule.access == Access::Hide;
            match &rule.target {
                FsTarget::Literal(p) => t.literal.push((to_path(p.as_bytes()), hidden)),
                FsTarget::Subpath(p) => t.trees.push((to_path(p.as_bytes()), hidden)),
                FsTarget::Glob(g) => {
                    t.globs.push((glob_root(g), g.clone(), hidden));
                }
                // The lowering refuses a target it does not know first.
                _ => {}
            }
        }
        t.literal.sort();
        t.literal.dedup();
        t.trees.sort();
        t.trees.dedup();
        t
    }

    /// These targets with `exempt` not examined for protected files.
    pub(crate) fn exempting(mut self, mut exempt: Vec<PathBuf>) -> Targets {
        exempt.sort();
        exempt.dedup();
        self.exempt = exempt;
        self
    }

    /// Whether a protected (not hidden) name at `path` is exempt.
    fn exempt(&self, path: &Path, hidden: bool) -> bool {
        !hidden && self.exempt.iter().any(|e| path.starts_with(e))
    }
}

/// The result of a link check.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct LinkResult {
    pub(crate) findings: Vec<LinkFinding>,
    pub(crate) complete: bool,
    pub(crate) visited: usize,
}

/// Runs the link check over `targets`, examining at most `limit` entries.
/// A file is a finding when it has more names than the check found among the
/// targets: names that all lie inside the protected set (a lock file and its
/// link in the same directory) give nothing away.
pub(crate) fn links(targets: &Targets, limit: usize) -> LinkResult {
    #[cfg(target_os = "macos")]
    {
        let mut bulk = crate::backend::BulkLister::new();
        links_with(targets, limit, &mut |dir, dev, _| bulk.list(dir, dev))
    }
    #[cfg(not(target_os = "macos"))]
    links_with(targets, limit, &mut list_each)
}

/// [`links`], listing directories with `list`.
pub(crate) fn links_with(targets: &Targets, limit: usize, list: &mut List<'_>) -> LinkResult {
    let mut r = LinkResult {
        complete: true,
        ..LinkResult::default()
    };
    let mut seen = Names::new();
    for (path, hidden) in &targets.literal {
        r.visited += 1;
        match std::fs::symlink_metadata(path) {
            Ok(m) if m.file_type().is_symlink() => r.findings.push(LinkFinding {
                path: path.clone(),
                links: m.nlink(),
                symbolic: true,
            }),
            Ok(_) if targets.exempt(path, *hidden) => {}
            Ok(m) => note(&mut seen, path, &Meta::from(&m), *hidden),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(_) => r.complete = false,
        }
    }
    let caller = targets.caller;
    // An exempt subtree is neither walked nor counted for protected names.
    for (root, hidden) in &targets.trees {
        if targets.exempt(root, *hidden) {
            continue;
        }
        walk_links(
            root,
            limit,
            caller,
            &mut r,
            &|_| true,
            &mut |path, m| note(&mut seen, path, m, *hidden),
            &|dir| targets.exempt(dir, *hidden),
            list,
        );
    }
    for (root, hidden) in &targets.classes {
        if targets.exempt(root, *hidden) {
            continue;
        }
        walk_links(
            root,
            limit,
            caller,
            &mut r,
            &|_| true,
            &mut |path, m| note(&mut seen, path, m, *hidden),
            &|dir| cache(dir) || targets.exempt(dir, *hidden),
            list,
        );
    }
    for (prefix, pattern, hidden) in &targets.globs {
        let skip = |dir: &Path| targets.exempt(dir, *hidden);
        walk_links(
            prefix,
            limit,
            caller,
            &mut r,
            &|path| pattern.matches_folded(path.as_os_str().as_encoded_bytes()),
            &mut |path, m| {
                if skip(path) {
                    return;
                }
                let bytes = path.as_os_str().as_encoded_bytes();
                if pattern.matches(bytes) {
                    note(&mut seen, path, m, *hidden);
                } else if pattern.matches_folded(bytes) {
                    // Seatbelt matches it, Landlock's mounts would not: the
                    // file is examined, but the name never counts as
                    // accounted for.
                    note_unaccounted(&mut seen, path, m);
                }
            },
            &skip,
            list,
        );
    }
    for (path, links, names) in seen.into_values() {
        // Every name must be among the targets, and a hidden file's names
        // must all be hidden: a second name in a protected (readable) tree
        // would let the child read it.
        let hidden = names.values().any(|h| *h);
        let accounted = names.len() as u64 >= links && (!hidden || names.values().all(|h| *h));
        if !accounted {
            r.findings.push(LinkFinding {
                path,
                links,
                symbolic: false,
            });
        }
    }
    r.findings.sort();
    r.findings.dedup();
    r
}

/// Multi-link files by device and inode: the first name seen, the link
/// count, and every name seen among the targets with whether its target is
/// hidden (a hidden name wins over a protected one for the same path).
type Names = BTreeMap<(u64, u64), (PathBuf, u64, BTreeMap<PathBuf, bool>)>;

fn note_unaccounted(seen: &mut Names, path: &Path, m: &Meta) {
    if m.kind == Kind::File && m.links > 1 {
        seen.entry((m.dev, m.ino))
            .or_insert_with(|| (path.to_path_buf(), m.links, BTreeMap::new()));
    }
}

fn note(seen: &mut Names, path: &Path, m: &Meta, hidden: bool) {
    if m.kind == Kind::File && m.links > 1 {
        *seen
            .entry((m.dev, m.ino))
            .or_insert_with(|| (path.to_path_buf(), m.links, BTreeMap::new()))
            .2
            .entry(path.to_path_buf())
            .or_insert(false) |= hidden;
    }
}

/// Whether a directory inside a class path is a tool's cache (kubectl keeps
/// thousands of entries under `~/.kube/cache`): walking it would slow every
/// spawn. A login kept in a cache is an entry of its own in the class.
fn cache(dir: &Path) -> bool {
    dir.file_name()
        .is_some_and(|n| n.to_string_lossy().to_ascii_lowercase().contains("cache"))
}

/// What the link check needs of a file.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Meta {
    pub(crate) kind: Kind,
    /// Its names (regular files; 0 otherwise is fine, it is not read).
    pub(crate) links: u64,
    pub(crate) dev: u64,
    pub(crate) ino: u64,
    pub(crate) uid: u32,
}

/// The kinds the link check tells apart.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Kind {
    File,
    Dir,
    Symlink,
    Other,
}

#[cfg(any(test, not(target_os = "macos")))]
impl Meta {
    /// Stands for an entry nobody asked about.
    pub(crate) const UNREAD: Meta = Meta {
        kind: Kind::Other,
        links: 0,
        dev: 0,
        ino: 0,
        uid: 0,
    };
}

impl From<&std::fs::Metadata> for Meta {
    fn from(m: &std::fs::Metadata) -> Meta {
        let t = m.file_type();
        let kind = if t.is_file() {
            Kind::File
        } else if t.is_dir() {
            Kind::Dir
        } else if t.is_symlink() {
            Kind::Symlink
        } else {
            Kind::Other
        };
        Meta {
            kind,
            links: m.nlink(),
            dev: m.dev(),
            ino: m.ino(),
            uid: m.uid(),
        }
    }
}

/// One directory's entries in the order it gives them, each with its
/// metadata, or `None` for an entry that could not be read.
pub(crate) type Listing = Vec<Option<(PathBuf, Meta)>>;

/// Lists the directory at a path, expected on a device: `Ok(None)` when it
/// turns out to be on another one (a mount point), `Err` when it cannot be
/// read. An entry that is no directory and that the last argument does not
/// want may come back as `Meta::UNREAD`.
pub(crate) type List<'a> =
    dyn FnMut(&Path, u64, &dyn Fn(&Path) -> bool) -> std::io::Result<Option<Listing>> + 'a;

/// Lists `dir` one entry at a time: `read_dir`, then `lstat` per entry (on
/// macOS the oracle of the bulk lister's tests).
#[cfg(any(test, not(target_os = "macos")))]
pub(crate) fn list_each(
    dir: &Path,
    _dev: u64,
    wanted: &dyn Fn(&Path) -> bool,
) -> std::io::Result<Option<Listing>> {
    let mut out = Vec::new();
    for entry in std::fs::read_dir(dir)? {
        out.push(entry.ok().and_then(|entry| {
            let path = entry.path();
            // The listing gives the kind for nothing; an `lstat` for every
            // file would be most of the walk.
            if entry.file_type().is_ok_and(|t| !t.is_dir()) && !wanted(&path) {
                return Some((path, Meta::UNREAD));
            }
            let meta = std::fs::symlink_metadata(&path).ok()?;
            Some((path, Meta::from(&meta)))
        }));
    }
    Ok(Some(out))
}

/// The link check's walk of `root` (not following links, not leaving its
/// device, not descending into directories below `root` that `skip`
/// names), calling `each` for every entry (without its metadata where
/// `wanted` says no); marks `r` incomplete past
/// `limit` or on an unreadable entry. A directory another user owns that
/// the caller cannot search is skipped, as in [`walk`].
#[allow(clippy::too_many_arguments)]
fn walk_links(
    root: &Path,
    limit: usize,
    caller: Option<u32>,
    r: &mut LinkResult,
    wanted: &dyn Fn(&Path) -> bool,
    each: &mut dyn FnMut(&Path, &Meta),
    skip: &dyn Fn(&Path) -> bool,
    list: &mut List<'_>,
) {
    let meta = match std::fs::symlink_metadata(root) {
        Ok(meta) => meta,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return,
        Err(_) => {
            r.complete &= behind_another_user(root, caller);
            return;
        }
    };
    let meta = Meta::from(&meta);
    let dev = meta.dev;
    let mut stack = vec![(root.to_path_buf(), meta)];
    while let Some((path, meta)) = stack.pop() {
        if r.visited >= limit {
            r.complete = false;
            return;
        }
        r.visited += 1;
        each(&path, &meta);
        if meta.kind != Kind::Dir || meta.dev != dev || (path != root && skip(&path)) {
            continue;
        }
        let entries = match list(&path, dev, wanted) {
            Ok(Some(entries)) => entries,
            // A mount point: not this device's, and not examined.
            Ok(None) => {
                r.complete = false;
                continue;
            }
            Err(_) => {
                let closed = caller.is_some_and(|uid| {
                    meta.uid != uid
                        && std::fs::symlink_metadata(path.join("."))
                            .is_err_and(|e| e.kind() == std::io::ErrorKind::PermissionDenied)
                });
                if !closed {
                    r.complete = false;
                }
                continue;
            }
        };
        for entry in entries {
            match entry {
                Some(entry) => stack.push(entry),
                None => r.complete = false,
            }
        }
    }
}

/// Whether `path` lies in a directory another user owns and closed to the
/// caller: the caller cannot have named its entries to link them, and the
/// child, running as the caller, cannot reach them.
fn behind_another_user(path: &Path, caller: Option<u32>) -> bool {
    path.ancestors().skip(1).find_map(|dir| {
        let meta = std::fs::symlink_metadata(dir).ok()?;
        Some(caller.is_some_and(|uid| meta.uid() != uid))
    }) == Some(true)
}

/// Walks `root` (not following links), calling `each` for every entry;
/// marks `r` incomplete past `limit` or on an unreadable entry. A missing
/// root, or one [`behind_another_user`], is nothing to walk. Mounted volumes are entered: the child writes
/// there too.
fn walk(
    root: &Path,
    limit: usize,
    caller: Option<u32>,
    r: &mut LinkResult,
    each: &mut dyn FnMut(&Path, &std::fs::Metadata, &mut LinkResult),
) {
    let meta = match std::fs::symlink_metadata(root) {
        Ok(meta) => meta,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return,
        Err(_) => {
            r.complete &= behind_another_user(root, caller);
            return;
        }
    };
    let mut stack = vec![(root.to_path_buf(), meta)];
    while let Some((path, meta)) = stack.pop() {
        if r.visited >= limit {
            r.complete = false;
            return;
        }
        r.visited += 1;
        each(&path, &meta, r);
        if !meta.file_type().is_dir() {
            continue;
        }
        let Ok(entries) = std::fs::read_dir(&path) else {
            r.complete = false;
            continue;
        };
        for entry in entries {
            let Ok(entry) = entry else {
                r.complete = false;
                continue;
            };
            match std::fs::symlink_metadata(entry.path()) {
                Ok(m) => stack.push((entry.path(), m)),
                Err(_) => r.complete = false,
            }
        }
    }
}

/// The handoff-relevant state of the writable trees at one moment.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct Snapshot {
    files: BTreeMap<PathBuf, Stamp>,
    links: BTreeMap<PathBuf, PathBuf>,
    repositories: BTreeSet<PathBuf>,
    complete: bool,
    visited: usize,
}

/// A path as a case-insensitive volume may compare it: lower case, the
/// letters whose folding is not a lower-case letter spelled out, and the
/// characters HFS+ ignores left out. Folding on every system can only add
/// findings.
fn folded(path: &Path) -> Vec<u8> {
    let bytes = path.as_os_str().as_encoded_bytes();
    let Ok(text) = std::str::from_utf8(bytes) else {
        return bytes.to_ascii_lowercase();
    };
    if text.is_ascii() {
        return bytes.to_ascii_lowercase();
    }
    let mut out = String::with_capacity(text.len());
    for c in text.chars() {
        match c {
            '\u{17f}' => out.push('s'),
            '\u{df}' | '\u{1e9e}' => out.push_str("ss"),
            '\u{fb00}' => out.push_str("ff"),
            '\u{fb01}' => out.push_str("fi"),
            '\u{fb02}' => out.push_str("fl"),
            '\u{fb03}' => out.push_str("ffi"),
            '\u{fb04}' => out.push_str("ffl"),
            '\u{fb05}' | '\u{fb06}' => out.push_str("st"),
            '\u{200c}'..='\u{200f}'
            | '\u{202a}'..='\u{202e}'
            | '\u{206a}'..='\u{206f}'
            | '\u{feff}' => {}
            c => out.extend(c.to_lowercase()),
        }
    }
    out.into_bytes()
}

/// What the handoff audit looks for: the names of the trust-handoff class,
/// in any directory and in the homes.
#[derive(Debug)]
pub(crate) struct HandoffNames {
    class: Option<ClassPaths>,
    /// Absolute paths, and as [`folded`] spells them.
    homes: Vec<(PathBuf, Vec<u8>)>,
    /// The caller's uid, as in [`Targets`].
    caller: Option<u32>,
}

impl HandoffNames {
    pub(crate) fn new(homes: &[PathBuf], caller: Option<u32>) -> HandoffNames {
        use procage_policy::{HardDenyClass, presets};
        HandoffNames {
            class: presets::linux_class_paths(HardDenyClass::TrustHandoff),
            homes: homes
                .iter()
                .flat_map(|h| presets::HANDOFF_HOME.iter().map(move |r| h.join(r)))
                .map(|p| (p.clone(), folded(&p)))
                .collect(),
            caller,
        }
    }

    /// Whether `path` (folded) is, or lies inside, one of the names.
    fn named(&self, path: &[u8]) -> bool {
        self.class.as_ref().is_some_and(|c| c.named(path).is_some())
            || self.homes.iter().any(|(_, home)| {
                path.strip_prefix(&home[..])
                    .is_some_and(|rest| matches!(rest.first(), None | Some(b'/')))
            })
    }
}

impl Snapshot {
    /// The handoff files, symbolic links and `.git` directories under
    /// `trees`, and the handoff files in the homes.
    pub(crate) fn take(trees: &[PathBuf], names: &HandoffNames, limit: usize) -> Snapshot {
        let mut s = Snapshot {
            complete: true,
            ..Snapshot::default()
        };
        let mut r = LinkResult {
            complete: true,
            ..LinkResult::default()
        };
        for root in trees.iter().chain(names.homes.iter().map(|(p, _)| p)) {
            walk(root, limit, names.caller, &mut r, &mut |path, m, r| {
                let t = m.file_type();
                if t.is_symlink() {
                    match std::fs::read_link(path) {
                        Ok(target) => {
                            s.links.insert(path.to_path_buf(), target);
                        }
                        Err(_) => r.complete = false,
                    }
                    return;
                }
                let spelled = folded(path);
                let name = spelled.rsplit(|&b| b == b'/').next().unwrap_or(&[]);
                if t.is_dir() && name == b".git" {
                    s.repositories.insert(path.to_path_buf());
                }
                if t.is_file()
                    && name == b"head"
                    && let Some(dir) = path.parent()
                    && git_layout(dir)
                {
                    s.repositories.insert(dir.to_path_buf());
                }
                // A `.git` file (`gitdir: …`) points git elsewhere.
                if names.named(&spelled) || (t.is_file() && name == b".git") {
                    s.files.insert(path.to_path_buf(), stamp(m));
                }
            });
        }
        // The control files of every git directory, whatever its name.
        for dir in &s.repositories {
            r.complete &= control_files(dir, &mut s.files);
        }
        s.complete = r.complete;
        s.visited = r.visited;
        s
    }
}

/// Where a cage's children may write, for the handoff audit.
#[derive(Debug, Default)]
struct Writes {
    /// The trees and files the policy's rules name, and the fixed directory
    /// of each glob.
    paths: Vec<PathBuf>,
    /// The grants a spawn binds, but the private temporary directory: it is
    /// gone after the run.
    grants: Vec<String>,
    /// Every write rule is among these.
    complete: bool,
}

impl Writes {
    fn of(policy: &procage_policy::Policy) -> Writes {
        use procage_policy::{Access, FsTarget, TMPDIR_GRANT};
        use std::os::unix::ffi::OsStrExt;
        let to_path =
            |p: &procage_policy::AbsPath| PathBuf::from(std::ffi::OsStr::from_bytes(p.as_bytes()));
        let mut out = Writes {
            complete: true,
            ..Writes::default()
        };
        for rule in policy.fs.iter().filter(|r| r.access == Access::Write) {
            match &rule.target {
                FsTarget::Subpath(p) | FsTarget::Literal(p) => out.paths.push(to_path(p)),
                FsTarget::Glob(g) => out.paths.push(glob_root(g)),
                _ => out.complete = false,
            }
        }
        #[cfg(target_os = "linux")]
        if let Some(layer) = &policy.linux {
            let writes = layer
                .landlock_extra
                .iter()
                .filter(|(_, a)| *a == Access::Write);
            out.paths.extend(writes.map(|(p, _)| to_path(p)));
        }
        #[cfg(target_os = "macos")]
        if let Some(layer) = &policy.seatbelt {
            use procage_policy::seatbelt::{Effect, Filter};
            for rule in layer.rules.iter().filter(|r| r.effect == Effect::Allow) {
                let writes = rule.ops.iter().any(|op| {
                    let op = op.as_str();
                    op.starts_with("file-write") || matches!(op, "file*" | "default")
                });
                if !writes {
                    continue;
                }
                out.complete &= !rule.filters.is_empty();
                for filter in &rule.filters {
                    match filter {
                        Filter::Literal(p) | Filter::Subpath(p) => out.paths.push(to_path(p)),
                        Filter::Glob(g) => out.paths.push(glob_root(g)),
                        _ => out.complete = false,
                    }
                }
            }
        }
        out.grants = policy
            .grants
            .iter()
            .filter(|g| g.access == Access::Write && g.name.as_str() != TMPDIR_GRANT)
            .map(|g| g.name.as_str().to_owned())
            .collect();
        out
    }

    /// The trees of a spawn with `grants`, links resolved, none inside
    /// another; devices are left out.
    fn trees(&self, grants: &[(String, PathBuf)]) -> Vec<PathBuf> {
        let bound = grants.iter().filter(|(name, _)| self.grants.contains(name));
        let mut all: Vec<PathBuf> = self
            .paths
            .iter()
            .chain(bound.map(|(_, path)| path))
            .map(|p| std::fs::canonicalize(p).unwrap_or_else(|_| p.clone()))
            .filter(|p| !p.starts_with("/dev"))
            .collect();
        all.sort();
        let mut out: Vec<PathBuf> = Vec::new();
        for path in all {
            if !out.last().is_some_and(|above| path.starts_with(above)) {
                out.push(path);
            }
        }
        out
    }
}

/// Records the control files of git directory `dir` (`config`,
/// `config.worktree`, `commondir`, the entries of `hooks`) in `files`,
/// without following links; `false` when one could not be examined.
fn control_files(dir: &Path, files: &mut BTreeMap<PathBuf, Stamp>) -> bool {
    let mut complete = true;
    let mut note = |path: PathBuf| match std::fs::symlink_metadata(&path) {
        // Links were recorded by the walk.
        Ok(m) if !m.file_type().is_symlink() => {
            files.insert(path, stamp(&m));
            true
        }
        Ok(_) => true,
        Err(e) => e.kind() == std::io::ErrorKind::NotFound,
    };
    for name in ["config", "config.worktree", "commondir"] {
        complete &= note(dir.join(name));
    }
    let hooks = dir.join("hooks");
    if std::fs::symlink_metadata(&hooks).is_ok_and(|m| m.is_dir()) {
        match std::fs::read_dir(&hooks) {
            Ok(entries) => {
                for entry in entries {
                    complete &= entry.is_ok_and(|e| note(e.path()));
                }
            }
            Err(_) => complete = false,
        }
    }
    complete
}

/// Inode, size, change and modification times.
type Stamp = (u64, u64, i64, i64, i64, i64);

/// The change evidence of a file: inode, size, change and modification
/// times.
fn stamp(m: &std::fs::Metadata) -> Stamp {
    (
        m.ino(),
        m.size(),
        m.ctime(),
        m.ctime_nsec(),
        m.mtime(),
        m.mtime_nsec(),
    )
}

/// Whether `dir` (holding a `HEAD` file) has git's layout: `objects` and
/// `refs` directories, or a `commondir` file (a linked git directory).
/// Never follows a link.
fn git_layout(dir: &Path) -> bool {
    let is = |name: &str, dir_kind: bool| {
        std::fs::symlink_metadata(dir.join(name))
            .is_ok_and(|m| if dir_kind { m.is_dir() } else { m.is_file() })
    };
    (is("objects", true) && is("refs", true)) || is("commondir", false)
}

/// What changed from `before` to `after`, and whether both were complete.
pub(crate) fn handoff(before: &Snapshot, after: &Snapshot) -> (Vec<HandoffFinding>, bool) {
    let mut out = Vec::new();
    for (path, meta) in &after.files {
        match before.files.get(path) {
            None => out.push(HandoffFinding {
                path: path.clone(),
                kind: HandoffKind::Created,
            }),
            Some(old) if old != meta => out.push(HandoffFinding {
                path: path.clone(),
                kind: HandoffKind::Modified,
            }),
            Some(_) => {}
        }
    }
    for (path, target) in &after.links {
        if before.links.get(path) != Some(target) {
            out.push(HandoffFinding {
                path: path.clone(),
                kind: HandoffKind::Link {
                    target: target.clone(),
                },
            });
        }
    }
    for path in after.repositories.difference(&before.repositories) {
        out.push(HandoffFinding {
            path: path.clone(),
            kind: HandoffKind::Repository,
        });
    }
    out.sort();
    out.dedup();
    (out, before.complete && after.complete)
}

/// The link exemptions of a cage, each resolved with `resolve` where it
/// exists; `Err` when one is relative.
pub(crate) fn exemptions(
    paths: &[PathBuf],
    resolve: impl Fn(&Path) -> Option<PathBuf>,
) -> Result<Vec<PathBuf>, &'static str> {
    paths
        .iter()
        .map(|p| {
            if p.is_absolute() {
                Ok(resolve(p).unwrap_or_else(|| p.clone()))
            } else {
                Err("CageOptions::with_link_exemption with a relative path")
            }
        })
        .collect()
}

/// A cage's audits: built once, run for every spawn.
#[derive(Debug)]
pub(crate) struct CageAudit {
    mode: LinkAudit,
    targets: Targets,
    /// With the handoff audit: where the children write, and the names.
    handoff: Option<(Writes, HandoffNames)>,
    limit: usize,
}

impl CageAudit {
    /// The audits `options` ask for: the link check of `targets`, and the
    /// handoff audit of what `policy` lets a child write, with the names in
    /// `homes`.
    pub(crate) fn new(
        policy: &procage_policy::Policy,
        options: &crate::CageOptions,
        targets: Targets,
        homes: &[PathBuf],
    ) -> CageAudit {
        CageAudit {
            mode: options.link_audit,
            handoff: options
                .handoff_audit
                .then(|| (Writes::of(policy), HandoffNames::new(homes, targets.caller))),
            targets,
            limit: options.walk_limit,
        }
    }

    /// The link check of one spawn with `grants`, the last thing before the
    /// fork: `Err` with the findings when the mode refuses them.
    pub(crate) fn before_spawn(
        self: &std::sync::Arc<Self>,
        grants: &[(String, PathBuf)],
    ) -> Result<RunAudit, Vec<LinkFinding>> {
        let links = match self.mode {
            // Nothing was examined, so nothing is known to be clean.
            LinkAudit::Off => LinkResult::default(),
            _ => links(&self.targets, self.limit),
        };
        if self.mode == LinkAudit::Refuse && !links.findings.is_empty() {
            return Err(links.findings);
        }
        let before = self.handoff.as_ref().map(|(writes, names)| {
            let trees = writes.trees(grants);
            let before = Snapshot::take(&trees, names, self.limit);
            (trees, before)
        });
        Ok(RunAudit {
            cage: self.clone(),
            links,
            before,
        })
    }
}

/// One run's audits.
#[derive(Debug)]
pub(crate) struct RunAudit {
    cage: std::sync::Arc<CageAudit>,
    links: LinkResult,
    /// The trees, and their state before the run.
    before: Option<(Vec<PathBuf>, Snapshot)>,
}

impl RunAudit {
    /// The audit of the run (the handoff audit walks again now). `ended`:
    /// every process of the run is gone; otherwise the handoff result is
    /// incomplete, since a survivor may still write.
    pub(crate) fn finish(&self, ended: bool) -> Audit {
        let (handoff, handoff_complete, handoff_visited) = match (&self.before, &self.cage.handoff)
        {
            (Some((trees, before)), Some((writes, names))) => {
                let after = Snapshot::take(trees, names, self.cage.limit);
                let (found, complete) = handoff(before, &after);
                (
                    Some(found),
                    complete && ended && writes.complete,
                    before.visited + after.visited,
                )
            }
            _ => (None, true, 0),
        };
        Audit {
            mode: self.cage.mode,
            links: self.links.findings.clone(),
            links_complete: self.links.complete,
            links_visited: self.links.visited,
            links_exempt: self.cage.targets.exempt.clone(),
            handoff,
            handoff_complete,
            handoff_visited,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn scratch(name: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("procage-audit-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        std::fs::canonicalize(&d).unwrap()
    }

    #[test]
    fn a_second_name_is_found_from_the_protected_side() {
        let d = scratch("links");
        std::fs::create_dir_all(d.join("secret")).unwrap();
        std::fs::write(d.join("secret/key"), "k").unwrap();
        std::fs::write(d.join("secret/alone"), "a").unwrap();
        std::fs::hard_link(d.join("secret/key"), d.join("alias")).unwrap();
        let targets = Targets {
            trees: vec![(d.join("secret"), true)],
            ..Targets::default()
        };
        let r = links(&targets, 100);
        assert!(r.complete);
        assert_eq!(r.findings.len(), 1, "{:?}", r.findings);
        assert_eq!(r.findings[0].path, d.join("secret/key"));
        assert_eq!(r.findings[0].links, 2);
        let r = links(&targets, 1);
        assert!(!r.complete, "past the limit");
        // Both names inside the protected set (a lock file and its link)
        // give nothing away.
        std::fs::hard_link(d.join("secret/alone"), d.join("secret/.lock")).unwrap();
        let r = links(&targets, 100);
        assert_eq!(r.findings.len(), 1, "{:?}", r.findings);
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn an_exempt_store_is_skipped_for_protected_files_only() {
        // A local clone: the objects have a second name in the source
        // repository; the config does too.
        let d = scratch("exempt");
        std::fs::create_dir_all(d.join("ws/.git/objects/ab")).unwrap();
        std::fs::create_dir_all(d.join("src/.git/objects/ab")).unwrap();
        std::fs::write(d.join("src/.git/objects/ab/cd"), "blob").unwrap();
        std::fs::hard_link(
            d.join("src/.git/objects/ab/cd"),
            d.join("ws/.git/objects/ab/cd"),
        )
        .unwrap();
        std::fs::write(d.join("ws/.git/config"), "[core]").unwrap();
        std::fs::hard_link(d.join("ws/.git/config"), d.join("config")).unwrap();
        let protect = Targets {
            trees: vec![(d.join("ws/.git"), false)],
            ..Targets::default()
        };
        let all = links(&protect, 100).findings;
        assert_eq!(all.len(), 2, "{all:?}");
        let exempt = protect.exempting(vec![d.join("ws/.git/objects")]);
        let r = links(&exempt, 100);
        assert!(r.complete);
        assert_eq!(r.findings.len(), 1, "{:?}", r.findings);
        assert_eq!(r.findings[0].path, d.join("ws/.git/config"));
        // An exempt literal target and an exempt tree root are skipped too.
        let root = Targets {
            trees: vec![(d.join("ws/.git/objects"), false)],
            literal: vec![(d.join("ws/.git/objects/ab/cd"), false)],
            ..Targets::default()
        }
        .exempting(vec![d.join("ws/.git/objects")]);
        assert!(links(&root, 100).findings.is_empty());
        // A hidden file is examined inside an exempt subtree.
        let hidden = Targets {
            trees: vec![(d.join("ws/.git"), true)],
            ..Targets::default()
        }
        .exempting(vec![d.join("ws/.git/objects")]);
        assert_eq!(links(&hidden, 100).findings.len(), 2);
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn a_name_is_missing_only_without_a_link_on_the_way() {
        let d = scratch("missing");
        std::fs::create_dir_all(d.join("real/in")).unwrap();
        std::os::unix::fs::symlink(d.join("real"), d.join("link")).unwrap();
        std::os::unix::fs::symlink(d.join("nowhere"), d.join("dangling")).unwrap();
        std::fs::write(d.join("file"), "").unwrap();
        let mut missing = Missing::default();
        for (name, expected) in [
            ("none", true),
            ("none/below", true),
            ("real/none", true),
            ("real/in", false),
            ("link", false),
            ("link/none", false),
            ("dangling", false),
            ("file/below", false),
        ] {
            // The second answer comes from what the first one noted.
            assert_eq!(missing.is(&d, name), expected, "{name}");
            assert_eq!(missing.is(&d, name), expected, "{name}, again");
        }
    }

    #[test]
    fn a_literal_target_that_became_a_link_is_a_finding() {
        let d = scratch("symlink");
        std::fs::write(d.join("real"), "r").unwrap();
        std::os::unix::fs::symlink(d.join("real"), d.join("env")).unwrap();
        let targets = Targets {
            literal: vec![(d.join("env"), true), (d.join("missing"), true)],
            ..Targets::default()
        };
        let r = links(&targets, 100);
        assert_eq!(r.findings.len(), 1);
        assert!(r.findings[0].symbolic);
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn what_a_run_left_behind_is_listed_once() {
        let d = scratch("handoff");
        std::fs::create_dir_all(d.join(".vscode")).unwrap();
        std::fs::write(d.join(".vscode/settings.json"), "{}").unwrap();
        let names = HandoffNames::new(&[], None);
        let before = Snapshot::take(std::slice::from_ref(&d), &names, 1000);
        std::thread::sleep(std::time::Duration::from_millis(20));
        std::fs::write(d.join(".vscode/settings.json"), "{\"x\":1}").unwrap();
        std::fs::write(d.join(".vscode/tasks.json"), "{}").unwrap();
        std::fs::create_dir_all(d.join("sub/.git/hooks")).unwrap();
        std::fs::write(d.join("sub/.git/hooks/pre-commit"), "#!/bin/sh").unwrap();
        std::os::unix::fs::symlink("/etc/passwd", d.join("build")).unwrap();
        std::fs::write(d.join("plain.txt"), "x").unwrap();
        let after = Snapshot::take(std::slice::from_ref(&d), &names, 1000);
        let (found, complete) = handoff(&before, &after);
        assert!(complete);
        let has =
            |p: &str, k: &HandoffKind| found.iter().any(|f| f.path == d.join(p) && &f.kind == k);
        assert!(
            has(".vscode/settings.json", &HandoffKind::Modified),
            "{found:?}"
        );
        assert!(
            has(".vscode/tasks.json", &HandoffKind::Created),
            "{found:?}"
        );
        assert!(
            has("sub/.git/hooks/pre-commit", &HandoffKind::Created),
            "{found:?}"
        );
        assert!(has("sub/.git", &HandoffKind::Repository), "{found:?}");
        assert!(
            has(
                "build",
                &HandoffKind::Link {
                    target: PathBuf::from("/etc/passwd")
                }
            ),
            "{found:?}"
        );
        assert!(
            !found.iter().any(|f| f.path == d.join("plain.txt")),
            "{found:?}"
        );
        let _ = std::fs::remove_dir_all(&d);
    }

    /// A git directory is found by its layout, whatever its name; its
    /// control files are watched; a `.git` file is watched; a directory
    /// named `objects` without `HEAD` is nothing; a link is not entered.
    #[test]
    fn git_directories_are_found_by_layout() {
        let d = scratch("layout");
        let outside = scratch("layout-outside");
        for dir in ["bare/objects", "bare/refs", "bare/hooks", "build/objects"] {
            std::fs::create_dir_all(d.join(dir)).unwrap();
        }
        std::fs::write(d.join("bare/HEAD"), "ref: refs/heads/main").unwrap();
        std::fs::write(d.join("bare/config"), "[core]").unwrap();
        std::fs::create_dir_all(d.join("wt")).unwrap();
        std::fs::write(d.join("wt/.git"), "gitdir: ../bare").unwrap();
        for dir in ["objects", "refs"] {
            std::fs::create_dir_all(outside.join(dir)).unwrap();
        }
        std::fs::write(outside.join("HEAD"), "x").unwrap();
        std::os::unix::fs::symlink(&outside, d.join("linked")).unwrap();
        let names = HandoffNames::new(&[], None);
        let before = Snapshot::take(std::slice::from_ref(&d), &names, 1000);
        std::thread::sleep(std::time::Duration::from_millis(20));
        std::fs::write(d.join("bare/config"), "[core]\n\tfsmonitor = x").unwrap();
        std::fs::write(d.join("bare/hooks/post-checkout"), "#!/bin/sh").unwrap();
        std::fs::write(d.join("wt/.git"), "gitdir: ../elsewhere").unwrap();
        let x = d.join("vendor/x\ny");
        for dir in ["objects", "refs"] {
            std::fs::create_dir_all(x.join(dir)).unwrap();
        }
        std::fs::write(x.join("HEAD"), "ref: refs/heads/main").unwrap();
        std::fs::write(x.join("config"), "[core]").unwrap();
        let linked = d.join("vendor/linked");
        std::fs::create_dir_all(&linked).unwrap();
        std::fs::write(linked.join("HEAD"), "x").unwrap();
        std::fs::write(linked.join("commondir"), "../../bare").unwrap();
        std::fs::create_dir_all(d.join("vendor/data/objects")).unwrap();
        let after = Snapshot::take(std::slice::from_ref(&d), &names, 1000);
        let (found, complete) = handoff(&before, &after);
        assert!(complete);
        let has = |p: &Path, k: &HandoffKind| found.iter().any(|f| f.path == p && &f.kind == k);
        assert!(
            has(&d.join("bare/config"), &HandoffKind::Modified),
            "{found:?}"
        );
        assert!(
            has(&d.join("bare/hooks/post-checkout"), &HandoffKind::Created),
            "{found:?}"
        );
        assert!(has(&d.join("wt/.git"), &HandoffKind::Modified), "{found:?}");
        assert!(has(&x, &HandoffKind::Repository), "{found:?}");
        assert!(has(&x.join("config"), &HandoffKind::Created), "{found:?}");
        assert!(has(&linked, &HandoffKind::Repository), "{found:?}");
        assert!(
            !found
                .iter()
                .any(|f| f.path.starts_with(d.join("vendor/data"))
                    || f.path.starts_with(d.join("build"))
                    || f.path == d.join("bare")),
            "{found:?}"
        );
        assert!(
            !found.iter().any(|f| f.path.starts_with(d.join("linked/"))),
            "a link is not entered: {found:?}"
        );
        // Past the limit the result is incomplete.
        let cut = Snapshot::take(std::slice::from_ref(&d), &names, 3);
        assert!(!handoff(&before, &cut).1);
        let _ = std::fs::remove_dir_all(&d);
        let _ = std::fs::remove_dir_all(&outside);
    }

    /// A hidden file whose second name lies in a protected (readable) tree is
    /// a finding; both names in hidden trees are not.
    #[test]
    fn a_hidden_file_needs_every_name_hidden() {
        let d = scratch("strict");
        for dir in ["hidden", "protected", "hidden2"] {
            std::fs::create_dir_all(d.join(dir)).unwrap();
        }
        std::fs::write(d.join("hidden/key"), "k").unwrap();
        std::fs::hard_link(d.join("hidden/key"), d.join("protected/key")).unwrap();
        let targets = Targets {
            trees: vec![(d.join("hidden"), true), (d.join("protected"), false)],
            ..Targets::default()
        };
        assert_eq!(links(&targets, 100).findings.len(), 1);
        std::fs::remove_file(d.join("protected/key")).unwrap();
        std::fs::hard_link(d.join("hidden/key"), d.join("hidden2/key")).unwrap();
        let targets = Targets {
            trees: vec![(d.join("hidden"), true), (d.join("hidden2"), true)],
            ..Targets::default()
        };
        assert!(links(&targets, 100).findings.is_empty());
        let _ = std::fs::remove_dir_all(&d);
    }

    /// Walks never follow a link (a loop, or one out of the tree) and mark
    /// an unreadable directory incomplete.
    #[test]
    fn walks_stay_put_and_say_what_they_could_not_read() {
        use std::os::unix::fs::PermissionsExt;
        let d = scratch("walk");
        std::fs::create_dir_all(d.join("t/sub")).unwrap();
        std::os::unix::fs::symlink(d.join("t"), d.join("t/sub/loop")).unwrap();
        std::os::unix::fs::symlink("/", d.join("t/out")).unwrap();
        let targets = Targets {
            trees: vec![(d.join("t"), false)],
            ..Targets::default()
        };
        let r = links(&targets, 1000);
        assert!(r.complete);
        assert!(r.visited < 10, "followed a link: {}", r.visited);
        std::fs::create_dir_all(d.join("t/closed")).unwrap();
        std::fs::set_permissions(d.join("t/closed"), std::fs::Permissions::from_mode(0o0)).unwrap();
        let unreadable = std::fs::read_dir(d.join("t/closed")).is_err();
        let r = links(&targets, 1000);
        let mine = std::fs::metadata(d.join("t")).unwrap().uid();
        let owned = links(
            &Targets {
                caller: Some(mine),
                ..targets.clone()
            },
            1000,
        );
        // Seen from another user, the closed directory is someone else's.
        let foreign = links(
            &Targets {
                caller: Some(mine.wrapping_add(1)),
                ..targets.clone()
            },
            1000,
        );
        let below = |caller| {
            links(
                &Targets {
                    trees: vec![(d.join("t/closed/tree"), true)],
                    caller: Some(caller),
                    ..Targets::default()
                },
                1000,
            )
        };
        let below = [mine, mine.wrapping_add(1)].map(|c| below(c).complete);
        std::fs::set_permissions(d.join("t/closed"), std::fs::Permissions::from_mode(0o755))
            .unwrap();
        if unreadable {
            assert!(!r.complete, "an unreadable directory is incomplete");
            assert!(!owned.complete, "the caller can reopen its own directory");
            assert!(
                foreign.complete,
                "another user's closed directory is skipped"
            );
            assert!(!below[0], "its own, on the way to a target");
            assert!(below[1], "another user's, on the way to a target");
        }
        let _ = std::fs::remove_dir_all(&d);
    }

    /// The bulk lister finds what reading entries one by one finds:
    /// findings, completeness and visited count, on generated trees with
    /// hard links inside and outside protected trees, symbolic links,
    /// unreadable directories and walk limits.
    #[cfg(target_os = "macos")]
    #[test]
    fn the_bulk_walk_equals_the_walk_by_entry() {
        use std::os::unix::fs::PermissionsExt;
        let d = scratch("bulk-equivalence");
        let mut seed = 0x9e37_79b9_7f4a_7c15u64;
        let mut next = move |n: u64| {
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            seed % n
        };
        let mut compared = 0;
        for tree in 0..24 {
            let root = d.join(format!("tree{tree}"));
            let (protected, open) = (root.join("protected"), root.join("open"));
            let mut dirs = vec![protected.clone(), open.clone()];
            for dir in &dirs {
                std::fs::create_dir_all(dir).unwrap();
            }
            let mut files = Vec::new();
            let mut closed = Vec::new();
            for i in 0..(20 + next(60)) {
                let parent = dirs[next(dirs.len() as u64) as usize].clone();
                let path = parent.join(format!("e{i}-{}", "x".repeat(next(40) as usize)));
                match next(10) {
                    0..=1 => {
                        std::fs::create_dir_all(&path).unwrap();
                        dirs.push(path);
                    }
                    2 if !files.is_empty() => {
                        let target: &PathBuf = &files[next(files.len() as u64) as usize];
                        std::fs::hard_link(target, &path).unwrap();
                    }
                    3 => {
                        let target = &dirs[next(dirs.len() as u64) as usize];
                        std::os::unix::fs::symlink(target, &path).unwrap();
                    }
                    4 if tree % 3 == 0 => {
                        std::fs::create_dir_all(&path).unwrap();
                        std::fs::write(path.join("inside"), "x").unwrap();
                        closed.push(path);
                    }
                    _ => {
                        std::fs::write(&path, "x").unwrap();
                        files.push(path);
                    }
                }
            }
            for dir in &closed {
                std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o0)).unwrap();
            }
            let mine = std::fs::metadata(&root).unwrap().uid();
            let pattern =
                procage_policy::Glob::new(format!("{}/**/e1*", root.display()).as_str()).unwrap();
            for (caller, limit) in [(mine, 10_000), (mine.wrapping_add(1), 10_000), (mine, 17)] {
                let targets = Targets {
                    trees: vec![(protected.clone(), false), (root.join("missing"), true)],
                    classes: vec![(open.clone(), true)],
                    globs: vec![(root.clone(), pattern.clone(), false)],
                    caller: Some(caller),
                    ..Targets::default()
                };
                let each = links_with(&targets, limit, &mut list_each);
                let mut bulk = crate::backend::BulkLister::new();
                let batched = links_with(&targets, limit, &mut |dir, dev, _| bulk.list(dir, dev));
                assert_eq!(each, batched, "tree {tree}, caller {caller}, limit {limit}");
                compared += 1;
            }
            for dir in &closed {
                std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o755)).unwrap();
            }
        }
        assert_eq!(compared, 72);
        let _ = std::fs::remove_dir_all(&d);
    }

    /// Refuse fails only on findings: an incomplete check with none lets the
    /// spawn run and says it was incomplete; Off says nothing is known.
    #[test]
    fn incomplete_is_never_clean_and_never_a_refusal() {
        let d = scratch("incomplete");
        std::fs::create_dir_all(d.join("t")).unwrap();
        for i in 0..5 {
            std::fs::write(d.join(format!("t/{i}")), "x").unwrap();
        }
        let targets = Targets {
            trees: vec![(d.join("t"), true)],
            ..Targets::default()
        };
        let cage = |mode| {
            std::sync::Arc::new(CageAudit {
                mode,
                targets: targets.clone(),
                handoff: None,
                limit: 2,
            })
        };
        let run = cage(LinkAudit::Refuse)
            .before_spawn(&[])
            .expect("no finding, no refusal");
        assert!(!run.finish(true).links_complete);
        let off = cage(LinkAudit::Off);
        assert!(!off.before_spawn(&[]).unwrap().finish(true).links_complete);
        let _ = std::fs::remove_dir_all(&d);
    }

    /// A rewrite of the same size with the modification time set back is
    /// still a change: the change time cannot be set back.
    #[test]
    fn a_disguised_rewrite_is_modified() {
        let d = scratch("disguise");
        std::fs::create_dir_all(d.join(".vscode")).unwrap();
        let file = d.join(".vscode/settings.json");
        std::fs::write(&file, "aaaa").unwrap();
        let mtime = std::fs::metadata(&file).unwrap().modified().unwrap();
        let names = HandoffNames::new(&[], None);
        let before = Snapshot::take(std::slice::from_ref(&d), &names, 100);
        std::thread::sleep(std::time::Duration::from_millis(20));
        std::fs::write(&file, "bbbb").unwrap();
        std::fs::File::options()
            .write(true)
            .open(&file)
            .unwrap()
            .set_modified(mtime)
            .unwrap();
        let after = Snapshot::take(std::slice::from_ref(&d), &names, 100);
        let (found, _) = handoff(&before, &after);
        assert!(
            found
                .iter()
                .any(|f| f.path == file && f.kind == HandoffKind::Modified),
            "{found:?}"
        );
        let _ = std::fs::remove_dir_all(&d);
    }

    /// The refusal names every file with its link count and the remedies.
    #[test]
    fn the_refusal_names_every_file_and_the_way_out() {
        let found = [
            LinkFinding {
                path: PathBuf::from("/w/.env"),
                links: 2,
                symbolic: false,
            },
            LinkFinding {
                path: PathBuf::from("/home/u/.ssh/id"),
                links: 3,
                symbolic: false,
            },
        ];
        let text = format!("{:#}", crate::SpawnError::HardLinks(found.to_vec()));
        assert!(text.contains("\n  - /w/.env has 2 names"), "{text}");
        assert!(text.contains("\n  - /home/u/.ssh/id has 3 names"), "{text}");
        assert!(
            text.contains("LinkAudit::Report") && text.contains("LinkAudit::Off"),
            "{text}"
        );
    }

    /// A credential file of a class (hidden) with a name outside, and a file
    /// under a glob target with one, are findings; multi-link files that are
    /// no target are none of the check's business.
    #[test]
    fn class_files_and_globs_are_examined_and_nothing_else() {
        let d = scratch("classes");
        std::fs::create_dir_all(d.join("home/.ssh")).unwrap();
        std::fs::create_dir_all(d.join("ws/conf")).unwrap();
        std::fs::write(d.join("home/.ssh/id"), "k").unwrap();
        std::fs::hard_link(d.join("home/.ssh/id"), d.join("ws/id")).unwrap();
        std::fs::write(d.join("ws/conf/app.toml"), "x").unwrap();
        std::fs::hard_link(d.join("ws/conf/app.toml"), d.join("ws/app-alias")).unwrap();
        std::fs::write(d.join("ws/plain"), "x").unwrap();
        std::fs::hard_link(d.join("ws/plain"), d.join("ws/plain2")).unwrap();
        let classes = class_paths(&[d.join("home")], &[".ssh"], &[], true);
        let pattern = procage_policy::Glob::new(&format!("{}/ws/**/*.toml", d.display())).unwrap();
        let targets = Targets {
            classes,
            globs: vec![(d.join("ws"), pattern, false)],
            ..Targets::default()
        };
        let r = links(&targets, 1000);
        let paths: Vec<&PathBuf> = r.findings.iter().map(|f| &f.path).collect();
        assert!(paths.contains(&&d.join("home/.ssh/id")), "{paths:?}");
        assert!(paths.contains(&&d.join("ws/conf/app.toml")), "{paths:?}");
        assert!(
            !paths
                .iter()
                .any(|p| p.ends_with("plain") || p.ends_with("plain2")),
            "{paths:?}"
        );
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn control_characters_are_escaped_in_messages() {
        let f = LinkFinding {
            path: PathBuf::from("/w/a\nb"),
            links: 2,
            symbolic: false,
        };
        assert_eq!(f.to_string(), "/w/a\\nb has 2 names");
    }
}
