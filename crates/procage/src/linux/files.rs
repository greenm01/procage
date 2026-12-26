//! File calls as a run's supervisor sees them.
//!
//! Landlock and the mounts refuse a file call without telling anyone. With
//! file reporting (`CageOptions::with_file_violations`) or a path decider
//! (`CageOptions::with_path_decider`) the filter hands the calls in
//! [`CALLS`] to the supervisor first, which works out what will happen:
//!
//! 1. the path is read once from the caller's memory and resolved as the
//!    caller would, below its root; what it names is held by an `O_PATH`
//!    descriptor, whose real path is the one looked at;
//! 2. the plan's explainer says whether the policy allows that path. On
//!    tier T1, where a cover holds only for what existed at spawn, the
//!    caller's own mounts say whether it is there;
//! 3. unless a decider is asked, the call goes on (`CONTINUE`) and the
//!    kernel decides, whatever was worked out here: a path changed in the
//!    meantime changes the report, never the access.
//!
//! A decider is asked only about opens that nothing in the policy grants,
//! never about what a rule or a class denies. Its yes is not a `CONTINUE`
//! (the caller could change the path): the supervisor opens the object it
//! holds itself and hands the descriptor over. A file to write is opened by
//! its real path in the caller's own mounts, where no link is followed and
//! the object must be the one held; a directory only through the child's
//! mounts, since a descriptor of one leads to its neighbours.

use std::cell::OnceCell;
use std::collections::HashMap;
use std::ffi::{CString, OsStr};
use std::os::fd::OwnedFd;
use std::os::unix::ffi::{OsStrExt, OsStringExt};
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, OnceLock};

use procage_policy::Access;
use procage_policy::explain::{Context, Decider, Decision, Op, Question};
use procage_policy::linux::Syscall;

use super::supervisor::{process_of, push};
use super::{seccomp, sys};
use crate::path_decider::{PathAccess, PathDecider, PathRequest};
use crate::violation::{DeniedBy, Sink, ViolationKind};

/// Where a call names a file: the argument with the directory descriptor
/// (the working directory without one) and the one with the path.
type At = (Option<u8>, u8);

/// What a call does to a name.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Change {
    /// Makes it: fails anyway where it exists.
    Make,
    /// Removes it: fails anyway where it does not.
    Remove,
    /// Puts something else there.
    Replace,
}

/// A file call: where its arguments are.
#[derive(Debug, Clone, Copy)]
pub(crate) enum Call {
    /// `open` and `openat`: the path, the flags and the mode.
    Open(At, u8, u8),
    /// `openat2`: the path and `struct open_how`.
    Open2(At, u8),
    /// `creat`: the path and the mode.
    Creat(At, u8),
    Exec(At),
    Truncate(At),
    /// Changes to one or two names.
    Names(&'static [(At, Change)]),
}

/// The calls looked at, by name.
const CALLS: &[(&str, Call)] = {
    use Change::{Make, Remove, Replace};
    &[
        ("open", Call::Open((None, 0), 1, 2)),
        ("openat", Call::Open((Some(0), 1), 2, 3)),
        ("openat2", Call::Open2((Some(0), 1), 2)),
        ("creat", Call::Creat((None, 0), 1)),
        ("execve", Call::Exec((None, 0))),
        ("execveat", Call::Exec((Some(0), 1))),
        ("truncate", Call::Truncate((None, 0))),
        ("mkdir", Call::Names(&[((None, 0), Make)])),
        ("mkdirat", Call::Names(&[((Some(0), 1), Make)])),
        ("mknod", Call::Names(&[((None, 0), Make)])),
        ("mknodat", Call::Names(&[((Some(0), 1), Make)])),
        ("symlink", Call::Names(&[((None, 1), Make)])),
        ("symlinkat", Call::Names(&[((Some(1), 2), Make)])),
        ("link", Call::Names(&[((None, 1), Make)])),
        ("linkat", Call::Names(&[((Some(2), 3), Make)])),
        ("rmdir", Call::Names(&[((None, 0), Remove)])),
        ("unlink", Call::Names(&[((None, 0), Remove)])),
        ("unlinkat", Call::Names(&[((Some(0), 1), Remove)])),
        (
            "rename",
            Call::Names(&[((None, 0), Remove), ((None, 1), Replace)]),
        ),
        (
            "renameat",
            Call::Names(&[((Some(0), 1), Remove), ((Some(2), 3), Replace)]),
        ),
        (
            "renameat2",
            Call::Names(&[((Some(0), 1), Remove), ((Some(2), 3), Replace)]),
        ),
    ]
};

/// The calls a cage's filter hands over, by number: every one of [`CALLS`]
/// for reporting, the opens alone for a decider. A call an allowlist
/// (`allowed`, sorted) does not list stays one it refuses.
pub(crate) fn observed(report: bool, allowed: Option<&[u32]>) -> Vec<(u32, &'static str, Call)> {
    CALLS
        .iter()
        .filter(|(_, call)| {
            report || matches!(call, Call::Open(..) | Call::Open2(..) | Call::Creat(..))
        })
        .filter_map(|&(name, call)| {
            let syscall = Syscall::from_name(name).ok()?;
            let nr = seccomp::NATIVE.number(&syscall).ok()??;
            Some((nr, name, call))
        })
        .filter(|(nr, ..)| allowed.is_none_or(|a| a.binary_search(nr).is_ok()))
        .collect()
}

/// What is known of a run only once it is being spawned.
#[derive(Debug, Default)]
pub(crate) struct Late {
    /// The grants as bound, and the homes.
    pub(crate) context: OnceLock<Context>,
    /// Under `Exec::Program`, what the run may execute.
    pub(crate) programs: OnceLock<Vec<PathBuf>>,
    /// The run's id (`Child::id`).
    pub(crate) run: OnceLock<u32>,
}

/// What looks at one run's file calls.
pub(crate) struct Files {
    pub(crate) calls: Arc<[(u32, &'static str, Call)]>,
    pub(crate) explainer: Arc<crate::explain::Lazy>,
    pub(crate) late: Arc<Late>,
    /// The run has mounts of its own (tier T1).
    pub(crate) t1: bool,
    /// Whether what is refused is recorded.
    pub(crate) report: bool,
    pub(crate) decider: Option<PathDecider>,
}

/// The most decisions of one run that wait at once: each holds a thread.
const MAX_DECIDING: usize = 64;

/// The most answers a run remembers; past it, an open asks again.
const MAX_ANSWERS: usize = 16_384;

type Answer = Arc<OnceLock<Result<bool, String>>>;

/// The run's answers, by path and access, and how many are being decided.
#[derive(Default)]
struct Answers {
    table: Mutex<HashMap<(PathBuf, PathAccess), Answer>>,
    deciding: AtomicUsize,
}

impl Answers {
    fn table(&self) -> std::sync::MutexGuard<'_, HashMap<(PathBuf, PathAccess), Answer>> {
        self.table.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// The answer, if there is one already.
    fn known(&self, path: &Path, access: PathAccess) -> Option<Result<bool, String>> {
        self.table()
            .get(&(path.to_path_buf(), access))
            .and_then(|a| a.get().cloned())
    }

    /// The answer to `request`: the one another open is waiting for, or
    /// `decider`'s. A failure answers the opens that waited for it, and the
    /// next one asks again.
    fn ask(&self, decider: &PathDecider, request: &PathRequest) -> Result<bool, String> {
        let key = (request.path.clone(), request.access);
        let (answer, first) = {
            let mut table = self.table();
            match table.get(&key) {
                Some(answer) => (answer.clone(), false),
                None => {
                    let answer = Answer::default();
                    if table.len() < MAX_ANSWERS {
                        table.insert(key.clone(), answer.clone());
                    }
                    (answer, true)
                }
            }
        };
        if !first {
            return answer.wait().clone();
        }
        let said = catch_unwind(AssertUnwindSafe(|| decider.0.decide(request)))
            .unwrap_or_else(|_| Err("the decider panicked".into()));
        if said.is_err() {
            self.table().remove(&key);
        }
        let _ = answer.set(said.clone());
        said
    }
}

/// The supervisor's side of a run's file calls.
pub(crate) struct Watch {
    files: Files,
    /// The run's root directory, as its processes have it.
    root: OnceCell<Option<OwnedFd>>,
    answers: Arc<Answers>,
}

/// A path as the caller named it, resolved.
struct Place {
    /// The real path.
    path: PathBuf,
    /// What is there; its directory when nothing is.
    pin: OwnedFd,
    found: Option<sys::Stat>,
}

/// An open, taken apart.
#[derive(Debug, Clone, Copy)]
struct Open {
    flags: i32,
    mode: u32,
    /// It asks the kernel to resolve the path in a special way.
    resolve: bool,
}

impl Open {
    fn has(&self, flag: i32) -> bool {
        self.flags & flag == flag
    }

    /// What it asks for: reading, writing.
    fn wants(&self) -> (bool, bool) {
        let mode = self.flags & libc::O_ACCMODE;
        (
            mode != libc::O_WRONLY,
            mode != libc::O_RDONLY || self.has(libc::O_TRUNC),
        )
    }

    fn access(&self) -> PathAccess {
        match self.wants() {
            (true, true) => PathAccess::ReadWrite,
            (false, _) => PathAccess::Write,
            _ => PathAccess::Read,
        }
    }
}

/// What a call is refused for.
struct Denial {
    path: PathBuf,
    kind: ViolationKind,
    by: DeniedBy,
}

/// An open a decider can be asked about.
struct Askable {
    open: Open,
    place: Place,
}

impl Watch {
    pub(crate) fn new(files: Files) -> Watch {
        Watch {
            files,
            root: OnceCell::new(),
            answers: Arc::default(),
        }
    }

    /// The call `nr` is, when it is one looked at.
    pub(crate) fn call(&self, nr: u32) -> Option<(&'static str, Call)> {
        self.files
            .calls
            .iter()
            .find(|(n, ..)| *n == nr)
            .map(|&(_, name, call)| (name, call))
    }

    /// Looks at one call and answers it.
    pub(crate) fn see(
        &self,
        listener: &Arc<OwnedFd>,
        n: &sys::Notification,
        (name, call): (&'static str, Call),
        record: Option<&Sink>,
    ) {
        let (denials, askable) = self.look(n, call);
        // Read while the caller waits: a name that goes with a denial.
        let who = record
            .filter(|_| !denials.is_empty())
            .map(|_| process_of(n.pid).unwrap_or((n.pid, "?".to_string())));
        if let (Some(decider), Some(askable), Some(denial)) =
            (&self.files.decider, askable, denials.first())
        {
            let refused = record.cloned().zip(who).map(|(record, (pid, process))| {
                let (path, kind) = (lossy(&denial.path), denial.kind);
                move |by| push(&record, pid, process, name.into(), kind, Some(path), by)
            });
            self.decide(listener, n, decider, askable, refused);
            return;
        }
        let _ = sys::answer_continue(listener, n.id);
        if let (true, Some(record), Some((pid, process))) = (self.files.report, record, who) {
            for d in denials {
                push(
                    record,
                    pid,
                    process.clone(),
                    name.into(),
                    d.kind,
                    Some(lossy(&d.path)),
                    d.by,
                );
            }
        }
    }

    /// Asks `decider` about one open, on a thread of its own unless the
    /// answer is known, and answers the call.
    fn decide(
        &self,
        listener: &Arc<OwnedFd>,
        n: &sys::Notification,
        decider: &PathDecider,
        askable: Askable,
        refused: Option<impl FnOnce(DeniedBy) + Send + 'static>,
    ) {
        let access = askable.open.access();
        let umask = umask_of(n.pid);
        let (own, id) = (listener.clone(), n.id);
        let settle = move |said: Result<bool, String>, askable: &Askable| {
            let by = match said {
                Ok(true) => {
                    if !sys::notification_valid(&own, id) {
                        return;
                    }
                    let opened = askable.open(umask).and_then(|fd| {
                        sys::hand_descriptor(&own, id, &fd, askable.open.has(libc::O_CLOEXEC))
                    });
                    if let Err(errno) = opened {
                        let _ = sys::answer(&own, id, Err(errno));
                    }
                    return;
                }
                Ok(false) => DeniedBy::NotGranted,
                Err(why) => DeniedBy::Unknown(format!("undecided: {why}")),
            };
            // Recorded first: with its answer the run may end, and its record
            // is complete then.
            if let Some(refused) = refused {
                refused(by);
            }
            let _ = sys::answer(&own, id, Err(libc::EACCES));
        };
        if let Some(said) = self.answers.known(&askable.place.path, access) {
            settle(said, &askable);
            return;
        }
        if self.answers.deciding.fetch_add(1, Ordering::AcqRel) >= MAX_DECIDING {
            self.answers.deciding.fetch_sub(1, Ordering::AcqRel);
            settle(Err("too many decisions are waiting".into()), &askable);
            return;
        }
        let (answers, late, decider) = (
            self.answers.clone(),
            self.files.late.clone(),
            decider.clone(),
        );
        // A thread that cannot start drops the closure: nothing answers it
        // then, so the call is refused here.
        let started = std::thread::Builder::new()
            .name("procage-decide".into())
            .spawn(move || {
                let request = PathRequest {
                    path: askable.place.path.clone(),
                    access,
                    creates: askable.place.found.is_none(),
                    // Set as soon as the spawn has returned.
                    run: *late.run.wait(),
                };
                let said = answers.ask(&decider, &request);
                answers.deciding.fetch_sub(1, Ordering::AcqRel);
                settle(said, &askable);
            });
        if started.is_err() {
            self.answers.deciding.fetch_sub(1, Ordering::AcqRel);
            let _ = sys::answer(listener, n.id, Err(libc::EACCES));
        }
    }

    /// What `call` is refused for, and the open to ask about when that is
    /// all that stands against it.
    fn look(&self, n: &sys::Notification, call: Call) -> (Vec<Denial>, Option<Askable>) {
        let none = (Vec::new(), None);
        let arg = |i: u8| n.args[usize::from(i)];
        match call {
            Call::Open(at, flags, mode) => {
                let open = Open {
                    flags: arg(flags) as i32,
                    mode: arg(mode) as u32,
                    resolve: false,
                };
                self.open(n, at, open)
            }
            Call::Creat(at, mode) => {
                let open = Open {
                    flags: libc::O_CREAT | libc::O_WRONLY | libc::O_TRUNC,
                    mode: arg(mode) as u32,
                    resolve: false,
                };
                self.open(n, at, open)
            }
            Call::Open2(at, how) => {
                let mut bytes = [0u8; 24];
                let Ok(tid) = libc::pid_t::try_from(n.pid) else {
                    return none;
                };
                if sys::read_memory(tid, arg(how), &mut bytes).is_err() {
                    return none;
                }
                let word = |i: usize| {
                    let mut w = [0u8; 8];
                    w.copy_from_slice(&bytes[i * 8..][..8]);
                    u64::from_ne_bytes(w)
                };
                let open = Open {
                    flags: word(0) as i32,
                    mode: word(1) as u32,
                    resolve: word(2) != 0,
                };
                self.open(n, at, open)
            }
            Call::Exec(at) => (self.file(n, at, Op::Exec, libc::X_OK), None),
            Call::Truncate(at) => (self.file(n, at, Op::Write, libc::W_OK), None),
            Call::Names(names) => {
                let denials = names
                    .iter()
                    .filter_map(|&(at, change)| self.name(n, at, change))
                    .collect();
                (denials, None)
            }
        }
    }

    fn open(&self, n: &sys::Notification, at: At, open: Open) -> (Vec<Denial>, Option<Askable>) {
        let none = (Vec::new(), None);
        if open.has(libc::O_PATH) || open.flags & libc::O_ACCMODE == libc::O_ACCMODE {
            return none;
        }
        let Some(text) = self.text(n, at) else {
            return none;
        };
        // `O_CREAT | O_EXCL` does not follow a final link either.
        let make = open.has(libc::O_CREAT);
        let follow = !open.has(libc::O_NOFOLLOW) && !(make && open.has(libc::O_EXCL));
        let (reads, writes) = open.wants();
        let Some(place) = self.place(n.pid, &text, follow) else {
            return (self.covered(&text, reads), None);
        };
        let denials: Vec<_> = match &place.found {
            Some(stat) => {
                let missing_kind = stat.is_link()
                    || (stat.is_dir() && writes && !open.has(libc::O_TMPFILE))
                    || (!stat.is_dir() && open.has(libc::O_DIRECTORY))
                    || (make && open.has(libc::O_EXCL));
                let mode = if reads { libc::R_OK } else { 0 } | if writes { libc::W_OK } else { 0 };
                if missing_kind {
                    return none;
                }
                let denials: Vec<_> = [(reads, Op::Read), (writes, Op::Write)]
                    .into_iter()
                    .filter(|(wanted, _)| *wanted)
                    .filter_map(|(_, op)| self.denied(&place, op, stat.mode))
                    .collect();
                // Asked last: most opens are allowed.
                if denials.is_empty() || !sys::accessible(&place.path, mode) {
                    return none;
                }
                denials
            }
            None if make => {
                let Some(dir) = place.path.parent() else {
                    return none;
                };
                let denial = self
                    .denied(&place, Op::Write, 0o100_644)
                    .or_else(|| self.in_directory(&place, dir))
                    .filter(|_| sys::accessible(dir, libc::W_OK | libc::X_OK));
                denial.into_iter().collect()
            }
            None => return (self.covered(&text, reads), None),
        };
        let offered = match &place.found {
            Some(stat) if writes => stat.is_file() && stat.links == 1,
            Some(stat) => stat.is_file() || stat.is_dir(),
            None => true,
        };
        let askable = offered
            && !open.resolve
            && !open.has(libc::O_TMPFILE)
            && !denials.is_empty()
            && denials.iter().all(|d| d.by == DeniedBy::NotGranted);
        // One open is one denial.
        let denials = denials.into_iter().next_back().into_iter().collect();
        (denials, askable.then_some(Askable { open, place }))
    }

    /// What refuses `op` on the existing file a call names.
    fn file(&self, n: &sys::Notification, at: At, op: Op, mode: i32) -> Vec<Denial> {
        let Some(text) = self.text(n, at) else {
            return Vec::new();
        };
        let Some(place) = self.place(n.pid, &text, true) else {
            return self.covered(&text, op != Op::Write);
        };
        let Some(stat) = &place.found else {
            return self.covered(&text, op != Op::Write);
        };
        let programs = self.files.late.programs.get();
        if !stat.is_file() || (op == Op::Exec && programs.is_some_and(|p| p.contains(&place.path)))
        {
            return Vec::new();
        }
        self.denied(&place, op, stat.mode)
            .filter(|_| sys::accessible(&place.path, mode))
            .into_iter()
            .collect()
    }

    /// What refuses `change` to the name a call gives.
    fn name(&self, n: &sys::Notification, at: At, change: Change) -> Option<Denial> {
        let place = self.place(n.pid, &self.text(n, at)?, false)?;
        match change {
            Change::Make if place.found.is_some() => return None,
            Change::Remove if place.found.is_none() => return None,
            _ => {}
        }
        let dir = place.path.parent()?;
        // The right is the directory's; a cover may be on the name itself.
        self.denied(&place, Op::Write, 0o100_644)
            .filter(|d| d.by != DeniedBy::NotGranted)
            .or_else(|| self.in_directory(&place, dir))
            .filter(|_| sys::accessible(dir, libc::W_OK | libc::X_OK))
    }

    /// What refuses making or removing names in `dir`, for `place` in it.
    fn in_directory(&self, place: &Place, dir: &Path) -> Option<Denial> {
        let by = self.by(dir, Op::Write, 0o040_755)?;
        (!by.1 || self.holds(place, true)).then(|| Denial {
            path: place.path.clone(),
            kind: ViolationKind::Write,
            by: by.0,
        })
    }

    /// What refuses `op` on `place`.
    fn denied(&self, place: &Place, op: Op, mode: u32) -> Option<Denial> {
        let kind = match op {
            Op::Read => ViolationKind::Read,
            Op::Exec => ViolationKind::Exec,
            _ => ViolationKind::Write,
        };
        let writes = kind == ViolationKind::Write;
        let (by, at_spawn) = self.by(&place.path, op, mode)?;
        (!at_spawn || self.holds(place, writes)).then(|| Denial {
            path: place.path.clone(),
            kind,
            by,
        })
    }

    /// The kind of rule that denies `op` on `path`, and whether it denies
    /// only what was found at spawn. Nothing below `/proc` is looked at: its
    /// names are other ones on tier T1. `/dev/tty` is a probe shells make at
    /// every start: the bases deny it quietly, here as on macOS.
    fn by(&self, path: &Path, op: Op, mode: u32) -> Option<(DeniedBy, bool)> {
        if path.starts_with("/proc") || path == Path::new("/dev/tty") {
            return None;
        }
        let question = Question::new(op, path.as_os_str().as_bytes()).with_mode(mode);
        let context = self.files.late.context.get()?;
        let explainer = self.files.explainer.get().ok()?;
        let answer = explainer.decide(&question, context).ok()?;
        if answer.decision != Decision::Denied {
            return None;
        }
        let by = match answer.by {
            Decider::HardDeny(class) => DeniedBy::HardDeny(class),
            Decider::Rule(rule) if rule.access == Access::Hide => DeniedBy::Hide,
            Decider::Rule(rule) if rule.access == Access::Protect => DeniedBy::Protect,
            Decider::Layer => DeniedBy::Layer,
            _ => DeniedBy::NotGranted,
        };
        Some((by, answer.caveat.is_some()))
    }

    /// Whether a cover made at spawn is on `place`: on tier T1 the run sees
    /// something else there, or cannot write it. On T2 the kernel refuses
    /// what came later too.
    fn holds(&self, place: &Place, writes: bool) -> bool {
        if !self.files.t1 || (writes && sys::read_only(&place.pin)) {
            return true;
        }
        let there = match &place.found {
            Some(_) => Some(place.path.as_path()),
            None => place.path.parent(),
        };
        let ours = there
            .and_then(|p| c_path(p.as_os_str().as_bytes()))
            .and_then(|p| sys::open_direct(&p).ok())
            .and_then(|(fd, _)| sys::stat(&fd).ok());
        let theirs = sys::stat(&place.pin).ok();
        match (ours, theirs) {
            (Some(ours), Some(theirs)) => !ours.same(&theirs),
            _ => true,
        }
    }

    /// On tier T1 a file below a covered directory is not there for the
    /// run: the denial, when it is for the caller.
    fn covered(&self, text: &[u8], reads: bool) -> Vec<Denial> {
        let real = || {
            let path = std::fs::canonicalize(OsStr::from_bytes(text)).ok()?;
            let (op, kind, mode) = if reads {
                (Op::Read, ViolationKind::Read, libc::R_OK)
            } else {
                (Op::Write, ViolationKind::Write, libc::W_OK)
            };
            let (by, _) = self.by(&path, op, 0o100_644)?;
            let hidden = matches!(by, DeniedBy::Hide | DeniedBy::HardDeny(_));
            (hidden && sys::accessible(&path, mode)).then_some(Denial { path, kind, by })
        };
        if self.files.t1 {
            real().into_iter().collect()
        } else {
            Vec::new()
        }
    }

    /// The path a call names, absolute: relative ones after the directory
    /// they start in. An empty one (a call on the descriptor itself) is not
    /// looked at.
    fn text(&self, n: &sys::Notification, (dir, path): At) -> Option<Vec<u8>> {
        let tid = libc::pid_t::try_from(n.pid).ok()?;
        let path = sys::read_string(tid, n.args[usize::from(path)]).ok()?;
        if path.is_empty() || path[0] == b'/' {
            return (!path.is_empty()).then_some(path);
        }
        let dir = dir.map_or(libc::AT_FDCWD, |i| n.args[usize::from(i)] as i32);
        let link = if dir == libc::AT_FDCWD {
            format!("/proc/{tid}/cwd")
        } else {
            format!("/proc/{tid}/fd/{dir}")
        };
        let mut text = std::fs::read_link(link).ok()?.into_os_string().into_vec();
        if text.first() != Some(&b'/') {
            return None;
        }
        text.push(b'/');
        text.extend_from_slice(&path);
        Some(text)
    }

    /// What `text` names for the run: resolved below its root, so that a
    /// link leads where it leads the run. `None` where the run gets no
    /// further either, or for a descriptor's own link (`/proc/self/fd/3`).
    fn place(&self, tid: u32, text: &[u8], follow: bool) -> Option<Place> {
        let root = self
            .root
            .get_or_init(|| {
                let root = CString::new(format!("/proc/{tid}/root")).ok()?;
                sys::open_path(&root).ok().map(|(fd, _)| fd)
            })
            .as_ref()?;
        match sys::open_below(root, &c_path(text)?, follow) {
            Ok(pin) => {
                let stat = sys::stat(&pin).ok().filter(|s| s.links > 0)?;
                Some(Place {
                    path: sys::real_path(&pin)?,
                    pin,
                    found: Some(stat),
                })
            }
            Err(libc::ENOENT) => {
                let cut = text.iter().rposition(|&b| b == b'/')?;
                let name = &text[cut + 1..];
                if name.is_empty() || name == b"." || name == b".." {
                    return None;
                }
                // A link to nothing is there.
                if follow && sys::open_below(root, &c_path(text)?, false).is_ok() {
                    return None;
                }
                let pin = sys::open_below(root, &c_path(&text[..=cut])?, true).ok()?;
                Some(Place {
                    path: sys::real_path(&pin)?.join(OsStr::from_bytes(name)),
                    pin,
                    found: None,
                })
            }
            Err(_) => None,
        }
    }
}

impl Askable {
    /// Opens it for the run.
    fn open(&self, umask: u32) -> Result<OwnedFd, i32> {
        // What an open may ask of an ordinary file or a directory; the rest
        // belongs to its resolution, or to the supervisor's own descriptor.
        const KEPT: i32 = libc::O_ACCMODE
            | libc::O_APPEND
            | libc::O_DIRECT
            | libc::O_DIRECTORY
            | libc::O_LARGEFILE
            | libc::O_NOATIME
            | libc::O_NONBLOCK
            | libc::O_SYNC
            | libc::O_TRUNC;
        let flags = self.open.flags & KEPT;
        let real = |path: &Path| {
            let path = c_path(path.as_os_str().as_bytes()).ok_or(libc::ENOENT)?;
            let (fd, _) = sys::open_direct(&path)?;
            let stat = sys::stat(&fd)?;
            Ok::<_, i32>((fd, stat))
        };
        let Place { path, pin, found } = &self.place;
        if !self.open.wants().1 {
            return sys::reopen(pin, flags);
        }
        if let Some(held) = found {
            let (fd, stat) = real(path)?;
            return if stat.same(held) {
                sys::reopen(&fd, flags)
            } else {
                Err(libc::EACCES)
            };
        }
        let (dir, name) = path.parent().zip(path.file_name()).ok_or(libc::ENOENT)?;
        let (dir, stat) = real(dir)?;
        if !stat.same(&sys::stat(pin)?) {
            return Err(libc::EACCES);
        }
        let name = c_path(name.as_bytes()).ok_or(libc::ENOENT)?;
        let mode = self.open.mode & 0o777 & !umask;
        match sys::create_in(&dir, &name, flags & !libc::O_DIRECTORY, mode) {
            // Made in the meantime (another open of the run's): that one,
            // when it could have been asked about.
            Err(libc::EEXIST) if !self.open.has(libc::O_EXCL) => {
                let (fd, stat) = real(path)?;
                if stat.is_file() && stat.links == 1 {
                    sys::reopen(&fd, flags)
                } else {
                    Err(libc::EACCES)
                }
            }
            made => made,
        }
    }
}

fn c_path(path: &[u8]) -> Option<CString> {
    CString::new(path).ok()
}

fn lossy(path: &Path) -> String {
    path.to_string_lossy().into_owned()
}

/// The file mode creation mask of the thread `tid`; the strictest when it
/// cannot be read.
fn umask_of(tid: u32) -> u32 {
    std::fs::read_to_string(format!("/proc/{tid}/status"))
        .ok()
        .and_then(|s| {
            let line = s.lines().find_map(|l| l.strip_prefix("Umask:"))?;
            u32::from_str_radix(line.trim(), 8).ok()
        })
        .unwrap_or(0o077)
}
