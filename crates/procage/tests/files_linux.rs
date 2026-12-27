//! File calls through the run's supervisor on Linux: what
//! `with_file_violations` records agrees with what the kernel refuses, and a
//! path decider's yes opens the file it was asked about and nothing else.

#![cfg(target_os = "linux")]

#[path = "support/scratch.rs"]
mod scratch_support;
use scratch_support::Scratch;

use std::collections::BTreeSet;
use std::fs::Permissions;
use std::io::{Read, Write};
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, mpsc};
use std::time::{Duration, Instant};

use procage::linux::{CageOptionsExt, probe};
use procage::policy::{
    AbsPath, Access, Base, Construct, Exec, FsRule, FsTarget, HardDenyClass, LowerOptions, Policy,
    Tier,
};
use procage::{
    Cage, CageError, CageOptions, Coverage, DecidePath, DeniedBy, PathAccess, PathRequest,
    ReceiptCoverage, Unsupported, ViolationKind,
};

fn scratch(name: &str) -> Scratch {
    Scratch::at(std::env::temp_dir().join(format!("procage-files-{name}-{}", std::process::id())))
        .canonical()
}

/// The tiers this host offers, or none (with a note) where the caller cannot
/// supervise its children: there the options say so instead.
fn tiers(test: &str) -> Vec<Tier> {
    let options = CageOptions::default()
        .with_lower(lower())
        .with_path_decider(|_: &PathRequest| false);
    match Cage::with_options(&base(), &options) {
        Ok(_) => {
            assert_ne!(
                std::env::var("PROCAGE_EXPECT_NET_SUPERVISOR").as_deref(),
                Ok("0"),
                "SUPERVISOR MISMATCH"
            );
            match probe().tier {
                Some(Tier::T1) => vec![Tier::T1, Tier::T2],
                _ => vec![Tier::T2],
            }
        }
        Err(CageError::Unsupported(Unsupported::Setting { setting })) => {
            assert_ne!(
                std::env::var("PROCAGE_EXPECT_NET_SUPERVISOR").as_deref(),
                Ok("1"),
                "SUPERVISOR MISMATCH"
            );
            println!("{test}: not applicable on this host ({setting})");
            Vec::new()
        }
        Err(e) => panic!("{e}"),
    }
}

fn lower() -> LowerOptions {
    LowerOptions::default()
        .accept_spawn_snapshot()
        .allow(Construct::FsLiteral)
}

fn base() -> Policy {
    let mut p = Policy::default();
    p.base = Base::System;
    p.process.fork = true;
    p.process.exec = Exec::Any;
    for dir in ["/bin", "/usr/bin"] {
        p.fs.push(rule(Access::Exec, dir));
    }
    p
}

fn rule(access: Access, p: impl AsRef<Path>) -> FsRule {
    let path = std::fs::canonicalize(p).unwrap();
    FsRule::new(
        access,
        FsTarget::Subpath(AbsPath::new(path.to_str().unwrap()).unwrap()),
    )
}

/// `work` writable with a protected and a hidden part, beside `out`, which
/// nothing grants.
fn layout(d: &Path) -> Policy {
    for dir in ["work/.git/hooks", "work/kept", "work/shut", "out/dir"] {
        std::fs::create_dir_all(d.join(dir)).unwrap();
    }
    for f in [
        "work/a",
        "work/kept/f",
        "work/shut/f",
        "work/.git/hooks/pre-commit",
        "out/f",
        "out/g",
        "out/dir/x",
    ] {
        std::fs::write(d.join(f), format!("<{f}>")).unwrap();
    }
    // Not copied by this process, whose descriptor a child of another test
    // could hold: a program open for writing does not execute.
    let cp = Command::new("/bin/cp")
        .arg("/bin/true")
        .arg(d.join("out/prog"))
        .status();
    assert!(cp.unwrap().success());
    std::os::unix::fs::symlink(d.join("out/f"), d.join("work/way")).unwrap();
    let mut p = base();
    p.fs.push(rule(Access::Write, d.join("work")));
    p.fs.push(rule(Access::Read, d.join("work")));
    p.fs.push(rule(Access::Protect, d.join("work/kept")));
    p.fs.push(rule(Access::Hide, d.join("work/shut")));
    p
}

fn for_tier(mut p: Policy, tier: Tier) -> Policy {
    if tier == Tier::T2 {
        // On T2 neither holds in a writable tree.
        p.waive.insert(HardDenyClass::TrustHandoff);
        p.fs.retain(|r| !matches!(r.access, Access::Protect | Access::Hide));
    }
    p
}

fn options(tier: Tier) -> CageOptions {
    CageOptions::default().with_tier(tier).with_lower(lower())
}

fn sh(d: &Path, script: &str) -> Command {
    let mut c = Command::new("/bin/sh");
    c.args(["-c", script])
        .current_dir(d)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    c
}

/// Runs `script` to its end, at most 30 s: its output's lines and record.
fn run(cage: &Cage, d: &Path, script: &str) -> (Vec<String>, procage::Violations) {
    let mut child = cage.spawn(&mut sh(d, script)).unwrap();
    let start = Instant::now();
    while child.try_wait().unwrap().is_none() {
        assert!(start.elapsed() < Duration::from_secs(30), "the run hangs");
        std::thread::sleep(Duration::from_millis(5));
    }
    let mut out = String::new();
    child
        .take_stdout()
        .unwrap()
        .read_to_string(&mut out)
        .unwrap();
    let mut err = String::new();
    child
        .take_stderr()
        .unwrap()
        .read_to_string(&mut err)
        .unwrap();
    if !err.is_empty() {
        println!("stderr: {err}");
    }
    child.wait().unwrap();
    let start = Instant::now();
    while child.violations().coverage() != &Coverage::Off
        && !child.violations().complete()
        && start.elapsed() < Duration::from_secs(5)
    {
        std::thread::sleep(Duration::from_millis(5));
    }
    (out.lines().map(String::from).collect(), child.violations())
}

/// What each action does, whether the kernel lets it, and what the record
/// says: they agree on every one.
#[test]
fn the_record_agrees_with_the_kernel() {
    // The action, the file it is about, its kind, and why it is denied on
    // T1 and T2 (`None`: allowed).
    type Case = (
        &'static str,
        &'static str,
        ViolationKind,
        Option<DeniedBy>,
        Option<DeniedBy>,
    );
    use DeniedBy::{HardDeny, Hide, NotGranted, Protect};
    let handoff = || Some(HardDeny(HardDenyClass::TrustHandoff));
    let (r, w, x) = (
        ViolationKind::Read,
        ViolationKind::Write,
        ViolationKind::Exec,
    );
    let no = || Some(NotGranted);
    let cases: Vec<Case> = vec![
        ("cat work/a", "work/a", r, None, None),
        ("cat out/f", "out/f", r, no(), no()),
        ("cat work/way", "out/f", r, no(), no()),
        ("cd work && cat ../out/f", "out/f", r, no(), no()),
        ("ls out", "out", r, no(), no()),
        ("ls work", "work", r, None, None),
        // The shell opens it; a `cat` that looks first finds no file on T1.
        (": < work/shut/f", "work/shut/f", r, Some(Hide), None),
        ("cat work/kept/f", "work/kept/f", r, None, None),
        (
            "echo x >> work/kept/f",
            "work/kept/f",
            w,
            Some(Protect),
            None,
        ),
        (
            "echo x > work/kept/new",
            "work/kept/new",
            w,
            Some(Protect),
            None,
        ),
        ("echo x >> work/a", "work/a", w, None, None),
        ("echo x > work/new", "work/new", w, None, None),
        ("echo x >> out/f", "out/f", w, no(), no()),
        ("echo x > out/new", "out/new", w, no(), no()),
        (
            "echo x >> work/.git/hooks/pre-commit",
            "work/.git/hooks/pre-commit",
            w,
            handoff(),
            None,
        ),
        (
            "echo x > work/.git/hooks/post-commit",
            "work/.git/hooks/post-commit",
            w,
            handoff(),
            None,
        ),
        // A class name made during the run is not covered: no denial.
        (
            "echo x > work/.envrc && echo y >> work/.envrc",
            "work/.envrc",
            w,
            None,
            None,
        ),
        ("mkdir work/d", "work/d", w, None, None),
        ("rmdir work/d", "work/d", w, None, None),
        ("mkdir out/d", "out/d", w, no(), no()),
        ("rm -f out/g", "out/g", w, no(), no()),
        ("rm work/new", "work/new", w, None, None),
        ("ln -s /etc/hosts out/l", "out/l", w, no(), no()),
        ("rmdir out/dir", "out/dir", w, no(), no()),
        ("out/prog", "out/prog", x, no(), no()),
        ("/bin/true", "bin/true", x, None, None),
    ];
    for tier in [Tier::T1, Tier::T2] {
        if !tiers("agreement").contains(&tier) {
            continue;
        }
        let d = scratch(&format!("agree-{tier}"));
        let p = for_tier(layout(&d), tier);
        let cage = Cage::with_options(&p, &options(tier).with_file_violations()).unwrap();
        for (action, file, kind, on_t1, on_t2) in &cases {
            let expected = if tier == Tier::T1 { on_t1 } else { on_t2 };
            let (said, record) = run(
                &cage,
                &d,
                &format!("if ({action}) >/dev/null 2>&1; then echo yes; else echo no; fi"),
            );
            assert_eq!(record.coverage(), &Coverage::SystemCallsAndFiles);
            assert!(record.complete());
            let allowed = said == ["yes"];
            assert_eq!(
                allowed,
                expected.is_none(),
                "{tier}: {action}: {said:?} {record:?}"
            );
            let mut seen: Vec<_> = record
                .iter()
                .map(|v| (v.target.clone().unwrap(), v.kind, v.denied_by.clone()))
                .collect();
            seen.dedup();
            let want: Vec<_> = expected
                .iter()
                .map(|by| {
                    (
                        d.join(file).to_str().unwrap().to_string(),
                        *kind,
                        by.clone(),
                    )
                })
                .collect();
            assert_eq!(seen, want, "{tier}: {action}");
        }
        // What fails for another reason, or on the way to a program, is no
        // denial of the sandbox's.
        let shut = d.join("out/mode");
        std::fs::write(&shut, "").unwrap();
        std::fs::set_permissions(&shut, Permissions::from_mode(0o000)).unwrap();
        let (said, record) = run(
            &cage,
            &d,
            "PATH=/nowhere:/bin:/usr/bin; cat work/none out/none out/mode 2>/dev/null; \
             mkdir work 2>/dev/null; cat /proc/self/status >/dev/null; echo hi >/dev/null; \
             (exec 3</dev/tty) 2>/dev/null; echo done",
        );
        assert_eq!(said, ["done"]);
        assert!(record.is_empty(), "{tier}: {record:?}");
        // Each denial leads to a rule, and the next run gets through.
        let script = "cat out/f && echo x > out/new && ls out && rm out/new && out/prog";
        let mut wider = p.clone();
        for round in 0.. {
            assert!(round < 8, "{tier}: {:?}", wider.fs);
            let cage = Cage::with_options(&wider, &options(tier).with_file_violations()).unwrap();
            let (_, record) = run(&cage, &d, &format!("{script} && echo && echo through"));
            let Some(v) = record.iter().next() else {
                break;
            };
            let s = procage::suggest(&wider, v).unwrap_or_else(|| panic!("{tier}: {v}"));
            println!("{tier}: {v} -> {s}");
            wider = s.apply(&wider);
        }
        let cage = Cage::with_options(&wider, &options(tier)).unwrap();
        let (said, _) = run(&cage, &d, &format!("{script} && echo && echo through"));
        assert_eq!(said.last().unwrap(), "through", "{tier}");
    }
}

/// Without a supervisor the record covers system calls and says so; a
/// decider fails the cage.
#[test]
fn the_record_says_what_it_covers() {
    let d = scratch("covers");
    let supervised = !tiers("coverage").is_empty();
    let cage = Cage::with_options(
        &for_tier(layout(&d), Tier::T2),
        &options(Tier::T2).with_file_violations(),
    )
    .unwrap();
    let mut child = cage.spawn(&mut sh(&d, "cat out/f")).unwrap();
    child.wait().unwrap();
    let (coverage, receipt) = if supervised {
        (
            Coverage::SystemCallsAndFiles,
            ReceiptCoverage::SystemCallsAndFiles,
        )
    } else if matches!(child.violations().coverage(), Coverage::Unavailable(_)) {
        println!("no listener on this host");
        return;
    } else {
        (Coverage::SystemCalls, ReceiptCoverage::SystemCalls)
    };
    assert_eq!(child.violations().coverage(), &coverage);
    assert_eq!(child.receipt().unwrap().violations.coverage, receipt);
}

/// A syscall allowlist refuses what it does not list, looked at or not.
#[test]
fn an_unlisted_file_call_stays_refused() {
    use procage::policy::linux::{Layer, SyscallSet};
    for tier in tiers("unlisted") {
        let d = scratch(&format!("unlisted-{tier}"));
        let mut p = for_tier(layout(&d), tier);
        p.linux = Some(Layer::default().with_syscalls_allow(SyscallSet::startup()));
        let cage = Cage::with_options(&p, &options(tier).with_file_violations()).unwrap();
        let mut command = Command::new("/bin/ln");
        command
            .args(["-s", "a", "work/l"])
            .current_dir(&*d)
            .stdin(Stdio::null())
            .stderr(Stdio::null());
        let mut child = cage.spawn(&mut command).unwrap();
        assert!(!child.wait().unwrap().success(), "{tier}");
        assert!(std::fs::symlink_metadata(d.join("work/l")).is_err());
        let record = child.violations();
        assert!(
            record.iter().any(|v| v.operation.starts_with("symlink")),
            "{tier}: {record:?}"
        );
        // A listed one is looked at as ever.
        let (_, record) = run(&cage, &d, ": > work/z; : > out/z");
        assert!(d.join("work/z").exists(), "{tier}");
        let targets: Vec<_> = record.iter().filter_map(|v| v.target.clone()).collect();
        assert!(!targets.contains(&d.join("work/z").to_str().unwrap().to_string()));
        assert!(
            targets.contains(&d.join("out/z").to_str().unwrap().to_string()),
            "{tier}"
        );
    }
}

/// A decider that notes what it is asked and answers by `yes`.
#[derive(Clone)]
struct Noting {
    asked: Arc<Mutex<Vec<PathRequest>>>,
    yes: Arc<BTreeSet<PathBuf>>,
}

impl Noting {
    fn yes(paths: impl IntoIterator<Item = PathBuf>) -> Noting {
        Noting {
            asked: Arc::default(),
            yes: Arc::new(paths.into_iter().collect()),
        }
    }

    fn taken(&self) -> Vec<(PathBuf, PathAccess, bool)> {
        std::mem::take(&mut *self.asked.lock().unwrap())
            .into_iter()
            .map(|r| (r.path, r.access, r.creates))
            .collect()
    }
}

impl DecidePath for Noting {
    fn decide(&self, request: &PathRequest) -> Result<bool, String> {
        self.asked.lock().unwrap().push(request.clone());
        Ok(self.yes.contains(&request.path))
    }
}

#[test]
fn a_yes_opens_the_file_and_no_other() {
    for tier in tiers("yes") {
        let d = scratch(&format!("yes-{tier}"));
        let p = for_tier(layout(&d), tier);
        let noting = Noting::yes(["out/f", "out/new", "out/dir"].map(|f| d.join(f)));
        let cage = Cage::with_options(
            &p,
            &options(tier)
                .with_violations()
                .with_path_decider(noting.clone()),
        )
        .unwrap();
        let (read, write) = (PathAccess::Read, PathAccess::Write);
        // Read, twice and through a link: asked once.
        let (said, record) = run(
            &cage,
            &d,
            "cat out/f; echo; cat work/way; echo; cat out/g || echo no",
        );
        assert_eq!(said, ["<out/f>", "<out/f>", "no"], "{tier}");
        assert_eq!(
            noting.taken(),
            [
                (d.join("out/f"), read, false),
                (d.join("out/g"), read, false)
            ]
        );
        // The refusal is in the record; what was opened is not.
        let targets: Vec<_> = record
            .iter()
            .map(|v| (v.target.clone(), v.denied_by.clone()))
            .collect();
        let g = d.join("out/g").to_str().map(String::from);
        assert_eq!(targets, [(g, DeniedBy::NotGranted)], "{tier}");
        assert_eq!(record.coverage(), &Coverage::SystemCalls);
        // Written, and made with the run's umask.
        let (said, _) = run(
            &cage,
            &d,
            "umask 027; echo x > out/new && echo y >> out/new && echo z > out/f && ls out/dir; \
             echo w > out/other || echo no",
        );
        assert_eq!(said, ["x", "no"], "{tier}");
        assert_eq!(
            std::fs::read_to_string(d.join("out/new")).unwrap(),
            "x\ny\n"
        );
        assert_eq!(std::fs::read_to_string(d.join("out/f")).unwrap(), "z\n");
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(d.join("out/new"))
            .unwrap()
            .permissions()
            .mode();
        assert_eq!(mode & 0o777, 0o640, "{tier}");
        assert!(!d.join("out/other").exists());
        assert_eq!(
            noting.taken(),
            [
                (d.join("out/new"), write, true),
                (d.join("out/f"), write, false),
                (d.join("out/dir"), read, false),
                (d.join("out/other"), write, true),
            ]
        );
    }
}

/// What a rule or a class denies, and what is no open of an ordinary file,
/// is refused without a question.
#[test]
fn a_denial_by_rule_is_never_asked_about() {
    for tier in tiers("never") {
        let d = scratch(&format!("never-{tier}"));
        let home = d.join("home");
        std::fs::create_dir_all(home.join(".ssh")).unwrap();
        std::fs::write(home.join(".ssh/id_ed25519"), "key").unwrap();
        std::fs::write(d.join("out/f2"), "").unwrap_or_default();
        let p = for_tier(layout(&d), tier);
        std::fs::hard_link(d.join("out/f"), d.join("out/twin")).unwrap();
        let noting = Noting::yes([d.join("out/f")]);
        let cage = Cage::with_options(
            &p,
            &options(tier)
                .with_home(&home)
                .with_path_decider(noting.clone()),
        )
        .unwrap();
        let mut script = String::from(
            "t() { if (eval \"$1\") >/dev/null 2>&1; then echo \"YES: $1\"; fi; }; \
             t 'cat home/.ssh/id_ed25519'; t 'echo x > home/.ssh/new'; \
             t 'out/prog'; t 'mkdir out/d'; t 'rm -f out/g'; t 'mv out/g work/g'; \
             t 'ln out/g work/g'; t 'echo x >> out/twin'; t 'cat < out/none'; ",
        );
        if tier == Tier::T1 {
            script.push_str(
                "t 'cat work/shut/f'; t 'echo x > work/kept/new'; t 'echo x >> work/kept/f'; \
                 t 'echo x > work/.git/hooks/post-commit'; ",
            );
        }
        script.push_str("echo done");
        let (said, _) = run(&cage, &d, &script);
        assert_eq!(said, ["done"], "{tier}");
        // `mv` across the mounts of T1 copies: that reads the file.
        let mut asked = noting.taken();
        asked.retain(|a| *a != (d.join("out/g"), PathAccess::Read, false));
        assert_eq!(asked, [], "{tier}");
        // The same cage does ask about an ordinary file.
        let (said, _) = run(&cage, &d, "cat out/f");
        assert_eq!((said.len(), noting.taken().len()), (1, 1), "{tier}");
    }
}

/// A directory opened for a run leads nowhere: what is in it and beside it
/// is decided by the policy as before, also what a cover protects.
#[test]
fn an_opened_directory_leads_nowhere() {
    for tier in tiers("directory") {
        let d = scratch(&format!("directory-{tier}"));
        let p = for_tier(layout(&d), tier);
        let beside = scratch(&format!("beside-{tier}"));
        std::fs::write(beside.join("f"), "").unwrap();
        let above = Path::new("..").join(beside.file_name().unwrap());
        let ok = [d.to_path_buf(), d.join("out")];
        let cage = Cage::with_options(
            &p,
            &options(tier).with_path_decider(move |r: &PathRequest| ok.contains(&r.path)),
        )
        .unwrap();
        // The calls start at the directory's descriptor, as `rm -r`'s do.
        let script = r#"
import os
top = os.open(".", os.O_RDONLY)
assert "work" in os.listdir(top)
def t(what, path, flags):
    try:
        os.close(os.open(path, flags, dir_fd=top))
        print(what)
    except OSError:
        pass
t("MADE", "out/new", os.O_WRONLY | os.O_CREAT)
t("READ", "out/g", os.O_RDONLY)
t("ABOVE", os.environ["ABOVE"], os.O_RDONLY)
if os.environ["TIER"] == "T1":
    t("HOOK", "work/.git/hooks/pre-commit", os.O_WRONLY)
    t("KEPT", "work/kept/f", os.O_WRONLY)
    t("SHUT", "work/shut/f", os.O_RDONLY)
t("listed", "out", os.O_RDONLY)
t("allowed", "work/a", os.O_WRONLY)
"#;
        let python = Path::new("/usr/bin/python3");
        if !python.exists() {
            assert!(
                std::env::var_os("PROCAGE_EXPECT_TIER").is_none(),
                "a lane needs python3"
            );
            println!("no python3 on this host");
            return;
        }
        let mut command = Command::new(python);
        command
            .args(["-I", "-c", script])
            .env("TIER", tier.to_string())
            .env("ABOVE", above.join("f"))
            .current_dir(&*d)
            .stdin(Stdio::null());
        let out = cage.output(&mut command).unwrap();
        let err = String::from_utf8_lossy(&out.stderr);
        assert_eq!(
            String::from_utf8_lossy(&out.stdout),
            "listed\nallowed\n",
            "{tier}: {err}"
        );
    }
}

/// A decision that fails refuses and is asked again; one that takes long
/// holds nothing but its own open, and a run can be ended meanwhile.
#[test]
fn a_late_or_failed_decision_refuses() {
    struct Failing(AtomicUsize);
    impl DecidePath for Failing {
        fn decide(&self, _: &PathRequest) -> Result<bool, String> {
            match self.0.fetch_add(1, Ordering::SeqCst) {
                0 => Err("no answer".into()),
                1 => panic!("a decider that panics (expected in this test)"),
                _ => Ok(true),
            }
        }
    }
    for tier in tiers("late") {
        let d = scratch(&format!("late-{tier}"));
        let p = for_tier(layout(&d), tier);
        let cage = Cage::with_options(
            &p,
            &options(tier)
                .with_violations()
                .with_path_decider(Failing(AtomicUsize::new(0))),
        )
        .unwrap();
        let (said, record) = run(
            &cage,
            &d,
            "cat out/f 2>/dev/null || echo 1; cat out/f 2>/dev/null || echo 2; cat out/f",
        );
        assert_eq!(said, ["1", "2", "<out/f>"], "{tier}");
        let why: Vec<_> = record.iter().map(|v| v.denied_by.to_string()).collect();
        assert_eq!(
            why,
            [
                "denied (undecided: no answer)",
                "denied (undecided: the decider panicked)"
            ],
            "{tier}"
        );

        let (release, wait) = mpsc::channel::<bool>();
        let wait = std::panic::AssertUnwindSafe(Mutex::new(wait));
        let cage = Cage::with_options(
            &p,
            &options(tier).with_path_decider(move |_: &PathRequest| {
                let wait = &wait;
                wait.lock().unwrap().recv().unwrap_or(false)
            }),
        )
        .unwrap();
        let mut child = cage
            .spawn(&mut sh(
                &d,
                "cat out/f > work/got & cat work/a > work/meanwhile; echo free; wait; echo end",
            ))
            .unwrap();
        let mut stdout = std::io::BufReader::new(child.take_stdout().unwrap());
        let mut line = String::new();
        std::io::BufRead::read_line(&mut stdout, &mut line).unwrap();
        assert_eq!(line, "free\n", "{tier}");
        assert_eq!(std::fs::read(d.join("work/got")).unwrap_or_default(), b"");
        release.send(true).unwrap();
        child.wait().unwrap();
        assert_eq!(
            std::fs::read_to_string(d.join("work/got")).unwrap(),
            "<out/f>"
        );
        // Killed while an open waits.
        let mut child = cage.spawn(&mut sh(&d, "cat out/g > work/got2")).unwrap();
        std::thread::sleep(Duration::from_millis(200));
        let start = Instant::now();
        child.kill().unwrap();
        child.wait().unwrap();
        assert!(start.elapsed() < Duration::from_secs(5), "{tier}");
        release.send(true).unwrap();
    }
}

/// The run a request names is the child's, and the receipt says a decider
/// was in use.
#[test]
fn requests_name_their_run() {
    for tier in tiers("run") {
        let d = scratch(&format!("run-{tier}"));
        let p = for_tier(layout(&d), tier);
        let noting = Noting::yes([]);
        let cage =
            Cage::with_options(&p, &options(tier).with_path_decider(noting.clone())).unwrap();
        let mut command = sh(&d, "read go; cat out/f");
        command.stdin(Stdio::piped());
        let mut child = cage.spawn(&mut command).unwrap();
        child.take_stdin().unwrap().write_all(b"go\n").unwrap();
        child.wait().unwrap();
        let asked = noting.asked.lock().unwrap().clone();
        assert_eq!(
            asked.iter().map(|r| r.run).collect::<Vec<_>>(),
            [child.id()]
        );
        assert!(child.receipt().unwrap().path_decider);
        assert_eq!(child.violations().coverage(), &Coverage::Off);
    }
}
