//! What the Python and Node.js bindings of procage share.
//!
//! procage's values as plain data (JSON values with one-word keys, the same
//! in both languages), the gap and relaxation tables, and the two policy
//! changes the bindings offer. No policy semantics live here: every answer
//! is procage's, converted; every refusal names what the caller gave.

#![cfg(any(target_os = "macos", target_os = "linux"))]

use procage::policy::explain::{
    Answer, Change, Decider, Decision, Diff, DiffEntry, Direction, Op, PathSet,
};
use procage::policy::{
    self as pp, Allowlist, CapabilityGap, Construct, GapKind, HardDenyClass, LowerError,
    LowerOptions, Network, Relax, Relaxation, Target, Tier, Tty,
};
use procage::{CageOptions, Child, DeniedBy, Violation, ViolationKind};
use serde_json::{Value, json};
use std::io::{self, Read, Write};
use std::process::ExitStatus;
use std::sync::{Arc, Mutex, mpsc};
use std::time::{Duration, Instant};

/// How the options that accept a gap are spelled.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Spelling {
    /// `Cage(..., accept_spawn_snapshot=True)`.
    Python,
    /// `new Cage(policy, { acceptSpawnSnapshot: true })`.
    JavaScript,
}

/// The cage options that would accept `gap`: for an approximation the
/// spawn snapshot or the construct by name, for what the target cannot
/// express the relaxations that answer it. Nothing is accepted unless the
/// caller passes it.
pub fn gap_accepts(gap: &CapabilityGap, spelling: Spelling) -> Vec<String> {
    let construct = gap.construct;
    let (snapshot, allow, relax) = match spelling {
        Spelling::Python => ("accept_spawn_snapshot=True", "allow=", "relax="),
        Spelling::JavaScript => ("acceptSpawnSnapshot: true", "allow: ", "relax: "),
    };
    let mut out = Vec::new();
    match gap.kind {
        GapKind::Approximation => {
            if Construct::SPAWN_SNAPSHOT.contains(&construct) {
                out.push(snapshot.to_string());
            }
            out.push(format!("{allow}[\"{}\"]", construct.as_str()));
        }
        GapKind::Unsupported => out.extend(
            Relaxation::all()
                .filter(|r| *r != Relaxation::Waive(HardDenyClass::Secrets))
                .filter(|r| r.answers(construct))
                .map(|r| format!("{relax}[\"{}\"]", r.name())),
        ),
        _ => {}
    }
    out
}

/// What procage's hints name as Rust calls, and the same in Python and in
/// JavaScript (nothing, where the bindings have none).
const TERMS: [(&str, &str, &str); 12] = [
    (
        "raise the limit with CageOptions::with_walk_limit",
        "raise the limit with Cage(..., walk_limit=N)",
        "raise the limit with new Cage(policy, { walkLimit: N })",
    ),
    (
        "CageOptions::with_link_exemption; or choose LinkAudit::Report or LinkAudit::Off (lifts \
         a protection)",
        "Cage(..., link_exempt=[path])",
        "new Cage(policy, { linkExempt: [path] })",
    ),
    (
        "set another on the command with current_dir",
        "pass another as cwd",
        "pass another as cwd",
    ),
    (
        "set PATH on the command",
        "pass PATH in env",
        "pass PATH in env",
    ),
    ("Cage::explain", "Cage.explain", "cage.explain"),
    (
        "accept the gaps with Cage::fit",
        "accept what `gaps` names",
        "accept what `gaps` names",
    ),
    (
        "accept named relaxations with Cage::fit, or approximations with \
         LowerOptions::allow_degrade",
        "accept what `gaps` names",
        "accept what `gaps` names",
    ),
    ("use Cage::spawn, or bind", "bind", "bind"),
    (
        "Network::Loopback",
        "a loopback network",
        "a loopback network",
    ),
    (
        "use Exec::Granted",
        "set \"exec\" to \"granted\" in the policy",
        "set \"exec\" to \"granted\" in the policy",
    ),
    (
        ", or choose tier T2 with linux::CageOptionsExt::with_tier",
        "",
        "",
    ),
    (
        "; or raise the limit with macos::CageOptionsExt::with_compile_limit (libsandbox may \
         abort a very large compile)",
        "",
        "",
    ),
];

/// procage's hint in the binding's terms. The acceptance of approximations
/// is a Rust expression in procage's text; the exception lists the options.
pub fn hint(text: &str, spelling: Spelling) -> String {
    let mut out = TERMS
        .iter()
        .fold(text.to_string(), |t, &(rust, python, javascript)| {
            t.replace(
                rust,
                match spelling {
                    Spelling::Python => python,
                    Spelling::JavaScript => javascript,
                },
            )
        });
    for start in [
        "accept them by name: Cage::with_options(",
        "accept the spawn snapshot: Cage::with_options(",
    ] {
        if let Some(at) = out.find(start)
            && let Some(end) = out[at..].find(" (lifts a protection)")
        {
            out.replace_range(at..at + end, "accept what `gaps` names");
        }
    }
    out
}

/// A timeout given as a number of `unit`s: `None` for none, or for one too
/// long to count; an error for one that is not a number.
pub fn timeout(value: Option<f64>, unit: Duration) -> Result<Option<Duration>, String> {
    let Some(value) = value else {
        return Ok(None);
    };
    if value.is_nan() {
        return Err("the timeout is not a number".into());
    }
    Ok(Duration::try_from_secs_f64(value.max(0.0) * unit.as_secs_f64()).ok())
}

/// The policy `name` names: `minimal`, or one of the presets for the
/// workspace `root` gives.
pub fn preset(
    name: &str,
    root: impl FnOnce() -> Result<pp::AbsPath, String>,
) -> Result<pp::Policy, String> {
    use pp::presets;
    Ok(match name {
        "minimal" => presets::minimal(),
        "agent_readonly" => presets::agent_readonly(&root()?),
        "agent_workspace" => presets::agent_workspace(&root()?),
        "build" => presets::build(&root()?),
        _ => {
            return Err(format!(
                "no preset {name:?} (minimal, agent_readonly, agent_workspace, build)"
            ));
        }
    })
}

/// A run's handle, shared by the threads that wait for it, read from it and
/// end it; `None` once closed.
pub type Shared = Mutex<Option<Child>>;

/// The run was closed.
#[derive(Debug)]
pub struct Closed;

/// `f` on the run's handle.
pub fn with<T>(child: &Shared, f: impl FnOnce(&mut Child) -> T) -> Result<T, Closed> {
    let mut guard = child.lock().unwrap_or_else(|e| e.into_inner());
    guard.as_mut().map(f).ok_or(Closed)
}

/// Waits for the exit, at most `limit`. It polls (soon at first, so a short
/// command costs little; then every 5 ms) and holds the handle for each poll
/// only, so another thread can end the run meanwhile.
pub fn wait_for(
    child: &Shared,
    limit: Option<Duration>,
) -> Result<io::Result<Option<ExitStatus>>, Closed> {
    let start = Instant::now();
    let mut pause = Duration::from_micros(200);
    loop {
        match with(child, |c| c.try_wait())? {
            Ok(None) => {}
            exited => return Ok(exited),
        }
        let left = limit.map(|l| l.saturating_sub(start.elapsed()));
        if left.is_some_and(|l| l.is_zero()) {
            return Ok(Ok(None));
        }
        std::thread::sleep(left.map_or(pause, |l| l.min(pause)));
        pause = (pause * 2).min(Duration::from_millis(5));
    }
}

/// The most bytes of each stream a collected run keeps, unless its cage says
/// otherwise.
pub const OUTPUT_LIMIT: usize = 64 << 20;

/// How long the readers may take once the run ended.
const DRAIN: Duration = Duration::from_secs(2);

/// One stream being read on a thread of its own: up to the limit is kept, the
/// rest read and dropped, so the child never blocks on a full pipe.
#[derive(Debug)]
struct Reader {
    kept: Arc<Mutex<(Vec<u8>, bool)>>,
    done: mpsc::Receiver<()>,
}

impl Reader {
    fn start(mut stream: impl Read + Send + 'static, limit: usize) -> Reader {
        let kept = Arc::new(Mutex::new((Vec::new(), false)));
        let (ended, done) = mpsc::channel();
        let shared = kept.clone();
        std::thread::spawn(move || {
            let _ended = ended;
            let mut buf = vec![0u8; 64 * 1024];
            loop {
                match stream.read(&mut buf) {
                    Ok(0) => break,
                    Ok(n) => {
                        let mut kept = shared.lock().unwrap_or_else(|e| e.into_inner());
                        let room = limit.saturating_sub(kept.0.len());
                        kept.0.extend_from_slice(&buf[..n.min(room)]);
                        kept.1 |= n > room;
                    }
                    Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
                    Err(_) => break,
                }
            }
        });
        Reader { kept, done }
    }

    fn finish(self) -> (Vec<u8>, bool) {
        let open = matches!(
            self.done.recv_timeout(DRAIN),
            Err(mpsc::RecvTimeoutError::Timeout)
        );
        let mut kept = self.kept.lock().unwrap_or_else(|e| e.into_inner());
        (std::mem::take(&mut kept.0), kept.1 || open)
    }
}

/// A run's output being collected. It outlives a wait that timed out, so
/// nothing read until then is lost.
#[derive(Debug)]
pub struct Collecting {
    out: Option<Reader>,
    err: Option<Reader>,
}

/// What a run wrote; `None` for a stream that was not a pipe.
#[derive(Debug)]
pub struct Collected {
    /// Standard output.
    pub stdout: Option<Vec<u8>>,
    /// Standard error.
    pub stderr: Option<Vec<u8>>,
    /// A stream passed the limit, or was still open two seconds after the
    /// run ended.
    pub truncated: bool,
}

impl Collecting {
    /// Takes the run's pipes: writes `input`, then closes standard input, and
    /// reads the others, keeping at most `limit` bytes of each.
    pub fn start(child: &mut Child, input: Option<Vec<u8>>, limit: usize) -> Collecting {
        if let (Some(mut stdin), Some(input)) = (child.take_stdin(), input) {
            // It ends with the run at the latest, which closes the other end.
            std::thread::spawn(move || {
                let _ = stdin.write_all(&input);
            });
        }
        Collecting {
            out: child.take_stdout().map(|s| Reader::start(s, limit)),
            err: child.take_stderr().map(|s| Reader::start(s, limit)),
        }
    }

    /// What was read. Call it once the run ended: until then a process of it
    /// may hold a pipe open.
    pub fn finish(self) -> Collected {
        let (stdout, cut_out) = self.out.map(Reader::finish).unzip();
        let (stderr, cut_err) = self.err.map(Reader::finish).unzip();
        Collected {
            stdout,
            stderr,
            truncated: cut_out == Some(true) || cut_err == Some(true),
        }
    }
}

/// Waits for the child's exit, at most `limit`, then ends what is left of the
/// run, as `Child::output` does: a process the child left behind may hold a
/// pipe open. `None` when the limit came first; the run goes on.
pub fn finished(
    child: &Shared,
    limit: Option<Duration>,
) -> Result<io::Result<Option<ExitStatus>>, Closed> {
    let status = wait_for(child, limit)?;
    if let Ok(Some(_)) = status {
        // The run's receipt is made here, and says when ending it failed.
        with(child, |c| drop(c.receipt()))?;
    }
    Ok(status)
}

/// The gaps as data: `construct`, `target`, `kind`, `subject` and
/// `accept`, the options that would accept each.
pub fn gaps(found: &[CapabilityGap], spelling: Spelling) -> Value {
    Value::Array(
        found
            .iter()
            .map(|g| {
                json!({
                    "construct": g.construct.as_str(),
                    "target": g.target.to_string(),
                    "kind": format!("{:?}", g.kind).to_lowercase(),
                    "subject": g.subject,
                    "accept": gap_accepts(g, spelling),
                })
            })
            .collect(),
    )
}

/// The named relaxations `Cage::fit` accepts ([`Relaxation::name`]):
/// `leave-out-protect`, `leave-out-hide`, `no-unix-sockets`,
/// `signals-same-user`, `no-loopback`, `no-data-limit`,
/// `no-run-memory-limit`, `waive:<class>`.
pub fn relax(names: &[String]) -> Result<Relax, String> {
    let mut out = Relax::new();
    for name in names {
        let relaxation = match Relaxation::from_name(name) {
            Some(r) => r,
            None => match name.strip_prefix("waive:") {
                Some(class) => return Err(format!("no hard-deny class {class}")),
                None => {
                    let names: Vec<_> = Relaxation::all()
                        .filter(|r| !matches!(r, Relaxation::Waive(_)))
                        .map(|r| r.name())
                        .collect();
                    return Err(format!(
                        "no relaxation {name:?} ({}, waive:<class>)",
                        names.join(", ")
                    ));
                }
            },
        };
        out = out.accept(relaxation);
    }
    Ok(out)
}

/// The lowering options of a cage: the spawn snapshot accepted or not,
/// and the constructs named in `allow` accepted as approximated.
pub fn lower_options(
    accept_spawn_snapshot: bool,
    allow: &[String],
) -> Result<LowerOptions, String> {
    let mut lower = if accept_spawn_snapshot {
        LowerOptions::default().accept_spawn_snapshot()
    } else {
        LowerOptions::default()
    };
    for name in allow {
        let construct = Construct::ALL
            .iter()
            .copied()
            .find(|c| c.as_str() == name)
            .ok_or_else(|| format!("no construct {name}"))?;
        lower = lower.allow(construct);
    }
    Ok(lower)
}

/// `options` with the runs' cgroups below `dir`. It matters on Linux only:
/// elsewhere a memory limit for the run is a gap whatever is named.
pub fn with_cgroup(options: CageOptions, dir: Option<&std::path::Path>) -> CageOptions {
    #[cfg(target_os = "linux")]
    if let Some(dir) = dir {
        use procage::linux::CageOptionsExt;
        return options.with_cgroup(dir);
    }
    let _ = dir;
    options
}

/// `options` with a walk limit and link exemptions, where given.
pub fn with_walks(
    mut options: CageOptions,
    walk_limit: Option<usize>,
    link_exempt: &[std::path::PathBuf],
) -> CageOptions {
    if let Some(limit) = walk_limit {
        options = options.with_walk_limit(limit);
    }
    for path in link_exempt {
        options = options.with_link_exemption(path);
    }
    options
}

/// The network setting's name, for refusals.
fn network_name(net: &Network) -> String {
    match net {
        Network::None => "none".into(),
        Network::Loopback(_) => "loopback".into(),
        Network::Proxy(allow) => format!("proxy (allowlist {allow})"),
        Network::Ip => "ip".into(),
        Network::All => "all".into(),
        _ => "a network setting this version does not know".into(),
    }
}

/// `policy` with its network through the run's proxy to `hosts` only.
/// Only a policy whose network is off takes an allowlist: any other
/// network, an allowlist included, is refused by name, never merged or
/// replaced.
pub fn with_proxy(policy: &pp::Policy, hosts: &[String]) -> Result<pp::Policy, String> {
    if policy.net != Network::None {
        return Err(format!(
            "with_proxy applies only to a policy whose network is none; this policy's network is {}",
            network_name(&policy.net)
        ));
    }
    let allow = Allowlist::new(hosts).map_err(|e| e.to_string())?;
    let mut out = policy.clone();
    out.net = Network::Proxy(allow);
    Ok(out)
}

/// `policy` whose runs get a pseudo-terminal of their own. Only a policy
/// without a terminal takes it; one that inherits the caller's is refused.
pub fn with_new_pty(policy: &pp::Policy) -> Result<pp::Policy, String> {
    match policy.tty {
        Tty::None => {
            let mut out = policy.clone();
            out.tty = Tty::NewPty;
            Ok(out)
        }
        Tty::NewPty => Err("the policy already has a new terminal".into()),
        _ => Err("with_new_pty applies only to a policy without a terminal; \
             this policy inherits the caller's"
            .into()),
    }
}

/// Whether `policy` gives its runs a terminal of their own.
pub fn has_new_pty(policy: &pp::Policy) -> bool {
    policy.tty == Tty::NewPty
}

/// A violation as plain fields; `denied_by` is the rule kind's code.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ViolationData {
    /// The denied process (0 for the run's proxy).
    pub pid: u32,
    /// Its name.
    pub process: String,
    /// The operation as the OS names it.
    pub operation: String,
    /// `read`, `write`, `exec`, `connect`, `signal` or `other`.
    pub kind: String,
    /// What it aimed at.
    pub target: Option<String>,
    /// The rule kind's code (see [`denied_by_code`]).
    pub denied_by: String,
    /// How often.
    pub repeats: u32,
    /// The whole report as a sentence.
    pub message: String,
}

/// The code of a rule kind: `not-granted`, `hard-deny:<class>`, `protect`,
/// `hide`, `layer`, `lifetime`, `older-kernel`, `exec`, `allowlist`,
/// `unknown:<code>`.
pub fn denied_by_code(d: &DeniedBy) -> String {
    match d {
        DeniedBy::NotGranted => "not-granted".into(),
        DeniedBy::HardDeny(class) => format!("hard-deny:{class}"),
        DeniedBy::Protect => "protect".into(),
        DeniedBy::Hide => "hide".into(),
        DeniedBy::Layer => "layer".into(),
        DeniedBy::Lifetime => "lifetime".into(),
        DeniedBy::OlderKernel => "older-kernel".into(),
        DeniedBy::Exec => "exec".into(),
        DeniedBy::Allowlist => "allowlist".into(),
        DeniedBy::Unknown(code) => format!("unknown:{code}"),
        _ => "unknown:".into(),
    }
}

/// The rule kind a code names.
pub fn denied_by_from(code: &str) -> Result<DeniedBy, String> {
    Ok(match code {
        "not-granted" => DeniedBy::NotGranted,
        "protect" => DeniedBy::Protect,
        "hide" => DeniedBy::Hide,
        "layer" => DeniedBy::Layer,
        "lifetime" => DeniedBy::Lifetime,
        "older-kernel" => DeniedBy::OlderKernel,
        "exec" => DeniedBy::Exec,
        "allowlist" => DeniedBy::Allowlist,
        other => {
            if let Some(class) = other.strip_prefix("hard-deny:") {
                DeniedBy::HardDeny(
                    class
                        .parse()
                        .map_err(|_| format!("no hard-deny class {class}"))?,
                )
            } else if let Some(code) = other.strip_prefix("unknown:") {
                DeniedBy::Unknown(code.to_string())
            } else {
                return Err(format!("no rule kind {other}"));
            }
        }
    })
}

/// The kind a name gives: an unknown name is `other`, as the set is open.
pub fn kind_from(name: &str) -> ViolationKind {
    match name {
        "read" => ViolationKind::Read,
        "write" => ViolationKind::Write,
        "exec" => ViolationKind::Exec,
        "connect" => ViolationKind::Connect,
        "signal" => ViolationKind::Signal,
        _ => ViolationKind::Other,
    }
}

/// `v` as plain fields.
pub fn violation(v: &Violation) -> ViolationData {
    ViolationData {
        pid: v.pid,
        process: v.process.clone(),
        operation: v.operation.clone(),
        kind: v.kind.as_str().into(),
        target: v.target.clone(),
        denied_by: denied_by_code(&v.denied_by),
        repeats: v.repeats,
        message: v.to_string(),
    }
}

/// `v` as data with one key per field (`denied_by` in snake case).
pub fn violation_json(v: &Violation) -> Value {
    let d = violation(v);
    json!({
        "pid": d.pid,
        "process": d.process,
        "operation": d.operation,
        "kind": d.kind,
        "target": d.target,
        "denied_by": d.denied_by,
        "repeats": d.repeats,
        "message": d.message,
    })
}

/// A violation from its data, as a stored or hand-built one: `kind`,
/// `target` and `denied_by` decide; the other fields are kept when given.
pub fn violation_from(
    kind: &str,
    target: Option<String>,
    denied_by: &str,
    pid: Option<u32>,
    process: Option<String>,
    operation: Option<String>,
) -> Result<Violation, String> {
    let mut v = Violation::new(kind_from(kind), target, denied_by_from(denied_by)?);
    if let Some(pid) = pid {
        v.pid = pid;
    }
    if let Some(process) = process {
        v.process = process;
    }
    v.operation = operation.unwrap_or_else(|| kind.to_string());
    Ok(v)
}

/// `read`, `write` or `exec`.
pub fn op(name: &str) -> Result<Op, String> {
    match name {
        "read" => Ok(Op::Read),
        "write" => Ok(Op::Write),
        "exec" => Ok(Op::Exec),
        other => Err(format!(
            "op must be \"read\", \"write\" or \"exec\", not {other:?}"
        )),
    }
}

fn op_name(op: &Op) -> String {
    op.to_string()
}

fn lossy(bytes: &[u8]) -> String {
    String::from_utf8_lossy(bytes).into_owned()
}

fn rule(r: &pp::FsRule) -> Value {
    serde_json::to_value(r).unwrap_or(Value::Null)
}

fn decider(d: &Decider) -> Value {
    match d {
        Decider::Rule(r) => json!({ "kind": "rule", "rule": rule(r) }),
        Decider::Grant(name) => json!({ "kind": "grant", "name": name.as_str() }),
        Decider::HardDeny(class) => json!({ "kind": "hard-deny", "class": class.to_string() }),
        Decider::Base(base) => {
            json!({ "kind": "base", "base": serde_json::to_value(base).unwrap_or(Value::Null) })
        }
        Decider::Setting(name) => json!({ "kind": "setting", "name": name }),
        Decider::Layer => json!({ "kind": "layer" }),
        Decider::Unhandled => json!({ "kind": "unhandled" }),
        Decider::Default => json!({ "kind": "default" }),
        _ => Value::Null,
    }
}

fn path_set(p: &PathSet) -> Value {
    match p {
        PathSet::Every => json!({ "kind": "every" }),
        PathSet::Literal(v) => json!({ "kind": "literal", "path": lossy(v) }),
        PathSet::Subpath(v) => json!({ "kind": "subpath", "path": lossy(v) }),
        PathSet::Ancestors(v) => json!({ "kind": "ancestors", "path": lossy(v) }),
        PathSet::Regex(r) => json!({ "kind": "regex", "regex": r }),
        PathSet::Grant(name) => json!({ "kind": "grant", "name": name.as_str() }),
        PathSet::Class(class) => json!({ "kind": "class", "class": class.to_string() }),
        PathSet::Glob(g) => json!({ "kind": "glob", "glob": g.to_string() }),
        PathSet::All(sets) => {
            json!({ "kind": "all", "sets": sets.iter().map(path_set).collect::<Vec<_>>() })
        }
        PathSet::Other(text) => json!({ "kind": "other", "text": text }),
        _ => json!({ "kind": "other", "text": format!("{p:?}") }),
    }
}

/// The name of a target: `macos`, `linux-t1` or `linux-t2`.
pub fn target_name(t: &Target) -> String {
    match t {
        Target::MacOs => "macos".into(),
        Target::Linux { tier, .. } => format!("linux-{}", tier.to_string().to_lowercase()),
        other => other.to_string(),
    }
}

fn entry(e: &DiffEntry) -> Value {
    json!({
        "target": target_name(&e.target),
        "direction": match e.direction {
            Direction::Loosens => "loosens",
            Direction::Tightens => "tightens",
        },
        "ops": e.ops.iter().map(op_name).collect::<Vec<_>>(),
        "paths": path_set(&e.paths),
        "by": decider(&e.by),
    })
}

/// A diff as data: `entries` and `settings`.
pub fn diff(d: &Diff) -> Value {
    json!({
        "entries": d.entries.iter().map(entry).collect::<Vec<_>>(),
        "settings": d.settings.iter().map(|(t, name)| json!({ "target": target_name(t), "name": name })).collect::<Vec<_>>(),
    })
}

/// An explain answer as data: `decision`, `by`, `caveat`, `remedy`.
pub fn answer(a: &Answer) -> Value {
    let decision = match a.decision {
        Decision::Allowed => "allowed",
        Decision::Denied => "denied",
        _ => "not-modelled",
    };
    let remedy = a.remedy.as_ref().map(|r| {
        json!({
            "changes": r.changes.iter().map(|c| match c {
                Change::Add(x) => json!({ "add": rule(x) }),
                Change::Remove(x) => json!({ "remove": rule(x) }),
                Change::Waive(class) => json!({ "waive": class.to_string() }),
                other => json!({ "other": format!("{other:?}") }),
            }).collect::<Vec<_>>(),
            "accept": r.accept.iter().map(|c| c.as_str()).collect::<Vec<_>>(),
            "diff": diff(&r.diff),
        })
    });
    json!({
        "decision": decision,
        "by": decider(&a.by),
        "caveat": a.caveat,
        "remedy": remedy,
    })
}

/// The target this host's cages are lowered for: macOS, or on Linux the
/// strongest tier the probe finds with the Landlock ABI procage uses.
#[cfg(target_os = "macos")]
pub fn host_target() -> Result<Target, String> {
    Ok(Target::MacOs)
}

/// The target this host's cages are lowered for: macOS, or on Linux the
/// strongest tier the probe finds with the Landlock ABI procage uses.
#[cfg(target_os = "linux")]
pub fn host_target() -> Result<Target, String> {
    let probe = procage::linux::probe();
    let tier = probe
        .tier
        .ok_or_else(|| "this host offers no Linux tier".to_string())?;
    Ok(Target::Linux {
        tier,
        landlock_abi: linux_abi(),
    })
}

/// The Landlock ABI a Linux target is lowered for: the host's, capped at
/// what procage uses, on Linux; the newest known elsewhere.
fn linux_abi() -> u8 {
    #[cfg(target_os = "linux")]
    {
        procage::linux::probe()
            .landlock_abi
            .min(procage::linux::BACKEND_MAX_ABI)
    }
    #[cfg(not(target_os = "linux"))]
    {
        pp::linux::NEWEST_KNOWN_ABI
    }
}

/// The targets named (`macos`, `linux-t1`, `linux-t2`), or this host's.
pub fn targets(names: Option<&[String]>) -> Result<Vec<Target>, String> {
    let Some(names) = names else {
        return Ok(vec![host_target()?]);
    };
    if names.is_empty() {
        return Err("targets is empty".into());
    }
    names
        .iter()
        .map(|name| match name.as_str() {
            "macos" => Ok(Target::MacOs),
            "linux-t1" => Ok(Target::Linux {
                tier: Tier::T1,
                landlock_abi: linux_abi(),
            }),
            "linux-t2" => Ok(Target::Linux {
                tier: Tier::T2,
                landlock_abi: linux_abi(),
            }),
            other => Err(format!(
                "a target is \"macos\", \"linux-t1\" or \"linux-t2\", not {other:?}"
            )),
        })
        .collect()
}

/// What `b` allows or denies that `a` does not, on each of `targets`,
/// lowered with `options` (a cage's lowering options) and each policy's
/// own `accept`.
pub fn policy_diff(
    a: &pp::Policy,
    b: &pp::Policy,
    targets: &[Target],
    options: &LowerOptions,
) -> Result<Value, LowerError> {
    pp::explain::diff(a, b, targets, options).map(|d| diff(&d))
}

/// What one wait on a run's violation stream gave.
#[derive(Debug)]
pub enum Next {
    /// The next violation.
    Item(Violation),
    /// None within the time given; the stream goes on.
    Wait,
    /// The stream has ended.
    End,
}

/// The next violation from procage's live receiver within `limit`. The
/// receiver ends when the run's record completes; procage completes it
/// when asked for the record after the child's exit, so `step` is called
/// between waits: it returns `None` once the run is closed, `Some(true)`
/// once the child has exited and it asked for the record (which waits at
/// most a second for the denials reported before the exit), `Some(false)`
/// while the child runs. After that, what the receiver still holds is
/// drained and the stream ends.
pub fn next_violation(
    rx: &mpsc::Receiver<Violation>,
    completed: &mut bool,
    limit: Duration,
    mut step: impl FnMut() -> Option<bool>,
) -> Next {
    use mpsc::RecvTimeoutError;
    let deadline = Instant::now() + limit;
    loop {
        let left = deadline.saturating_duration_since(Instant::now());
        match rx.recv_timeout(left.min(Duration::from_millis(50))) {
            Ok(v) => return Next::Item(v),
            Err(RecvTimeoutError::Disconnected) => return Next::End,
            Err(RecvTimeoutError::Timeout) => {}
        }
        if *completed {
            return match rx.try_recv() {
                Ok(v) => Next::Item(v),
                Err(_) => Next::End,
            };
        }
        match step() {
            None => return Next::End,
            Some(true) => *completed = true,
            Some(false) => {}
        }
        if left.is_zero() && !*completed {
            return Next::Wait;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use procage::policy::presets;

    fn ws() -> pp::AbsPath {
        pp::AbsPath::new("/work").unwrap()
    }

    #[test]
    fn every_rule_kind_reads_back_from_its_code() {
        let kinds = [
            DeniedBy::NotGranted,
            DeniedBy::HardDeny(HardDenyClass::Secrets),
            DeniedBy::HardDeny(HardDenyClass::TrustHandoff),
            DeniedBy::Protect,
            DeniedBy::Hide,
            DeniedBy::Layer,
            DeniedBy::Lifetime,
            DeniedBy::OlderKernel,
            DeniedBy::Exec,
            DeniedBy::Allowlist,
            DeniedBy::Unknown("x9".into()),
        ];
        for d in kinds {
            let code = denied_by_code(&d);
            assert_eq!(denied_by_from(&code).unwrap(), d, "{code}");
        }
        assert!(denied_by_from("not a code").is_err());
        assert!(denied_by_from("hard-deny:nope").is_err());
    }

    #[test]
    fn a_violation_round_trips_as_data() {
        let v = violation_from(
            "write",
            Some("/work/out".into()),
            "not-granted",
            Some(7),
            Some("sh".into()),
            Some("file-write-create".into()),
        )
        .unwrap();
        let d = violation(&v);
        assert_eq!(
            (d.kind.as_str(), d.denied_by.as_str(), d.pid),
            ("write", "not-granted", 7)
        );
        assert_eq!(kind_from("something new"), ViolationKind::Other);
    }

    #[test]
    fn with_proxy_applies_only_to_a_policy_without_network() {
        let p = presets::agent_workspace(&ws());
        let q = with_proxy(&p, &["crates.io".into()]).unwrap();
        assert!(matches!(q.net, Network::Proxy(_)));
        assert_eq!(p.net, Network::None);
        let again = with_proxy(&q, &["pypi.org".into()]).unwrap_err();
        assert!(again.contains("crates.io"), "{again}");
        for (net, name) in [
            (Network::Ip, "ip"),
            (Network::All, "all"),
            (Network::Loopback(pp::Ports::Any), "loopback"),
        ] {
            let mut r = p.clone();
            r.net = net;
            assert!(
                with_proxy(&r, &["crates.io".into()])
                    .unwrap_err()
                    .contains(name)
            );
        }
        for bad in [vec!["*".to_string()], vec!["*.com".to_string()]] {
            assert!(with_proxy(&p, &bad).is_err(), "{bad:?}");
        }
        // No entry allows nothing: every flow is refused or left to a decider.
        assert!(matches!(
            with_proxy(&p, &[]).unwrap().net,
            Network::Proxy(_)
        ));
        assert!(
            with_proxy(&p, &["*.com".into()])
                .unwrap_err()
                .contains("*.com")
        );
    }

    #[test]
    fn with_new_pty_applies_only_to_a_policy_without_a_terminal() {
        let p = presets::minimal();
        let q = with_new_pty(&p).unwrap();
        assert!(has_new_pty(&q) && !has_new_pty(&p));
        assert!(with_new_pty(&q).is_err());
        let mut inherit = p.clone();
        inherit.tty = Tty::Inherit;
        assert!(with_new_pty(&inherit).unwrap_err().contains("inherits"));
    }

    #[test]
    fn gaps_name_their_accepting_options_in_each_spelling() {
        let gap = |construct, kind| {
            CapabilityGap::new(
                construct,
                Target::Linux {
                    tier: Tier::T1,
                    landlock_abi: 8,
                },
                kind,
                None,
            )
        };
        let exec = gap(Construct::ExecProgram, GapKind::Approximation);
        assert_eq!(
            gap_accepts(&exec, Spelling::Python),
            ["allow=[\"exec-program\"]"]
        );
        assert_eq!(
            gap_accepts(&exec, Spelling::JavaScript),
            ["allow: [\"exec-program\"]"]
        );
        // Any approximation, by name; nothing accepts what a target cannot express.
        let literal = gap(Construct::FsLiteral, GapKind::Approximation);
        assert_eq!(
            gap_accepts(&literal, Spelling::Python),
            ["allow=[\"fs-literal\"]"]
        );
        assert!(
            gap_accepts(
                &gap(Construct::ExecProgram, GapKind::Unsupported),
                Spelling::Python
            )
            .is_empty()
        );
        assert!(relax(&["waive:secrets".into()]).is_ok());
        assert!(relax(&["bogus".into()]).is_err());
        assert!(lower_options(false, &["bogus".into()]).is_err());
    }

    #[test]
    fn a_diff_lists_the_added_grant_for_each_target() {
        let a = presets::agent_readonly(&ws());
        let mut b = a.clone();
        b.fs.push(pp::FsRule::new(
            pp::Access::Write,
            pp::FsTarget::Subpath(pp::AbsPath::new("/work/out").unwrap()),
        ));
        let names = vec!["macos".to_string()];
        let d = policy_diff(
            &a,
            &b,
            &targets(Some(&names)).unwrap(),
            &LowerOptions::default(),
        )
        .unwrap();
        let entries = d["entries"].as_array().unwrap();
        assert!(entries.iter().any(|e| e["target"] == "macos"
            && e["direction"] == "loosens"
            && e["by"]["kind"] == "rule"));
        assert!(targets(Some(&["windows".to_string()])).is_err());
        assert!(op("delete").is_err());
    }
}
