//! Targets, relaxations and approximations by name, and the arguments that
//! accept each capability gap.

use procage::policy::{
    CapabilityGap, Construct, GapKind, Lift, LowerError, LowerOptions, Plan, Policy, Relax,
    Relaxation, Relaxed, Target, Tier, lift, lower,
};
use serde_json::{Value, json};

use crate::out::Failure;

/// The Landlock ABI a Linux target names when none is given: the newest
/// the backend uses (`procage::linux::BACKEND_MAX_ABI`, checked by a test
/// on Linux).
pub const DEFAULT_ABI: u8 = 11;

/// `macos`, `linux-t1`, `linux-t2`, optionally with `:ABI`.
pub fn parse_target(text: &str) -> Result<Target, String> {
    let (name, abi) = match text.split_once(':') {
        Some((name, abi)) => {
            let abi: u8 = abi
                .parse()
                .ok()
                .filter(|abi| (1..=99).contains(abi))
                .ok_or_else(|| format!("{text}: the Landlock ABI must be a number from 1"))?;
            (name, Some(abi))
        }
        None => (text, None),
    };
    let tier = match name {
        "macos" if abi.is_none() => return Ok(Target::MacOs),
        "macos" => return Err(format!("{text}: macos takes no Landlock ABI")),
        "linux-t1" => Tier::T1,
        "linux-t2" => Tier::T2,
        _ => {
            return Err(format!(
                "unknown target {text} (macos, linux-t1, linux-t2, optionally with :ABI)"
            ));
        }
    };
    Ok(Target::Linux {
        tier,
        landlock_abi: abi.unwrap_or(DEFAULT_ABI),
    })
}

/// The target's name as `--target` takes it.
pub fn target_name(target: Target) -> String {
    match target {
        Target::Linux { tier, landlock_abi } => {
            let tier = if tier == Tier::T1 { "t1" } else { "t2" };
            format!("linux-{tier}:{landlock_abi}")
        }
        _ => "macos".into(),
    }
}

/// This host's target, as the library would lower for it.
#[cfg(target_os = "macos")]
pub fn host_target() -> Result<Target, Failure> {
    Ok(Target::MacOs)
}

/// This host's target, as the library would lower for it.
#[cfg(target_os = "linux")]
pub fn host_target() -> Result<Target, Failure> {
    let probe = procage::linux::probe();
    match probe.tier {
        Some(tier) => Ok(Target::Linux {
            tier,
            landlock_abi: probe.landlock_abi.min(procage::linux::BACKEND_MAX_ABI),
        }),
        None => Err(Failure::new(format!(
            "this host cannot cage: neither tier T1 (unprivileged user namespaces) nor tier T2 \
             (Landlock, ABI {}) is available",
            probe.landlock_abi
        ))
        .hint(Some(
            "run on Linux 5.13 or later with Landlock enabled; or ask about another host with \
             --target"
                .into(),
        ))),
    }
}

pub fn parse_relax(name: &str) -> Result<Relaxation, String> {
    Relaxation::from_name(name).ok_or_else(|| {
        format!(
            "unknown relaxation {name} (leave-out-protect, leave-out-hide, no-unix-sockets, \
             signals-same-user, no-loopback, no-data-limit, no-run-memory-limit, waive:CLASS)"
        )
    })
}

/// A construct name, or `spawn-snapshot` for every spawn-snapshot construct.
pub fn parse_accept(name: &str) -> Result<Vec<Construct>, String> {
    if name == "spawn-snapshot" {
        return Ok(Construct::SPAWN_SNAPSHOT.to_vec());
    }
    name.parse::<Construct>().map(|c| vec![c]).map_err(|_| {
        format!("unknown construct {name} (a name of the lowering table, or spawn-snapshot)")
    })
}

/// The relaxations and approximations named on the command line.
#[derive(Debug, Clone, Default)]
pub struct Consent {
    pub relax: Relax,
    pub accept: Vec<Construct>,
    /// `--cgroup`: where the runs' cgroups go (Linux).
    pub cgroup: Option<std::ffi::OsString>,
    /// `--profile-cache`: where compiled profiles are kept (macOS).
    pub profile_cache: Option<std::path::PathBuf>,
    /// `--walk-limit`: how many entries a spawn may visit.
    pub walk_limit: Option<usize>,
    /// `--link-exempt`: trees whose files may have other names.
    pub link_exempt: Vec<std::path::PathBuf>,
}

impl Consent {
    pub fn lower_options(&self) -> LowerOptions {
        self.accept
            .iter()
            .fold(LowerOptions::default(), |o, &c| o.allow(c))
    }

    /// The options of a cage on this host. A cgroup matters on Linux only:
    /// elsewhere a memory limit for the run is a gap whatever is named.
    pub fn cage_options(&self) -> procage::CageOptions {
        let mut options = procage::CageOptions::default().with_lower(self.lower_options());
        if let Some(dir) = &self.profile_cache {
            options = options.with_profile_cache(dir);
        }
        if let Some(limit) = self.walk_limit {
            options = options.with_walk_limit(limit);
        }
        for path in &self.link_exempt {
            options = options.with_link_exemption(path);
        }
        #[cfg(target_os = "linux")]
        if let Some(dir) = &self.cgroup {
            use procage::linux::CageOptionsExt;
            return options.with_cgroup(dir);
        }
        options
    }
}

/// The arguments that would accept `gap`: `--accept` for an approximation,
/// `--relax` for each relaxation that answers it. Empty: nothing accepts it.
pub fn accept_args(gap: &CapabilityGap) -> Vec<String> {
    match gap.kind {
        GapKind::Approximation => {
            let mut out = vec![format!("--accept {}", gap.construct)];
            if Construct::SPAWN_SNAPSHOT.contains(&gap.construct) {
                out.push("--accept spawn-snapshot".into());
            }
            out
        }
        GapKind::Unsupported => Relaxation::all()
            .filter(|r| r.answers(gap.construct))
            .map(|r| format!("--relax {}", r.name()))
            .collect(),
        _ => Vec::new(),
    }
}

/// What lifts `gap` (Linux targets only), up to the newest ABI the backend
/// uses: the library's answer.
pub fn lift_of(policy: &Policy, gap: &CapabilityGap, options: &LowerOptions) -> Option<Lift> {
    matches!(gap.target, Target::Linux { .. }).then(|| lift(policy, gap, options, DEFAULT_ABI))
}

/// What the library's texts name as Rust calls, and the argument that is
/// the same for the command (nothing, where the command has none).
const TERMS: [(&str, &str); 14] = [
    (
        "with the spawn snapshot accepted",
        "with --accept spawn-snapshot",
    ),
    ("CageOptions::with_walk_limit", "--walk-limit"),
    ("CageOptions::with_link_exemption", "--link-exempt"),
    (
        "; or choose LinkAudit::Report or LinkAudit::Off (lifts a protection)",
        "",
    ),
    (
        "set another on the command with current_dir",
        "name another with -C",
    ),
    (
        "set PATH on the command",
        "let the policy's environment pass PATH",
    ),
    ("Cage::explain names", "procage explain names"),
    (
        "accept the gaps with Cage::fit",
        "accept them with --relax or --accept",
    ),
    (
        "the policy's `grants`, or bind",
        "the policy's grants, or bind",
    ),
    ("use Cage::spawn, or bind", "bind"),
    ("Network::Loopback", "a loopback network"),
    ("or use Exec::Granted", "or set \"exec\" to \"granted\""),
    (
        ", or choose tier T2 with linux::CageOptionsExt::with_tier",
        "",
    ),
    (
        "; or raise the limit with macos::CageOptionsExt::with_compile_limit (libsandbox may \
         abort a very large compile)",
        "",
    ),
];

/// One of the library's texts (a lift, a hint) in the command's terms.
pub fn command_terms(text: &str) -> String {
    TERMS.iter().fold(text.to_string(), |t, (rust, command)| {
        t.replace(rust, command)
    })
}

/// A lift as JSON; `null` off Linux.
pub fn lift_json(lift: Option<Lift>) -> Value {
    match lift {
        Some(l) => json!({
            "tier1": l.tier1,
            "tier1_with_snapshot": l.tier1_with_snapshot,
            "landlock_abi": l.landlock_abi,
        }),
        None => Value::Null,
    }
}

pub fn gap_kind(kind: &GapKind) -> &'static str {
    match kind {
        GapKind::Approximation => "approximation",
        GapKind::Unsupported => "unsupported",
        _ => "unrepresentable",
    }
}

/// Why fitting found no plan.
#[derive(Debug)]
pub enum Unfit {
    /// Gaps no named relaxation or approximation accepts.
    Gaps(Vec<CapabilityGap>),
    /// Any other lowering error.
    Other(LowerError),
}

/// The fitted policy, its plan and what was relaxed: `Cage::fit` without a
/// cage, for a target that is not this host.
pub fn fit(
    policy: &Policy,
    target: Target,
    consent: &Consent,
) -> Result<(Policy, Plan, Vec<Relaxed>), Unfit> {
    let options = consent.lower_options();
    let mut fitted = policy.clone();
    let mut relaxed = Vec::new();
    for _ in 0..5 {
        let gaps = match lower(&fitted, target, &options) {
            Ok(plan) => return Ok((fitted, plan, relaxed)),
            Err(LowerError::Gaps(gaps)) => gaps,
            Err(other) => return Err(Unfit::Other(other)),
        };
        let done = consent
            .relax
            .apply(&mut fitted, &gaps)
            .map_err(Unfit::Gaps)?;
        relaxed.extend(done.into_iter().map(|(gap, relaxation)| {
            let lift = lift_of(policy, &gap, &options).unwrap_or_default();
            Relaxed::new(gap, relaxation, lift)
        }));
    }
    match lower(&fitted, target, &options) {
        Ok(plan) => Ok((fitted, plan, relaxed)),
        Err(LowerError::Gaps(gaps)) => Err(Unfit::Gaps(gaps)),
        Err(other) => Err(Unfit::Other(other)),
    }
}

/// One relaxed gap as JSON.
pub fn relaxed_json(r: &Relaxed) -> Value {
    json!({
        "construct": r.gap.construct.as_str(),
        "subject": r.gap.subject,
        "relaxation": r.relaxation.name(),
        "lift": lift_json(matches!(r.gap.target, Target::Linux { .. }).then_some(r.lift)),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    /// No hint a command can meet names a Rust call.
    #[test]
    fn hints_speak_the_commands_language() {
        let errors = include_str!("../../../tests/golden/errors.txt");
        // Only a Rust program meets these: how to call the library itself,
        // and gaps, which `gap_lines` words.
        let rust_only = ["Cage::exec", "spawn_async", "EnvPolicy::", "proxy` feature"];
        let gaps = ["LowerOptions::"];
        for line in errors.lines().filter(|l| l.contains("hint: ")) {
            let said = command_terms(line);
            assert!(
                !said.contains("::") || rust_only.iter().chain(&gaps).any(|r| line.contains(r)),
                "{said}"
            );
        }
    }

    #[test]
    fn targets_round_trip() {
        for name in ["macos", "linux-t1:11", "linux-t2:6"] {
            assert_eq!(target_name(parse_target(name).unwrap()), name);
        }
        assert_eq!(
            target_name(parse_target("linux-t2").unwrap()),
            "linux-t2:11"
        );
        assert!(parse_target("macos:3").is_err());
        assert!(parse_target("linux-t3").is_err());
        assert!(parse_target("linux-t1:0").is_err());
    }

    #[test]
    fn relaxations_round_trip() {
        for r in Relaxation::all() {
            assert_eq!(parse_relax(&r.name()).unwrap(), r);
        }
        assert!(parse_relax("everything").is_err());
    }

    #[test]
    fn the_snapshot_expands() {
        assert_eq!(
            parse_accept("spawn-snapshot").unwrap(),
            Construct::SPAWN_SNAPSHOT
        );
        assert_eq!(parse_accept("fs-glob").unwrap(), [Construct::FsGlob]);
        assert!(parse_accept("fs-everything").is_err());
    }
}
