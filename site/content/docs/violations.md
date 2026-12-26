+++
title = "Violations"
description = "See what the sandbox denied a child process and why: every Seatbelt denial on macOS, refused files and system calls on Linux, and the narrowest grant to fix it."
weight = 75

[extra]
seo_title = "Sandbox violations: what was denied and why · procage"
group = "Guides"
nav = "Violations"
+++

A denied operation reaches the caged program as an error ("Operation not permitted" on macOS; on Linux also "Permission denied" and "Read-only file system"), which it may print, swallow or misreport. A cage built with `CageOptions::with_file_violations` tells the harness directly: `Output::violations` (or, for a spawned child, `Child::violations` after it exits) lists each denied operation.

```rust
use std::process::Command;
use procage::{Cage, CageOptions};

let cage = Cage::with_options(&policy, &CageOptions::default().with_file_violations())?;
let out = cage.output(&mut Command::new("make"))?;

for v in &out.violations {
    eprintln!("sandbox: {v}");
}
```

```text
sandbox: make (pid 812) was denied file-write-create /Users/me/out.o: not granted by the policy
sandbox: cat (pid 815) was denied file-read-data /Users/me/project/.env: the path is hidden
sandbox: sh (pid 816) was denied file-write-create /Users/me/project/.git/hooks/pre-commit: denied by the trust-handoff hard-deny class
```

`CageOptions::with_violations` records the same on macOS. On Linux it records refused system calls only and costs nothing; `with_file_violations` adds files, at [some 5 µs for each file a run opens](#files).

## Quiet records

- **The base** denies the benign probes programs and developer tools make (logging, `dirhelper`, group lookups, `/dev/tty`, the free-space query, analytics) without reporting them. Any release may extend these quiet denies; reads of your preferences and caches by Apple's Xcode shim stay reported, since they name your files. On Linux `/dev/tty` is left out in the same way; a `socket family AF_UNIX` entry of `bash`, `tar` or `id` is the C library asking for a name service, and harmless.
- **Identical denials merge** into one entry per process, operation, target and rule, with `repeats` counting them (`xcodebuild` retries one refused lookup thousands of times).

## What each violation says

| Field | Meaning |
|---|---|
| `pid`, `process` | The process that was denied: the child or any descendant |
| `operation` | The Seatbelt operation (`file-read-data`, `mach-lookup`, …) or, on Linux, the system call |
| `kind` | The portable `ViolationKind` of the operation: `Read`, `Write`, `Exec`, `Connect` (a refused proxy request too), `Signal` or `Other`; `as_str` gives `read`, `write`, … for logs and JSON |
| `target` | The path, service name or other object, when the kernel names one |
| `denied_by` | Which kind of rule denied it (below) |
| `received` | When procage received the first report |
| `repeats` | How often this exact denial happened (at least 1) |

`denied_by` decides the fix:

| `DeniedBy` | Meaning | Typical fix |
|---|---|---|
| `NotGranted` | Nothing in the policy allows it | Grant the path, if the access is legitimate |
| `Hide` | A `Hide` rule makes the path unreadable | Usually intended; remove the rule only on purpose |
| `Protect` | A `Protect` rule makes the path read-only | Usually intended (`.git`, configuration) |
| `HardDeny(class)` | A hard-deny class: secrets, trust handoff, persistence, privilege, … | Waive the class only if you accept the risk it names |
| `Layer` | A deny rule of your raw layer | Your own rule |
| `Lifetime`, `OlderKernel` | Linux only, see below | |
| `Unknown(code)` | A reason code this version does not know, kept as reported | |

## Reading the record

- **While it runs.** `Child::violation_receiver` yields violations as they arrive. It buffers 1,024; when it lags, later violations are still in the record. It ends once the record is complete or the run ended.
- **Complete.** `Violations::complete` is true once the child has exited and every denial reported before that has arrived. `Child::violations` waits up to a second for this; on a loaded host it may return an incomplete record, which you can read again.
- **Coverage.** `Violations::coverage` says what the record can show: `Observed` (macOS: every denial the kernel logs), `SystemCalls` (Linux: every refused system call), `SystemCallsAndFiles` (Linux: refused files too), `Off` (the cage was built without the option), `Unavailable(reason)` (reporting could not start or stopped), or `NotObserved` (a platform that reports nothing).
- **Bounded.** A record keeps 10,000 violations and counts the rest (`Violations::dropped`).

An empty record never proves that nothing was denied. Linux reports refused system calls, files only when asked to, and no network or signal denial of Landlock's. macOS reports are best effort: the system drops some before any reader sees them (measured: about 13 % with 16 parallel runs on macOS 26.6, about one in 2,000 on 27.2). Use the record to explain a failure, never as proof of what did not happen.

## How it works on macOS

The kernel logs every Seatbelt denial to the unified log with the message of the rule that denied it. A reporting cage's profile sets each rule's message to the run's marker and the rule's kind; nothing else changes, and without the option the profile is identical.

One helper per process, `/usr/bin/log stream`, reads only the messages carrying this process's markers. procage runs it only after checking that `/bin/sh` and `/usr/bin/log` are owned by root, not writable by others and on the read-only system volume; a watchdog ends it when your process exits. Creating a reporting cage starts the helper in the background, while the policy is compiled; the first spawn waits for what is left of its start (it is ready once it delivers a fence, about 25 ms after it starts, at most 2 s).

To know when a record is complete, procage makes a *fence*: a short-lived child denied one operation. Denials reach the log in order, so when the fence's denial arrives, every earlier one has too. A run's marker is reused only after such a fence, so a late denial never appears in another run's record.

Notes:

- `log stream` needs an administrator account. Elsewhere, spawning still works and the record says reporting is unavailable, and why.
- The kernel reports identical denials by one process (same operation and target) once.
- Caged code chooses the paths it is denied, so a target is untrusted text. It cannot change which run a violation belongs to: the run's marker is the last line of the kernel's message.
- `Cage::exec` has no handle, so it has no record.

## How it works on Linux

Every system call procage's seccomp filter refuses is reported, exactly: `ptrace`, `io_uring_setup`, `bpf` and the rest of the hard-deny classes, an IP socket when the policy has no network, `fork` when it does not allow forking, `setsid` under `Lifetime::Run` (tier T2, `Signals::SameUser` and `Cage::exec`), and truncation below Landlock ABI 3. The record's coverage is `SystemCalls`, or `SystemCallsAndFiles` with [files](#files).

With reporting on, the filter hands each refused call to a *listener* (seccomp user notification). The child passes the listener to your process before it starts the command and keeps no copy. A supervisor thread answers every call with `EPERM` (`ENOSYS` outside a syscall allowlist), as without reporting, and records the process, the call, a target where the arguments name one (`family AF_INET`, `command TIOCSTI`) and the reason:

| `DeniedBy` on Linux | Meaning |
|---|---|
| `HardDeny(class)` | A hard-deny class: process access, kernel surface, namespaces, socket families, terminal injection |
| `NotGranted` | The policy does not grant it: no network, no forking, `Signals::None`, SysV IPC, a call outside the layer's [syscall allowlist](@/docs/linux.md#syscall-allowlist) (answered `ENOSYS`) |
| `Lifetime` | `setsid` under `Lifetime::Run` without a PID namespace (and `setpgid` with `Tty::Inherit` or `Cage::exec`), so that ending the run reaches every descendant |
| `OlderKernel` | Below Landlock ABI 3, truncation is refused everywhere |
| `Layer` | Your raw Linux layer's `syscalls_deny` |

A refused call waits for the answer, so this part of the record is **exact and complete** once no process of the run is left, with no log, timing assumption or privileges. A descendant that outlives the child keeps the record open until it exits or `Child::kill` ends the run.

Notes:

- Landlock reports its denials only to the privileged audit subsystem: its network and signal denials are not in the record, and files only as below.
- A call an outer sandbox refuses first (`bpf` under Docker's default seccomp profile) is not reported.
- Inside a sandbox whose own seccomp filter already uses a listener, the kernel refuses a second one: the run is confined exactly as without reporting, and the record's coverage is `Unavailable` with the reason.
- If your process dies, the kernel answers refused calls with `ENOSYS`: they still fail.
- `Cage::exec` has no supervisor; there the kernel answers with `EPERM` as without reporting.

### Files

With `CageOptions::with_file_violations` the filter also hands over each call that opens, executes or truncates a file, or makes, removes, renames or links one. The supervisor reads the path, resolves it as the caller would, and asks the cage's plan what [`explain`](@/docs/explain.md) would answer. Then **the kernel decides**, whatever was worked out: a program that changes the path in the meantime changes the report, never its access.

- **What an entry says.** The operation is the system call (`openat`, `unlinkat`, …), `kind` is `Read`, `Write` or `Exec`, the target is the real path, and `denied_by` the rule: `NotGranted`, `Hide`, `Protect`, `HardDeny(class)` or `Layer`. Match on `kind`, which is the same on every system. A file that is missing, or that your own user cannot open either, is no denial.
- **What is missing.** Files below `/proc`, and changes of a file's mode, owner, times or attributes.
- **What it costs.** Every open waits for the supervisor, allowed or not: some 5 µs on Linux 6.6 and later, about 30 µs before. Leave it off for a build nobody watches.
- **Where it works.** Where your process may supervise its children (it needs `pidfd_getfd`, as [proxy-only networking on tier T2](@/docs/linux.md#loopback-and-proxy-only-networking) does). Under Docker's default seccomp profile it may not: the record then covers system calls only, and its coverage says so.

## Deciding an open

On Linux `CageOptions::with_path_decider` asks your code about each open the policy does not grant, while the program waits. On a yes the running command gets the file, with no second run:

```rust
use procage::PathRequest;

let options = CageOptions::default().with_path_decider(|open: &PathRequest| {
    open.path.starts_with("/srv/shared")
});
```

- **What it is given.** `PathRequest { path, access, creates, run }`: the real path with every link resolved, `Read`, `Write` or `ReadWrite`, whether the open would make the file, and the run's process id.
- **What a yes gives.** That one file, opened by your process and handed over. The object that was asked about is held meanwhile, so a link or a rename made during the question cannot turn the answer to another file. The policy does not change: the next run asks again. For a directory a yes gives its listing, not its files.
- **Once per path and access in a run.** Later opens of the same path get the same answer without a question, including one of a file put there since.
- **What is never asked.** What a hide or protect rule, a hard-deny class or your raw layer denies: it stays denied. Executing a file, removing, renaming or linking one, making a directory, and writing a file with a second name (a hard link) stay denied too: grant those in the policy.
- **Fails closed.** `false`, an `Err` or a panic refuses the open, as does, in Python and Node.js, an exception, any answer other than `true`, or no answer within the timeout. A decision that failed is not remembered. More than 64 questions at once are refused.
- **Your code runs** on a thread of its own and may block. It sees paths the caged program chose: show them escaped, and judge the path, not the program's word for it.
- **Receipts** say `path_decider: true`.

It needs Linux 5.14 and a process that may supervise its children. Elsewhere, and on macOS, where nothing can hold an open, the cage fails with `Unsupported::Setting`: use [a suggestion and a second run](#from-a-denial-to-a-grant) there.

From Python: `Cage(policy, decide_path=fn)` ([Python](@/docs/python.md)). From Node.js: `new Cage(policy, { decidePath })` ([Node.js](@/docs/nodejs.md)).

## From a denial to a grant

`procage::suggest(&policy, &violation)` turns a denial into the narrowest policy change that would allow that operation on the next spawn, or `None`. procage never asks the user and never remembers an answer: the harness shows the suggestion, decides, and spawns again with `suggestion.apply(&policy)`, a new policy. A running child is never widened.

| Denied by | Suggestion |
|---|---|
| nothing (not granted), a file read, write or exec | a literal rule on that path with that access (`Suggestion::Allow`), never a glob. On Linux two grants are wider, and say "and below": a directory is granted with what is in it, and removing, renaming or linking a file, or making a directory, takes the directory around it |
| nothing, a Unix socket connect | the socket path (`Suggestion::UnixSocket`) |
| a protect or hide rule | leaving out that rule, when exactly one covers the path (`Suggestion::LeaveOut`, weakening) |
| a hard-deny class | its waiver (`Suggestion::Waive`, weakening), except `secrets`: none |
| nothing, a signal (macOS) | `Suggestion::SignalsSameUser` (weakening) |
| the raw layer, `Lifetime::Run`, the older-kernel guard, the proxy | none |

`suggestion.weakens()` is true for every change that lifts a protection rather than granting a path; a suggestion displays as a sentence naming the path and the access. The child chooses what it attempts, so it can provoke denials meant to draw an approval (a shell start-up file, a hook directory): show the suggestion as it is and treat a weakening one as such.

`explain::diff(&old, &new, …)` shows exactly the applied rule (with the base's metadata reads on the way to its path), and the next run's receipt carries the new policy digest and any waiver. A lossy macOS record loses the suggestions of the denials it lost. On Linux file suggestions need `with_file_violations`, and the next cage needs `fs-literal` accepted (`LowerOptions::allow`): a literal rule binds to the file that exists at spawn there: for a write rule whose file is missing while its directory exists, the spawn first creates it empty (mode `0600`, never through a link at its name), so a suggestion for a file not yet created grants exactly that file and not its directory. A read or exec rule's file, or a write rule's directory, must still exist, or the spawn fails.

## Diagnostic, not enforcement

Reporting never changes what the sandbox allows. The escape suite runs with reporting off and on.
