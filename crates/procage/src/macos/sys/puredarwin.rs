//! Experimental ARM64 PureDarwin launcher for a single runtime program.
//!
//! The caller links the guest's strict SBPL compiler. This exercises the
//! native program grant and descriptor handoff. The caller owns the child.
//! There is no run marker, descendant supervision or general policy API here.

use std::ffi::{CStr, CString, c_char, c_int, c_uint, c_void};
use std::fs::OpenOptions;
use std::io;
use std::os::fd::AsRawFd;
use std::os::unix::fs::OpenOptionsExt;
use std::os::unix::net::UnixStream;
use std::os::unix::process::CommandExt;
use std::path::Path;
use std::process::{Child, Command, Stdio};

use procage_policy::{
    AbsPath, Access, Base, Exec, FsRule, FsTarget, Policy, lower::puredarwin_program,
};

use super::{APPLY_CANARY, errno, fd_buffer, mark_fds, open_readonly, step_code, steps};

// PureDarwin sandbox_profile.h and sbpl.h, strict version 14.
const SET_SINGLE_PROGRAM: c_int = 0x504403;
const ACK: u32 = 0x50444752;
const CHECK: c_int = 2;
const STRICT: c_uint = 1;

#[repr(C)]
struct Install {
    profile: *const u8,
    size: usize,
    fd: c_int,
    ack: u32,
}

unsafe extern "C" {
    fn sbpl_compile_flags(
        source: *const c_char,
        params: *const *const c_char,
        import_dir: *const c_char,
        flags: c_uint,
        blob: *mut *mut c_void,
        size: *mut usize,
        error: *mut *mut c_char,
    ) -> c_int;
    fn __mac_syscall(policy: *const c_char, call: c_int, args: *mut c_void) -> c_int;
}

/// The exact parameter-free channel policy, before native program binding.
pub fn channel_profile() -> io::Result<String> {
    let (profile, _) = lower_program(None)?;
    Ok(profile)
}

type Parameters = Vec<(String, String)>;

fn lower_program(files: Option<(&AbsPath, &AbsPath)>) -> io::Result<(String, Parameters)> {
    let plan = puredarwin_program(files).map_err(io::Error::other)?;
    if (files.is_none() && !plan.params.is_empty())
        || !plan.grants.is_empty()
        || !plan.waivers.is_empty()
        || !plan.degradations.is_empty()
        || plan.run_marker
    {
        return Err(io::Error::other("unexpected channel policy requirements"));
    }
    Ok((plan.profile, plan.params))
}

fn compile(source: &CStr, params: &[(String, String)]) -> io::Result<Vec<u8>> {
    let strings = params
        .iter()
        .flat_map(|(name, value)| [name, value])
        .map(|value| CString::new(value.as_bytes()).map_err(io::Error::other))
        .collect::<io::Result<Vec<_>>>()?;
    let mut pointers: Vec<_> = strings.iter().map(|s| s.as_ptr()).collect();
    pointers.push(std::ptr::null());
    let mut blob = std::ptr::null_mut();
    let mut size = 0;
    let mut error = std::ptr::null_mut();
    // SAFETY: source and parameter pairs are terminated and live through compilation, and
    // all three output pointers refer to live, initialized local variables.
    let rc = unsafe {
        sbpl_compile_flags(
            source.as_ptr(),
            pointers.as_ptr(),
            std::ptr::null(),
            STRICT,
            &raw mut blob,
            &raw mut size,
            &raw mut error,
        )
    };
    let result = if rc != 0 || blob.is_null() || !(24..=4 * 1024 * 1024).contains(&size) {
        let message = if error.is_null() {
            "invalid strict sandbox profile".to_owned()
        } else {
            // SAFETY: sbpl_compile_flags supplies a terminated error string on failure.
            unsafe { CStr::from_ptr(error) }
                .to_string_lossy()
                .into_owned()
        };
        Err(io::Error::other(message))
    } else {
        // SAFETY: the compiler returned a buffer of size bytes, still owned here.
        let bytes = unsafe { std::slice::from_raw_parts(blob.cast::<u8>(), size) };
        if bytes[..4] != 0x42535044u32.to_ne_bytes() || bytes[4..8] != 14u32.to_ne_bytes() {
            Err(io::Error::other(
                "expected PureDarwin program profile version 14",
            ))
        } else {
            Ok(bytes.to_vec())
        }
    };
    // SAFETY: both outputs are null or malloc allocations returned by the compiler.
    unsafe {
        libc::free(blob);
        libc::free(error.cast());
    }
    result
}

fn install(profile: &[u8], fd: c_int) -> io::Result<()> {
    let mut args = Install {
        profile: profile.as_ptr(),
        size: profile.len(),
        fd,
        ack: 0,
    };
    let fail = |step, code| io::Error::from_raw_os_error(step_code(step, code));
    // SAFETY: the kernel copies the profile synchronously and writes the
    // acknowledgement in this live argument block. The program is still open.
    if unsafe {
        __mac_syscall(
            c"Sandbox".as_ptr(),
            SET_SINGLE_PROGRAM,
            (&raw mut args).cast(),
        )
    } != 0
    {
        return Err(fail(steps::APPLY, errno()));
    }
    if args.ack != ACK {
        return Err(fail(steps::APPLY, libc::ENOTSUP));
    }
    let mut answer = 0i64;
    // SAFETY: getpid takes no arguments.
    let pid = unsafe { libc::getpid() };
    let mut check = [(&raw mut answer) as u64, pid as u64, 0, 0, 0, 0];
    // SAFETY: the no-operation query copies its answer to the first word's
    // address. Both the array and answer remain live throughout the syscall.
    if unsafe { __mac_syscall(c"Sandbox".as_ptr(), CHECK, check.as_mut_ptr().cast()) } != 0 {
        return Err(fail(steps::VERIFY, errno()));
    }
    if answer != 1 {
        return Err(fail(steps::VERIFY, 0));
    }
    match open_readonly(APPLY_CANARY) {
        Err(libc::EPERM) => Ok(()),
        Err(code) => Err(fail(steps::CANARY, code)),
        Ok(()) => Err(fail(steps::CANARY, 0)),
    }
}

fn bind_streams(command: &mut Command, streams: &[(&str, &UnixStream)]) -> io::Result<Vec<c_int>> {
    let mut keep = Vec::with_capacity(streams.len());
    for (index, &(key, stream)) in streams.iter().enumerate() {
        let fd = stream.as_raw_fd();
        if fd < 3
            || keep.contains(&fd)
            || streams[..index].iter().any(|(k, _)| *k == key)
            || !key.ends_with("_FD")
            || key.starts_with(|c: char| c.is_ascii_digit())
            || !key
                .bytes()
                .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit() || b == b'_')
        {
            return Err(io::Error::other("invalid stream binding"));
        }
        stream.peer_addr()?;
        keep.push(fd);
        command.env(key, fd.to_string());
    }
    Ok(keep)
}

/// Spawn one absolute, trusted regular binary with only the named private
/// streams and standard I/O. No arguments, inherited environment or PATH
/// search. The caller must reap the child. Use only in a disposable guest
/// with the matching PureDarwin kernel and statically linked SBPL compiler.
pub fn spawn_program(path: &Path, streams: &[(&str, &UnixStream)]) -> io::Result<Child> {
    spawn(path, streams, &[], channel_profile()?, &[])
}

/// A single process with one trusted input file and one private output
/// directory on the case-sensitive guest filesystem. Callers own both paths
/// and keep their ancestors stable until the child has exited. Supply only
/// trusted, application-specific environment entries. The parent environment
/// is cleared. The caller must reap the child.
pub fn spawn_private_program(
    path: &Path,
    streams: &[(&str, &UnixStream)],
    environment: &[(std::ffi::OsString, std::ffi::OsString)],
    policy: &Policy,
) -> io::Result<Child> {
    let [
        FsRule {
            access: Access::Read,
            target: FsTarget::Literal(file),
        },
        FsRule {
            access: Access::Write,
            target: FsTarget::Subpath(dir),
        },
    ] = policy.fs.as_slice()
    else {
        return Err(io::Error::other(
            "expected one input and one state directory",
        ));
    };
    let mut exact = Policy::default();
    exact.base = Base::Runtime;
    exact.process.exec = Exec::Program;
    exact.fs.clone_from(&policy.fs);
    if &exact != policy || dir.is_root() {
        return Err(io::Error::other("unsupported private program policy"));
    }
    let checked = |bytes: &[u8]| -> io::Result<std::path::PathBuf> {
        let path = Path::new(std::str::from_utf8(bytes).map_err(io::Error::other)?);
        let name = CString::new(bytes).map_err(io::Error::other)?;
        if !bytes.is_ascii()
            || super::case_sensitive(&name) != Some(true)
            || path.canonicalize()?.as_os_str() != path.as_os_str()
        {
            return Err(io::Error::other(
                "expected a canonical case-sensitive guest path",
            ));
        }
        Ok(path.to_owned())
    };
    let (input, state) = (file, dir);
    let file = checked(file.as_bytes())?;
    let dir = checked(dir.as_bytes())?;
    if !file.is_file() || !dir.is_dir() || file.starts_with(&dir) || path.starts_with(&dir) {
        return Err(io::Error::other("invalid input or state directory"));
    }
    let (profile, params) = lower_program(Some((input, state)))?;
    spawn(path, streams, environment, profile, &params)
}

fn spawn(
    path: &Path,
    streams: &[(&str, &UnixStream)],
    environment: &[(std::ffi::OsString, std::ffi::OsString)],
    source: String,
    params: &[(String, String)],
) -> io::Result<Child> {
    if !path.is_absolute() || !path.is_file() {
        return Err(io::Error::other("expected an absolute regular program"));
    }
    let mut command = Command::new(path);
    command
        .env_clear()
        .envs(environment.iter().cloned())
        .process_group(0)
        .current_dir("/")
        .stdin(Stdio::null())
        .stdout(Stdio::null());
    let allowance =
        crate::unix::program_allowance(&command).map_err(|e| io::Error::other(e.of(&command)))?;
    if allowance.link.is_some() || allowance.program.as_os_str() != path.as_os_str() {
        return Err(io::Error::other(
            "expected a canonical program without symlinks",
        ));
    }
    let program = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK)
        .open(&allowance.program)?;
    let keep = bind_streams(&mut command, streams)?;
    open_readonly(APPLY_CANARY).map_err(io::Error::from_raw_os_error)?;
    let source = CString::new(source).map_err(io::Error::other)?;
    let profile = compile(&source, params)?;
    let mut buffer = fd_buffer();
    // SAFETY: after fork all allocations are complete. The callback only
    // marks descriptors, installs the profile and checks it with syscalls.
    // Spawn is synchronous and all borrowed streams remain live.
    unsafe {
        command.pre_exec(move || {
            mark_fds(&mut buffer, &keep)
                .map_err(|e| io::Error::from_raw_os_error(step_code(steps::FDS, e)))?;
            install(&profile, program.as_raw_fd())
        });
    }
    command.spawn().map_err(|err| {
        let step = err.raw_os_error().and_then(super::decode_step);
        if step == Some((steps::APPLY, libc::ENOTSUP)) {
            io::Error::new(
                io::ErrorKind::Unsupported,
                "PureDarwin program grant unavailable",
            )
        } else if let Some((step, code)) = step {
            io::Error::other(format!(
                "PureDarwin child setup step {step} failed with errno {code}"
            ))
        } else {
            err
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn channel_policy_has_a_program_rule() {
        let profile = channel_profile().unwrap();
        assert_eq!(profile.matches("(program-file)").count(), 1);
        assert!(profile.contains("(deny file-ioctl (ioctl-command 2147578994))"));
        assert!(!profile.contains(procage_policy::PROGRAM_EXTENSION_CLASS));
        let strict = compile(&CString::new(profile).unwrap(), &[]).unwrap();
        assert!(!strict.is_empty());
    }

    #[test]
    fn private_policy_rejects_missing_or_broader_rules_before_launch() {
        let reason = |policy: &Policy| {
            spawn_private_program(Path::new("/unused"), &[], &[], policy)
                .unwrap_err()
                .to_string()
        };
        let mut policy = Policy::default();
        assert!(reason(&policy).contains("expected one input"));
        policy.base = Base::Runtime;
        policy.process.exec = Exec::Program;
        let path = |name: &str| AbsPath::try_from(Path::new(name)).unwrap();
        policy.fs.push(FsRule::file(Access::Read, path("/input")));
        policy.fs.push(FsRule::tree(Access::Write, path("/")));
        assert!(reason(&policy).contains("unsupported private program"));
        policy.fs[1] = FsRule::tree(Access::Write, path("/state"));
        policy.process.exec = Exec::default();
        assert!(reason(&policy).contains("unsupported private program"));
    }

    #[test]
    fn stream_names_and_descriptors_must_be_unique() {
        let (a, b) = UnixStream::pair().unwrap();
        let bind =
            |streams: &[(&str, &UnixStream)]| bind_streams(&mut Command::new("/unused"), streams);
        assert!(bind(&[("A_FD", &a), ("A_FD", &b)]).is_err());
        assert!(bind(&[("A_FD", &a), ("B_FD", &a)]).is_err());
        assert!(bind(&[("PATH", &a)]).is_err());
        assert!(bind(&[("9P_FD", &a)]).is_err());
        assert!(bind(&[("SERVICE-9P_FD", &a)]).is_err());
        assert!(bind(&[("A=B_FD", &a)]).is_err());
        assert_eq!(
            bind(&[("A_FD", &a), ("SOPHIA_SERVICE_9P_FD", &b)]).unwrap(),
            [a.as_raw_fd(), b.as_raw_fd()]
        );
    }
}
