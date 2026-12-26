//! Removing a tree a caged command made: its private temporary directory.
//!
//! std's `remove_dir_all` calls itself and keeps a descriptor open for each
//! level, so a command that nests enough directories makes its caller
//! overflow the stack (which aborts the process) or run out of descriptors.
//! [`remove_tree`] uses a fixed amount of both: a directory found inside
//! another is moved up to the top, so nothing is ever deeper than two
//! levels. Every name is taken relative to an open directory and no link is
//! followed, so a process of the run that is still alive cannot lead it out
//! of the tree.

#![allow(unsafe_code)]

use std::ffi::{CStr, CString, c_int};
use std::io;
use std::os::unix::ffi::OsStrExt;
use std::path::Path;
use std::time::Instant;

/// An open directory and its listing.
struct Dir(*mut libc::DIR);

impl Drop for Dir {
    fn drop(&mut self) {
        // SAFETY: `self.0` came from `fdopendir` and is closed once.
        unsafe { libc::closedir(self.0) };
    }
}

impl Dir {
    /// Opens `name` in the directory `at`, not through a link; one its
    /// owner closed is opened to the owner first.
    fn open(at: c_int, name: &CStr) -> io::Result<Dir> {
        let flags = libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC;
        // SAFETY: `name` is NUL-terminated; openat has no other memory effect.
        let open = || unsafe { libc::openat(at, name.as_ptr(), flags) };
        let mut fd = open();
        if fd < 0 && io::Error::last_os_error().raw_os_error() == Some(libc::EACCES) {
            unlock(at, name);
            fd = open();
        }
        if fd < 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: `fd` was just opened here; on success the stream owns it.
        let dir = unsafe { libc::fdopendir(fd) };
        if dir.is_null() {
            let error = io::Error::last_os_error();
            // SAFETY: `fd` is still ours: fdopendir failed.
            unsafe { libc::close(fd) };
            return Err(error);
        }
        // Entries can only be removed from a directory its owner may write.
        // SAFETY: `fd` stays open as long as `dir`; fchmod has no memory
        // effect.
        unsafe { libc::fchmod(fd, 0o700) };
        Ok(Dir(dir))
    }

    fn fd(&self) -> c_int {
        // SAFETY: `self.0` is an open directory stream.
        unsafe { libc::dirfd(self.0) }
    }

    /// The next entry but `.` and `..`, and whether it is listed as a
    /// directory; `None` at the end, or when it cannot be read further.
    fn next(&mut self) -> Option<(CString, bool)> {
        loop {
            // SAFETY: `self.0` is an open directory stream, used by this
            // thread only.
            let entry = unsafe { libc::readdir(self.0) };
            if entry.is_null() {
                return None;
            }
            let (name, kind) =
                // SAFETY: readdir returned an entry, valid until the next call
                // on this stream; its name is NUL-terminated and copied here.
                unsafe { (CStr::from_ptr((*entry).d_name.as_ptr()), (*entry).d_type) };
            if name != c"." && name != c".." {
                return Some((name.to_owned(), kind == libc::DT_DIR));
            }
        }
    }

    fn rewind(&mut self) {
        // SAFETY: `self.0` is an open directory stream.
        unsafe { libc::rewinddir(self.0) };
    }
}

/// Gives the owner every access to `name` in `at` (not through a link), as
/// far as the system lets it.
fn unlock(at: c_int, name: &CStr) {
    // SAFETY: `name` is NUL-terminated; fchmodat has no memory effect.
    unsafe { libc::fchmodat(at, name.as_ptr(), 0o700, libc::AT_SYMLINK_NOFOLLOW) };
}

/// Removes the entry `name` of `at`: a file, a link or an empty directory.
fn remove(at: c_int, name: &CStr, directory: bool) -> io::Result<()> {
    // SAFETY: `name` is NUL-terminated; unlinkat has no other memory effect.
    let unlink = |flags| match unsafe { libc::unlinkat(at, name.as_ptr(), flags) } {
        0 => Ok(()),
        _ => Err(io::Error::last_os_error()),
    };
    let gone = |e: &io::Error| e.kind() == io::ErrorKind::NotFound;
    if !directory
        && unlink(0)
            .or_else(|e| if gone(&e) { Ok(()) } else { Err(e) })
            .is_ok()
    {
        return Ok(());
    }
    unlink(libc::AT_REMOVEDIR).or_else(|e| if gone(&e) { Ok(()) } else { Err(e) })
}

/// Moves the directory `name` of `from` to `to`, under a name of its own.
fn lift(from: c_int, name: &CStr, to: c_int, count: &mut u64) -> io::Result<()> {
    let mut locked = true;
    loop {
        *count += 1;
        let fresh = CString::new(format!(".procage-{count}"))?;
        // SAFETY: both names are NUL-terminated; renameat has no other
        // memory effect.
        if unsafe { libc::renameat(from, name.as_ptr(), to, fresh.as_ptr()) } == 0 {
            return Ok(());
        }
        let error = io::Error::last_os_error();
        match error.raw_os_error() {
            // The command used that name itself.
            Some(libc::ENOTEMPTY | libc::EEXIST | libc::ENOTDIR | libc::EISDIR) => {}
            // Moving a directory writes its `..`.
            Some(libc::EACCES) if locked => {
                locked = false;
                unlock(from, name);
            }
            _ => return Err(error),
        }
    }
}

/// Removes the directory `path` and everything in it, following no link and
/// crossing no depth it cannot bear. `TimedOut` when it is not done by
/// `deadline`; any other error says why something is left.
pub(crate) fn remove_tree(path: &Path, deadline: Option<Instant>) -> io::Result<()> {
    let name = CString::new(path.as_os_str().as_bytes())?;
    let at = libc::AT_FDCWD;
    // Most runs leave an empty directory.
    if remove(at, &name, true).is_ok() {
        return Ok(());
    }
    let mut top = Dir::open(at, &name)?;
    let to = top.fd();
    let mut count = 0;
    loop {
        let mut progress = false;
        while let Some((name, directory)) = top.next() {
            if deadline.is_some_and(|d| Instant::now() >= d) {
                return Err(io::ErrorKind::TimedOut.into());
            }
            if remove(to, &name, directory).is_ok() {
                progress = true;
                continue;
            }
            let Ok(mut dir) = Dir::open(to, &name) else {
                continue;
            };
            let from = dir.fd();
            while let Some((name, directory)) = dir.next() {
                if deadline.is_some_and(|d| Instant::now() >= d) {
                    return Err(io::ErrorKind::TimedOut.into());
                }
                progress |= remove(from, &name, directory).is_ok()
                    || lift(from, &name, to, &mut count).is_ok();
            }
            progress |= remove(to, &name, true).is_ok();
        }
        // Removing entries while listing can hide others from the listing.
        if !progress {
            return remove(at, &name, true);
        }
        top.rewind();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::{PermissionsExt, symlink};
    use std::time::Duration;

    fn scratch(name: &str) -> std::path::PathBuf {
        let dir = std::env::temp_dir().join(format!("procage-rm-{name}-{}", std::process::id()));
        std::fs::create_dir(&dir).unwrap();
        dir
    }

    /// std's own removal overflows this stack (and aborts the process).
    #[test]
    fn a_deep_tree_is_removed_on_a_small_stack() {
        let root = scratch("deep");
        let mut at = Dir::open(libc::AT_FDCWD, &c_path(&root)).unwrap();
        // The kernel's cost of a level grows with its depth on macOS.
        for _ in 0..700 {
            // SAFETY: a NUL-terminated name; no other memory effect.
            assert_eq!(unsafe { libc::mkdirat(at.fd(), c"d".as_ptr(), 0o700) }, 0);
            at = Dir::open(at.fd(), c"d").unwrap();
        }
        drop(at);
        let tree = root.clone();
        std::thread::Builder::new()
            .stack_size(64 * 1024)
            .spawn(move || remove_tree(&tree, None))
            .unwrap()
            .join()
            .unwrap()
            .unwrap();
        assert!(!root.exists());
    }

    fn c_path(path: &Path) -> CString {
        CString::new(path.as_os_str().as_bytes()).unwrap()
    }

    #[test]
    fn links_are_removed_and_never_followed() {
        let (root, outside) = (scratch("links"), scratch("outside"));
        std::fs::write(outside.join("kept"), "").unwrap();
        symlink(&outside, root.join("link")).unwrap();
        std::fs::create_dir_all(root.join("a/b/c")).unwrap();
        symlink(&outside, root.join("a/b/link")).unwrap();
        // Names the lifting uses, and a directory its owner closed.
        std::fs::create_dir_all(root.join(".procage-1/x")).unwrap();
        std::fs::write(root.join(".procage-2"), "").unwrap();
        for dir in ["a/b/c", "a/b", "a"] {
            std::fs::write(root.join(dir).join("file"), "").unwrap();
            let closed = std::fs::Permissions::from_mode(0o000);
            std::fs::set_permissions(root.join(dir), closed).unwrap();
        }
        remove_tree(&root, None).unwrap();
        assert!(!root.exists());
        assert!(outside.join("kept").exists());
        // The tree itself behind a link is not entered.
        symlink(&outside, &root).unwrap();
        assert!(remove_tree(&root, None).is_err());
        assert!(outside.join("kept").exists());
        std::fs::remove_file(&root).unwrap();
        std::fs::remove_dir_all(&outside).unwrap();
    }

    #[test]
    fn a_removal_past_its_deadline_says_so() {
        let root = scratch("late");
        std::fs::write(root.join("file"), "").unwrap();
        let late = remove_tree(&root, Some(Instant::now())).unwrap_err();
        assert_eq!(late.kind(), io::ErrorKind::TimedOut);
        let soon = Instant::now() + Duration::from_secs(60);
        remove_tree(&root, Some(soon)).unwrap();
        assert!(!root.exists());
    }
}
