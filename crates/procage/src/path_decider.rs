//! The caller's answer for one refused open (`CageOptions::with_path_decider`).

use std::fmt;
use std::panic::{RefUnwindSafe, UnwindSafe};
use std::path::PathBuf;

/// What a [`PathRequest`] asks for.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum PathAccess {
    /// Reading a file, or listing a directory.
    Read,
    /// Writing a file, or making it.
    Write,
    /// Both, through one descriptor.
    ReadWrite,
}

impl PathAccess {
    /// `"read"`, `"write"` or `"read-write"` (the bindings' spelling).
    pub fn as_str(self) -> &'static str {
        match self {
            PathAccess::Read => "read",
            PathAccess::Write => "write",
            PathAccess::ReadWrite => "read-write",
        }
    }
}

impl fmt::Display for PathAccess {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// One open the policy does not grant, as a [`DecidePath`] sees it.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub struct PathRequest {
    /// The file's real path: absolute, every symbolic link resolved.
    pub path: PathBuf,
    /// What the open asks for.
    pub access: PathAccess,
    /// Whether the open would make the file (it does not exist).
    pub creates: bool,
    /// The run: [`Child::id`](crate::Child::id).
    pub run: u32,
}

impl PathRequest {
    /// A request, for testing a decider.
    pub fn new(path: impl Into<PathBuf>, access: PathAccess, creates: bool, run: u32) -> Self {
        PathRequest {
            path: path.into(),
            access,
            creates,
            run,
        }
    }
}

/// The caller's decision for an open the policy does not grant.
///
/// Called on a thread of its own while the open waits; it may block, which
/// holds only the opens waiting for this path. There is no time limit but
/// the caller's. Any closure `Fn(&PathRequest) -> bool` is a `DecidePath`.
/// Wrap state that is not unwind safe in `AssertUnwindSafe`.
pub trait DecidePath: Send + Sync + RefUnwindSafe + UnwindSafe + 'static {
    /// `Ok(true)` opens the file for the run, and again whenever it asks for
    /// the same path and access; `Ok(false)` refuses it for the rest of the
    /// run; `Err(why)` is a decision that failed: the open is refused, and
    /// the next one asks again.
    fn decide(&self, request: &PathRequest) -> Result<bool, String>;
}

impl<F> DecidePath for F
where
    F: Fn(&PathRequest) -> bool + Send + Sync + RefUnwindSafe + UnwindSafe + 'static,
{
    fn decide(&self, request: &PathRequest) -> Result<bool, String> {
        Ok(self(request))
    }
}

/// A path decider, shared by the options' clones and the cage's runs.
#[derive(Clone)]
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
pub(crate) struct PathDecider(pub(crate) std::sync::Arc<dyn DecidePath>);

impl fmt::Debug for PathDecider {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("PathDecider")
    }
}
