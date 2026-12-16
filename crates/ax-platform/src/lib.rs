#![deny(missing_docs)]
//! Operating-system identity and local-endpoint primitives.
//!
//! Messaging admission compares the operating-system account that owns a local
//! endpoint with the account allowed to use it. Unix expresses that account as
//! a numeric uid (with gid and an optional account name); Windows expresses it
//! as a Security Identifier and never as a numeric UID. The
//! [`principal::PlatformPrincipal`] type carries both halves so configuration,
//! discovery and admission code do not assume Unix.
//!
//! This module also owns the small amount of Windows security-descriptor and
//! token logic the local named-pipe transport needs. The descriptor *policy*
//! is a pure string transform so it is unit-tested on every platform; only the
//! FFI calls that turn policy into an OS handle are `cfg(windows)`.

mod error;
pub use error::{Error, ErrorKind, Result};

pub mod files;
pub mod principal;
pub mod private;
pub mod windows;

#[cfg(feature = "test-support")]
#[doc(hidden)]
pub mod test_fixtures;

use std::path::Path;

/// The calling process's effective user id. Wrapped so call sites need no
/// `unsafe`: `geteuid` is async-signal-safe, has no preconditions and cannot
/// fail, so the call is safe to expose as a plain function.
#[cfg(unix)]
pub fn euid() -> libc::uid_t {
    // SAFETY: geteuid has no preconditions and returns the calling process's
    // effective user id; nothing about the call can violate memory safety.
    unsafe { libc::geteuid() }
}

/// The calling process's effective group id; the counterpart of [`euid`].
#[cfg(unix)]
pub fn egid() -> libc::gid_t {
    // SAFETY: getegid has no preconditions and returns the calling process's
    // effective group id; nothing about the call can violate memory safety.
    unsafe { libc::getegid() }
}

/// Whether a path is absolute in Windows terms.
///
/// The owner of a Windows deployment is normally Linux or macOS, where
/// `Path::is_absolute` rejects every legitimate Windows path (`C:\...` is a
/// relative path on POSIX). Validation that concerns the *target* uses this
/// check so a host path is judged by the host's rules, never the owner's.
pub fn is_windows_absolute(path: &Path) -> bool {
    let text = path.to_string_lossy();
    let bytes = text.as_bytes();
    let drive_root = bytes.len() >= 3
        && bytes[0].is_ascii_alphabetic()
        && bytes[1] == b':'
        && (bytes[2] == b'\\' || bytes[2] == b'/');
    drive_root || text.starts_with(r"\\") || text.starts_with("//")
}

/// Recover a standard-library mutex poisoned by a panicking holder. The
/// guarded data is structurally intact; poisoning only records that a panic
/// happened while the lock was held. Every std-mutex lock site in this
/// workspace uses this one policy: recover and continue. Never unwrap (a
/// panic in one holder must not crash an unrelated caller) and never skip
/// silently (a drop handler that skips would leak its slot).
pub fn unpoisoned<T>(result: std::sync::LockResult<T>) -> T {
    result.unwrap_or_else(std::sync::PoisonError::into_inner)
}

/// Windows supervision primitives for the hidden `test-support` surface.
/// The production user is the Exec supervisor, which owns the kill-on-close
/// job. Feature-gated like every other test-only module in this workspace.
#[cfg(all(windows, feature = "test-support"))]
#[doc(hidden)]
pub mod windows_test_support {
    pub use crate::windows::{
        JobObject, assign_process_to_job, create_kill_on_close_job, terminate_job,
    };
}
