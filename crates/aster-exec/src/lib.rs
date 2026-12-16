#![deny(missing_docs)]
//! Durable local job supervision and the Exec v1 service.
//!
//! With the `service` feature, hosts compose a supervisor, enrolled-caller
//! authorization, a request ledger and an audit sink. The wire types live in
//! `aster-exec-contract` and are re-exported as [`contract`].

/// Milliseconds since the Unix epoch. A clock set before the epoch reads 0.
pub fn unix_millis() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis()
        .try_into()
        .unwrap_or(u64::MAX)
}

/// Recover a standard-library mutex poisoned by a panicking holder. The
/// guarded data is structurally intact; poisoning only records that a panic
/// happened while the lock was held. Every std-mutex lock site in this crate
/// uses this one policy (the workspace helper in `ax-platform` is the same
/// function for crates that depend on it): recover and continue. Never unwrap
/// and never skip silently; a drop handler that skips would leak its slot.
pub(crate) fn unpoisoned<T>(result: std::sync::LockResult<T>) -> T {
    result.unwrap_or_else(std::sync::PoisonError::into_inner)
}

/// The calling process's effective user id. The mirror of
/// `ax_platform::euid` for crates on this side of the workspace's
/// crate-direction barrier: aster-exec is published independently of
/// ax-platform, so it wraps the same two libc calls itself instead of
/// adding a dependency edge.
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

/// Classify one `getsockopt(SO_PEERCRED)` answer. A failed call reports the
/// OS error; a successful call that filled fewer bytes than a full `ucred`
/// is named explicitly instead of reporting a stale errno from an unrelated
/// earlier call. `expected` is the caller's buffer size (the size of the
/// platform `ucred`). The call sites are the Linux-only supervisor and
/// helper peer checks.
#[cfg(unix)]
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
pub(crate) fn peer_credential_error(
    result: libc::c_int,
    received: libc::socklen_t,
    expected: usize,
) -> std::io::Result<()> {
    if result != 0 {
        return Err(std::io::Error::last_os_error());
    }
    if received as usize != expected {
        return Err(std::io::Error::other(format!(
            "peer credential length mismatch: got {received} bytes, expected {expected}"
        )));
    }
    Ok(())
}

#[cfg(feature = "policy")]
pub mod authorization;
#[cfg(feature = "service")]
pub mod compose;
pub use aster_exec_contract as contract;
pub mod executable;
pub mod ledger;
#[cfg(feature = "service")]
pub mod native_authority;
#[cfg(feature = "policy")]
pub mod policy;
#[cfg(feature = "service")]
pub mod service;
pub mod spool;
pub mod state;
#[cfg(feature = "telemetry")]
pub mod telemetry;

#[cfg(target_os = "linux")]
pub mod linux_cgroup;
#[cfg(target_os = "linux")]
pub mod linux_supervisor;
#[cfg(any(target_os = "linux", target_os = "macos"))]
pub mod local_control;
#[cfg(target_os = "linux")]
pub mod systemd_unit;

#[cfg(target_os = "linux")]
pub mod linux_helper;

#[cfg(all(target_os = "linux", feature = "service"))]
pub mod linux_adapter;

#[cfg(target_os = "linux")]
mod linux_watch;

#[cfg(target_os = "linux")]
mod linux_wake;

#[cfg(all(target_os = "macos", feature = "service"))]
pub mod macos_runtime;
#[cfg(target_os = "macos")]
pub mod macos_supervisor;

#[cfg(target_os = "macos")]
pub mod launchd;

#[cfg(any(target_os = "linux", target_os = "macos"))]
mod unix_supervisor;

#[cfg(target_os = "macos")]
mod macos_lifetime;

#[cfg(any(target_os = "linux", all(target_os = "macos", feature = "service")))]
mod job_id;

mod helper_permit;
