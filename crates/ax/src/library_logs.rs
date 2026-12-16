//! Defaults for the Aster library's stderr log sink, set by the CLI entry
//! before the first runtime and withheld from `ax` children it starts.

use std::sync::OnceLock;

/// The library log variables this process put in its own environment.
static LIBRARY_LOG_DEFAULTS: OnceLock<Vec<&'static str>> = OnceLock::new();

/// Give the Aster library's stderr sink this process's defaults. The library
/// reads them once, when the first runtime is created on the dispatch thread.
pub(crate) fn set_library_log_defaults(service: bool) {
    let defaults = aster_exec::telemetry::library_log_defaults(service);
    for (name, value) in &defaults {
        // SAFETY: called on the main thread before the dispatch thread is
        // spawned, so no other thread exists to read or write the
        // environment: parsing and `Ctx::new` start none, Rust's runtime
        // starts none, and the Aster library starts its threads only when a
        // runtime is created on the dispatch thread.
        unsafe { std::env::set_var(name, value) };
    }
    let _ = LIBRARY_LOG_DEFAULTS.set(defaults.into_iter().map(|(name, _)| name).collect());
}

/// Start an `ax` child without the library log defaults this process set, so
/// it chooses its own: a service started by a command must not log with the
/// command's filter. Values the operator set are inherited as before.
pub(crate) fn without_library_log_defaults(
    command: &mut std::process::Command,
) -> &mut std::process::Command {
    for name in LIBRARY_LOG_DEFAULTS.get().into_iter().flatten() {
        command.env_remove(name);
    }
    command
}
