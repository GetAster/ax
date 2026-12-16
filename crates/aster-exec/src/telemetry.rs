//! Process logging. Application events go to stderr through this crate's
//! `tracing` subscriber. The Aster library writes its own events to stderr
//! through the sink its first runtime installs from `ASTER_LOG_STDERR` and
//! `ASTER_LOG` (`aster_runtime_new` in aster-rpc `ffi/src/lib.rs`; later
//! runtimes do not reread them). [`library_log_defaults`] names the values a
//! process should put in its environment before then.
use std::sync::OnceLock;
use tracing_subscriber::{layer::SubscriberExt, util::SubscriberInitExt};

/// Turns the library's stderr sink on, and this crate's stderr layer off when
/// falsy.
pub const STDERR_VARIABLE: &str = "ASTER_LOG_STDERR";
/// `EnvFilter` directives for both the library's sink and this crate's.
pub const FILTER_VARIABLE: &str = "ASTER_LOG";

const SERVICE_FILTER: &str = "warn,aster=info,ax=info";
/// `aster::otel=warn` keeps the library's "stderr logging enabled" line, which
/// the previous native pipeline did not print, out of a command's stderr.
const COMMAND_FILTER: &str = "warn,aster=info,ax=info,\
aster::otel=warn,\
aster_transport_core::node_clock=warn,\
iroh_docs::engine::state=error,\
iroh_docs::protocol=error";
type Result<T> = std::result::Result<T, Box<dyn std::error::Error + Send + Sync>>;

/// The library sink settings this process supplies because its environment
/// leaves them unset; a variable that is set, even empty, is the operator's.
///
/// Both kinds of process turn the sink on. A command also names its filter.
/// A service leaves `ASTER_LOG` unset: the library's default (`warn,aster=info`)
/// is the service filter for every library target, and an unset filter is not
/// inherited by the commands a launched harness runs, which pick their own.
pub fn library_log_defaults(service: bool) -> Vec<(&'static str, &'static str)> {
    let mut defaults = vec![(STDERR_VARIABLE, "1")];
    if !service {
        defaults.push((FILTER_VARIABLE, COMMAND_FILTER));
    }
    defaults.retain(|(name, _)| std::env::var_os(name).is_none());
    defaults
}

/// Initialize logging for a long-lived service process.
pub fn init(service: &str) -> Result<()> {
    start(service, SERVICE_FILTER)
}

/// Initialize logging for one command without decorating its result stream.
pub fn init_for_command(service: &str) -> Result<()> {
    start(service, COMMAND_FILTER)
}

fn start(service: &str, filter: &str) -> Result<()> {
    // One global subscriber per process; a second call reports the first
    // call's outcome.
    static APPLICATION_LOGS: OnceLock<std::result::Result<(), String>> = OnceLock::new();
    let configured = APPLICATION_LOGS.get_or_init(|| {
        let filter = std::env::var(FILTER_VARIABLE).unwrap_or_else(|_| filter.into());
        let stderr = std::env::var(STDERR_VARIABLE)
            .map(|value| {
                matches!(
                    value.trim().to_ascii_lowercase().as_str(),
                    "1" | "true" | "yes" | "on"
                )
            })
            .unwrap_or(true);
        let filter = tracing_subscriber::EnvFilter::try_new(filter).map_err(|e| e.to_string())?;
        tracing_subscriber::registry()
            .with(filter)
            .with(stderr.then(|| tracing_subscriber::fmt::layer().with_writer(std::io::stderr)))
            .try_init()
            .map_err(|e| e.to_string())
    });
    if let Err(error) = configured {
        return Err(error.clone().into());
    }
    tracing::debug!(target: "aster::exec", service, "observability initialized");
    Ok(())
}
