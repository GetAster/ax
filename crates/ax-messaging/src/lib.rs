#![deny(missing_docs)]
//! AgentXchange's internal messaging engine and local supervision adapter.

#[cfg(any(unix, windows))]
pub mod local_audit;
pub mod messaging;

pub(crate) use ax_platform::{self as platform, files};

const VERSION: &str = match option_env!("AX_BUILD_VERSION") {
    Some(version) => version,
    None => env!("CARGO_PKG_VERSION"),
};
