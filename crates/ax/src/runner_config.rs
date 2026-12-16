//! Transport and persisted configuration shared by deployment and services.

pub(crate) mod transport;
#[cfg(windows)]
pub(crate) mod windows_config;
