#![forbid(unsafe_code)]
//! Application ownership over the public, composed Aster and Portal runtime.
//!
//! ax serves on the Aster Rust SDK. This crate keeps the one serving piece
//! the SDK does not provide, the handler concurrency bound
//! ([`HandlerLimit`]), ax's budget for the SDK's blocking pool
//! ([`configure_blocking_pool`]), plus ax's authority value schemas and
//! ticket helpers.

pub mod authority;
mod blocking_pool;
pub use blocking_pool::{blocking_pool_config, configure_blocking_pool};
mod handler_limit;
pub use handler_limit::{Bounded, HandlerLimit, MAX_CONCURRENT_CALLS};

/// The Aster Rust SDK.
pub use aster as sdk;
/// Portal transfer over the SDK's runtime, connections and calls.
#[cfg(feature = "transfer")]
pub use portal_transfer_sdk as transfer;

#[cfg(feature = "test-support")]
pub mod test_support;
