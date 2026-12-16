//! Shared exponential-backoff policy for network-facing recovery loops.
//!
//! The managed host must not spin or restart-loop when the network is down:
//! transient failures retry with exponential backoff capped at five minutes
//! and deterministic sub-second jitter, so synchronized retries do not bunch.

use std::time::Duration;

pub(crate) const BACKOFF_BASE: Duration = Duration::from_secs(1);
pub(crate) const BACKOFF_CAP: Duration = Duration::from_secs(300);

/// Delay before the next retry of a loop that has failed `attempt` times in a
/// row (attempt starts at 1). Doubles each attempt up to [`BACKOFF_CAP`], plus
/// a deterministic jitter in [0, 997) ms so restarted services do not retry
/// in lockstep.
pub(crate) fn backoff_delay(attempt: u32) -> Duration {
    let seconds = BACKOFF_BASE.as_secs() << (attempt.saturating_sub(1)).min(8);
    let delay = Duration::from_secs(seconds).min(BACKOFF_CAP);
    let jitter = Duration::from_millis((attempt as u64 * 137) % 997);
    delay + jitter
}
