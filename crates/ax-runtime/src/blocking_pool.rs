//! The SDK blocking pool's budget for an ax process.
//!
//! The SDK runs each unary call, each session close and each drain on a
//! thread of its blocking pool while the call waits for the peer, and admits
//! at most `call_slots` such calls per runtime and `max_calls` per process
//! (`aster-sdk/src/bridge/pool.rs`, `PoolConfig::default`: 16 and 64). A
//! call above the budget waits in a queue, and its deadline only starts once
//! it leaves the queue. Server streams (`watch`) hold no slot: their reads
//! wait on the runtime's event poll.
//!
//! The C ABI client ax deployed ran every unary call on a thread of its own,
//! so calls to one runner never waited for calls to another. The library
//! still bounds the calls in flight on one connection (its pooled streams),
//! for both bindings. Under the SDK's default, sixteen calls parked on one
//! stalled runner (eight in flight and eight waiting for a stream) hold every
//! slot of the broker's runtime, and a call to any other runner, or a
//! messaging forward on the same runtime, waits for them to time out.
//!
//! An ax process serves on one runtime, and that server runs at most
//! [`MAX_CONCURRENT_CALLS`] handlers, each of
//! which may itself wait on the call lane (a local principal's admission
//! check). The budget is therefore that many parked calls per runtime and in
//! the process. Threads start only for calls that wait and exit when idle.

use crate::MAX_CONCURRENT_CALLS;
use crate::sdk::{PoolConfig, configure_blocking_pool as configure};

/// The pool budget [`configure_blocking_pool`] installs.
pub fn blocking_pool_config() -> PoolConfig {
    PoolConfig {
        call_slots: MAX_CONCURRENT_CALLS,
        max_calls: MAX_CONCURRENT_CALLS,
        ..PoolConfig::default()
    }
}

/// Install ax's budget for the SDK's blocking pool. Call it once at process
/// start, before the first runtime exists. It replaces the SDK's defaults,
/// and the `ASTER_SDK_BLOCKING_*` environment overrides the SDK read.
pub fn configure_blocking_pool() -> anyhow::Result<()> {
    Ok(configure(blocking_pool_config())?)
}
