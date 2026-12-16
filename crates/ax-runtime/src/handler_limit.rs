//! The bound on how many request handlers one server runs at once (GAP-16).
//!
//! The SDK spawns one task per routed call and has no handler limit of its
//! own (`aster-sdk/src/rpc/runtime.rs`, `on_call`). ax's cabi dispatcher ran
//! each handler behind one semaphore of [`MAX_CONCURRENT_CALLS`] permits, and
//! a call above the limit waited for a permit inside its spawned task. This
//! keeps that behaviour as a [`ServiceDispatch`] wrapper: [`HandlerLimit`] is
//! the one semaphore of a server, and [`HandlerLimit::bound`] wraps each
//! service (or each session instance) registered on it.
//!
//! What a call above the limit experiences is unchanged from the cabi
//! dispatcher: it **waits**, holding its routed call, until a running handler
//! ends. It is not refused. The library still owns the call while it waits:
//! the caller's deadline, a peer cancel and a server drain or shutdown end it
//! exactly as they end a running handler, because the SDK aborts the call's
//! task on its cancel event or when it stops (`runtime.rs`, `Live::cancel`),
//! and waiting on the semaphore is cancel-safe. Refusing instead would answer
//! a status that callers do not retry (the exec client retries only 4 and 14)
//! where the cabi dispatcher answered nothing until a handler ended.
//!
//! Waiting counts against the call's deadline and against a server's
//! `handler_timeout`, both measured by the library from routing, as before.

use std::sync::Arc;

use tokio::sync::Semaphore;

use crate::sdk::rpc::{
    Call, CapabilityRequirement, ContractArtifacts, RawDescriptor, ServiceDispatch,
};

/// Most request handlers one server runs at once. Calls above the limit wait
/// for a permit, so a flood of open calls cannot grow handlers without bound.
pub const MAX_CONCURRENT_CALLS: usize = 128;

/// One server's handler permits. Create one per server, and wrap every
/// service registered on that server, shared or session-scoped, with
/// [`bound`](Self::bound) from the same value (clones share the permits).
#[derive(Clone)]
pub struct HandlerLimit {
    permits: Arc<Semaphore>,
}

impl Default for HandlerLimit {
    fn default() -> Self {
        Self::new()
    }
}

impl HandlerLimit {
    /// [`MAX_CONCURRENT_CALLS`] permits.
    pub fn new() -> Self {
        Self::with_permits(MAX_CONCURRENT_CALLS)
    }

    pub(crate) fn with_permits(permits: usize) -> Self {
        Self {
            permits: Arc::new(Semaphore::new(permits)),
        }
    }

    /// `service`, run behind this server's permits. For a session-scoped
    /// service, call it inside the session factory:
    /// `register_session(move || limit.bound(Service::new(..)))`; every
    /// session instance then shares the server's permits.
    pub fn bound<S: ServiceDispatch>(&self, service: S) -> Bounded<S> {
        Bounded {
            service,
            permits: self.permits.clone(),
        }
    }
}

/// A service whose `dispatch` runs only while it holds one of its server's
/// handler permits. Every other trait method is the wrapped service's.
pub struct Bounded<S> {
    service: S,
    permits: Arc<Semaphore>,
}

#[crate::sdk::rpc::async_trait]
impl<S: ServiceDispatch> ServiceDispatch for Bounded<S> {
    fn name(&self) -> &str {
        self.service.name()
    }
    fn version(&self) -> i32 {
        self.service.version()
    }
    fn methods(&self) -> &[&str] {
        self.service.methods()
    }
    fn service_requires(&self) -> Option<CapabilityRequirement> {
        self.service.service_requires()
    }
    fn method_requires(&self, method: &str) -> Option<CapabilityRequirement> {
        self.service.method_requires(method)
    }
    fn response_buffer_bytes(&self, method: &str) -> Option<usize> {
        self.service.response_buffer_bytes(method)
    }
    fn contract_artifacts(&self) -> Option<ContractArtifacts> {
        self.service.contract_artifacts()
    }
    fn raw_descriptor(&self) -> Option<RawDescriptor> {
        self.service.raw_descriptor()
    }
    async fn dispatch(&self, method: &str, call: Call) {
        // The semaphore is never closed. Dropping `call` here would abandon
        // it (INTERNAL "handler dropped call"), as the cabi dispatcher's
        // closed-semaphore arm ended the call without an answer.
        let Ok(_permit) = self.permits.acquire().await else {
            return;
        };
        self.service.dispatch(method, call).await;
    }
}
