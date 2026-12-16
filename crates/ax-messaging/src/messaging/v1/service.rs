//! Session-scoped RPC dispatch for the `ax.agent-messaging` v1 service.
//!
//! Admission requires no delegated `on_behalf_of` call, a session, an
//! authenticated transport, an enrolled peer and evidence issued by this
//! host's trusted root. The removed experimental `ax.messaging` service is not
//! registered anywhere; this is the only peer messaging surface.
//!
//! The service decodes only v1 request types. An experimental envelope or
//! request body fails to parse into [`SendRequest`] or one of the other v1
//! requests; there is no fallback and no reinterpretation.

use anyhow::{Result, anyhow, ensure};
use ax_runtime::sdk::enrollment::Enrollment;
use ax_runtime::sdk::rpc::{
    Call, CallContext, RawDescriptor, RawMethod, RpcStatus, ServiceDispatch, StatusCode,
    async_trait,
};
use ax_runtime::{Bounded, HandlerLimit};
use serde::de::DeserializeOwned;
use serde_json::Value;
use tokio::sync::Mutex;

use crate::messaging::keys::PublicKey;

use super::Capabilities;
use super::exchange::DirectoryPageRequest;
use super::host::V1MessagingHost;
use super::observation::DispositionObservationRequest;
use super::rpc::{
    CancelRequest, CapabilitiesRequest, FetchRequest, ReplyRequest, SendRequest, StatusRequest,
    V1Error, V1Result,
};

/// RPC service name. Deliberately different from the removed experimental
/// `ax.messaging` service so an old peer can never be mistaken for v1.
pub(crate) const SERVICE: &str = super::SERVICE;

/// Session-scoped v1 service. One instance observes one session caller.
pub struct V1MessagingService {
    host: V1MessagingHost,
    enrollment: Enrollment,
    peer: Mutex<Option<PublicKey>>,
}

impl V1MessagingService {
    pub(crate) fn new(host: V1MessagingHost, enrollment: Enrollment) -> Self {
        Self {
            host,
            enrollment,
            peer: Mutex::new(None),
        }
    }

    /// The session factory that serves the messaging v1 peer operations on
    /// an enrolled server, behind that server's handler bound:
    /// `register_session(V1MessagingService::sessions(host, enrollment, limit))`
    /// on the server or on its deferred surface. Each session gets a fresh
    /// instance, which keeps the first admitted caller of that session.
    ///
    /// The enrollment is the server's own (`AsterServer::enrollment`), which
    /// exists only once the server has started, so a daemon registers this
    /// on a deferred surface it activates after start.
    pub fn sessions(
        host: V1MessagingHost,
        enrollment: Enrollment,
        limit: HandlerLimit,
    ) -> impl Fn() -> Bounded<Self> + Send + Sync + 'static {
        move || limit.bound(Self::new(host.clone(), enrollment.clone()))
    }

    async fn admitted(&self, context: &CallContext) -> Result<PublicKey> {
        // The SDK reads the library's on-behalf-of flag into the verified
        // forwarded identity, and gives a forwarded call a principal other
        // than its transport peer; either marks a delegated call.
        admission_preconditions(
            context.on_behalf_of().is_some() || context.principal() != context.peer(),
            context.session_id().is_some(),
            context.provenance().is_authenticated(),
        )?;
        let key: [u8; 32] = hex::decode(context.peer())?
            .try_into()
            .map_err(|_| anyhow!("messaging peer must be a 32-byte public key"))?;
        self.enrollment
            .check_peer(&key)
            .await
            .map_err(|error| anyhow!("{error}"))?;
        let evidence = self
            .enrollment
            .peer_claims(&key)?
            .ok_or_else(|| anyhow!("messaging peer has no admission evidence"))?;
        ensure!(
            evidence.root == self.host.root().0,
            "same-root messaging caller required"
        );
        let peer = PublicKey(key);
        let mut observed = self.peer.lock().await;
        ensure!(
            observed.is_none_or(|old| old == peer),
            "session caller changed"
        );
        *observed = Some(peer);
        Ok(peer)
    }
}

impl V1MessagingService {
    async fn handle(&self, method: &str, peer: PublicKey, request: &[u8]) -> V1Result<Value> {
        handle(&self.host, method, peer, request).await
    }
}

/// One admitted v1 operation on `host` for the session caller `peer`.
async fn handle(
    host: &V1MessagingHost,
    method: &str,
    peer: PublicKey,
    request: &[u8],
) -> V1Result<Value> {
    match method {
        "capabilities" => {
            let _: CapabilitiesRequest = decode(request)?;
            encode(Capabilities::v1())
        }
        "send" => {
            let request: SendRequest = decode(request)?;
            encode(host.accept(peer, request).await?)
        }
        "status" => {
            let request: StatusRequest = decode(request)?;
            encode(host.status(peer, request).await?)
        }
        "cancel" => {
            let request: CancelRequest = decode(request)?;
            encode(host.cancel(peer, request).await?)
        }
        "fetch" => {
            let request: FetchRequest = decode(request)?;
            encode(host.fetch(peer, request).await?)
        }
        "reply" => {
            let request: ReplyRequest = decode(request)?;
            encode(host.reply(peer, request).await?)
        }
        "directory_page" => {
            let request: DirectoryPageRequest = decode(request)?;
            // The wire request names only a cursor; the session peer's own
            // directory is the target. A replica never asks this service
            // for another node's rows.
            encode(
                host.directory_page(peer, host.node(), request.since_sequence, request.limit)
                    .await?,
            )
        }
        "disposition_observation" => {
            let request: DispositionObservationRequest = decode(request)?;
            // The authenticated session peer is the author proof; no key
            // in the request can name another author's messages.
            encode(host.disposition_observation(peer, request).await?)
        }
        other => Err(V1Error::rejected(anyhow!(
            "unknown messaging v1 method {other}"
        ))),
    }
}

/// Preconditions checked before any enrollment lookup. Kept separate so the
/// delegated, session and transport rules are testable without a live node.
fn admission_preconditions(delegated: bool, has_session: bool, authenticated: bool) -> Result<()> {
    ensure!(!delegated, "direct enrolled messaging caller required");
    ensure!(has_session, "messaging session required");
    ensure!(authenticated, "authenticated transport required");
    Ok(())
}

fn decode<T: DeserializeOwned>(request: &[u8]) -> V1Result<T> {
    serde_json::from_slice(request)
        .map_err(|error| V1Error::rejected(anyhow!("invalid messaging v1 request: {error}")))
}

fn encode<T: serde::Serialize>(value: T) -> V1Result<Value> {
    serde_json::to_value(value).map_err(V1Error::rejected)
}

const METHODS: &[&str] = &[
    "capabilities",
    "send",
    "status",
    "cancel",
    "fetch",
    "reply",
    "directory_page",
    "disposition_observation",
];

/// The raw-payload registration of messaging v1: eight unary methods in the
/// wire contract's (and the library's index) order, Iroh-only admission, no
/// frame bound, default timeout, requirement, response buffer or contract of
/// their own. Equivalent to the JSON registration the deployed release
/// builds (`ax.agent-messaging` v1, session scope; the scope is the
/// registration's, `register_session`).
fn raw_descriptor() -> RawDescriptor {
    METHODS
        .iter()
        .fold(RawDescriptor::new().iroh_only(true), |descriptor, name| {
            descriptor.method(RawMethod::unary(*name))
        })
}

#[async_trait]
impl ServiceDispatch for V1MessagingService {
    fn name(&self) -> &str {
        SERVICE
    }
    fn version(&self) -> i32 {
        super::VERSION as i32
    }
    fn methods(&self) -> &[&str] {
        METHODS
    }
    fn raw_descriptor(&self) -> Option<RawDescriptor> {
        Some(raw_descriptor())
    }
    async fn dispatch(&self, method: &str, mut call: Call) {
        // A unary call carries exactly one request; admission is checked
        // once it has arrived, immediately before any host operation.
        let request = call.recv_request().await.unwrap_or_default();
        let peer = match self.admitted(call.context()).await {
            Ok(peer) => peer,
            Err(error) => {
                let _ = call
                    .finish(&RpcStatus::error(
                        StatusCode::PermissionDenied,
                        error.to_string(),
                    ))
                    .await;
                return;
            }
        };
        let result = self.handle(method, peer, &request).await;
        match serde_json::to_vec(&result) {
            Ok(bytes) => {
                let _ = call.respond(bytes, &RpcStatus::ok()).await;
            }
            Err(_) => {
                let _ = call
                    .finish(&RpcStatus::error(
                        StatusCode::Internal,
                        "messaging response encoding failed",
                    ))
                    .await;
            }
        }
    }
}
