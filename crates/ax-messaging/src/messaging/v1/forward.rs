//! Sender-side peer forwarding and directory pull scheduling for messaging v1.
//!
//! A queued outgoing message is handed to the destination node over the
//! enrolled same-root peer RPC surface. The forwarder owns no durable state:
//! it re-reads retained records, capability-gates each peer before the first
//! send, and commits every transition through the host. Possible submission is
//! recorded durably before the network call, so a lost receipt never leaves
//! the sender claiming the message is still local; retrying the same signed
//! envelope is idempotent at the destination and reconciles that uncertainty.
//! It is woken by committed work, by peer connection changes and by a bounded
//! tick that catches missed hints (a timer is not periodic agent prompting).
//! Every attempt is bounded by a per-peer exponential backoff capped at
//! `FORWARD_RETRY_MAX_MS`; the forwarding window is the three-day retained
//! limit in the plan, and an expired message becomes terminally unaccepted
//! instead of being sent or silently dropped. A cancellation committed after
//! a possible submission stops payload forwarding and is delivered to the
//! destination: the row becomes terminally cancelled when the peer
//! acknowledges it, and a destination that already delivered the message
//! settles it as forwarded with the fetched transport state. A confirmation
//! is dialed for even after the window expires; only an expired window with no
//! confirmation settles the row as unaccepted with the signed request
//! retained.
//!
//! Pull scheduling uses the same peer map and the same backoff: a peer counted
//! as connected by the daemon's RPC server is pulled from the durable
//! `DirectoryCursor` until the owning node
//! reports no more changes. A disconnect stops pull attempts and leaves the
//! cursor in place. A pull that stopped after committing a page leaves the
//! owning node marked incomplete until a later pull reaches the end of its
//! history; name resolution resumes that exchange before deciding. Local
//! descriptor changes are not pushed to connected peers: the owning node's
//! next pull (on connection, tick or explicit refresh) observes them, which
//! keeps the exchange pull-driven and avoids a second replication path.
//!
//! Only the owning node serves its own directory; there is no replica-to-
//! replica relay. A pull request therefore names the connected peer as the
//! owning node too.
//!
//! Observation relay shares the same sequential task, wake sources and
//! per-peer backoff. One pass groups the sender's
//! forwarded-without-observation rows by destination node and sends one
//! bounded `DispositionObservationRequest` per peer. A peer whose advertised
//! capabilities lack `Operation::DispositionObservation` is skipped without
//! recording a forwarding obstacle; a rejection is never cached, so the next
//! check after the shared backoff observes an upgrade. Observation failures
//! share the backoff but never touch [`ForwardingBlocked`] and never re-send:
//! only `PeerForwarder::forward_pass` selects envelopes, and it selects the
//! queued `Retained`/`Submitting` rows, so an observation pass structurally
//! cannot submit an envelope.
//!
//! There is no separate durable observation cursor. The sender's durable
//! work set is the set of `Forwarded` `OutgoingState` rows it already
//! retains; a terminal disposition is unique per message and idempotent to
//! apply, so a restart recovers observation by re-reading those rows. The
//! three-day forwarding window bounds transfer responsibility, not
//! observation: polling continues at its own backoff-capped rate until the
//! disposition is observed or the retained row is pruned by the 30-day
//! retention pass. A `Pending` answer is not a settled message, so it never
//! resets that schedule, and observation never re-arms the send/pull backoff:
//! an interactively fetched message that stays pending cannot starve
//! forwarding or directory pull for its peer.
//!
//! The same task also runs the store's retention pass once an hour: detailed
//! events and terminal records older than 30 days are pruned, while unfinished
//! forwarding work, active processing and un-fetched mail are kept. It is
//! started whenever a v1 host exists, including a local-only host with no
//! outbound peer transport, so the store is bounded even when forwarding is
//! unavailable.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use anyhow::{Context, Result, anyhow, ensure};
use ax_runtime::sdk::rpc::{AsterServer, PeerEvent, PeerEventReceiver, PeerSnapshot, RpcSession};
use ax_runtime::sdk::{Node, NodeAddr, NodeId};
use tokio::sync::{Mutex, Notify, broadcast::error::RecvError, watch};

use crate::messaging::keys::PublicKey;

use super::exchange::{
    DirectoryPageRequest, DirectoryPageResponse, MAX_DIRECTORY_PAGE_CHANGES, call_directory_page,
};
use super::host::{V1MessagingHost, forwarding_deadline, message_of};
use super::local::{ForwardingBlocked, OutgoingState, OutgoingStateKind};
use super::message::{Destination, Message};
use super::observation::{
    DispositionObservationEntry, DispositionObservationRequest, DispositionObservationResponse,
    MAX_OBSERVATION_MESSAGE_IDS, call_disposition_observation, observation_supported,
};
use super::records::{ConversationEntry, MailboxKey, OwnerKey};
use super::rpc::{
    CancelCallError, CancelRequest, CancelResult, SendCallError, SendReceipt, SendRequest,
    call_cancel, call_capabilities, call_send,
};
use super::signing::Signed;
use super::store::RecordReadError;
use super::{Capabilities, UpdateRequired, require_peer_v1};

/// Concrete diagnostic when the forwarder is composed without an outbound
/// peer transport. A Windows host that was not provisioned with peer
/// transport configuration reports it, and a remote CLI send asks the running
/// host first and fails with the same text instead of pretending a retained
/// message can leave the machine.
pub const NO_PEER_TRANSPORT: &str = "no outbound messaging peer transport is available";

/// Default first retry delay after a failed peer operation.
pub(crate) const FORWARD_RETRY_BASE_MS: u64 = 30_000;
/// Default cap for the per-peer exponential retry delay.
pub(crate) const FORWARD_RETRY_MAX_MS: u64 = 300_000;
/// Default bounded tick that catches a missed wake hint.
pub(crate) const DEFAULT_FORWARD_TICK_MS: u64 = 5_000;
/// Interval between store retention passes. The first pass runs when the
/// daemon starts; terminal records and detailed events older than 30 days are
/// removed, live work is not.
pub(crate) const MAINTENANCE_INTERVAL_MS: u64 = 60 * 60 * 1000;

const MAX_BACKOFF_SHIFT: u32 = 8;
const SHUTDOWN_TIMEOUT: Duration = Duration::from_secs(10);

/// Forwarding and pull timing. Tests inject short values; production reads
/// bounded environment overrides.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ForwardingConfig {
    /// Bounded scan that catches missed wake hints and expired windows.
    pub tick_ms: u64,
    /// First peer retry delay; doubled after every failure.
    pub retry_base_ms: u64,
    /// Cap for the peer retry delay.
    pub retry_max_ms: u64,
}

impl Default for ForwardingConfig {
    fn default() -> Self {
        Self {
            tick_ms: DEFAULT_FORWARD_TICK_MS,
            retry_base_ms: FORWARD_RETRY_BASE_MS,
            retry_max_ms: FORWARD_RETRY_MAX_MS,
        }
    }
}

impl ForwardingConfig {
    /// Proposed configuration surface: bounded environment overrides. Invalid
    /// values fall back to the defaults rather than silently disabling retries
    /// or enabling a hot loop.
    pub fn from_env() -> Self {
        let mut config = Self::default();
        if let Some(value) =
            super::scheduler::bounded_env("AX_MESSAGING_FORWARD_TICK_MS", 100, 600_000)
        {
            config.tick_ms = value;
        }
        if let Some(value) =
            super::scheduler::bounded_env("AX_MESSAGING_FORWARD_RETRY_BASE_MS", 100, 600_000)
        {
            config.retry_base_ms = value;
        }
        if let Some(value) =
            super::scheduler::bounded_env("AX_MESSAGING_FORWARD_RETRY_MAX_MS", 100, 3_600_000)
        {
            config.retry_max_ms = value.max(config.retry_base_ms);
        }
        config
    }
}

/// The outcome of one send call that the forwarder distinguishes.
#[derive(Debug)]
pub(crate) enum SendOutcome {
    /// The destination host durably accepted the envelope.
    Accepted(SendReceipt),
    /// The destination advertises a contract this sender cannot use. The
    /// forwarder records this on the message and re-checks after backoff or
    /// the next connection.
    UpdateRequired(UpdateRequired),
    /// The destination permanently refused this envelope before storing it
    /// (for example, the destination mailbox registration was removed). The
    /// answer is definitive for this envelope: retrying cannot change it, so
    /// the row is settled instead of retried, and the refusal says nothing
    /// about later messages to the same peer.
    Refused { reason: String },
    /// The destination answered that the addressed mailbox has no local
    /// registration. The identity can appear later (`register_agent`, a
    /// restored destination store), so the row stays queued for a later pass.
    /// The peer answered, so this is not a peer failure and must not touch
    /// the shared per-peer backoff or stop the current pass.
    NotRegistered { reason: String },
}

/// Outbound peer operations used by the forwarder. The production
/// implementation is [`AsterPeerLink`]; tests substitute a controllable link.
#[async_trait::async_trait]
pub(crate) trait PeerLink: Send + Sync {
    /// The peer's advertised v1 capability set.
    async fn capabilities(&self, peer: PublicKey) -> Result<Capabilities>;
    /// One signed-message submission.
    async fn send(&self, peer: PublicKey, envelope: Signed<Message>) -> Result<SendOutcome>;
    /// One directory page or snapshot request against the peer's own
    /// directory.
    async fn directory_page(
        &self,
        peer: PublicKey,
        request: DirectoryPageRequest,
    ) -> Result<DirectoryPageResponse>;
    /// One bounded request for the peer's terminal dispositions of this
    /// node's messages.
    async fn disposition_observation(
        &self,
        peer: PublicKey,
        request: DispositionObservationRequest,
    ) -> Result<DispositionObservationResponse>;
    /// Deliver the author's signed cancellation. The destination retains it
    /// even when the message has not arrived, so a successful call is an
    /// acknowledgement that a later submission cannot revive the message. A
    /// destination that already delivered the message refuses it as a typed
    /// outcome so the sender can settle the row instead of retrying.
    async fn cancel(
        &self,
        peer: PublicKey,
        request: CancelRequest,
    ) -> std::result::Result<CancelResult, CancelCallError>;
}

/// Resolve a peer's dialable address from its node id. `None` leaves the
/// node's existing address book (or discovery) in charge.
pub type PeerRoutes = Arc<dyn Fn(&str) -> Option<NodeAddr> + Send + Sync>;

/// A fixed node-id-to-address book as a route resolver. Deployed Unix hosts
/// and the Windows host both compose their dialable peers this way.
pub fn static_peer_routes(entries: Vec<(String, NodeAddr)>) -> PeerRoutes {
    let known = Arc::new(entries);
    Arc::new(move |id: &str| {
        known
            .iter()
            .find(|(key, _)| key == id)
            .map(|(_, address)| address.clone())
    })
}

/// Proposed production peer link over the daemon's Aster node and enrollment.
///
/// A peer is enrolled once per process before its first RPC session; a failed
/// dial drops that memory so the next attempt enrolls again. The link then
/// dials one connection per peer and keeps one RPC session on it for sends,
/// capability handshakes, directory pages, observations and cancellations.
/// Aster keeps a session's stream and server instance until the session or
/// its connection closes, so a session per call would exhaust the
/// connection's concurrent streams.
///
/// One session per connection is also what keeps the library's session
/// order rule out of reach: the server refuses a session's first call once a
/// higher session id has opened on the same connection (`NOT_FOUND`,
/// "session N was previously opened on this connection and is now closed"),
/// and a link that opened a session per call could have its calls overtake
/// one another. The connection is the link's own: nothing else opens a
/// session on it.
///
/// Lifecycle of the cached session: it lives in the map, so it is never the
/// last handle while the link exists. When its connection is lost or the
/// peer restarts, the connection reports itself closed and the next call
/// dials a new connection with a new session; the replaced session ends when
/// it drops. A call that fails while the connection still reports open keeps
/// the session (the server admits each call against current enrollment) and
/// forgets the enrollment. Two calls that dial at once both open a
/// connection; the one that loses closes its own explicitly, because a node
/// that answers calls on the connections it dials keeps a dropped one open.
/// When the link drops (the forwarder and the local runtime release it at
/// daemon shutdown) its sessions end; their connections close with the node.
pub struct AsterPeerLink {
    node: Node,
    routes: PeerRoutes,
    enrolled: Mutex<BTreeSet<PublicKey>>,
    /// Replaced only when its connection is no longer open. A failed call
    /// keeps it: the server admits each call against current enrollment, and
    /// the failed call's stream is already discarded.
    sessions: Mutex<BTreeMap<PublicKey, RpcSession>>,
}

impl AsterPeerLink {
    /// Build the peer transport over the daemon's enrolled node and its known
    /// routes.
    pub fn new(node: Node, routes: PeerRoutes) -> Self {
        Self {
            node,
            routes,
            enrolled: Mutex::new(BTreeSet::new()),
            sessions: Mutex::new(BTreeMap::new()),
        }
    }

    async fn session(&self, peer: PublicKey) -> Result<RpcSession> {
        let hex = hex::encode(peer.0);
        let route = (self.routes)(&hex).unwrap_or(NodeAddr {
            node_id: NodeId::from_hex(hex.clone()),
            relay_url: None,
            direct_addresses: vec![],
        });
        let enrolled = self.enrolled.lock().await.contains(&peer);
        if !enrolled {
            self.node
                .enroll(&route)
                .await
                .context("peer enrollment failed")?;
            self.enrolled.lock().await.insert(peer);
        }
        // Slow handshakes and dials do not hold the session map, so one peer
        // cannot delay forwarding to unrelated peers.
        if let Some(session) = self.sessions.lock().await.get(&peer).cloned()
            && session.connection().is_open()
        {
            return Ok(session);
        }
        let connection = match self.connect(&route).await {
            Ok(connection) => connection,
            Err(error) => {
                self.forget(peer).await;
                return Err(anyhow!("peer RPC connection failed: {error}"));
            }
        };
        let mut sessions = self.sessions.lock().await;
        if let Some(session) = sessions.get(&peer)
            && session.connection().is_open()
        {
            // Another call dialed the peer at the same time and won. Close
            // this connection rather than drop it: a node that answers calls
            // on the connections it dials keeps a dropped one open.
            connection.close(0, b"superseded");
            return Ok(session.clone());
        }
        let session = connection.open_session()?;
        sessions.insert(peer, session.clone());
        Ok(session)
    }

    /// Dial the peer at its route. Address material is taught to the node
    /// first, as the deployed link dialed with the full address; an id-only
    /// route leaves the address book or discovery in charge.
    async fn connect(
        &self,
        route: &NodeAddr,
    ) -> ax_runtime::sdk::Result<ax_runtime::sdk::rpc::RpcConnection> {
        if route.relay_url.is_some() || !route.direct_addresses.is_empty() {
            self.node.add_node_addr(route.clone())?;
        }
        self.node.rpc_connect(&route.node_id).await
    }

    /// Forget that this peer was enrolled so the next attempt presents the
    /// current credential. A call failure can mean the enrollment session
    /// expired or was revoked even while the RPC connection still exists.
    async fn forget(&self, peer: PublicKey) {
        self.enrolled.lock().await.remove(&peer);
    }
}

#[async_trait::async_trait]
impl PeerLink for AsterPeerLink {
    async fn capabilities(&self, peer: PublicKey) -> Result<Capabilities> {
        let session = self.session(peer).await?;
        match call_capabilities(&session).await {
            Ok(capabilities) => Ok(capabilities),
            Err(error) => {
                self.forget(peer).await;
                Err(error)
            }
        }
    }

    async fn send(&self, peer: PublicKey, envelope: Signed<Message>) -> Result<SendOutcome> {
        let session = self.session(peer).await?;
        let request = SendRequest {
            capabilities: Capabilities::v1(),
            envelope,
        };
        match call_send(&session, &request).await {
            Ok(receipt) => Ok(SendOutcome::Accepted(receipt)),
            Err(SendCallError::UpdateRequired(required)) => {
                Ok(SendOutcome::UpdateRequired(required))
            }
            // A definitive application answer proves the session is healthy;
            // mirroring cancel, only a transport/application failure drops the
            // enrollment memory and pays for another handshake.
            Err(SendCallError::Refused { reason }) => Ok(SendOutcome::Refused { reason }),
            Err(SendCallError::NotRegistered { reason }) => {
                Ok(SendOutcome::NotRegistered { reason })
            }
            Err(SendCallError::Other(error)) => {
                self.forget(peer).await;
                Err(error)
            }
        }
    }

    async fn directory_page(
        &self,
        peer: PublicKey,
        request: DirectoryPageRequest,
    ) -> Result<DirectoryPageResponse> {
        let session = self.session(peer).await?;
        match call_directory_page(&session, &request).await {
            Ok(response) => Ok(response),
            Err(error) => {
                self.forget(peer).await;
                Err(error)
            }
        }
    }

    async fn disposition_observation(
        &self,
        peer: PublicKey,
        request: DispositionObservationRequest,
    ) -> Result<DispositionObservationResponse> {
        let session = self.session(peer).await?;
        match call_disposition_observation(&session, &request).await {
            Ok(response) => Ok(response),
            Err(error) => {
                self.forget(peer).await;
                Err(error)
            }
        }
    }

    async fn cancel(
        &self,
        peer: PublicKey,
        request: CancelRequest,
    ) -> std::result::Result<CancelResult, CancelCallError> {
        let session = self.session(peer).await.map_err(CancelCallError::Other)?;
        match call_cancel(&session, &request).await {
            Ok(result) => Ok(result),
            // A definitive application answer proves the session is healthy;
            // mirroring send, only a transport/application failure drops the
            // enrollment memory and pays for another handshake.
            Err(CancelCallError::AlreadyDelivered) => Err(CancelCallError::AlreadyDelivered),
            Err(error) => {
                self.forget(peer).await;
                Err(error)
            }
        }
    }
}

/// Where the forwarder reads which peers are connected: the daemon server's
/// peer view ([`AsterServer::peer_events`]). The forwarder subscribes when it
/// starts and again whenever its receiver lags, so the source must be able to
/// answer more than once.
#[async_trait::async_trait]
pub trait PeerEventSource: Send + Sync + 'static {
    /// The peers connected now and a receiver of every change after them,
    /// taken together. A server that is stopping answers no peers and an
    /// ended receiver.
    async fn subscribe(&self) -> (Vec<PeerSnapshot>, PeerEventReceiver);
}

#[async_trait::async_trait]
impl PeerEventSource for Arc<AsterServer> {
    async fn subscribe(&self) -> (Vec<PeerSnapshot>, PeerEventReceiver) {
        self.peer_events()
    }
}

/// One subscription's change stream, as the forwarder reads it. The SDK
/// receiver in production; tests substitute a scripted one.
#[async_trait::async_trait]
pub(crate) trait PeerEventStream: Send {
    async fn recv(&mut self) -> std::result::Result<PeerEvent, RecvError>;
}

#[async_trait::async_trait]
impl PeerEventStream for PeerEventReceiver {
    async fn recv(&mut self) -> std::result::Result<PeerEvent, RecvError> {
        PeerEventReceiver::recv(self).await
    }
}

/// The forwarder's view of a peer-event source.
#[async_trait::async_trait]
pub(crate) trait PeerView: Send + Sync {
    async fn subscribe(&self) -> (Vec<PeerSnapshot>, Box<dyn PeerEventStream>);
}

struct SourceView(Arc<dyn PeerEventSource>);

#[async_trait::async_trait]
impl PeerView for SourceView {
    async fn subscribe(&self) -> (Vec<PeerSnapshot>, Box<dyn PeerEventStream>) {
        let (snapshot, receiver) = self.0.subscribe().await;
        (snapshot, Box::new(receiver))
    }
}

/// In-memory per-peer scheduling state. None of it is authoritative: durable
/// records and the durable cursor are re-read after every wake.
#[derive(Default)]
struct PeerState {
    connected: bool,
    failures: u32,
    next_attempt_ms: u64,
    /// Whether a send/pull/cancel/capability failure for this peer was
    /// already reported at warn in the current backoff window. The first
    /// failure after a success or connect warns; later failures inside the
    /// same window are retry noise and stay at debug.
    failure_reported: bool,
    /// Observation has its own schedule: a Pending disposition is not a
    /// failed send, and polling it must never delay forwarding or pull for
    /// the same peer.
    observation_failures: u32,
    next_observation_ms: u64,
    /// The same first-failure report latch for the observation window.
    observation_reported: bool,
    /// The destination mailbox addresses whose not-registered outcome was
    /// already reported at warn for this peer, keyed by the canonical store
    /// address [`not_registered_key`] produces. The mailbox stays
    /// unregistered across passes, so these entries are persistent: unlike
    /// the backoff-window latches a successful directory pull must not clear
    /// them, and each entry clears only when a send to that destination is
    /// accepted (the mailbox appeared). Bounded by the distinct destinations
    /// this peer serves — small in practice.
    not_registered_reported: BTreeSet<String>,
    capabilities: Option<Capabilities>,
    /// Whether the peer advertises `Operation::DispositionObservation`.
    /// `None` means not checked since the last connection change. Kept
    /// separate from `capabilities`, which only caches a fully v1-compatible
    /// peer for the send gate.
    observation_supported: Option<bool>,
}

/// One retained outgoing message with its resolved public facts.
struct Queued {
    state: OutgoingState,
    message: Message,
}

struct ForwarderInner {
    host: V1MessagingHost,
    link: Arc<dyn PeerLink>,
    config: ForwardingConfig,
    peers: Mutex<BTreeMap<PublicKey, PeerState>>,
    wake: Arc<Notify>,
    /// A lagged peer-event stream makes the connected set stale; the next pull
    /// pass also considers peers known from durable cursors.
    pull_resync: AtomicBool,
}

/// One sender-side forwarder and directory puller. Cloneable through `Arc`.
pub(crate) struct PeerForwarder {
    inner: Arc<ForwarderInner>,
}

/// Report one per-peer forwarding failure at the level its report window
/// decides: warn when `first` opens a new backoff window (the operator's
/// signal that messages have stopped moving for this peer), debug for later
/// failures inside the same window. A success reopens reporting through
/// reset_backoff / observation_reset.
fn report_peer_failure(
    peer: &PublicKey,
    error: &dyn std::fmt::Display,
    first: bool,
    what: &'static str,
) {
    if first {
        tracing::warn!(target: "ax::messaging", peer = %peer_hex(*peer), %error, "{what}");
    } else {
        tracing::debug!(target: "ax::messaging", peer = %peer_hex(*peer), %error, "{what}");
    }
}

/// The per-mailbox latch key for one destination: the canonical store
/// address the receiving side resolves registrations by (`node-hex/agent-hex`
/// for a mailbox, `root-hex/node-hex` for the owner inbox), so every send to
/// the same destination shares one latch entry while two mailboxes on one
/// peer stay distinct.
fn not_registered_key(destination: Destination) -> String {
    match destination {
        Destination::Owner { root, node } => OwnerKey { root, node }.storage_id(),
        Destination::Mailbox { node, agent } => MailboxKey { node, agent }.storage_id(),
    }
}

impl PeerForwarder {
    pub(crate) fn new(
        host: V1MessagingHost,
        link: Arc<dyn PeerLink>,
        config: ForwardingConfig,
    ) -> Result<Arc<Self>> {
        ensure!(config.tick_ms > 0, "forwarding tick must be nonzero");
        ensure!(
            config.retry_base_ms > 0,
            "forwarding retry base must be nonzero"
        );
        ensure!(
            config.retry_max_ms >= config.retry_base_ms,
            "forwarding retry cap must not be below its base"
        );
        let wake = host.forwarding_wake();
        Ok(Arc::new(Self {
            inner: Arc::new(ForwarderInner {
                host,
                link,
                config,
                peers: Mutex::new(BTreeMap::new()),
                wake,
                pull_resync: AtomicBool::new(false),
            }),
        }))
    }

    /// One full pass: forward queued messages, observe accepted ones, then
    /// pull connected peers.
    pub(crate) async fn pass(&self, now: u64) -> Result<()> {
        self.forward_pass(now).await?;
        self.cancel_pass(now).await;
        self.observation_pass(now).await;
        self.pull_pass(now).await;
        Ok(())
    }

    async fn mark_connected(&self, peer: PublicKey) {
        let mut peers = self.inner.peers.lock().await;
        let state = peers.entry(peer).or_default();
        state.connected = true;
        state.failures = 0;
        state.next_attempt_ms = 0;
        state.failure_reported = false;
        state.observation_failures = 0;
        state.next_observation_ms = 0;
        state.observation_reported = false;
        state.capabilities = None;
        state.observation_supported = None;
    }

    async fn mark_disconnected(&self, peer: PublicKey) {
        let mut peers = self.inner.peers.lock().await;
        let state = peers.entry(peer).or_default();
        // Pull attempts stop until the next connection; forwarding may still
        // dial out, so only the capability cache and backoff reset here.
        state.connected = false;
        state.failures = 0;
        state.next_attempt_ms = 0;
        state.observation_failures = 0;
        state.next_observation_ms = 0;
        state.capabilities = None;
        state.observation_supported = None;
    }

    /// Seed the peer map from the server's initial snapshot.
    async fn seed_peers(&self, peers: &[PeerSnapshot]) {
        let mut map = self.inner.peers.lock().await;
        for snapshot in peers {
            let Some(peer) = parse_peer(&snapshot.peer) else {
                continue;
            };
            let state = map.entry(peer).or_default();
            state.connected = true;
            state.failures = 0;
            state.next_attempt_ms = 0;
            state.observation_failures = 0;
            state.next_observation_ms = 0;
            state.capabilities = None;
            state.observation_supported = None;
        }
    }

    /// Converge the peer map on a fresh snapshot taken after the event
    /// stream lagged. The lost events may have been any connects and
    /// disconnects, so every peer the map counts as connected but the
    /// snapshot lacks is marked disconnected, and every snapshot peer is
    /// marked connected, which resets its backoff and capability cache as a
    /// connection does. This is what ax's runtime layer did for the cabi
    /// binding by synthesising those events after a lag (`6cd13e3`
    /// `ax-runtime/src/peers.rs`); the SDK reports the lag only.
    async fn reconcile_peers(&self, snapshot: &[PeerSnapshot]) {
        let fresh: BTreeSet<PublicKey> = snapshot
            .iter()
            .filter_map(|peer| parse_peer(&peer.peer))
            .collect();
        let gone: Vec<PublicKey> = self
            .inner
            .peers
            .lock()
            .await
            .iter()
            .filter(|(peer, state)| state.connected && !fresh.contains(*peer))
            .map(|(peer, _)| *peer)
            .collect();
        for peer in gone {
            self.mark_disconnected(peer).await;
        }
        for peer in fresh {
            self.mark_connected(peer).await;
        }
    }

    /// Run until shutdown. The first pass recovers every queued outgoing
    /// record; later passes are driven by committed hints, peer events and the
    /// bounded tick.
    pub(crate) async fn run(
        self: Arc<Self>,
        peers: Option<Arc<dyn PeerView>>,
        mut shutdown: watch::Receiver<bool>,
    ) {
        let mut receiver = match &peers {
            Some(view) => {
                let (snapshot, receiver) = view.subscribe().await;
                self.seed_peers(&snapshot).await;
                Some(receiver)
            }
            None => None,
        };
        let period = Duration::from_millis(self.inner.config.tick_ms);
        if let Err(error) = self.pass(self.inner.host.now()).await {
            tracing::warn!(target: "ax::messaging", %error, "messaging forwarding pass failed");
        }
        loop {
            tokio::select! {
                _ = tokio::time::sleep(period) => {}
                _ = self.inner.wake.notified() => {}
                event = next_peer_event(&mut receiver) => {
                    match event {
                        Some(Ok(PeerEvent::Connected { peer, .. })) => {
                            if let Some(peer) = parse_peer(&peer) {
                                self.mark_connected(peer).await;
                            }
                        }
                        Some(Ok(PeerEvent::Disconnected { peer, .. })) => {
                            if let Some(peer) = parse_peer(&peer) {
                                self.mark_disconnected(peer).await;
                            }
                        }
                        Some(Err(RecvError::Lagged(skipped))) => {
                            tracing::warn!(
                                target: "ax::messaging",
                                skipped,
                                "messaging peer event stream lagged; resubscribing and rebuilding from durable cursors"
                            );
                            self.inner.pull_resync.store(true, Ordering::SeqCst);
                            // The lagged receiver's view is stale: take a new
                            // snapshot and receiver together, and converge the
                            // peer map on the snapshot.
                            if let Some(view) = &peers {
                                let (snapshot, fresh) = view.subscribe().await;
                                receiver = Some(fresh);
                                self.reconcile_peers(&snapshot).await;
                            }
                        }
                        Some(Err(RecvError::Closed)) => receiver = None,
                        None => {}
                    }
                }
                changed = shutdown.changed() => {
                    if changed.is_err() || *shutdown.borrow() {
                        break;
                    }
                }
            }
            if let Err(error) = self.pass(self.inner.host.now()).await {
                tracing::warn!(target: "ax::messaging", %error, "messaging forwarding pass failed");
            }
        }
    }

    // ------------------------------------------------------------------
    // Forwarding
    // ------------------------------------------------------------------

    async fn forward_pass(&self, now: u64) -> Result<()> {
        // `Submitting` rows are retried: the same signed envelope submitted
        // again is idempotent at the destination, so a successful retry is the
        // durable receipt that reconciles an earlier uncertain attempt.
        // Cancellation-pending rows are excluded: payload forwarding stopped
        // when the author cancelled.
        let mut queued: Vec<OutgoingState> = Vec::new();
        for state in self
            .inner
            .host
            .store()
            .outgoing_in_states(
                &[OutgoingStateKind::Retained, OutgoingStateKind::Submitting],
                false,
            )
            .await?
        {
            match state {
                Ok(state) => queued.push(state),
                Err(error) => {
                    tracing::warn!(
                        target: "ax::messaging",
                        %error,
                        "unreadable outgoing state skipped during forwarding"
                    );
                }
            }
        }
        if queued.is_empty() {
            return Ok(());
        }
        queued.sort_by(|a, b| {
            a.retained_at_ms
                .cmp(&b.retained_at_ms)
                .then_with(|| a.message_id.cmp(&b.message_id))
        });
        let mut by_peer: BTreeMap<PublicKey, Vec<Queued>> = BTreeMap::new();
        for state in queued {
            // One unreadable row is a fact about that message, not the whole
            // tick: log it and keep forwarding and observing the others.
            let entry = match self
                .inner
                .host
                .store()
                .get::<ConversationEntry>(&state.message_id)
                .await
            {
                Ok(Some(entry)) => entry,
                Ok(None) => {
                    tracing::warn!(
                        target: "ax::messaging",
                        message_id = %state.message_id,
                        "queued outgoing message has no retained envelope"
                    );
                    continue;
                }
                Err(error) => {
                    tracing::warn!(
                        target: "ax::messaging",
                        message_id = %state.message_id,
                        %error,
                        "queued outgoing message envelope is unreadable"
                    );
                    continue;
                }
            };
            let message = match message_of(&entry) {
                Ok(message) => message,
                Err(error) => {
                    tracing::warn!(
                        target: "ax::messaging",
                        message_id = %state.message_id,
                        %error,
                        "queued outgoing envelope is invalid"
                    );
                    continue;
                }
            };
            let peer = message.destination.node();
            if peer == self.inner.host.node() {
                // A same-node destination is delivered at enqueue time and is
                // never retained as outgoing; never dial ourselves.
                continue;
            }
            by_peer
                .entry(peer)
                .or_default()
                .push(Queued { state, message });
        }
        for (peer, rows) in by_peer {
            // A failure settling one peer's rows must not stop the remaining
            // peers in this pass.
            if let Err(error) = self.forward_peer(peer, &rows, now).await {
                tracing::warn!(
                    target: "ax::messaging",
                    peer = %peer_hex(peer),
                    %error,
                    "messaging forward pass for one peer failed"
                );
            }
        }
        Ok(())
    }

    async fn forward_peer(&self, peer: PublicKey, rows: &[Queued], now: u64) -> Result<()> {
        // Expiry is a local durability fact, never a network outcome: an
        // unreachable peer must not keep an expired message in `Retained`.
        let mut live = Vec::with_capacity(rows.len());
        for row in rows {
            if now >= forwarding_deadline(row.state.retained_at_ms, &row.message) {
                self.inner
                    .host
                    .mark_unaccepted(&row.state.message_id, now)
                    .await?;
            } else {
                live.push(row);
            }
        }
        if live.is_empty() || !self.peer_ready(peer, now).await {
            return Ok(());
        }
        if !self.capability_ready(peer, rows, now).await? {
            return Ok(());
        }
        for row in live {
            // Persist that the submission may now leave this node, then re-read
            // the record under the host operation lock. A cancellation or
            // expiry committed before this point yields no envelope and is
            // skipped; one committed while the send is in flight is resolved
            // by the receipt transition, which keeps the cancellation request.
            let Some(envelope) = self
                .inner
                .host
                .begin_submission(&row.state.message_id, now)
                .await?
            else {
                continue;
            };
            match self.inner.link.send(peer, envelope).await {
                Ok(SendOutcome::Accepted(receipt)) => {
                    let committed = self
                        .inner
                        .host
                        .mark_forwarded(&row.state.message_id, receipt, now)
                        .await?;
                    if !committed {
                        tracing::warn!(
                            target: "ax::messaging",
                            message_id = %row.state.message_id,
                            "destination receipt was not committed because the record is no longer queued"
                        );
                    }
                    self.reset_backoff(peer).await;
                    self.send_accepted(peer, row.message.destination).await;
                }
                Ok(SendOutcome::UpdateRequired(required)) => {
                    // The destination checks capabilities before touching its
                    // store, so this refusal proves the envelope was never
                    // accepted. Return the row to `Retained` (or complete a
                    // cancellation that raced the attempt) and record the
                    // typed obstacle for the operator.
                    self.inner
                        .host
                        .mark_not_submitted(
                            &row.state.message_id,
                            ForwardingBlocked::UpdateRequired {
                                required: required.clone(),
                            },
                            now,
                        )
                        .await?;
                    self.block_peer(peer, rows, required, now).await?;
                    self.invalidate_capabilities(peer).await;
                    self.backoff(peer, now).await;
                    break;
                }
                Ok(SendOutcome::Refused { reason }) => {
                    // A permanent destination refusal is an outcome for this
                    // envelope, not a peer failure: retrying the same envelope
                    // cannot change it, and the shared per-peer backoff must
                    // not head-of-line-block later messages to the same
                    // machine. Settle the row and keep forwarding.
                    self.inner
                        .host
                        .mark_send_refused(&row.state.message_id, &reason, now)
                        .await?;
                }
                Ok(SendOutcome::NotRegistered { reason }) => {
                    // The destination answered for a mailbox it has no
                    // registration for. `register_agent` may create it later,
                    // so the row stays `Submitting` and a later pass retries
                    // the same idempotent envelope. The peer itself answered,
                    // so this is neither a transport failure nor a mailbox
                    // verdict: leave the shared per-peer backoff untouched and
                    // keep forwarding the rest of this pass. The retry rate is
                    // the ordinary pass cadence (`DEFAULT_FORWARD_TICK_MS`,
                    // plus local wake hints), one attempt per queued row per
                    // pass, and the three-day forwarding window bounds it; a
                    // per-row schedule would be new retry machinery. The warn
                    // latch is the persistent one: the directory pull that
                    // succeeds at the end of each pass resets the shared
                    // backoff latch, so without it the warn would repeat on
                    // every pass until the mailbox appears. The latch is
                    // keyed per destination mailbox: a second unregistered
                    // mailbox on this peer warns once on its own, and an
                    // accepted send clears only its own entry.
                    let destination = row.message.destination;
                    let destination_key = not_registered_key(destination);
                    if self.note_not_registered(peer, destination).await {
                        tracing::warn!(
                            target: "ax::messaging",
                            peer = %peer_hex(peer),
                            message_id = %row.state.message_id,
                            destination = %destination_key,
                            %reason,
                            "messaging destination mailbox is not registered; retrying on a later pass"
                        );
                    } else {
                        tracing::debug!(
                            target: "ax::messaging",
                            peer = %peer_hex(peer),
                            message_id = %row.state.message_id,
                            destination = %destination_key,
                            %reason,
                            "messaging destination mailbox is not registered; retrying on a later pass"
                        );
                    }
                }
                Err(error) => {
                    // The attempt may have reached the destination even though
                    // no response arrived. The row stays `Submitting` (or
                    // `CancelPending`), never `Retained`: a later retry of the
                    // same envelope reconciles the uncertainty, and an author
                    // cancellation in the meantime is reported as pending.
                    let first = self.note_failure(peer, false).await;
                    report_peer_failure(&peer, &error, first, "messaging forward attempt failed");
                    self.backoff(peer, now).await;
                    break;
                }
            }
        }
        Ok(())
    }

    /// Deliver retained author cancellations. A `CancelPending` row stops
    /// payload forwarding immediately; this pass tells the destination, so a
    /// cancellation can complete instead of waiting for the window. A peer
    /// acknowledgement makes the row terminally `Cancelled`. A destination
    /// that already delivered the message refuses the cancellation: that is
    /// definitive acceptance, so the row settles as `Forwarded` with the
    /// fetched transport state and the refusal recorded, never `Cancelled`.
    /// A reachable peer is still dialed after the window (a confirmation is
    /// better than uncertainty); if the window expires without one, the row
    /// becomes `Unaccepted` with the signed request retained.
    async fn cancel_pass(&self, now: u64) {
        let states = match self
            .inner
            .host
            .store()
            .outgoing_in_states(&[OutgoingStateKind::CancelPending], false)
            .await
        {
            Ok(states) => states,
            Err(error) => {
                tracing::warn!(target: "ax::messaging", %error, "cancellation scan failed");
                return;
            }
        };
        let mut by_peer: BTreeMap<PublicKey, Vec<(String, CancelRequest, u64)>> = BTreeMap::new();
        for state in states {
            let state = match state {
                Ok(state) => state,
                Err(error) => {
                    tracing::warn!(
                        target: "ax::messaging",
                        %error,
                        "unreadable outgoing state skipped during cancellation"
                    );
                    continue;
                }
            };
            let Some(cancel) = state.cancel.clone() else {
                continue;
            };
            let message = match self
                .inner
                .host
                .store()
                .get_checked::<ConversationEntry>(&state.message_id)
                .await
            {
                Ok(Some(entry)) => message_of(&entry).ok(),
                // Missing or undecodable is permanent for this row.
                Ok(None) => None,
                Err(RecordReadError::Corrupt(error)) => {
                    tracing::warn!(
                        target: "ax::messaging",
                        message_id = %state.message_id,
                        %error,
                        "retained envelope is unreadable; settling the cancellation"
                    );
                    None
                }
                Err(RecordReadError::Transient(error)) => {
                    // A store failure may clear: leave the row pending and
                    // retry next tick. The retained row bounds the wait by the
                    // plan's three-day window (the envelope's forward_until can
                    // only shorten it).
                    let deadline = state
                        .retained_at_ms
                        .saturating_add(crate::messaging::routing::FORWARD_WINDOW_MS);
                    if now < deadline {
                        tracing::warn!(
                            target: "ax::messaging",
                            message_id = %state.message_id,
                            %error,
                            "retained envelope read failed; retrying cancellation next tick"
                        );
                        continue;
                    }
                    if let Err(error) = self
                        .inner
                        .host
                        .mark_cancel_unsettled(
                            &state.message_id,
                            "retained envelope could not be read before the forwarding window expired; acceptance is uncertain",
                            now,
                        )
                        .await
                    {
                        tracing::warn!(
                            target: "ax::messaging",
                            message_id = %state.message_id,
                            %error,
                            "unreadable cancellation could not be settled"
                        );
                    }
                    continue;
                }
            };
            let Some(message) = message else {
                // Without its envelope the message can neither be forwarded
                // nor cancelled, and acceptance is unknown. Settle it once
                // instead of parking and warning on every tick.
                if let Err(error) = self
                    .inner
                    .host
                    .mark_cancel_unsettled(
                        &state.message_id,
                        "retained envelope is unavailable; the cancellation could not be delivered and acceptance is uncertain",
                        now,
                    )
                    .await
                {
                    tracing::warn!(
                        target: "ax::messaging",
                        message_id = %state.message_id,
                        %error,
                        "unreadable cancellation could not be settled"
                    );
                }
                continue;
            };
            let peer = message.destination.node();
            if peer == self.inner.host.node() {
                continue;
            }
            // The cancellation's window starts when the cancellation was
            // recorded, never at the message's retention anchor: an accepted
            // message cancelled near or after its payload window still gets a
            // fresh three days to deliver the cancellation. The signed
            // `forward_until` bounds payload handoff only, so it is not
            // min-ed in here. Rows written before the stamp existed fall
            // back to the retention anchor.
            let deadline = state
                .cancel_pending_at_ms
                .unwrap_or(state.retained_at_ms)
                .saturating_add(crate::messaging::routing::FORWARD_WINDOW_MS);
            by_peer.entry(peer).or_default().push((
                state.message_id,
                CancelRequest { request: cancel },
                deadline,
            ));
        }
        for (peer, rows) in by_peer {
            for (id, request, deadline) in rows {
                if !self.peer_ready(peer, now).await {
                    self.expire_cancellation(&id, deadline, now).await;
                    continue;
                }
                match self.inner.link.cancel(peer, request).await {
                    Ok(result) if result.message_id != id => {
                        // A mismatched acknowledgement is a peer fault: never
                        // settle another message's row on it.
                        tracing::warn!(
                            target: "ax::messaging",
                            peer = %peer_hex(peer),
                            message_id = %id,
                            returned = %result.message_id,
                            "messaging peer acknowledged a different cancellation"
                        );
                        self.backoff(peer, now).await;
                        self.expire_cancellation(&id, deadline, now).await;
                        break;
                    }
                    Ok(_) => {
                        if let Err(error) = self.inner.host.mark_cancel_confirmed(&id, now).await {
                            tracing::warn!(
                                target: "ax::messaging",
                                message_id = %id,
                                %error,
                                "destination cancellation could not be committed"
                            );
                        }
                        self.reset_backoff(peer).await;
                    }
                    Err(CancelCallError::AlreadyDelivered) => {
                        if let Err(error) = self
                            .inner
                            .host
                            .mark_cancel_refused_delivered(&id, now)
                            .await
                        {
                            tracing::warn!(
                                target: "ax::messaging",
                                message_id = %id,
                                %error,
                                "delivered-message refusal could not be committed"
                            );
                        }
                        // Definitive destination outcome: no retry and no
                        // backoff for this row.
                    }
                    Err(CancelCallError::Other(error)) => {
                        let first = self.note_failure(peer, false).await;
                        report_peer_failure(
                            &peer,
                            &error,
                            first,
                            "messaging cancellation delivery failed",
                        );
                        self.backoff(peer, now).await;
                        self.expire_cancellation(&id, deadline, now).await;
                        break;
                    }
                }
            }
        }
    }

    /// End sender responsibility for a cancellation once its forwarding
    /// window has expired; before expiry this is a no-op.
    async fn expire_cancellation(&self, id: &str, deadline: u64, now: u64) {
        if now < deadline {
            return;
        }
        if let Err(error) = self.inner.host.mark_unaccepted(id, now).await {
            tracing::warn!(
                target: "ax::messaging",
                message_id = %id,
                %error,
                "expired cancellation could not be settled"
            );
        }
    }

    /// Gate the first send to a peer on its advertised capabilities. A
    /// rejection is recorded on every queued message for that peer, the cache
    /// is dropped and the shared backoff delays the next check.
    async fn capability_ready(&self, peer: PublicKey, rows: &[Queued], now: u64) -> Result<bool> {
        {
            let peers = self.inner.peers.lock().await;
            if peers
                .get(&peer)
                .is_some_and(|state| state.capabilities.is_some())
            {
                return Ok(true);
            }
        }
        let capabilities = match self.inner.link.capabilities(peer).await {
            Ok(capabilities) => capabilities,
            Err(error) => {
                let first = self.note_failure(peer, false).await;
                report_peer_failure(
                    &peer,
                    &error,
                    first,
                    "messaging capability handshake failed",
                );
                self.invalidate_capabilities(peer).await;
                self.backoff(peer, now).await;
                return Ok(false);
            }
        };
        match require_peer_v1(Some(&capabilities)) {
            Ok(()) => {
                self.inner
                    .peers
                    .lock()
                    .await
                    .entry(peer)
                    .or_default()
                    .capabilities = Some(capabilities);
                Ok(true)
            }
            Err(required) => {
                self.block_peer(peer, rows, required, now).await?;
                self.invalidate_capabilities(peer).await;
                self.backoff(peer, now).await;
                Ok(false)
            }
        }
    }

    async fn block_peer(
        &self,
        peer: PublicKey,
        rows: &[Queued],
        required: UpdateRequired,
        now: u64,
    ) -> Result<()> {
        tracing::warn!(
            target: "ax::messaging",
            peer = %peer_hex(peer),
            %required,
            "messaging peer requires an update; outgoing messages stay queued"
        );
        let blocked = ForwardingBlocked::UpdateRequired { required };
        for row in rows {
            self.inner
                .host
                .mark_forward_blocked(&row.state.message_id, blocked.clone(), now)
                .await?;
        }
        Ok(())
    }

    async fn peer_ready(&self, peer: PublicKey, now: u64) -> bool {
        let peers = self.inner.peers.lock().await;
        peers
            .get(&peer)
            .is_none_or(|state| state.next_attempt_ms <= now)
    }

    async fn backoff(&self, peer: PublicKey, now: u64) {
        let mut peers = self.inner.peers.lock().await;
        let state = peers.entry(peer).or_default();
        let shift = state.failures.min(MAX_BACKOFF_SHIFT);
        let delay = self
            .inner
            .config
            .retry_base_ms
            .saturating_mul(1u64 << shift)
            .min(self.inner.config.retry_max_ms);
        state.failures = state.failures.saturating_add(1);
        state.next_attempt_ms = now.saturating_add(delay);
    }

    async fn reset_backoff(&self, peer: PublicKey) {
        let mut peers = self.inner.peers.lock().await;
        let state = peers.entry(peer).or_default();
        state.failures = 0;
        state.next_attempt_ms = 0;
        state.failure_reported = false;
    }

    /// Whether this failure opens a new report window for the peer's
    /// schedule and marks the window as reported. The first failure after a
    /// success or connect is logged at warn (the operator's signal that
    /// messages have stopped moving for this peer); later failures inside
    /// the same window are retry noise and stay at debug. A success reopens
    /// reporting through [`Self::reset_backoff`] or
    /// [`Self::observation_reset`].
    async fn note_failure(&self, peer: PublicKey, observation: bool) -> bool {
        let mut peers = self.inner.peers.lock().await;
        let state = peers.entry(peer).or_default();
        let reported = if observation {
            &mut state.observation_reported
        } else {
            &mut state.failure_reported
        };
        let first = !*reported;
        *reported = true;
        first
    }

    /// Whether a not-registered outcome for this destination mailbox was
    /// already reported at warn for this peer, and marks it reported. The
    /// condition is persistent, not transient: the peer answers the same way
    /// pass after pass, and the directory pull that succeeds at the end of
    /// each pass resets the shared backoff latch, so reporting through
    /// [`Self::note_failure`] would warn again on every pass. The entry
    /// clears only when a send to that destination is accepted
    /// ([`Self::send_accepted`]).
    async fn note_not_registered(&self, peer: PublicKey, destination: Destination) -> bool {
        let key = not_registered_key(destination);
        let mut peers = self.inner.peers.lock().await;
        peers
            .entry(peer)
            .or_default()
            .not_registered_reported
            .insert(key)
    }

    /// A send to this destination was accepted: that mailbox appeared, so
    /// its latch entry clears and the next not-registered outcome for it
    /// warns afresh. Entries for other mailboxes on the same peer stay
    /// latched.
    async fn send_accepted(&self, peer: PublicKey, destination: Destination) {
        let key = not_registered_key(destination);
        let mut peers = self.inner.peers.lock().await;
        if let Some(state) = peers.get_mut(&peer) {
            state.not_registered_reported.remove(&key);
        }
    }

    /// Whether observation may poll this peer now. Kept separate from
    /// [`Self::peer_ready`]: an unsettled disposition must never hold back
    /// forwarding or directory pull for the same peer.
    async fn observation_due(&self, peer: PublicKey, now: u64) -> bool {
        let peers = self.inner.peers.lock().await;
        peers
            .get(&peer)
            .is_none_or(|state| state.next_observation_ms <= now)
    }

    /// Delay the next observation poll. Uses the same exponential shape as the
    /// send/pull backoff but its own counters and clock.
    async fn observation_backoff(&self, peer: PublicKey, now: u64) {
        let mut peers = self.inner.peers.lock().await;
        let state = peers.entry(peer).or_default();
        let shift = state.observation_failures.min(MAX_BACKOFF_SHIFT);
        let delay = self
            .inner
            .config
            .retry_base_ms
            .saturating_mul(1u64 << shift)
            .min(self.inner.config.retry_max_ms);
        state.observation_failures = state.observation_failures.saturating_add(1);
        state.next_observation_ms = now.saturating_add(delay);
    }

    async fn observation_reset(&self, peer: PublicKey) {
        let mut peers = self.inner.peers.lock().await;
        let state = peers.entry(peer).or_default();
        state.observation_failures = 0;
        state.next_observation_ms = 0;
        state.observation_reported = false;
    }

    async fn invalidate_capabilities(&self, peer: PublicKey) {
        let mut peers = self.inner.peers.lock().await;
        let state = peers.entry(peer).or_default();
        state.capabilities = None;
        state.observation_supported = None;
    }

    // ------------------------------------------------------------------
    // Disposition observation
    // ------------------------------------------------------------------

    /// Ask each peer for the recipient-signed terminal dispositions of this
    /// node's forwarded messages. The durable work set is the `Forwarded`
    /// rows with no recorded observation; no cursor is stored because a
    /// terminal disposition is unique per message and idempotent to apply.
    async fn observation_pass(&self, now: u64) {
        let states = match self
            .inner
            .host
            .store()
            .outgoing_in_states(&[OutgoingStateKind::Forwarded], true)
            .await
        {
            Ok(states) => states,
            Err(error) => {
                tracing::warn!(target: "ax::messaging", %error, "observation scan failed");
                return;
            }
        };
        let mut by_peer: BTreeMap<PublicKey, Vec<String>> = BTreeMap::new();
        for state in states {
            let state = match state {
                Ok(state) => state,
                Err(error) => {
                    tracing::warn!(
                        target: "ax::messaging",
                        %error,
                        "unreadable outgoing state skipped during observation"
                    );
                    continue;
                }
            };
            let entry = match self
                .inner
                .host
                .store()
                .get::<ConversationEntry>(&state.message_id)
                .await
            {
                Ok(Some(entry)) => entry,
                Ok(None) => continue,
                Err(error) => {
                    tracing::warn!(
                        target: "ax::messaging",
                        message_id = %state.message_id,
                        %error,
                        "forwarded message has no readable envelope"
                    );
                    continue;
                }
            };
            let message = match message_of(&entry) {
                Ok(message) => message,
                Err(_) => continue,
            };
            let peer = message.destination.node();
            if peer == self.inner.host.node() {
                // A same-node message is never retained as forwarded.
                continue;
            }
            by_peer.entry(peer).or_default().push(state.message_id);
        }
        for (peer, mut message_ids) in by_peer {
            if !self.observation_due(peer, now).await {
                continue;
            }
            if !self.observation_ready(peer, now).await {
                continue;
            }
            // One batched request per peer per pass. The work set is ordered
            // and bounded; overflow waits for the next bounded tick.
            message_ids.sort();
            message_ids.truncate(MAX_OBSERVATION_MESSAGE_IDS);
            let request = DispositionObservationRequest { message_ids };
            let response = match self
                .inner
                .link
                .disposition_observation(peer, request.clone())
                .await
            {
                Ok(response) => response,
                Err(error) => {
                    let first = self.note_failure(peer, true).await;
                    report_peer_failure(
                        &peer,
                        &error,
                        first,
                        "messaging observation attempt failed",
                    );
                    self.observation_backoff(peer, now).await;
                    continue;
                }
            };
            if let Err(error) = response.validate() {
                tracing::warn!(
                    target: "ax::messaging",
                    peer = %peer_hex(peer),
                    %error,
                    "messaging peer returned an invalid observation response"
                );
                self.observation_backoff(peer, now).await;
                continue;
            }
            let mut failure = None;
            for message_id in response.entries.keys() {
                if !request.message_ids.contains(message_id) {
                    tracing::warn!(
                        target: "ax::messaging",
                        peer = %peer_hex(peer),
                        message_id = %message_id,
                        "messaging peer returned an unrequested observation entry"
                    );
                }
            }
            // Only a response that resolved every requested message resets the
            // schedule. Any `Pending` entry and every omitted ID leave work
            // unsettled, so the next poll waits for the observation backoff.
            let mut unresolved = false;
            for message_id in &request.message_ids {
                match response.entries.get(message_id) {
                    Some(DispositionObservationEntry::Observed { signed }) => {
                        if let Err(error) = self
                            .inner
                            .host
                            .apply_disposition_observation(message_id, signed.clone())
                            .await
                        {
                            failure = Some(anyhow!("{error}"));
                            break;
                        }
                    }
                    Some(DispositionObservationEntry::Pending) | None => {
                        unresolved = true;
                    }
                }
            }
            match failure {
                Some(error) => {
                    tracing::warn!(
                        target: "ax::messaging",
                        peer = %peer_hex(peer),
                        %error,
                        "messaging observation was not applied"
                    );
                    self.observation_backoff(peer, now).await;
                }
                None if unresolved => self.observation_backoff(peer, now).await,
                None => self.observation_reset(peer).await,
            }
        }
    }

    /// Gate observation on the peer advertising the observation operation.
    /// This never records a forwarding obstacle and never affects a queued
    /// send: a peer that lacks the operation is simply skipped for this pass.
    /// A rejection is not cached, so the next check after the observation
    /// backoff observes an upgrade without requiring a reconnect; a failed
    /// handshake backs off on the observation schedule only.
    async fn observation_ready(&self, peer: PublicKey, now: u64) -> bool {
        {
            let peers = self.inner.peers.lock().await;
            if let Some(state) = peers.get(&peer) {
                if let Some(supported) = state.observation_supported {
                    return supported;
                }
                // The send gate only caches peers that passed the full v1
                // check, which includes the observation operation.
                if let Some(capabilities) = &state.capabilities {
                    return observation_supported(&capabilities.operations);
                }
            }
        }
        match self.inner.link.capabilities(peer).await {
            Ok(capabilities) => {
                let full_v1 = require_peer_v1(Some(&capabilities)).is_ok();
                let supported = observation_supported(&capabilities.operations);
                if supported {
                    let mut peers = self.inner.peers.lock().await;
                    let state = peers.entry(peer).or_default();
                    if full_v1 {
                        state.capabilities = Some(capabilities);
                    }
                    state.observation_supported = Some(true);
                } else {
                    // Same rule as the send gate: an incompatible answer is
                    // never retained as good, and the observation backoff
                    // delays the next check without touching send or pull.
                    self.invalidate_capabilities(peer).await;
                    self.observation_backoff(peer, now).await;
                }
                supported
            }
            Err(error) => {
                let first = self.note_failure(peer, true).await;
                report_peer_failure(
                    &peer,
                    &error,
                    first,
                    "messaging observation capability handshake failed",
                );
                self.invalidate_capabilities(peer).await;
                self.observation_backoff(peer, now).await;
                false
            }
        }
    }

    // ------------------------------------------------------------------
    // Directory pull scheduling
    // ------------------------------------------------------------------

    async fn pull_pass(&self, now: u64) {
        let resync = self.inner.pull_resync.swap(false, Ordering::SeqCst);
        let mut candidates: BTreeSet<PublicKey> = {
            let peers = self.inner.peers.lock().await;
            peers
                .iter()
                .filter(|(_, state)| state.connected && state.next_attempt_ms <= now)
                .map(|(peer, _)| *peer)
                .collect()
        };
        if resync {
            // The connected set may be stale after a lagged broadcast. The
            // durable cursor names every peer this replica has synced with;
            // failed pulls back off normally.
            if let Ok(cursors) = self
                .inner
                .host
                .store()
                .list_tolerant::<super::records::DirectoryCursor>()
                .await
            {
                let peers = self.inner.peers.lock().await;
                for cursor in cursors {
                    let cursor = match cursor {
                        Ok(cursor) => cursor,
                        Err(error) => {
                            tracing::warn!(
                                target: "ax::messaging",
                                reason = %crate::messaging::v1::sessions::bounded_diagnostic(error),
                                "unreadable directory cursor skipped during resync"
                            );
                            continue;
                        }
                    };
                    if peers
                        .get(&cursor.peer)
                        .is_none_or(|state| state.next_attempt_ms <= now)
                    {
                        candidates.insert(cursor.peer);
                    }
                }
            }
        }
        for peer in candidates {
            if peer == self.inner.host.node() {
                continue;
            }
            match self.pull_peer(peer).await {
                Ok(()) => self.reset_backoff(peer).await,
                Err(error) => {
                    let first = self.note_failure(peer, false).await;
                    report_peer_failure(&peer, &error, first, "messaging directory pull failed");
                    self.backoff(peer, now).await;
                }
            }
        }
    }

    /// Pull one peer's own directory from this replica's durable cursor until
    /// the owner reports no more changes. A snapshot is complete by itself.
    async fn pull_peer(&self, peer: PublicKey) -> Result<()> {
        pull_peer_directory(&self.inner.host, self.inner.link.as_ref(), peer).await
    }
}

/// Pull one peer's own directory into `host` from its durable cursor until the
/// owner reports no more changes. A snapshot is complete by itself.
///
/// Directory exchange helper shared by the forwarder's
/// connection-driven pull and the CLI's on-demand resolution: an explicit
/// resolution may bring a first-contact peer's mailbox directory in without
/// waiting for that peer to initiate a connection. Bounded by the peer's
/// directory page size and the one-shot page deadline. Each page is committed
/// before the next is requested, so a failed or timed-out exchange may have
/// durably applied earlier pages; those commits record the owning node's
/// incomplete-exchange marker in the same transaction. A pull that reaches the
/// end of the owner's history clears the marker, and the resolver resumes an
/// incomplete exchange before making any name-selection decision.
pub(crate) async fn pull_peer_directory(
    host: &V1MessagingHost,
    link: &dyn PeerLink,
    peer: PublicKey,
) -> Result<()> {
    let mut since = host
        .directory_cursor(peer, peer)
        .await
        .map_err(|error| anyhow!("{error}"))?
        .map(|cursor| cursor.last_applied_sequence)
        .unwrap_or(0);
    let mut reset = false;
    loop {
        let response = match link
            .directory_page(
                peer,
                DirectoryPageRequest {
                    since_sequence: since,
                    limit: MAX_DIRECTORY_PAGE_CHANGES,
                },
            )
            .await
        {
            Ok(response) => response,
            // The owning node's sequence is below this replica's durable
            // cursor: it was restored from an older state, so the cursor can
            // never be resumed. Discard it once and re-pull from zero, which
            // the owner answers with a complete signed snapshot. A second
            // rejection is a real failure, so the reset is bounded to one
            // attempt per pull.
            Err(error)
                if !reset
                    && error
                        .downcast_ref::<super::exchange::DirectoryAhead>()
                        .is_some() =>
            {
                host.reset_directory_cursor(peer)
                    .await
                    .map_err(|error| anyhow!("{error}"))?;
                since = 0;
                reset = true;
                continue;
            }
            Err(error) => return Err(error),
        };
        // An empty page in answer to a zero cursor is only served by an owner
        // whose own sequence is zero: its complete authenticated state is the
        // empty directory. A zero-generation signed snapshot cannot represent
        // that (the payload schema and every peer require a nonzero
        // generation), so apply the snapshot's replace semantics directly:
        // current rows vanish, terminal removal markers stay. This is not
        // limited to a reset in the same pull: a reset whose re-pull failed
        // leaves the cursor at zero, and every later pull then reaches this
        // state without knowing a reset happened. A replica with no rows is a
        // no-op.
        if since == 0
            && let DirectoryPageResponse::Page(page) = &response
            && page.changes.is_empty()
            && !page.more
        {
            host.prune_directory_rows(peer)
                .await
                .map_err(|error| anyhow!("{error}"))?;
            return Ok(());
        }
        let more = matches!(&response, DirectoryPageResponse::Page(page) if page.more);
        let previous = since;
        let report = host
            .apply_directory_page(peer, response)
            .await
            .map_err(|error| anyhow!("{error}"))?;
        since = report.last_applied_sequence;
        if !more {
            return Ok(());
        }
        ensure!(
            since > previous,
            "directory page reported more changes without advancing the cursor"
        );
    }
}

fn peer_hex(peer: PublicKey) -> String {
    hex::encode(peer.0)
}

fn parse_peer(peer: &str) -> Option<PublicKey> {
    hex::decode(peer).ok()?.try_into().ok().map(PublicKey)
}

async fn next_peer_event(
    events: &mut Option<Box<dyn PeerEventStream>>,
) -> Option<std::result::Result<PeerEvent, RecvError>> {
    match events {
        Some(receiver) => Some(receiver.recv().await),
        None => std::future::pending().await,
    }
}

/// A started forwarder, or the concrete reason it is blocked. Ordinary
/// messaging keeps running in either case. The retention task is started
/// whenever a v1 host exists, so a host without peer transport still bounds
/// its store.
pub struct ForwardingHandle {
    /// Reason forwarding is unavailable, if startup was blocked.
    pub blocked: Option<String>,
    shutdown: watch::Sender<bool>,
    task: Option<tokio::task::JoinHandle<()>>,
    maintenance: Option<tokio::task::JoinHandle<()>>,
}

impl ForwardingHandle {
    /// A handle whose forwarder performs no work.
    pub(crate) fn blocked(reason: impl Into<String>) -> Self {
        let (shutdown, _) = watch::channel(false);
        Self {
            blocked: Some(reason.into()),
            shutdown,
            task: None,
            maintenance: None,
        }
    }

    /// Request the forwarder to stop and join its background task.
    pub async fn shutdown(mut self) {
        let _ = self.shutdown.send(true);
        for task in [self.task.take(), self.maintenance.take()]
            .into_iter()
            .flatten()
        {
            let _ = tokio::time::timeout(SHUTDOWN_TIMEOUT, task).await;
        }
    }

    /// Wait until either the forwarder or the retention task stops and name
    /// the one that stopped. The completed handle is taken so a later await
    /// cannot observe it twice. A blocked handle has no tasks and never
    /// completes; the broker's recover arm awaits this in its main select.
    pub async fn stopped(&mut self) -> &'static str {
        tokio::select! {
            () = await_task_end(&mut self.task) => "messaging forwarder",
            () = await_task_end(&mut self.maintenance) => "messaging retention loop",
        }
    }
}

/// Await a task handle once, taking it on completion so the next poll does
/// not observe a finished handle. A missing handle waits forever.
async fn await_task_end(task: &mut Option<tokio::task::JoinHandle<()>>) {
    let Some(handle) = task.as_mut() else {
        // A missing handle (a blocked forwarder) means nothing to watch.
        std::future::pending::<()>().await;
        return;
    };
    let _ = handle.await;
    task.take();
}

#[cfg(all(unix, feature = "test-support"))]
impl ForwardingHandle {
    /// Test-only: the forwarder task's abort handle, so the broker recovery
    /// tests can stop the loop the way a panic would.
    pub fn abort_handle(&self) -> Option<tokio::task::AbortHandle> {
        self.task
            .as_ref()
            .map(tokio::task::JoinHandle::abort_handle)
    }
}

/// One retention loop for the store behind `host`. The first pass runs
/// immediately; later passes run every `interval`. A failed pass is reported
/// and retried on the next interval: retention never blocks messaging.
async fn run_maintenance(
    host: V1MessagingHost,
    interval: Duration,
    mut shutdown: watch::Receiver<bool>,
) {
    loop {
        match host.maintain(host.now()).await {
            Ok(outcome) => {
                let records = outcome.records.total();
                if outcome.events.pruned > 0 || records > 0 {
                    tracing::info!(
                        target: "ax::messaging",
                        events = outcome.events.pruned,
                        records,
                        "messaging retention pass pruned aged records"
                    );
                }
            }
            Err(error) => tracing::warn!(
                target: "ax::messaging",
                %error,
                "messaging retention pass failed"
            ),
        }
        tokio::select! {
            _ = tokio::time::sleep(interval) => {}
            changed = shutdown.changed() => {
                if changed.is_err() || *shutdown.borrow() {
                    break;
                }
            }
        }
    }
}

/// Compose the production forwarder for one daemon. It needs a v1 host; a
/// missing one reports blocked without starting any work. The retention task
/// starts with any host, even when no outbound peer link exists (a local-only
/// host), because record and event growth is not peer-specific. A missing link
/// still reports [`NO_PEER_TRANSPORT`] and starts no forwarding work. The
/// peer events come from the daemon's RPC server, which the forwarder asks
/// again after a lag.
pub fn start(
    host: Option<V1MessagingHost>,
    link: Option<Arc<AsterPeerLink>>,
    events: Option<Arc<dyn PeerEventSource>>,
    config: ForwardingConfig,
) -> ForwardingHandle {
    start_with(
        host,
        link.map(|link| link as Arc<dyn PeerLink>),
        events.map(|source| Arc::new(SourceView(source)) as Arc<dyn PeerView>),
        config,
    )
}

/// [`start`] over any link and peer view; tests substitute both.
pub(crate) fn start_with(
    host: Option<V1MessagingHost>,
    link: Option<Arc<dyn PeerLink>>,
    events: Option<Arc<dyn PeerView>>,
    config: ForwardingConfig,
) -> ForwardingHandle {
    let host = match host {
        Some(host) => host,
        None => return ForwardingHandle::blocked("messaging v1 host is not configured"),
    };
    let (shutdown, receiver) = watch::channel(false);
    let maintenance = tokio::spawn(run_maintenance(
        host.clone(),
        Duration::from_millis(MAINTENANCE_INTERVAL_MS),
        receiver.clone(),
    ));
    let link = match link {
        Some(link) => link,
        None => {
            let mut handle = ForwardingHandle::blocked(NO_PEER_TRANSPORT);
            handle.shutdown = shutdown;
            handle.maintenance = Some(maintenance);
            return handle;
        }
    };
    let forwarder = match PeerForwarder::new(host, link, config) {
        Ok(forwarder) => forwarder,
        Err(error) => {
            let mut handle = ForwardingHandle::blocked(error.to_string());
            handle.shutdown = shutdown;
            handle.maintenance = Some(maintenance);
            return handle;
        }
    };
    let task = tokio::spawn(async move {
        forwarder.run(events, receiver).await;
    });
    ForwardingHandle {
        blocked: None,
        shutdown,
        task: Some(task),
        maintenance: Some(maintenance),
    }
}
