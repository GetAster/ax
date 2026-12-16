//! The messaging v1 host: the single local boundary for v1 operations.
//!
//! Despite the name it is not a process role: it is the in-process engine
//! boundary of whichever process hosts the v1 store and endpoint — the
//! owner-side broker on the owner's machine, the deployed host service on a
//! deployed node, or a one-shot CLI call driving the store directly through
//! [`super::local::LocalRuntime`].
//!
//! Every transition goes through [`V1Store`] and one `Transaction`, so the
//! retained records and their events commit together. The host owns no
//! scheduler: forwarding, retry scheduling, mailbox runs and attempt
//! attribution live in separate components. The methods here are the
//! operations the v1 RPC service exposes, and the local CLI calls the same
//! methods directly through [`super::local::LocalRuntime`]. Directory page and
//! snapshot exchange is served only by the owning node; pull scheduling is
//! owned by the sender-side forwarder.
//!
//! Clock injection makes event and eligibility timestamps deterministic in
//! tests. One in-process operation mutex serializes read-check-commit
//! sequences; the store's exclusive file lock already prevents a competing
//! process. The claim is deliberately coarse: it serializes host operations
//! rather than per-mailbox generation claims.
//!
//! Store semantics this module relies on, without changing them:
//! - acceptance is one transaction: conversation entry, processing record and
//!   events;
//! - only `fetch` marks pickup; it records a durable delivery receipt.
//!   Interactive pickup finishes processing with the `fetched_run` reason,
//!   while pickup attributed to a supervised attempt leaves processing active
//!   until settlement decides the real process outcome;
//! - cancellation is the stopped processing state with the explicit-cancel
//!   reason, a `message_cancelled` event and the retained envelope; it is
//!   rejected once delivery has been recorded;
//! - a reply, its disposition, its operation result and the terminal
//!   disposition commit atomically, and an exact retry returns the retained
//!   result.
//!
//! Local operations (registering a mailbox, enqueuing an outgoing message,
//! signed local pickup and local status/cancel) are marked "Proposed local
//! interface" below. They are not part of the six-operation v1 wire contract.
//! Local delivery to this same node uses the same acceptance transaction as a
//! peer submission; outbound forwarding to another node is owned by
//! `super::forward::PeerForwarder`, which commits every outcome through this
//! host.

use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::Arc;

use anyhow::{Context, Result, anyhow, ensure};
use ed25519_dalek::SigningKey;
use sha2::{Digest, Sha256};
use tokio::sync::Mutex;

use crate::messaging::keys::PublicKey;
use crate::messaging::registration::{
    AgentRegistration, RecordStatus, RegistrationGrant, Signed as RegistrationSigned, verify_grant,
};
use crate::messaging::routing::FORWARD_WINDOW_MS;

use super::adapters::AdapterRegistry;
use super::directory::{
    AdmittedDescriptor, CursorAdvance, CursorRejection, DescriptorDetails, DirectoryChange,
    DirectoryRegistration, DirectorySelection, MailboxDescriptor, admit_descriptor, advance_cursor,
    verify_registration,
};
use super::events::{EventDraft, EventPayload, MAX_EVENT_PAGE, PrincipalScope, PruneOutcome};
use super::exchange::{
    DIRECTORY_SNAPSHOT_VERSION, DirectoryApplyReport, DirectoryPage, DirectoryPageChange,
    DirectoryPageResponse, DirectorySnapshotEntry, DirectorySnapshotPayload,
    MAX_DIRECTORY_SNAPSHOT_ENTRIES, page_registration,
};
use super::local::{
    ForwardingBlocked, LocalAgent, LocalDirection, LocalFetchRequest, LocalRetryOutcome,
    LocalRetryResult, LocalState, LocalStatus, LocalWatchPage, OutgoingState, OutgoingStateKind,
    RemoteMailbox,
};
use super::message::{Author, Destination, Message};
use super::observation::{
    DispositionObservationEntry, DispositionObservationRequest, DispositionObservationResponse,
};
use super::payloads::{CancelPayload, DispositionPayload, StatusPayload, reply_digest};
use super::records::{
    Attempt, ConversationEntry, Direction, DirectoryChangeRecord, DirectoryCursor, DirectoryEntry,
    DirectoryIncomplete, DirectorySequence, Disposition, DispositionKind, FinishedReason,
    MAX_RETAINED_ENVELOPES_PER_MAILBOX, MailboxKey, MailboxPolicy, OperationResult,
    ParticipantRole, PendingCancellation, Processing, ProcessingState, RECORD_SCHEMA_VERSION,
    Record, ReplyReference, TerminalDisposition, VerifiedParticipant,
};
use super::require_peer_v1;
use super::rpc::{
    AttemptSummary, CancelRequest, CancelResult, DispositionView, FetchRequest, FetchedMessage,
    MessageStatus, ProcessingSummary, ReplyRequest, ReplyResult, SendReceipt, SendRequest,
    StatusRequest, TransportState, V1Error, V1Result,
};
use super::signing::{Signed, public_key};
use super::store::{MAX_PRUNE_BATCH_PER_CLASS, RecordPruneOutcome, Transaction, V1Store};

/// A durable messaging v1 host for one receiving node.
#[derive(Clone)]
pub struct V1MessagingHost(Arc<State>);

struct State {
    store: V1Store,
    root: PublicKey,
    node: PublicKey,
    /// This node's signing key, used only to sign complete directory
    /// snapshots it serves. Publication already receives signed descriptors
    /// from its caller.
    signer: Option<SigningKey>,
    clock: Arc<dyn Fn() -> u64 + Send + Sync>,
    operation: Mutex<()>,
    /// Wake hint for the processing scheduler. It carries no state; the
    /// scheduler always re-reads durable records after waking.
    wake: Arc<tokio::sync::Notify>,
    /// Wake hint for the sender-side forwarder and directory pull scheduler.
    /// Deliberately separate from `wake`: the scheduler consumes a permit per
    /// notify, so sharing one would lose or duplicate hints between them.
    forwarding_wake: Arc<tokio::sync::Notify>,
    /// Built-in adapters plus owner-configured executable hooks for this host.
    /// Processing dispatch reads only this registry.
    adapters: Arc<AdapterRegistry>,
    /// Whether the composed daemon can launch sessions, reported by the
    /// processing scheduler once it starts. It is a status for owner-facing
    /// output only; the scheduler never reads it to decide anything.
    launch: std::sync::RwLock<Option<super::local::LaunchAvailability>>,
}

/// Work removed by one maintenance pass. The event and record passes are one
/// logical retention pass; both are reported so the daemon log and tests can
/// see what the pass did.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct MaintenanceOutcome {
    pub events: PruneOutcome,
    pub records: RecordPruneOutcome,
}

mod accept;
mod agents;
mod cancel;
mod directory;
mod fetch;
mod outgoing;
mod reply;
mod retention;
mod status;

impl V1MessagingHost {
    /// Open the v1 store at `path` for one trusted root and receiving node.
    /// The caller composes the path with [`super::store::store_path`] so the
    /// database lives under the host's private state directory. No signer is
    /// attached, so this host cannot serve a directory snapshot.
    #[cfg(feature = "test-support")]
    pub async fn open(path: PathBuf, root: PublicKey, node: PublicKey) -> Result<Self> {
        Self::with_clock_and_optional_signer(
            path,
            root,
            node,
            Arc::new(crate::messaging::routing::now_ms),
            None,
        )
        .await
    }

    /// Open with the node signing key and an explicit local adapter registry.
    pub async fn open_signed_with_adapters(
        path: PathBuf,
        root: PublicKey,
        node: PublicKey,
        signer: SigningKey,
        adapters: Arc<AdapterRegistry>,
    ) -> Result<Self> {
        Self::with_clock_signer_adapters(
            path,
            root,
            node,
            Arc::new(crate::messaging::routing::now_ms),
            Some(signer),
            adapters,
        )
        .await
    }

    #[cfg(feature = "test-support")]
    async fn with_clock_and_optional_signer(
        path: PathBuf,
        root: PublicKey,
        node: PublicKey,
        clock: Arc<dyn Fn() -> u64 + Send + Sync>,
        signer: Option<SigningKey>,
    ) -> Result<Self> {
        Self::with_clock_signer_adapters(
            path,
            root,
            node,
            clock,
            signer,
            Arc::new(AdapterRegistry::default()),
        )
        .await
    }

    async fn with_clock_signer_adapters(
        path: PathBuf,
        root: PublicKey,
        node: PublicKey,
        clock: Arc<dyn Fn() -> u64 + Send + Sync>,
        signer: Option<SigningKey>,
        adapters: Arc<AdapterRegistry>,
    ) -> Result<Self> {
        if let Some(signer) = &signer {
            ensure!(
                public_key(signer) == node,
                "directory snapshot signer does not match the host node key"
            );
        }
        Ok(Self(Arc::new(State {
            store: V1Store::open(path).await?,
            root,
            node,
            signer,
            clock,
            operation: Mutex::new(()),
            wake: Arc::new(tokio::sync::Notify::new()),
            forwarding_wake: Arc::new(tokio::sync::Notify::new()),
            adapters,
            launch: std::sync::RwLock::new(None),
        })))
    }

    /// Record whether this daemon can launch sessions. Called by the
    /// processing scheduler at start, and by the composing daemon when it has
    /// a more specific reason than the scheduler's.
    pub(crate) fn set_launch_availability(&self, value: super::local::LaunchAvailability) {
        *crate::platform::unpoisoned(self.0.launch.write()) = Some(value);
    }

    /// `None` until the processing scheduler has started.
    pub(crate) fn launch_availability(&self) -> Option<super::local::LaunchAvailability> {
        crate::platform::unpoisoned(self.0.launch.read()).clone()
    }

    pub(crate) fn root(&self) -> PublicKey {
        self.0.root
    }

    pub(crate) fn adapters(&self) -> Arc<AdapterRegistry> {
        self.0.adapters.clone()
    }

    pub(crate) fn node(&self) -> PublicKey {
        self.0.node
    }

    /// Wake the processing scheduler and the sender-side forwarder after a
    /// committed state change. `notify_one` stores a permit when no waiter is
    /// registered, so a hint committed just before a pass is not lost. Both
    /// consumers re-read durable records; the hints carry no state.
    pub(crate) fn signal_processing(&self) {
        self.0.wake.notify_one();
        self.0.forwarding_wake.notify_one();
    }

    /// Wake the sender-side forwarder after a committed outgoing transition.
    /// The forwarder re-reads durable records; the hint carries no state.
    pub(crate) fn signal_forwarding(&self) {
        self.0.forwarding_wake.notify_one();
    }

    /// The scheduler's wake handle. It is a hint only; work is derived from
    /// durable records.
    pub(crate) fn processing_wake(&self) -> Arc<tokio::sync::Notify> {
        self.0.wake.clone()
    }

    /// The forwarder's wake handle. Separate from [`Self::processing_wake`] so
    /// one consumer's `notify_one` permit cannot be consumed by the other.
    pub(crate) fn forwarding_wake(&self) -> Arc<tokio::sync::Notify> {
        self.0.forwarding_wake.clone()
    }

    /// Borrow the store that owns durable messaging state on this host.
    pub fn store(&self) -> &V1Store {
        &self.0.store
    }

    /// Serialize this host operation against every other host method.
    pub(crate) async fn operation_guard(&self) -> tokio::sync::MutexGuard<'_, ()> {
        self.0.operation.lock().await
    }

    /// Stop the store owner after callers have drained.
    pub async fn close(&self) -> Result<()> {
        self.0.store.close().await.map_err(Into::into)
    }

    // ------------------------------------------------------------------
    // Proposed local interface. These operations are reached only through
    // the account-authenticated Unix socket and are not wire contract.
    // ------------------------------------------------------------------

    pub(crate) fn now(&self) -> u64 {
        (self.0.clock)()
    }

    pub(crate) async fn entry(&self, id: &str) -> Result<Option<ConversationEntry>> {
        self.0.store.get::<ConversationEntry>(id).await
    }

    pub(crate) async fn processing(&self, id: &str) -> Result<Processing> {
        self.0
            .store
            .get::<Processing>(id)
            .await?
            .ok_or_else(|| anyhow!("processing record is missing"))
    }

    fn event(
        &self,
        principal: PrincipalScope,
        message_id: &str,
        payload: EventPayload,
        now: u64,
    ) -> EventDraft {
        EventDraft {
            event_id: ulid::Ulid::new().to_string(),
            principal,
            message_id: Some(message_id.to_owned()),
            attempt_id: None,
            created_at_ms: now,
            payload,
        }
    }
}

/// The last instant at which the sender may hand an outgoing message to its
/// destination node.
///
/// The retained window is three days from local retention (the plan's default
/// forwarding limit); the signed `forward_until` can shorten it but never
/// extend it. Retention is measured on the host's injected clock.
pub(crate) fn forwarding_deadline(retained_at_ms: u64, message: &Message) -> u64 {
    retained_at_ms
        .saturating_add(FORWARD_WINDOW_MS)
        .min(message.forward_until)
}

pub(crate) fn message_of(entry: &ConversationEntry) -> Result<Message> {
    let message: Message =
        serde_json::from_slice(entry.envelope.payload_bytes()).context("entry envelope")?;
    message.validate()?;
    ensure!(
        message.id == entry.message_id && message.conversation_id == entry.conversation_id,
        "conversation entry does not match its envelope"
    );
    Ok(message)
}

fn participants(message: &Message) -> Vec<VerifiedParticipant> {
    let mut participants = vec![
        VerifiedParticipant {
            role: ParticipantRole::Author,
            key: message.author.key(),
        },
        VerifiedParticipant {
            role: ParticipantRole::OriginNode,
            key: message.origin_node,
        },
        VerifiedParticipant {
            role: ParticipantRole::DestinationNode,
            key: message.destination.node(),
        },
    ];
    participants.push(VerifiedParticipant {
        role: match message.destination {
            Destination::Owner { .. } => ParticipantRole::RecipientOwner,
            Destination::Mailbox { .. } => ParticipantRole::RecipientAgent,
        },
        key: message.destination.recipient_key(),
    });
    participants
}

pub(crate) fn principal_scope(destination: Destination) -> PrincipalScope {
    match destination {
        Destination::Owner { root, .. } => PrincipalScope::Owner { root },
        Destination::Mailbox { node, agent } => PrincipalScope::Mailbox { node, agent },
    }
}

/// Short owner-facing mailbox label for refusal diagnostics.
fn destination_label(destination: Destination) -> String {
    match destination {
        Destination::Owner { root, node } => {
            let (root, node) = (hex::encode(root.0), hex::encode(node.0));
            format!("owner {root}/{node}")
        }
        Destination::Mailbox { node, agent } => {
            let (node, agent) = (hex::encode(node.0), hex::encode(agent.0));
            format!("{node}/{agent}")
        }
    }
}

fn empty_directory_page() -> DirectoryPageResponse {
    DirectoryPageResponse::Page(DirectoryPage {
        changes: Vec::new(),
        more: false,
    })
}

/// Build one snapshot entry from retained owning-node state. Every present
/// entry must still carry its signed descriptor and every entry its signed
/// registration; a store that cannot produce them cannot serve a snapshot.
fn directory_snapshot_entry(entry: DirectoryEntry) -> Result<DirectorySnapshotEntry> {
    entry.validate()?;
    let mailbox = entry
        .mailbox
        .ok_or_else(|| anyhow!("node-level directory rows are not exchanged"))?;
    let revision = entry
        .descriptor_revision
        .ok_or_else(|| anyhow!("directory entry has no descriptor revision"))?;
    let change_sequence = entry
        .change_sequence
        .ok_or_else(|| anyhow!("directory entry has no change sequence"))?;
    let registration = entry
        .signed_registration
        .ok_or_else(|| anyhow!("directory entry has no signed registration"))?;
    let signed_descriptor = entry
        .signed_descriptor
        .as_deref()
        .map(|bytes| {
            serde_json::from_slice(bytes)
                .map_err(|_| anyhow!("retained directory descriptor is malformed"))
        })
        .transpose()?;
    ensure!(
        entry.removed == signed_descriptor.is_none(),
        "directory entry removal state disagrees with its descriptor"
    );
    Ok(DirectorySnapshotEntry {
        mailbox,
        revision,
        change_sequence,
        removed: entry.removed,
        signed_descriptor,
        registration,
    })
}

/// Verify one snapshot entry and rebuild the retained entry form. The
/// embedded descriptor and registration are authenticated here, independent of
/// the snapshot signature that carries them.
fn snapshot_directory_entry(
    entry: &DirectorySnapshotEntry,
    owning_node: PublicKey,
    root: PublicKey,
) -> Result<DirectoryEntry> {
    let registration = verify_registration(&entry.registration, owning_node, entry.mailbox, root)?;
    let signed_descriptor = match &entry.signed_descriptor {
        Some(signed) => {
            let verified = signed
                .authenticate(owning_node)
                .context("snapshot descriptor")?;
            let descriptor = verified.payload();
            ensure!(
                descriptor.node == owning_node
                    && descriptor.mailbox == entry.mailbox
                    && descriptor.revision == entry.revision
                    && !descriptor.removed,
                "snapshot descriptor disagrees with its entry"
            );
            Some(serde_json::to_vec(signed)?)
        }
        None => {
            ensure!(
                entry.removed,
                "present snapshot entry is missing its descriptor"
            );
            None
        }
    };
    let record = DirectoryEntry {
        schema_version: RECORD_SCHEMA_VERSION,
        node: owning_node,
        mailbox: Some(entry.mailbox),
        registration_revision: Some(registration.revision),
        descriptor_revision: Some(entry.revision),
        change_sequence: Some(entry.change_sequence),
        signed_registration: Some(entry.registration.clone()),
        signed_descriptor,
        removed: entry.removed,
    };
    record.validate()?;
    Ok(record)
}

/// Build the durable directory entry for one admitted change. A removal never
/// carries a descriptor blob; its signed marker is reconstructible from the
/// retained identity and revision.
fn directory_entry_for(
    admitted: &AdmittedDescriptor,
    registration_wire: Vec<u8>,
    registration_revision: u64,
    change_sequence: u64,
    signed: &Signed<MailboxDescriptor>,
) -> Result<DirectoryEntry> {
    let descriptor = admitted.descriptor();
    let removed = admitted.is_removed();
    let entry = DirectoryEntry {
        schema_version: RECORD_SCHEMA_VERSION,
        node: descriptor.node,
        mailbox: Some(descriptor.mailbox),
        registration_revision: Some(registration_revision),
        descriptor_revision: Some(descriptor.revision),
        change_sequence: Some(change_sequence),
        signed_registration: Some(registration_wire),
        signed_descriptor: if removed {
            None
        } else {
            Some(serde_json::to_vec(signed)?)
        },
        removed,
    };
    entry.validate()?;
    Ok(entry)
}

fn directory_change(
    entry: &DirectoryEntry,
    descriptor: &MailboxDescriptor,
    committed: bool,
) -> Result<DirectoryChange> {
    let change_sequence = entry
        .change_sequence
        .ok_or_else(|| anyhow!("directory entry is missing its change sequence"))?;
    Ok(DirectoryChange {
        node: descriptor.node,
        mailbox: descriptor.mailbox,
        revision: descriptor.revision,
        change_sequence,
        removed: entry.removed,
        committed,
    })
}

fn cursor_error(rejection: CursorRejection) -> anyhow::Error {
    anyhow!("directory cursor rejected: {rejection}")
}

/// Local sender-side event scope. A message author observes its own outgoing
/// state; the recipient's scope is used for accepted incoming messages.
fn author_scope(message: &Message) -> PrincipalScope {
    match message.author {
        Author::Root(root) => PrincipalScope::Owner { root },
        Author::Agent(agent) => PrincipalScope::Mailbox {
            node: message.origin_node,
            agent,
        },
    }
}

fn ensure_v1(condition: bool, message: &str) -> V1Result<()> {
    if condition {
        Ok(())
    } else {
        Err(V1Error::rejected(anyhow!(message.to_owned())))
    }
}

fn transport_state(processing: &Processing) -> TransportState {
    // Delivery is durable and independent of processing: a message picked up
    // by an attributed supervised run keeps reporting fetched while
    // processing continues or waits to retry. Cancellation only describes
    // work that was never picked up. A cleared message is terminal without a
    // pickup, so it stays accepted: it was never delivered to the agent.
    if processing.terminal_reason == Some(FinishedReason::Cleared) {
        TransportState::HostAccepted
    } else if processing.is_delivered() {
        TransportState::Fetched
    } else if processing.state == ProcessingState::Stopped {
        TransportState::Cancelled
    } else {
        TransportState::HostAccepted
    }
}

fn same_terminal(incoming: &DispositionPayload, retained: &Disposition) -> bool {
    incoming.message_id == retained.message_id
        && incoming.recipient == retained.recipient
        && incoming.kind == retained.kind
        && incoming.reason == retained.reason
        && incoming.reply == retained.reply
}

/// Recover a typed v1 error from the anyhow chain used inside the host. A
/// failure that was not typed is reported as a bounded rejection.
pub(crate) fn into_v1(error: anyhow::Error) -> V1Error {
    match error.downcast::<V1Error>() {
        Ok(typed) => typed,
        Err(error) => V1Error::rejected(error),
    }
}
