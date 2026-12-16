//! Durable local events for messaging v1.
//!
//! The store assigns one monotonic sequence per committed event. Events are
//! wake hints and replay records, not the authoritative message state: the
//! typed records remain authoritative. A payload never contains a message
//! body, normalized content, credentials or adapter output; it carries only
//! compact state references and is bounded independently of the content
//! limits.
//!
//! Detailed events are retained for 30 days. Pruning advances an explicit
//! minimum retained cursor so a consumer can detect a gap instead of silently
//! skipping state changes.

use anyhow::{Result, ensure};
use serde::{Deserialize, Serialize};

use crate::messaging::keys::PublicKey;

use super::records::{
    AttemptState, DispositionKind, ProcessingState, RECORD_SCHEMA_VERSION, bounded_identifier,
    canonical_ulid, lowercase_sha256,
};

/// Detailed event retention horizon.
pub const EVENT_RETENTION_MS: u64 = 30 * 24 * 60 * 60 * 1000;
/// Maximum serialized event payload. This is far below any message content
/// limit because a payload is a state hint, never content.
pub(crate) const MAX_EVENT_PAYLOAD_BYTES: usize = 4096;
/// Largest page a caller may request from [`crate::messaging::v1::store::V1Store::events_after`].
pub(crate) const MAX_EVENT_PAGE: usize = 1000;

const MAX_EVENT_REASON_BYTES: usize = 1024;
const MAX_JOB_ID_BYTES: usize = 256;

/// Access scope for an event. The service filters by the authenticated
/// principal; the store only persists and exact-matches the scope.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum PrincipalScope {
    /// Event visible in the owner’s local scope.
    Owner {
        /// Owner root key naming the scope.
        root: PublicKey,
    },
    /// Event scoped to one exact mailbox.
    Mailbox {
        /// Owning host of the mailbox.
        node: PublicKey,
        /// Agent key of the mailbox.
        agent: PublicKey,
    },
    /// Event scoped to one enrolled node.
    Node {
        /// Public key of the node that owns the scope.
        node: PublicKey,
    },
    /// Local store maintenance that is not addressed to a remote principal.
    Local,
}

/// Compact description of a committed state change.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "event", rename_all = "snake_case", deny_unknown_fields)]
pub enum EventPayload {
    /// The host durably accepted a message.
    MessageAccepted {
        /// Conversation to which the accepted message belongs.
        conversation_id: String,
    },
    /// The authenticated recipient picked up a message.
    MessageFetched,
    /// A message cancellation was committed.
    MessageCancelled {
        /// Safe cancellation reason, when recorded.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        reason: Option<String>,
    },
    /// The owner’s processing policy for a mailbox changed.
    MailboxPolicyChanged {
        /// New policy revision.
        revision: u64,
    },
    /// A message’s automatic processing state changed.
    ProcessingChanged {
        /// New automatic processing state.
        state: ProcessingState,
        /// When automatic retry is next due, in Unix milliseconds.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        next_due_ms: Option<u64>,
    },
    /// The mailbox’s current run or claim changed.
    MailboxRunChanged {
        /// Generation fencing older claims on this mailbox.
        generation: u64,
        /// Attempt currently associated with the run, when known.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        attempt_id: Option<String>,
    },
    /// A retained automatic attempt changed state.
    AttemptChanged {
        /// New state of the attempt.
        state: AttemptState,
        /// Associated Exec job ID, once confirmed.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        job_id: Option<String>,
    },
    /// A recipient’s disposition was durably recorded.
    DispositionRecorded {
        /// Kind of recipient outcome recorded.
        kind: DispositionKind,
        /// Idempotency identifier for the disposition.
        operation_id: String,
    },
    /// An idempotent operation result was retained.
    OperationResultStored {
        /// Digest used to compare an exact replay.
        request_digest: String,
    },
    /// One committed public directory change. The payload carries the owning
    /// node's change sequence and revision, never the descriptor body or any
    /// local workspace/session data.
    DirectoryChanged {
        /// Node that owns the advertised directory entry.
        node: PublicKey,
        /// Mailbox key of the changed entry.
        mailbox: PublicKey,
        /// Mailbox revision in the descriptor or removal.
        revision: u64,
        /// Sequence of the change on the owning node.
        change_sequence: u64,
        /// Whether this change is a terminal removal of the mailbox key.
        removed: bool,
    },
    /// The host advanced its replicated directory cursor.
    DirectoryCursorAdvanced {
        /// Last contiguous change sequence applied from that node.
        last_applied_sequence: u64,
    },
    /// The local owner read through a position in the inbox.
    OwnerInboxRead {
        /// Durable read position after the operation.
        read_cursor: u64,
    },
}

impl EventPayload {
    pub(crate) fn validate(&self) -> Result<()> {
        match self {
            Self::MessageAccepted { conversation_id } => {
                canonical_ulid(conversation_id, "event conversation ID")?;
            }
            Self::MessageCancelled { reason } => {
                if let Some(reason) = reason {
                    ensure!(
                        reason.len() <= MAX_EVENT_REASON_BYTES,
                        "event cancellation reason is too long"
                    );
                    ensure!(
                        !reason
                            .chars()
                            .any(|c| c.is_control() && c != '\n' && c != '\t'),
                        "event cancellation reason contains control characters"
                    );
                }
            }
            Self::ProcessingChanged { state, next_due_ms } => {
                if *state == ProcessingState::RetryWait {
                    ensure!(
                        next_due_ms.is_some(),
                        "retry-wait event is missing its due time"
                    );
                } else {
                    ensure!(
                        next_due_ms.is_none(),
                        "only retry-wait processing carries a due time"
                    );
                }
            }
            Self::MailboxRunChanged {
                generation,
                attempt_id,
            } => {
                ensure!(*generation > 0, "event mailbox generation must be nonzero");
                if let Some(attempt_id) = attempt_id {
                    bounded_identifier(attempt_id, "event attempt ID")?;
                }
            }
            Self::AttemptChanged { state: _, job_id } => {
                if let Some(job_id) = job_id {
                    ensure!(
                        !job_id.trim().is_empty() && job_id.len() <= MAX_JOB_ID_BYTES,
                        "event job ID is invalid"
                    );
                    ensure!(
                        !job_id.chars().any(char::is_control),
                        "event job ID contains control characters"
                    );
                }
            }
            Self::DispositionRecorded {
                kind: _,
                operation_id,
            } => {
                bounded_identifier(operation_id, "event operation ID")?;
            }
            Self::OperationResultStored { request_digest } => {
                lowercase_sha256(request_digest, "event request digest")?;
            }
            Self::DirectoryChanged {
                revision,
                change_sequence,
                ..
            } => {
                ensure!(*revision > 0, "event directory revision must be nonzero");
                ensure!(
                    *change_sequence > 0,
                    "event directory change sequence must be nonzero"
                );
            }
            Self::MessageFetched
            | Self::MailboxPolicyChanged { .. }
            | Self::DirectoryCursorAdvanced { .. }
            | Self::OwnerInboxRead { .. } => {}
        }
        let encoded = serde_json::to_vec(self)
            .map_err(|_| anyhow::anyhow!("event payload is not valid JSON"))?;
        ensure!(
            encoded.len() <= MAX_EVENT_PAYLOAD_BYTES,
            "event payload exceeds {MAX_EVENT_PAYLOAD_BYTES} bytes"
        );
        Ok(())
    }
}

/// An event before the store assigns its sequence.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct EventDraft {
    pub event_id: String,
    pub principal: PrincipalScope,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub message_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub attempt_id: Option<String>,
    pub created_at_ms: u64,
    pub payload: EventPayload,
}

impl EventDraft {
    pub(crate) fn validate(&self) -> Result<()> {
        canonical_ulid(&self.event_id, "event ID")?;
        if let Some(message_id) = &self.message_id {
            canonical_ulid(message_id, "event message ID")?;
        }
        if let Some(attempt_id) = &self.attempt_id {
            bounded_identifier(attempt_id, "event attempt ID")?;
        }
        ensure!(self.created_at_ms > 0, "event timestamp must be nonzero");
        self.payload.validate()
    }
}

/// A committed event. `sequence` is strictly increasing per store and is
/// independent of wall-clock timestamps.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Event {
    /// Version of the retained event record.
    pub schema_version: u32,
    /// Sequence assigned by this store.
    pub sequence: u64,
    /// Stable identifier of the event.
    pub event_id: String,
    /// Principal scope controlling visibility of the event.
    pub principal: PrincipalScope,
    /// Related message, when the event pertains to one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub message_id: Option<String>,
    /// Related attempt, when the event pertains to one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub attempt_id: Option<String>,
    /// Event time in Unix milliseconds.
    pub created_at_ms: u64,
    /// Compact state change the event records.
    pub payload: EventPayload,
}

impl Event {
    pub(crate) fn from_draft(draft: EventDraft, sequence: u64) -> Result<Self> {
        ensure!(sequence > 0, "event sequence must be nonzero");
        draft.validate()?;
        Ok(Self {
            schema_version: RECORD_SCHEMA_VERSION,
            sequence,
            event_id: draft.event_id,
            principal: draft.principal,
            message_id: draft.message_id,
            attempt_id: draft.attempt_id,
            created_at_ms: draft.created_at_ms,
            payload: draft.payload,
        })
    }

    pub(crate) fn validate(&self) -> Result<()> {
        ensure!(
            self.schema_version == RECORD_SCHEMA_VERSION,
            "unsupported event schema version {}",
            self.schema_version
        );
        ensure!(self.sequence > 0, "event sequence must be nonzero");
        let draft = EventDraft {
            event_id: self.event_id.clone(),
            principal: self.principal,
            message_id: self.message_id.clone(),
            attempt_id: self.attempt_id.clone(),
            created_at_ms: self.created_at_ms,
            payload: self.payload.clone(),
        };
        draft.validate()
    }
}

/// Persisted replay boundary. Events with `sequence > minimum_retained_cursor`
/// may still be read; a consumer behind the cursor has a gap.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct EventRetention {
    pub minimum_retained_cursor: u64,
    pub latest_sequence: u64,
}

/// Result of one retention pass.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PruneOutcome {
    /// Number of event records removed by retention.
    pub pruned: u64,
    /// Earliest valid resume boundary after retention.
    pub minimum_retained_cursor: u64,
}
