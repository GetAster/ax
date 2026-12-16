//! Supervised automatic processing: the durable half of the processing state
//! machine.
//!
//! The processing scheduler only calls methods on this module. Every method
//! takes the host's operation mutex and commits one store transaction, so the
//! store's single writer remains the only transition authority and no state is
//! changed around a host method.
//!
//! Attempt preparation freezes the batch, mailbox generation, exact Exec
//! request and retry accounting in one transaction. The external submit call
//! happens after the durable potentially-issued boundary; a caller failure
//! never changes a job's state. The exact reservation horizon and request
//! digest live in the execution driver's own record, which shares this store;
//! the v1 attempt retains the same request without duplicating the horizon
//! because attempt launch fields are immutable.
//!
//! The claim consumes an out-of-transaction [`SessionProbe`](super::sessions::SessionProbe)
//! and freezes the resulting [`SessionIntent`](super::records::SessionIntent)
//! with the attempt. A confirmed missing saved session (adapter evidence after
//! an observed terminal outcome, or a definite probe result) schedules one
//! fresh fallback with the configured preamble on stdin. An uncertain
//! attachment holds instead of starting a second session.
//!
//! Built-in Claude Code and Codex launch plans come from
//! [`super::adapters`]; an unknown harness id keeps the generic
//! configured-command plan below. Custom executable-hook adapters are a
//! separate extension point and are not registered here.

mod attempt;
mod claim;
mod fetch;
mod launch;
mod notifications;
mod owner;
mod settle;
mod submission;

pub(crate) use owner::harness_for;

use aster_exec_client::ExecRequestV1;

use super::events::{EventDraft, EventPayload, PrincipalScope};
use super::message::{Author, Message};
use super::records::{AllowedSender, Attempt, AttemptState, HeldReason, MailboxPolicy};

/// A frozen batch never exceeds this many messages; later arrivals wait for
/// the active run to finish.
pub(crate) const MAX_PROCESSING_BATCH: usize = 16;

/// Automatic runs hold beyond this many reply edges from the initiating
/// message. Manual fetch and reply stay available.
pub(crate) const MAX_AUTOMATIC_REPLY_DEPTH: u32 = 16;

/// The per-mailbox due-work page used to build one claim. Held or ineligible
/// records may consume part of the page, so it is larger than the batch limit.
/// The page is mailbox-scoped: no other mailbox's backlog can shorten it.
const DUE_SCAN_LIMIT: usize = 256;

/// Bounded launch instructions passed on stdin. Message bodies, signing keys
/// and credentials never appear in argv or here. The configured fallback
/// preamble is part of the input, so the bound allows the maximum preamble.
const MAX_INSTRUCTION_BYTES: usize = 8 * 1024;
const MAX_SUPERVISED_INPUT_BYTES: usize = MAX_INSTRUCTION_BYTES + super::MAX_PREAMBLE_BYTES;

/// Adapter contract version for the generic configured-command launch plan.
const DEFAULT_ADAPTER_VERSION: &str = "generic-exec-v1";

/// Result of one claim transaction.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum ClaimOutcome {
    Claimed {
        attempt: Box<Attempt>,
    },
    NoWork,
    /// Due messages were held (and released) by this claim transaction. The
    /// durable owner-visible diagnostic is `reason`; `detail` is bounded local
    /// logging evidence and is never a store record.
    Held {
        reason: HeldReason,
        messages: Vec<String>,
        detail: Option<String>,
    },
    /// A hook reported a transient planning failure. The batch stays eligible
    /// after the configured retry delay and is not charged as an attempt.
    Deferred {
        retry_due_ms: u64,
        messages: Vec<String>,
        detail: String,
    },
}

/// Result of moving a prepared attempt across the potentially-issued boundary.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum IssueOutcome {
    Issued {
        request: Box<ExecRequestV1>,
    },
    /// Policy, cancellation or a terminal disposition arrived before the
    /// external call. The frozen batch is released without a retry charge.
    Aborted {
        reason: String,
    },
}

/// Result of settling a terminal or admission-failed attempt.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum SettleOutcome {
    Settled {
        state: AttemptState,
        messages: Vec<String>,
    },
    AlreadySettled,
}

fn event(
    principal: PrincipalScope,
    message_id: &str,
    attempt_id: Option<&str>,
    payload: EventPayload,
    now: u64,
) -> EventDraft {
    EventDraft {
        event_id: ulid::Ulid::new().to_string(),
        principal,
        message_id: Some(message_id.to_owned()),
        attempt_id: attempt_id.map(str::to_owned),
        created_at_ms: now,
        payload,
    }
}

/// Whether the mailbox policy admits this message author for automatic
/// processing. Default-deny: an empty allowlist admits nobody, including the
/// owner, because permission to send mail is not permission to execute. The
/// allowance names both the origin node and the author key, so a name or
/// registration reused elsewhere cannot inherit it.
fn sender_allowed(policy: &MailboxPolicy, message: &Message) -> bool {
    let sender = match message.author {
        Author::Root(root) => AllowedSender::Owner(root),
        Author::Agent(agent) => AllowedSender::Agent {
            node: message.origin_node,
            agent,
        },
    };
    policy.allowed_senders.contains(&sender)
}
