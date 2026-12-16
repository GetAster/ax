//! Signed status, control and disposition payloads for messaging v1.
//! Proposed wire contract.
//!
//! These are the three payload families that were not part of the message
//! slice. Each one selects a fixed [`Domain`]:
//! `StatusPayload` uses `ax/agent-messaging/status/v1`, [`CancelPayload`]
//! uses `ax/agent-messaging/control/v1`, and [`DispositionPayload`] uses
//! `ax/agent-messaging/disposition/v1`. The domain set is closed, so a
//! payload in this module can never authenticate under an experimental
//! `ax/messaging/...` domain, and a removed experimental payload cannot authenticate
//! here.
//!
//! Signers are fixed by the payload itself: a status or cancel request is
//! signed by the original author (owner root or agent), a disposition by the
//! selected recipient (owner root for an owner inbox, agent for a mailbox).
//! Validation runs before signing and after every authenticated parse.

use anyhow::{Result, ensure};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::messaging::keys::PublicKey;

use super::message::{Author, Destination, Message};
use super::records::{
    DispositionKind, ReplyReference, bounded_identifier, canonical_ulid, lowercase_sha256,
};
use super::signing::{Domain, Payload, Signed};

/// Maximum UTF-8 bytes of a cancellation reason. The same bound is applied to
/// the compact event payload that records the cancellation.
pub(crate) const MAX_CANCEL_REASON_BYTES: usize = 1024;

/// A sender's request for the independent status facts of one accepted
/// message. The request is bound to the retained author, origin node and
/// target node; knowledge of a message ID alone is not enough to observe it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct StatusPayload {
    pub message_id: String,
    pub conversation_id: String,
    pub author: Author,
    pub origin_node: PublicKey,
    /// The receiving node that accepted the message.
    pub target_node: PublicKey,
}

impl StatusPayload {
    pub(crate) fn validate(&self) -> Result<()> {
        canonical_ulid(&self.message_id, "status message ID")?;
        canonical_ulid(&self.conversation_id, "status conversation ID")?;
        Ok(())
    }
}

impl Payload for StatusPayload {
    const DOMAIN: Domain = Domain::Status;

    fn signing_key(&self) -> PublicKey {
        self.author.key()
    }

    fn validate(&self) -> Result<()> {
        StatusPayload::validate(self)
    }
}

/// A sender's cancellation of transport delivery and further automatic
/// processing. `actor` is the original author; `destination` binds the request
/// to the retained message so a cancel cannot be replayed against another one.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CancelPayload {
    /// Identifier of the original message being cancelled.
    pub message_id: String,
    /// Conversation to which the cancelled message belongs.
    pub conversation_id: String,
    /// Authenticated author who requests the cancellation.
    pub actor: Author,
    /// Host that accepted the original submission.
    pub origin_node: PublicKey,
    /// Intended recipient of the original message.
    pub destination: Destination,
    /// Node on which the cancellation can be applied.
    pub target_node: PublicKey,
    /// Optional bounded reason supplied by the author.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
}

impl CancelPayload {
    pub(crate) fn validate(&self) -> Result<()> {
        canonical_ulid(&self.message_id, "cancel message ID")?;
        canonical_ulid(&self.conversation_id, "cancel conversation ID")?;
        if let Some(reason) = &self.reason {
            ensure!(!reason.trim().is_empty(), "cancel reason is empty");
            ensure!(
                reason.len() <= MAX_CANCEL_REASON_BYTES,
                "cancel reason exceeds {MAX_CANCEL_REASON_BYTES} bytes"
            );
            ensure!(
                !reason
                    .chars()
                    .any(|c| c.is_control() && c != '\n' && c != '\t'),
                "cancel reason contains control characters"
            );
        }
        Ok(())
    }
}

impl Payload for CancelPayload {
    const DOMAIN: Domain = Domain::Control;

    fn signing_key(&self) -> PublicKey {
        self.actor.key()
    }

    fn validate(&self) -> Result<()> {
        CancelPayload::validate(self)
    }
}

/// One recipient disposition, signed by the selected recipient. The shape
/// mirrors the durable record in `super::records::Disposition`: a `final`
/// disposition always names its reply, a `no_action` observation never does,
/// and `progress` may carry an optional reply.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DispositionPayload {
    /// Identifier of the message the recipient is handling.
    pub message_id: String,
    /// Stable identifier that makes this disposition idempotent.
    pub operation_id: String,
    /// Exact recipient authorized to sign the disposition.
    pub recipient: Destination,
    /// Kind of processing outcome recorded.
    pub kind: DispositionKind,
    /// Optional bounded reason supplied by the recipient.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    /// Reference to the associated signed reply, when present.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reply: Option<ReplyReference>,
}

impl DispositionPayload {
    pub(crate) fn validate(&self) -> Result<()> {
        canonical_ulid(&self.message_id, "disposition message ID")?;
        bounded_identifier(&self.operation_id, "disposition operation ID")?;
        if let Some(reason) = &self.reason {
            ensure!(!reason.trim().is_empty(), "disposition reason is empty");
            ensure!(
                reason.len() <= 4096,
                "disposition reason exceeds 4096 bytes"
            );
            ensure!(
                !reason
                    .chars()
                    .any(|c| c.is_control() && c != '\n' && c != '\t'),
                "disposition reason contains control characters"
            );
        }
        match (self.kind, &self.reply) {
            (DispositionKind::Final, Some(reply)) => validate_reply_reference(reply)?,
            (DispositionKind::Final, None) => {
                anyhow::bail!("final disposition requires its reply reference")
            }
            (DispositionKind::NoAction, Some(_)) => {
                anyhow::bail!("no-action disposition cannot carry a reply")
            }
            (DispositionKind::Cleared, Some(_)) => {
                anyhow::bail!("cleared disposition cannot carry a reply")
            }
            (DispositionKind::Progress, Some(reply)) => validate_reply_reference(reply)?,
            (
                DispositionKind::Progress | DispositionKind::NoAction | DispositionKind::Cleared,
                None,
            ) => {}
        }
        Ok(())
    }
}

impl Payload for DispositionPayload {
    const DOMAIN: Domain = Domain::Disposition;

    fn signing_key(&self) -> PublicKey {
        self.recipient.recipient_key()
    }

    fn validate(&self) -> Result<()> {
        DispositionPayload::validate(self)
    }
}

/// Digest of the exact signed reply wire value. `reply` is the JSON encoding
/// of the [`Signed<Message>`](Signed) envelope (`payload` and `signature`
/// base64 strings); that encoding is what travels in the reply request, so the
/// recipient and the sender hash the same bytes. The result is lowercase hex
/// SHA-256, matching [`ReplyReference::digest`].
pub fn reply_digest(reply: &Signed<Message>) -> Result<String> {
    let wire = serde_json::to_vec(reply)?;
    Ok(hex::encode(Sha256::digest(wire)))
}

fn validate_reply_reference(reply: &ReplyReference) -> Result<()> {
    canonical_ulid(&reply.message_id, "reply message ID")?;
    lowercase_sha256(&reply.digest, "reply digest")?;
    Ok(())
}
