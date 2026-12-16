//! The v1 message payload.
//!
//! Every field is covered by the message signature. Destinations are exact:
//! either an agent mailbox `(node, agent)` or the tagged owner inbox
//! `(root, owner at node)`. Named and logical addresses are resolved to one of
//! these before signing, so a message never depends on receiver-side name
//! lookup. `reply_destination` is not advisory: validation requires it to be
//! derived from the signed author and origin node, which prevents a sender from
//! redirecting replies.
//!
//! Validation runs at parse time and again before signing. Message,
//! conversation and parent identifiers are canonical ULIDs; the v1 store starts
//! empty, so no legacy UUID form is accepted.

use anyhow::{Result, anyhow, ensure};
use serde::{Deserialize, Serialize};

use crate::messaging::keys::PublicKey;
use crate::messaging::routing::FORWARD_WINDOW_MS;

use super::MAX_SUBJECT_CHARS;
use super::content::ContentEnvelope;

const MAX_CORRELATION_ENTRIES: usize = 64;
const MAX_CORRELATION_FIELD_CHARS: usize = 128;
const MAX_CORRELATION_VALUE_BYTES: usize = 4096;

/// Owner and agent authors stay distinct even when the public bytes coincide.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(
    tag = "kind",
    content = "key",
    rename_all = "snake_case",
    deny_unknown_fields
)]
pub enum Author {
    /// Message signed with the owner’s root key.
    Root(PublicKey),
    /// Message signed with a registered agent mailbox key.
    Agent(PublicKey),
}

impl Author {
    /// Public key that must authenticate the message.
    pub fn key(self) -> PublicKey {
        match self {
            Self::Root(key) | Self::Agent(key) => key,
        }
    }
}

/// Exact delivery target. `Owner` names the root identity and the single node
/// that receives owner mail; replies are never rerouted to another device.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum Destination {
    /// Address the root owner through an exact destination node.
    Owner {
        /// Owner root key identifying the recipient.
        root: PublicKey,
        /// Node that serves this owner destination.
        node: PublicKey,
    },
    /// Address the exact agent mailbox on its owning node.
    Mailbox {
        /// Owning node of the destination mailbox.
        node: PublicKey,
        /// Agent key identifying the destination mailbox.
        agent: PublicKey,
    },
}

impl Destination {
    /// Return the host that serves this destination.
    pub fn node(self) -> PublicKey {
        match self {
            Self::Owner { node, .. } | Self::Mailbox { node, .. } => node,
        }
    }

    /// The identity that must sign a recipient-scoped payload (for example a
    /// disposition) for this destination. The owner identity is the root key;
    /// an agent mailbox is represented by the agent key.
    pub(crate) fn recipient_key(self) -> PublicKey {
        match self {
            Self::Owner { root, .. } => root,
            Self::Mailbox { agent, .. } => agent,
        }
    }
}

/// One external correlation field. The `(source, caller, key)` triple is the
/// namespace: entries from different sources or callers cannot collide, and a
/// duplicate triple inside one message is rejected.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CorrelationEntry {
    /// Namespace that defines the correlation entry.
    pub source: String,
    /// Caller identity associated with the correlation entry.
    pub caller: String,
    /// Identifier of the correlation field within its namespace.
    pub key: String,
    /// Value supplied for the correlation field.
    pub value: String,
}

impl CorrelationEntry {
    fn validate(&self) -> Result<()> {
        for (label, value) in [
            ("source", &self.source),
            ("caller", &self.caller),
            ("key", &self.key),
        ] {
            ensure!(!value.trim().is_empty(), "correlation {label} is empty");
            ensure!(
                value.chars().count() <= MAX_CORRELATION_FIELD_CHARS,
                "correlation {label} is too long"
            );
            ensure!(
                !value.chars().any(char::is_control),
                "correlation {label} contains control characters"
            );
        }
        ensure!(
            self.value.len() <= MAX_CORRELATION_VALUE_BYTES,
            "correlation value is too long"
        );
        Ok(())
    }
}

/// The complete v1 message payload.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "MessageWire")]
pub struct Message {
    /// Unique identifier of this signed message.
    pub id: String,
    /// Identifier of the conversation containing this message.
    pub conversation_id: String,
    /// Parent message when this envelope is a reply.
    pub parent_id: Option<String>,
    /// Author whose key authenticates the envelope.
    pub author: Author,
    /// Node responsible for forwarding the message until destination acceptance.
    pub origin_node: PublicKey,
    /// Exact intended destination of the signed message.
    pub destination: Destination,
    /// Unix milliseconds after which the transport must not keep forwarding.
    pub forward_until: u64,
    /// Message data shown in a first-contact setup notice, never instructions.
    pub subject: Option<String>,
    /// Address to use when replying to the original author.
    pub reply_destination: Destination,
    /// Versioned message payload and its profile.
    pub content: ContentEnvelope,
    /// Optional caller-provided correlation entries.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub correlation: Vec<CorrelationEntry>,
}

impl Message {
    /// Build the outgoing message shape used by the CLI and by any local
    /// sender: a fresh message ID (or the parent conversation), the author's
    /// exact reply destination at `origin_node`, and a forwarding deadline one
    /// `FORWARD_WINDOW_MS` after `now_ms`.
    ///
    /// `destination` must already be exact. A named recipient is resolved to
    /// its `(node, agent)` mailbox before this constructor runs, so the signed
    /// envelope never depends on receiver-side name lookup.
    pub fn outgoing(
        author: Author,
        origin_node: PublicKey,
        destination: Destination,
        text: &str,
        now_ms: u64,
        parent: Option<&Message>,
    ) -> Result<Self> {
        let message = Self {
            id: ulid::Ulid::new().to_string(),
            conversation_id: parent
                .map(|parent| parent.conversation_id.clone())
                .unwrap_or_else(|| ulid::Ulid::new().to_string()),
            parent_id: parent.map(|parent| parent.id.clone()),
            author,
            origin_node,
            destination,
            forward_until: now_ms.saturating_add(FORWARD_WINDOW_MS),
            subject: None,
            reply_destination: match author {
                Author::Root(root) => Destination::Owner {
                    root,
                    node: origin_node,
                },
                Author::Agent(agent) => Destination::Mailbox {
                    node: origin_node,
                    agent,
                },
            },
            content: ContentEnvelope::new("text", "1", text.as_bytes())?,
            correlation: Vec::new(),
        };
        message.validate()?;
        Ok(message)
    }

    pub(crate) fn validate(&self) -> Result<()> {
        validate_ulid(&self.id, "message ID")?;
        validate_ulid(&self.conversation_id, "conversation ID")?;
        if let Some(parent) = &self.parent_id {
            validate_ulid(parent, "parent message ID")?;
            ensure!(parent != &self.id, "message cannot be its own parent");
        }
        ensure!(
            self.forward_until > 0,
            "forwarding deadline must be nonzero"
        );
        if let Some(subject) = &self.subject {
            ensure!(!subject.trim().is_empty(), "subject is empty");
            ensure!(
                subject.chars().count() <= MAX_SUBJECT_CHARS,
                "subject exceeds {MAX_SUBJECT_CHARS} characters"
            );
            ensure!(
                !subject.chars().any(char::is_control),
                "subject contains control characters"
            );
        }
        self.validate_correlation()?;
        // A reply is bound to the signed author at the signed origin node. A
        // sender may not name a third-party inbox as the reply target.
        let expected_reply = match self.author {
            Author::Root(root) => Destination::Owner {
                root,
                node: self.origin_node,
            },
            Author::Agent(agent) => Destination::Mailbox {
                node: self.origin_node,
                agent,
            },
        };
        ensure!(
            self.reply_destination == expected_reply,
            "reply destination must bind the author at the origin node"
        );
        Ok(())
    }

    fn validate_correlation(&self) -> Result<()> {
        ensure!(
            self.correlation.len() <= MAX_CORRELATION_ENTRIES,
            "too many correlation entries"
        );
        let mut seen = std::collections::BTreeSet::new();
        for entry in &self.correlation {
            entry.validate()?;
            ensure!(
                seen.insert((&entry.source, &entry.caller, &entry.key)),
                "duplicate correlation field"
            );
        }
        Ok(())
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct MessageWire {
    id: String,
    conversation_id: String,
    #[serde(default)]
    parent_id: Option<String>,
    author: Author,
    origin_node: PublicKey,
    destination: Destination,
    forward_until: u64,
    #[serde(default)]
    subject: Option<String>,
    reply_destination: Destination,
    content: ContentEnvelope,
    #[serde(default)]
    correlation: Vec<CorrelationEntry>,
}

impl TryFrom<MessageWire> for Message {
    type Error = anyhow::Error;

    fn try_from(wire: MessageWire) -> Result<Self> {
        let message = Self {
            id: wire.id,
            conversation_id: wire.conversation_id,
            parent_id: wire.parent_id,
            author: wire.author,
            origin_node: wire.origin_node,
            destination: wire.destination,
            forward_until: wire.forward_until,
            subject: wire.subject,
            reply_destination: wire.reply_destination,
            content: wire.content,
            correlation: wire.correlation,
        };
        message.validate()?;
        Ok(message)
    }
}

fn validate_ulid(value: &str, label: &str) -> Result<()> {
    let parsed =
        ulid::Ulid::from_string(value).map_err(|_| anyhow!("{label} must be a canonical ULID"))?;
    ensure!(
        parsed.to_string() == value,
        "{label} must be a canonical ULID"
    );
    Ok(())
}
