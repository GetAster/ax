//! Signed payloads and the authenticated messaging protocol.
//!
//! The versioned contract defines parse bounds, signature domains and the
//! capability handshake. Enrollment and transport admission bind the trusted
//! root, and the host store owns submission and delivery state.
//!
//! An envelope records its profile and the original bytes. The pinned profiles
//! are described by [`content::ContentProfile`]; no runtime path interprets a
//! profile-specific payload yet.

use std::fmt;

use anyhow::{Result, ensure};
use serde::{Deserialize, Serialize};

pub mod adapters;
pub mod content;
pub(crate) mod db;
pub(crate) mod directory;
pub mod events;
pub(crate) mod exchange;
pub mod forward;
pub mod host;
pub mod local;
pub mod message;
pub(crate) mod observation;
pub mod payloads;
pub(crate) mod processing;
pub mod records;
pub mod rpc;
pub mod scheduler;
pub mod service;
pub mod sessions;
pub mod signing;
pub mod store;

pub(crate) use content::ContentProfile;

/// RPC service name for the v1 contract. Deliberately different from the
/// experimental `ax.messaging` service.
pub(crate) const SERVICE: &str = "ax.agent-messaging";
/// RPC version reported by [`Capabilities`].
pub(crate) const VERSION: u32 = 1;

/// Format marker written by the v1 store initializer. A nonempty store whose
/// marker is absent or different is rejected; no other record or message
/// version is used to infer the format.
pub(crate) const FORMAT_MARKER: &str = "ax.agent-messaging.v1";

/// Maximum original content payload bytes.
pub(crate) const MAX_PAYLOAD_BYTES: usize = 1024 * 1024;
/// Maximum subject length in Unicode scalar values.
pub(crate) const MAX_SUBJECT_CHARS: usize = 256;
/// Maximum UTF-8 size of a configured fallback preamble.
pub(crate) const MAX_PREAMBLE_BYTES: usize = 8 * 1024;

const MAX_IDENTIFIER_CHARS: usize = 128;
const MAX_CAPABILITY_PROFILES: usize = 16;
const MAX_CAPABILITY_OPERATIONS: usize = 32;

/// Protocol identity reported by the capabilities operation. Version match is
/// exact: a peer advertising another version is not assumed compatible.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProtocolIdentity {
    /// Name of the peer RPC service.
    pub service: String,
    /// Wire version advertised for that service.
    pub version: u32,
}

impl ProtocolIdentity {
    pub(crate) fn v1() -> Self {
        Self {
            service: SERVICE.to_owned(),
            version: VERSION,
        }
    }
}

/// Operation advertised in peer messaging capabilities.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Operation {
    /// Read supported protocol and operation capabilities.
    Capabilities,
    /// Submit a signed message for durable destination acceptance.
    Send,
    /// Read retained state visible to the original author.
    Status,
    /// Request cancellation of an accepted submission.
    Cancel,
    /// Pick up the message as the authenticated recipient.
    Fetch,
    /// Record the recipient’s disposition and optional reply.
    Reply,
    /// Bounded public directory page or authenticated snapshot exchange
    /// between enrolled peers sharing one root.
    DirectoryPage,
    /// Bounded pull of recipient-signed terminal dispositions for messages the
    /// requesting node originally authored.
    DispositionObservation,
}

/// Operations every v1 peer must advertise. A peer that omits any of them is
/// treated as running the previous contract and is never sent a v1 message.
pub(crate) const SUPPORTED_OPERATIONS: &[Operation] = &[
    Operation::Capabilities,
    Operation::Send,
    Operation::Status,
    Operation::Cancel,
    Operation::Fetch,
    Operation::Reply,
    Operation::DirectoryPage,
    Operation::DispositionObservation,
];

/// Capabilities response. The local value is [`Capabilities::v1`]; a peer's
/// response is compared with `Capabilities::check_peer` before the first
/// send. There is no fallback to the removed experimental service and no field
/// stripping: an incompatible or absent response fails closed.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "CapabilitiesWire")]
pub struct Capabilities {
    /// Protocol identifier advertised by the peer.
    pub protocol: ProtocolIdentity,
    /// Payload profiles understood by the peer.
    pub content_profiles: Vec<ContentProfile>,
    /// Messaging operations supported by the peer.
    pub operations: Vec<Operation>,
}

impl Capabilities {
    /// Return the complete set of capabilities required by messaging v1.
    pub fn v1() -> Self {
        Self {
            protocol: ProtocolIdentity::v1(),
            content_profiles: content::pinned_profiles(),
            operations: SUPPORTED_OPERATIONS.to_vec(),
        }
    }

    /// Reject malformed capability payloads before they reach comparison.
    pub(crate) fn validate(&self) -> Result<()> {
        bounded_identifier(&self.protocol.service, "protocol service")?;
        ensure!(
            self.content_profiles.len() <= MAX_CAPABILITY_PROFILES,
            "too many content profiles"
        );
        for profile in &self.content_profiles {
            bounded_identifier(&profile.format, "content format")?;
            bounded_identifier(&profile.revision, "content revision")?;
        }
        ensure!(
            self.operations.len() <= MAX_CAPABILITY_OPERATIONS,
            "too many operations"
        );
        Ok(())
    }

    /// Compare a peer's advertised capabilities against `self` (the required
    /// set). `None` means the peer returned no v1 capabilities payload.
    pub(crate) fn check_peer(
        &self,
        peer: Option<&Capabilities>,
    ) -> std::result::Result<(), UpdateRequired> {
        let Some(peer) = peer else {
            return Err(UpdateRequired::new(self, None));
        };
        let missing_operations: Vec<Operation> = self
            .operations
            .iter()
            .copied()
            .filter(|operation| !peer.operations.contains(operation))
            .collect();
        let missing_content_profiles: Vec<ContentProfile> = self
            .content_profiles
            .iter()
            .filter(|profile| !peer.content_profiles.contains(profile))
            .cloned()
            .collect();
        if peer.protocol != self.protocol
            || !missing_operations.is_empty()
            || !missing_content_profiles.is_empty()
        {
            return Err(UpdateRequired {
                error: ErrorCode::UpdateRequired,
                required_protocol: self.protocol.clone(),
                peer_protocol: Some(peer.protocol.clone()),
                missing_operations,
                missing_content_profiles,
            });
        }
        Ok(())
    }
}

/// The gate a sender calls before the first send to a peer.
pub(crate) fn require_peer_v1(
    peer: Option<&Capabilities>,
) -> std::result::Result<(), UpdateRequired> {
    Capabilities::v1().check_peer(peer)
}

/// Stable code in a peer compatibility refusal.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ErrorCode {
    /// The remote endpoint must support the required protocol capabilities.
    UpdateRequired,
}

/// Typed failure returned before sending to an incompatible peer. It carries
/// enough detail for the operator to see what the peer is missing; the peer is
/// never sent the message and no removed experimental call is attempted.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UpdateRequired {
    /// Compatibility refusal returned for the attempted operation.
    pub error: ErrorCode,
    /// Protocol identity required by this endpoint.
    pub required_protocol: ProtocolIdentity,
    /// Peer’s advertised protocol identity, if known.
    pub peer_protocol: Option<ProtocolIdentity>,
    /// Required operations absent from the peer’s advertisement.
    pub missing_operations: Vec<Operation>,
    /// Required payload profiles absent from the peer’s advertisement.
    pub missing_content_profiles: Vec<ContentProfile>,
}

impl UpdateRequired {
    fn new(required: &Capabilities, peer: Option<&Capabilities>) -> Self {
        Self {
            error: ErrorCode::UpdateRequired,
            required_protocol: required.protocol.clone(),
            peer_protocol: peer.map(|peer| peer.protocol.clone()),
            missing_operations: required.operations.clone(),
            missing_content_profiles: required.content_profiles.clone(),
        }
    }
}

impl fmt::Display for UpdateRequired {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match &self.peer_protocol {
            Some(peer) => write!(
                f,
                "update required: peer advertises {}/v{}, not {}/v{}",
                peer.service,
                peer.version,
                self.required_protocol.service,
                self.required_protocol.version
            )?,
            None => write!(
                f,
                "update required: peer did not advertise {}/v{}",
                self.required_protocol.service, self.required_protocol.version
            )?,
        }
        if !self.missing_operations.is_empty() {
            write!(f, "; missing operations: {:?}", self.missing_operations)?;
        }
        if !self.missing_content_profiles.is_empty() {
            write!(
                f,
                "; missing content profiles: {:?}",
                self.missing_content_profiles
            )?;
        }
        Ok(())
    }
}

impl std::error::Error for UpdateRequired {}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CapabilitiesWire {
    protocol: ProtocolIdentity,
    content_profiles: Vec<ContentProfile>,
    operations: Vec<Operation>,
}

impl TryFrom<CapabilitiesWire> for Capabilities {
    type Error = anyhow::Error;

    fn try_from(wire: CapabilitiesWire) -> Result<Self> {
        let capabilities = Self {
            protocol: wire.protocol,
            content_profiles: wire.content_profiles,
            operations: wire.operations,
        };
        capabilities.validate()?;
        Ok(capabilities)
    }
}

fn bounded_identifier(value: &str, label: &str) -> Result<()> {
    ensure!(!value.trim().is_empty(), "{label} is empty");
    ensure!(
        value.chars().count() <= MAX_IDENTIFIER_CHARS,
        "{label} is too long"
    );
    ensure!(
        !value.chars().any(char::is_control),
        "{label} contains control characters"
    );
    Ok(())
}
