//! Node-signed public mailbox descriptors.
//!
//! A descriptor is the only directory state another node may observe. It
//! carries public routing and capability facts and is signed by the owning
//! node's key; local workspace paths, session references, tokens and other
//! private registration data never enter this payload. A present descriptor's
//! exact signed wire bytes are retained beside a [`DirectoryEntry`]; this
//! module verifies and interprets them for admission and selection. Removal is
//! retained as terminal state and revision, and its marker is reconstructible
//! because it carries no details.
//!
//! Admission is revision ordered and terminal on removal. An equal-revision
//! descriptor is accepted only when it is the exact retained value; a
//! different one is rejected rather than chosen by arrival time. A removal or
//! revocation observation is never reversed, and it must advance past the
//! current descriptor revision. These rules are local and pure: replication
//! calls [`admit_descriptor`] without any owner authority, and only the owning
//! node may sign the descriptors it publishes.
//!
//! Peer page exchange, snapshot recovery and forwarding are not implemented
//! here. The durable change sequence and the replica cursor are the extension
//! points that exchange will use. Node-level (mailbox-less) directory rows
//! keep their storage key but are not admitted by this module.

use std::fmt;

use anyhow::{Context, Result, ensure};
use serde::{Deserialize, Serialize};

use crate::messaging::keys::PublicKey;
use crate::messaging::registration::{
    AgentRegistration, RecordStatus, Signed as RegistrationSigned,
};

use super::records::{
    DirectoryCursor, DirectoryEntry, MAX_SIGNED_DIRECTORY_BYTES, Record, bounded_text,
    validate_harness_id,
};
use super::signing::Signed;

/// Descriptor payload layout. A different value is rejected; there is no
/// migration in this package.
pub(crate) const DESCRIPTOR_VERSION: u32 = 1;

const MAX_DESCRIPTOR_NAME_BYTES: usize = 256;
const MAX_DESCRIPTOR_PURPOSE_BYTES: usize = 1024;

/// Public harness capabilities advertised for a mailbox. These are
/// declarations about a locally installed adapter, never authority: a peer
/// can display them and may choose a destination, but the owning node decides
/// what its mailbox actually runs.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct HarnessCapabilities {
    pub session_discovery: bool,
    pub attachment_inspection: bool,
    pub live_notification: bool,
    pub fresh_launch: bool,
    pub resume: bool,
    pub session_reconciliation: bool,
}

/// Public facts about a present mailbox. Absent for a removal marker.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct DescriptorDetails {
    /// Display name for the mailbox, bounded like a local agent name.
    pub name: String,
    /// Free-form public purpose text. Markdown is not interpreted here.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub purpose: Option<String>,
    /// Stable harness id. Unknown ids remain displayable and addressable.
    pub harness: String,
    pub capabilities: HarnessCapabilities,
}

/// Exact signed payload for one mailbox descriptor revision. The owning node
/// assigns `revision` monotonically; `removed` is the explicit, terminal
/// removal form. A removal marker carries no details, so the owning node can
/// deterministically re-sign the same marker from retained state.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MailboxDescriptor {
    pub version: u32,
    pub node: PublicKey,
    pub mailbox: PublicKey,
    pub revision: u64,
    /// Removal or revocation state. A later descriptor never reverses it.
    pub removed: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) details: Option<DescriptorDetails>,
}

impl MailboxDescriptor {
    /// A present descriptor. `revision` must be positive.
    pub(crate) fn present(
        node: PublicKey,
        mailbox: PublicKey,
        revision: u64,
        details: DescriptorDetails,
    ) -> Self {
        Self {
            version: DESCRIPTOR_VERSION,
            node,
            mailbox,
            revision,
            removed: false,
            details: Some(details),
        }
    }

    /// A removal/revocation marker. `revision` must exceed the current
    /// descriptor revision for admission to accept it.
    pub(crate) fn removal(node: PublicKey, mailbox: PublicKey, revision: u64) -> Self {
        Self {
            version: DESCRIPTOR_VERSION,
            node,
            mailbox,
            revision,
            removed: true,
            details: None,
        }
    }

    pub(crate) fn validate(&self) -> Result<()> {
        ensure!(
            self.version == DESCRIPTOR_VERSION,
            "unsupported mailbox descriptor version {}",
            self.version
        );
        ensure!(self.revision > 0, "descriptor revision must be nonzero");
        ensure!(
            self.removed == self.details.is_none(),
            "descriptor removal state and details disagree"
        );
        if let Some(details) = &self.details {
            bounded_text(
                &details.name,
                MAX_DESCRIPTOR_NAME_BYTES,
                "descriptor name",
                false,
            )?;
            if let Some(purpose) = &details.purpose {
                bounded_text(
                    purpose,
                    MAX_DESCRIPTOR_PURPOSE_BYTES,
                    "descriptor purpose",
                    true,
                )?;
            }
            validate_harness_id(&details.harness)?;
        }
        Ok(())
    }
}

impl fmt::Display for MailboxDescriptor {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            formatter,
            "{}/{} revision {} ({})",
            hex::encode(self.node.0),
            hex::encode(self.mailbox.0),
            self.revision,
            if self.removed { "removed" } else { "present" }
        )
    }
}

/// Retained wire bytes of the owning node's signed agent registration. The
/// directory entry keeps these exact bytes so a replica can verify the
/// descriptor's identity link without the owner's private registration path.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct DirectoryRegistration {
    wire: Vec<u8>,
}

impl DirectoryRegistration {
    /// Parse the wire form of `registration::Signed<AgentRegistration>`.
    /// Parsing is not verification; the host authenticates it under the
    /// owning node key before any state changes.
    pub(crate) fn from_wire(wire: Vec<u8>) -> Result<Self> {
        ensure!(!wire.is_empty(), "directory registration is empty");
        ensure!(
            wire.len() <= MAX_SIGNED_DIRECTORY_BYTES,
            "directory registration exceeds {MAX_SIGNED_DIRECTORY_BYTES} bytes"
        );
        serde_json::from_slice::<RegistrationSigned<AgentRegistration>>(&wire)
            .context("directory registration is not a signed agent registration")?;
        Ok(Self { wire })
    }

    pub(crate) fn wire(&self) -> &[u8] {
        &self.wire
    }
}

/// Authenticate a retained registration and require it to describe exactly
/// this mailbox under the trusted root. The full grant chain remains the
/// setup path's responsibility; this verifies the node signature, the same
/// root, the mailbox binding and the active state.
pub(crate) fn verify_registration(
    wire: &[u8],
    node: PublicKey,
    mailbox: PublicKey,
    root: PublicKey,
) -> Result<AgentRegistration> {
    let signed: RegistrationSigned<AgentRegistration> =
        serde_json::from_slice(wire).context("directory registration is malformed")?;
    let verified = signed
        .authenticate(node)
        .context("directory registration signature is invalid")?;
    let registration = verified.payload();
    ensure!(
        registration.root == root,
        "directory registration was issued by another root"
    );
    ensure!(
        registration.node == node,
        "directory registration belongs to another node"
    );
    ensure!(
        registration.agent == mailbox,
        "directory registration names another mailbox"
    );
    ensure!(
        registration.status == RecordStatus::Active,
        "directory registration is not active"
    );
    Ok(registration.clone())
}

/// A typed reason a signed descriptor was not admitted. Rejections are stable
/// across replicas: every peer reaches the same conclusion from the retained
/// entry state.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum DescriptorRejection {
    /// Signature, payload parsing or payload validation failed under the
    /// owning node key.
    InvalidSignature,
    /// There is no retained signed registration for this mailbox, so a
    /// descriptor would precede its registration.
    MissingRegistration,
    /// The descriptor or retained entry names another node or mailbox.
    IdentityMismatch,
    /// The retained entry is internally inconsistent or its stored blob
    /// cannot be authenticated as the recorded revision.
    StoredStateInvalid,
    /// A lower descriptor revision cannot replace the current one.
    RevisionRegression { current: u64, incoming: u64 },
    /// An equal revision with different signed bytes is never chosen by
    /// arrival time.
    EqualRevisionConflict { revision: u64 },
    /// A removal must advance past the current descriptor revision.
    RemovalNotNewer { current: u64, incoming: u64 },
    /// This mailbox is already removed or revoked; removal is terminal.
    Removed,
}

impl fmt::Display for DescriptorRejection {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidSignature => write!(formatter, "invalid descriptor signature or payload"),
            Self::MissingRegistration => {
                write!(
                    formatter,
                    "descriptor cannot precede its signed registration"
                )
            }
            Self::IdentityMismatch => write!(formatter, "descriptor names another node or mailbox"),
            Self::StoredStateInvalid => {
                write!(formatter, "retained directory entry is inconsistent")
            }
            Self::RevisionRegression { current, incoming } => write!(
                formatter,
                "descriptor revision {incoming} is behind current revision {current}"
            ),
            Self::EqualRevisionConflict { revision } => write!(
                formatter,
                "descriptor revision {revision} conflicts with the admitted value"
            ),
            Self::RemovalNotNewer { current, incoming } => write!(
                formatter,
                "removal revision {incoming} does not advance current revision {current}"
            ),
            Self::Removed => write!(formatter, "mailbox was removed; removal is terminal"),
        }
    }
}

impl std::error::Error for DescriptorRejection {}

/// An authenticated descriptor plus the admission decision. `changed` is
/// false only for an exact replay of the already admitted value.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct AdmittedDescriptor {
    descriptor: MailboxDescriptor,
    digest: [u8; 32],
    changed: bool,
}

impl AdmittedDescriptor {
    pub(crate) fn descriptor(&self) -> &MailboxDescriptor {
        &self.descriptor
    }

    pub(crate) fn is_removed(&self) -> bool {
        self.descriptor.removed
    }

    /// True when the caller must commit a new entry and event.
    pub(crate) fn changed(&self) -> bool {
        self.changed
    }
}

/// Pure admission for one signed descriptor against the retained entry.
///
/// The caller supplies the expected owning node (this node for a local
/// publication, the authenticated peer for replication); the signature is
/// always checked under that key, never against the payload's own claim. The
/// payload must then name that same key: the entry storage key and the
/// committed event attribution come from the payload, so a payload naming a
/// different node would commit a change under a key it was not signed for.
/// Replication does not need owner authority.
pub(crate) fn admit_descriptor(
    signed: &Signed<MailboxDescriptor>,
    owning_node: PublicKey,
    existing: Option<&DirectoryEntry>,
) -> Result<AdmittedDescriptor, DescriptorRejection> {
    let verified = signed
        .authenticate(owning_node)
        .map_err(|_| DescriptorRejection::InvalidSignature)?;
    let descriptor = verified.payload().clone();
    if descriptor.node != owning_node {
        return Err(DescriptorRejection::IdentityMismatch);
    }
    let Some(entry) = existing else {
        return Err(DescriptorRejection::MissingRegistration);
    };
    entry
        .validate()
        .map_err(|_| DescriptorRejection::StoredStateInvalid)?;
    if entry.node != owning_node || entry.mailbox != Some(descriptor.mailbox) {
        return Err(DescriptorRejection::IdentityMismatch);
    }
    if entry.removed {
        // Removal is terminal. A valid removal payload has no variable content
        // beyond identity and revision, so an identical revision is an exact
        // replay and any other descriptor is rejected.
        if descriptor.removed && entry.descriptor_revision == Some(descriptor.revision) {
            return Ok(AdmittedDescriptor {
                descriptor,
                digest: verified.digest(),
                changed: false,
            });
        }
        return Err(DescriptorRejection::Removed);
    }
    if entry.signed_registration.is_none() || entry.registration_revision.is_none() {
        return Err(DescriptorRejection::MissingRegistration);
    }
    let current = entry.descriptor_revision.unwrap_or(0);
    if descriptor.removed && descriptor.revision <= current {
        return Err(DescriptorRejection::RemovalNotNewer {
            current,
            incoming: descriptor.revision,
        });
    }
    if descriptor.revision < current {
        return Err(DescriptorRejection::RevisionRegression {
            current,
            incoming: descriptor.revision,
        });
    }
    if descriptor.revision == current {
        let stored = entry
            .signed_descriptor
            .as_deref()
            .ok_or(DescriptorRejection::StoredStateInvalid)?;
        let stored: Signed<MailboxDescriptor> =
            serde_json::from_slice(stored).map_err(|_| DescriptorRejection::StoredStateInvalid)?;
        let stored_verified = stored
            .authenticate(owning_node)
            .map_err(|_| DescriptorRejection::StoredStateInvalid)?;
        let stored_payload = stored_verified.payload();
        if stored_payload.node != owning_node
            || stored_payload.mailbox != descriptor.mailbox
            || stored_payload.revision != current
            || stored_payload.removed
        {
            return Err(DescriptorRejection::StoredStateInvalid);
        }
        if stored == *signed {
            return Ok(AdmittedDescriptor {
                descriptor,
                digest: verified.digest(),
                changed: false,
            });
        }
        return Err(DescriptorRejection::EqualRevisionConflict {
            revision: descriptor.revision,
        });
    }
    Ok(AdmittedDescriptor {
        descriptor,
        digest: verified.digest(),
        changed: true,
    })
}

/// One peer's progress through another owning node's directory sequence.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum CursorAdvance {
    Advanced(DirectoryCursor),
    /// The incoming change is exactly the sequence already applied.
    Duplicate,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum CursorRejection {
    IdentityMismatch,
    InvalidSequence,
    /// Exchange must deliver contiguous changes or a snapshot; a gap is never
    /// treated as a silent skip.
    Gap {
        expected: u64,
        received: u64,
    },
}

impl fmt::Display for CursorRejection {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::IdentityMismatch => write!(formatter, "directory cursor identity mismatch"),
            Self::InvalidSequence => write!(formatter, "directory change sequence is invalid"),
            Self::Gap { expected, received } => write!(
                formatter,
                "directory change sequence gap: expected {expected}, received {received}"
            ),
        }
    }
}

impl std::error::Error for CursorRejection {}

/// Pure cursor advance for one admitted owning-node change. The cursor moves
/// only after admission accepts a change; rejected or uncommitted changes
/// never touch it.
pub(crate) fn advance_cursor(
    previous: Option<&DirectoryCursor>,
    peer: PublicKey,
    owning_node: PublicKey,
    change_sequence: u64,
) -> Result<CursorAdvance, CursorRejection> {
    if change_sequence == 0 {
        return Err(CursorRejection::InvalidSequence);
    }
    let Some(previous) = previous else {
        if change_sequence == 1 {
            return Ok(CursorAdvance::Advanced(DirectoryCursor {
                schema_version: super::records::RECORD_SCHEMA_VERSION,
                peer,
                owning_node,
                last_applied_sequence: 1,
                snapshot_generation: 0,
            }));
        }
        return Err(CursorRejection::Gap {
            expected: 1,
            received: change_sequence,
        });
    };
    if previous.peer != peer || previous.owning_node != owning_node {
        return Err(CursorRejection::IdentityMismatch);
    }
    if change_sequence == previous.last_applied_sequence {
        return Ok(CursorAdvance::Duplicate);
    }
    let expected = previous
        .last_applied_sequence
        .checked_add(1)
        .ok_or(CursorRejection::InvalidSequence)?;
    if change_sequence != expected {
        return Err(CursorRejection::Gap {
            expected,
            received: change_sequence,
        });
    }
    let mut advanced = previous.clone();
    advanced.last_applied_sequence = change_sequence;
    Ok(CursorAdvance::Advanced(advanced))
}

/// Read-only result of the selection query. A removed mailbox can never be
/// returned as `Current`; a retained entry whose stored bytes disagree with
/// its recorded revision is rejected instead of being offered for selection.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) enum DirectorySelection {
    Current {
        descriptor: MailboxDescriptor,
        change_sequence: u64,
    },
    Removed {
        revision: u64,
    },
}

/// Result of a committed or replayed descriptor change.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct DirectoryChange {
    pub node: PublicKey,
    pub mailbox: PublicKey,
    pub revision: u64,
    pub change_sequence: u64,
    pub removed: bool,
    /// False for an exact replay that committed nothing and emitted no event.
    pub committed: bool,
}
