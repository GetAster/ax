//! Bounded directory pages and authenticated
//! complete snapshots between enrolled peers that share one trusted root.
//!
//! A page carries consecutive owning-node change sequences, oldest first, with
//! the exact signed descriptor bytes of each change. It is the incremental
//! path: a replica that already applied `since_sequence` can replay the rest
//! with the same per-change admission it uses for a single replicated change.
//! A snapshot carries the owning node's complete public directory at one
//! generation and is the recovery path when the requested range precedes
//! retained history.
//!
//! The snapshot generation is content-derived: it is the last directory change
//! sequence the snapshot covers, so the owning node needs no separate durable
//! generation counter. The redundant `sequence` field on the wire records that
//! covered sequence explicitly; version 1 requires it to equal `generation`.
//!
//! Only the owning node serves its own rows. Replica-to-replica relay is not
//! implemented: a page or snapshot request for another node's directory is
//! rejected rather than served. Every payload is strict and bounded; parsing
//! is never verification, so the host authenticates each descriptor, removal
//! marker, registration and snapshot under the owning node key before any
//! state changes.

use std::collections::HashSet;
use std::time::Duration;

use anyhow::{Context, Result, anyhow, ensure};
use serde::{Deserialize, Serialize};

use crate::messaging::keys::PublicKey;

use super::rpc::V1Error;
use crate::messaging::registration::{AgentRegistration, Signed as RegistrationSigned};

use super::directory::{DirectoryRegistration, MailboxDescriptor};
use super::records::MAX_SIGNED_DIRECTORY_BYTES;
use super::signing::Signed;

/// Snapshot payload layout. A different value is rejected; there is no
/// migration in this package.
pub(crate) const DIRECTORY_SNAPSHOT_VERSION: u32 = 1;

/// Largest number of changes one page serves. A request above this is clamped,
/// not rejected, so an older or careless caller still receives a valid page.
pub(crate) const MAX_DIRECTORY_PAGE_CHANGES: u32 = 32;

/// Largest number of mailboxes one snapshot may carry. The signed payload size
/// limit also applies; this bound stops a hostile entry count before the
/// per-entry work. The owning node enforces the same bound when serving, so a
/// directory above it fails closed rather than emitting a snapshot every
/// replica rejects; incremental pages remain available.
pub(crate) const MAX_DIRECTORY_SNAPSHOT_ENTRIES: usize = 256;

/// Deadline for one outbound directory page call. This helper performs exactly
/// one exchange; [`super::forward`] owns pull scheduling and the shared
/// per-peer backoff.
pub(crate) const DIRECTORY_PAGE_TIMEOUT: Duration = Duration::from_secs(30);

/// RPC method name for the directory page exchange.
pub(crate) const DIRECTORY_PAGE_METHOD: &str = "directory_page";

/// The owning node rejected a page request because the replica's cursor is
/// ahead of its change sequence. The owner was restored from an older state;
/// the replica's derived cursor cannot be resumed and must be dropped so the
/// owner's complete signed snapshot can replace it.
pub(crate) const DIRECTORY_PAGE_AHEAD_REASON: &str =
    "directory page request is ahead of the owning node change sequence";

/// Marker error for [`DIRECTORY_PAGE_AHEAD_REASON`], so the pull loop can
/// distinguish a recoverable rewind from every other exchange failure.
#[derive(Debug)]
pub(crate) struct DirectoryAhead;

impl std::fmt::Display for DirectoryAhead {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(DIRECTORY_PAGE_AHEAD_REASON)
    }
}

impl std::error::Error for DirectoryAhead {}

/// Classify one application-level rejection of a directory page call.
pub(crate) fn directory_page_error(error: V1Error) -> anyhow::Error {
    match &error {
        V1Error::Rejected { reason } if reason == DIRECTORY_PAGE_AHEAD_REASON => {
            anyhow::Error::new(DirectoryAhead)
        }
        _ => anyhow::anyhow!("directory page rejected: {error}"),
    }
}

/// Result of applying one page or snapshot on a replica.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct DirectoryApplyReport {
    /// Changes admitted from a page, or entries replaced by a snapshot.
    pub applied_changes: u64,
    pub last_applied_sequence: u64,
    pub snapshot_generation: u64,
}

/// One bounded page request. `since_sequence` is the replica's last applied
/// owning-node change sequence; zero asks for a complete snapshot (or an empty
/// page when the owning node has never committed a change).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct DirectoryPageRequest {
    pub since_sequence: u64,
    pub limit: u32,
}

impl DirectoryPageRequest {
    /// Clamp the requested page size. Zero means "the default maximum", and an
    /// oversized value never becomes an oversized response.
    pub(crate) fn clamped_limit(&self) -> usize {
        match self.limit {
            0 => MAX_DIRECTORY_PAGE_CHANGES as usize,
            limit => limit.min(MAX_DIRECTORY_PAGE_CHANGES) as usize,
        }
    }
}

/// One committed change in a served page. `registration` is the exact retained
/// signed agent-registration wire, present only for the mailbox's first
/// retained change; the exchange layer treats it as opaque bytes.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct DirectoryPageChange {
    pub change_sequence: u64,
    pub signed_descriptor: Signed<MailboxDescriptor>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub registration: Option<Vec<u8>>,
}

/// A page response body.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct DirectoryPage {
    pub changes: Vec<DirectoryPageChange>,
    /// True when further changes above the last served sequence remain.
    pub more: bool,
}

/// Either an incremental page or a complete authenticated snapshot.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum DirectoryPageResponse {
    Page(DirectoryPage),
    Snapshot(Signed<DirectorySnapshotPayload>),
}

impl DirectoryPageResponse {
    /// Structural validation only. A snapshot is authenticated under the
    /// expected owning node when it is applied.
    pub(crate) fn validate(&self) -> Result<()> {
        match self {
            Self::Page(page) => {
                ensure!(
                    page.changes.len() <= MAX_DIRECTORY_PAGE_CHANGES as usize,
                    "directory page exceeds {MAX_DIRECTORY_PAGE_CHANGES} changes"
                );
                let mut previous = 0;
                for change in &page.changes {
                    ensure!(
                        change.change_sequence > previous,
                        "directory page changes are not strictly increasing"
                    );
                    previous = change.change_sequence;
                    if let Some(registration) = &change.registration {
                        ensure!(
                            !registration.is_empty()
                                && registration.len() <= MAX_SIGNED_DIRECTORY_BYTES,
                            "directory page registration is invalid"
                        );
                    }
                }
                Ok(())
            }
            Self::Snapshot(signed) => {
                let payload: DirectorySnapshotPayload =
                    serde_json::from_slice(signed.payload_bytes())
                        .context("directory snapshot payload is malformed")?;
                payload.validate()
            }
        }
    }
}

/// One mailbox's state in a complete snapshot.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct DirectorySnapshotEntry {
    pub mailbox: PublicKey,
    pub revision: u64,
    /// The owning node's change sequence at which this state was committed.
    pub change_sequence: u64,
    pub removed: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signed_descriptor: Option<Signed<MailboxDescriptor>>,
    /// The exact retained signed agent registration for this mailbox. A
    /// replica needs it to admit the mailbox's first descriptor.
    pub registration: Vec<u8>,
}

/// Complete owning-node directory state at one generation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct DirectorySnapshotPayload {
    pub version: u32,
    /// The owning node; the snapshot is signed by this key.
    pub node: PublicKey,
    /// Content-derived generation: the last directory change sequence the
    /// snapshot covers, stored by the replica as its `snapshot_generation`.
    pub generation: u64,
    /// The covered change sequence. Version 1 requires it to equal
    /// `generation`, because the generation is derived from content rather
    /// than from a separate durable counter.
    pub sequence: u64,
    pub entries: Vec<DirectorySnapshotEntry>,
}

impl DirectorySnapshotPayload {
    pub(crate) fn validate(&self) -> Result<()> {
        ensure!(
            self.version == DIRECTORY_SNAPSHOT_VERSION,
            "unsupported directory snapshot version {}",
            self.version
        );
        ensure!(
            self.generation > 0,
            "directory snapshot generation must be nonzero"
        );
        ensure!(
            self.sequence == self.generation,
            "directory snapshot generation does not match its covered sequence"
        );
        ensure!(
            self.entries.len() <= MAX_DIRECTORY_SNAPSHOT_ENTRIES,
            "directory snapshot exceeds {MAX_DIRECTORY_SNAPSHOT_ENTRIES} entries"
        );
        let mut mailboxes = HashSet::with_capacity(self.entries.len());
        for entry in &self.entries {
            entry.validate(self.node, self.generation)?;
            ensure!(
                mailboxes.insert(entry.mailbox),
                "directory snapshot repeats a mailbox"
            );
        }
        Ok(())
    }
}

impl DirectorySnapshotEntry {
    fn validate(&self, node: PublicKey, generation: u64) -> Result<()> {
        ensure!(
            self.revision > 0,
            "directory snapshot revision must be nonzero"
        );
        ensure!(
            self.change_sequence > 0 && self.change_sequence <= generation,
            "directory snapshot entry is outside its covered range"
        );
        ensure!(
            !self.registration.is_empty() && self.registration.len() <= MAX_SIGNED_DIRECTORY_BYTES,
            "directory snapshot registration is invalid"
        );
        serde_json::from_slice::<RegistrationSigned<AgentRegistration>>(&self.registration)
            .map_err(|_| anyhow!("directory snapshot registration is malformed"))?;
        match (&self.signed_descriptor, self.removed) {
            (Some(_), true) => {
                return Err(anyhow!(
                    "removed directory snapshot entry cannot carry a descriptor"
                ));
            }
            (None, false) => {
                return Err(anyhow!(
                    "present directory snapshot entry is missing its signed descriptor"
                ));
            }
            (Some(signed), false) => {
                let verified = signed
                    .authenticate(node)
                    .context("directory snapshot descriptor is invalid")?;
                let descriptor = verified.payload();
                ensure!(
                    descriptor.mailbox == self.mailbox
                        && descriptor.revision == self.revision
                        && !descriptor.removed,
                    "directory snapshot descriptor disagrees with its entry"
                );
            }
            (None, true) => {}
        }
        Ok(())
    }
}

/// Parse a page change's registration bytes. This is parsing, not
/// verification: the host authenticates the registration under the owning node
/// and its trusted root before admitting the change.
pub(crate) fn page_registration(
    change: &DirectoryPageChange,
) -> Result<Option<DirectoryRegistration>> {
    change
        .registration
        .clone()
        .map(DirectoryRegistration::from_wire)
        .transpose()
}

/// One outbound directory page exchange over an enrolled session. Proposed
/// directory exchange helper. The pull scheduler calls this rather
/// than reimplementing the wire call.
pub(crate) async fn call_directory_page(
    session: &ax_runtime::sdk::rpc::RpcSession,
    request: &DirectoryPageRequest,
) -> Result<DirectoryPageResponse> {
    let bytes = super::rpc::session_unary(
        session,
        DIRECTORY_PAGE_METHOD,
        serde_json::to_vec(request)?,
        DIRECTORY_PAGE_TIMEOUT,
    )
    .await
    .context("directory page call failed")?;
    let result: super::rpc::V1Result<DirectoryPageResponse> =
        serde_json::from_slice(&bytes).context("directory page response is malformed")?;
    let response = result.map_err(directory_page_error)?;
    response.validate()?;
    Ok(response)
}
