//! Proposed local interface for messaging v1.
//!
//! The local transport (a Unix socket, or a named pipe on Windows) authenticates
//! the operating-system account; these operations are the ones the CLI needs
//! beyond the six v1 RPC operations.
//! They are not wire contract and are never exposed over the network service.
//! Every durable transition still goes through [`V1MessagingHost`] and its
//! store; this module only composes local authority, harness state and the
//! host calls.
//!
//! Local agent records are deliberately unsigned, node-local mailbox metadata.
//! Transport admission binds message authors; the registration grant continues
//! to protect the local registration path, and no message payload repeats it.
//!
//! An enqueue to another node is durably retained here with an
//! `OutgoingState` record. The sender-side forwarder commits the outcome on
//! that record: forwarded with the destination's durable-acceptance receipt,
//! unaccepted when the forwarding window expires, or cancelled by its author.
//! A retained record also carries a typed forwarding obstacle (an incompatible
//! peer) so owner status can show why it is not progressing instead of
//! retrying silently.

use std::path::{Path, PathBuf};
use std::sync::Arc;

use aster_diagnostics::{Error, ErrorKind, Result};
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::messaging::attachment::{Attachment, HarnessMismatch, SessionConflict};
use crate::messaging::harness::{
    Harnesses, SessionDiscovery, SessionMailbox, StoredAttachment, attach_conflict,
    canonical_harness,
};
use crate::messaging::keys::PublicKey;

use super::host::V1MessagingHost;
use super::message::{Author, Destination, Message};
use super::payloads::CancelPayload;
use super::records::{
    AllowedSender, HarnessConfiguration, MailboxKey, RECORD_SCHEMA_VERSION, Record, ResumePolicy,
    RetryLimits, canonical_ulid, validate_harness_id,
};
use super::rpc::{DispositionView, ProcessingSummary, ReplyRequest, V1Error, V1Result};
use super::signing::Signed;

/// A locally registered agent mailbox. The store id is the agent key hex.
/// Proposed local record; it is not part of the v1 wire contract.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LocalAgent {
    /// Version of the stored registration.
    pub schema_version: u32,
    /// Public key of the mailbox agent.
    pub agent: PublicKey,
    /// Owner root to which the registration belongs.
    pub root: PublicKey,
    /// Node that owns and serves the mailbox.
    pub node: PublicKey,
    /// Host-local name used to address this registration.
    pub name: String,
    /// Canonical workspace registered for the mailbox.
    pub workspace: PathBuf,
    /// Registered harness adapter identifier.
    pub harness: String,
    /// Revision of the registration on its owning node.
    pub revision: u64,
    /// Removed registrations stay retained so a later selection cannot revive
    /// an old key. Only active records may send or fetch.
    pub active: bool,
    /// The stable launcher of the harness program the agent's own session
    /// was running when `ax agent setup` last found one. Only the agent's
    /// account sets it, over the local socket; no sender can. A launch uses
    /// it when the owner named no executable. Older records omit it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub launcher: Option<PathBuf>,
}

impl LocalAgent {
    pub(crate) fn validate_workspace(&self, workspace: &Path) -> Result<()> {
        if self.workspace != workspace {
            return Err(Error::usage("agent belongs to another workspace"));
        }
        Ok(())
    }
}

impl Record for LocalAgent {
    const KIND: &'static str = "local_agent";
    const SCHEMA_VERSION: u32 = RECORD_SCHEMA_VERSION;

    fn storage_id(&self) -> String {
        hex::encode(self.agent.0)
    }

    fn schema_version(&self) -> u32 {
        self.schema_version
    }

    fn validate(&self) -> anyhow::Result<()> {
        anyhow::ensure!(
            self.schema_version == Self::SCHEMA_VERSION,
            "unsupported local agent schema version"
        );
        anyhow::ensure!(
            !self.name.trim().is_empty()
                && self.name.chars().count() <= 256
                && !self.name.chars().any(char::is_control),
            "invalid agent name"
        );
        anyhow::ensure!(
            self.workspace.is_absolute()
                && self.workspace.as_os_str().len() <= 4096
                && self.workspace.components().collect::<PathBuf>().as_os_str()
                    == self.workspace.as_os_str()
                && !self.workspace.components().any(|c| matches!(
                    c,
                    std::path::Component::ParentDir | std::path::Component::CurDir
                )),
            "agent workspace must be normalized and absolute"
        );
        if !self.harness.is_empty() && self.harness != "manual" {
            validate_harness_id(&self.harness)?;
        }
        anyhow::ensure!(self.revision > 0, "agent revision must be nonzero");
        anyhow::ensure!(
            self.launcher.as_ref().is_none_or(|launcher| launcher.is_absolute()
                && launcher.as_os_str().len() <= 4096),
            "agent launcher must be an absolute path"
        );
        Ok(())
    }
}

/// Local sender-side state for an outgoing message.
///
/// `Retained` is queued and has never had a submission attempt: no envelope
/// has been handed to the peer transport, so author cancellation completes
/// locally and terminally. `Submitting` records that a submission may have
/// crossed the RPC boundary and the destination's acceptance is unknown; the
/// forwarder retries the exact envelope, which the destination accepts
/// idempotently, so a successful retry reconciles the uncertainty.
/// `Forwarded` carries the destination's durable-acceptance receipt and ends
/// the sender's transfer responsibility. `Unaccepted` records that the
/// forwarding window expired without such a receipt: acceptance is uncertain
/// and the envelope stays retained.
///
/// `CancelPending` records the author's cancellation after a submission may
/// have reached the destination. Payload forwarding stops, and the forwarder
/// delivers the signed cancellation to the destination; the row becomes
/// terminal `Cancelled` when the peer acknowledges it. A destination that
/// already delivered the message refuses the cancellation and settles the row
/// as `Forwarded` with the fetched transport state. A reachable destination is
/// still dialed after the forwarding window expires; only an expired window
/// with no confirmation settles the row as `Unaccepted`, with the request
/// retained, because acceptance is uncertain and the sender's transfer
/// responsibility has ended. `Cancelled` records a cancellation the
/// destination acknowledged, one that completed with no possible submission,
/// or one the destination definitively rejected before touching its store. A
/// receipt that arrives after either cancellation state committed still moves
/// the record to `Forwarded`, because durable acceptance cannot be retracted,
/// and the cancellation request is kept on the record.
///
/// `observed` is the recipient-signed terminal disposition relayed by the
/// destination host after acceptance. It is written at most once, only while
/// `Forwarded`, and only after the signature was verified under the retained
/// destination key. It is an observation, not a transfer fact: it never
/// restarts forwarding, clears the receipt or creates a local event.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum OutgoingStateKind {
    Retained,
    Submitting,
    Forwarded,
    Unaccepted,
    Cancelled,
    CancelPending,
}

/// A typed reason a retained outgoing message is not progressing. It is
/// recorded on the record so owner status shows the obstacle; it is not a
/// terminal forwarding outcome.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum ForwardingBlocked {
    /// The destination node advertises a contract this sender cannot use. The
    /// forwarder re-checks after backoff and on the next connection, so a peer
    /// that upgrades starts receiving without a local change.
    UpdateRequired {
        /// Protocol capabilities the destination requires.
        required: super::UpdateRequired,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct OutgoingState {
    pub schema_version: u32,
    pub message_id: String,
    pub state: OutgoingStateKind,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cancel: Option<Signed<CancelPayload>>,
    /// The instant the retained cancellation was recorded. The cancellation's
    /// delivery window starts here, never at `retained_at_ms`: an accepted
    /// message cancelled near or after its payload window still gets a fresh
    /// window to deliver the cancellation, so one failed attempt cannot
    /// settle it as unaccepted. Absent on rows written before the stamp
    /// existed; the cancellation pass falls back to the retention anchor.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cancel_pending_at_ms: Option<u64>,
    /// Durable acceptance by the destination host. Written before the state
    /// leaves `Forwarded` and never removed: a cancellation state reached from
    /// `Forwarded` keeps it as durable acceptance evidence.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub receipt: Option<super::rpc::SendReceipt>,
    /// Typed forwarding obstacle while the message is retained.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub blocked: Option<ForwardingBlocked>,
    /// Recipient-signed terminal disposition relayed by the destination host
    /// after acceptance. Verified before this record is written; written once.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub observed: Option<DispositionView>,
    /// Bounded explanation for a terminal state that needs one: a cancellation
    /// the destination refused because the message was already delivered, or a
    /// cancellation that could not be delivered because the retained envelope
    /// is unreadable. Never carries peer bytes unbounded; callers flatten and
    /// cap it before writing.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub terminal_reason: Option<String>,
    pub retained_at_ms: u64,
    pub updated_at_ms: u64,
}

impl Record for OutgoingState {
    const KIND: &'static str = "outgoing_state";
    const SCHEMA_VERSION: u32 = RECORD_SCHEMA_VERSION;

    fn storage_id(&self) -> String {
        self.message_id.clone()
    }

    fn schema_version(&self) -> u32 {
        self.schema_version
    }

    fn validate(&self) -> anyhow::Result<()> {
        anyhow::ensure!(
            self.schema_version == Self::SCHEMA_VERSION,
            "unsupported outgoing state schema version"
        );
        canonical_ulid(&self.message_id, "outgoing message ID")?;
        // Cancellation is terminal only for `Cancelled` and pending only for
        // `CancelPending`; both require the retained signed request. A
        // `Forwarded` row may keep the request: durable acceptance arriving
        // after a committed cancellation preserves the cancel audit, while an
        // ordinary uncancelled `Forwarded` has no record. `Unaccepted` may
        // keep one too: a cancellation that was never acknowledged expires
        // with its request retained. Only `Retained` and `Submitting` carry
        // none, because cancelling in either state changes the state instead
        // of recording an outcome, so a request is never silently detached
        // from its outcome.
        anyhow::ensure!(
            match self.state {
                OutgoingStateKind::Retained | OutgoingStateKind::Submitting => {
                    self.cancel.is_none()
                }
                OutgoingStateKind::Cancelled | OutgoingStateKind::CancelPending => {
                    self.cancel.is_some()
                }
                OutgoingStateKind::Unaccepted | OutgoingStateKind::Forwarded => true,
            },
            "outgoing cancellation state and record disagree"
        );
        anyhow::ensure!(
            self.cancel_pending_at_ms.is_none() || self.cancel.is_some(),
            "a cancellation window requires the retained cancellation request"
        );
        // The receipt is durable destination acceptance and is never removed
        // from view. A `CancelPending` row reached from `Forwarded` keeps it,
        // and its settle — confirmed, refused, expired, or unsettled — keeps
        // it on the terminal record as acceptance evidence. Only states that
        // never saw acceptance carry none. A `Forwarded` row always carries
        // one: acceptance writes it before the state changes.
        anyhow::ensure!(
            self.state != OutgoingStateKind::Forwarded || self.receipt.is_some(),
            "a forwarded outgoing message carries its acceptance receipt"
        );
        anyhow::ensure!(
            self.receipt.is_none()
                || matches!(
                    self.state,
                    OutgoingStateKind::Forwarded
                        | OutgoingStateKind::CancelPending
                        | OutgoingStateKind::Cancelled
                        | OutgoingStateKind::Unaccepted
                ),
            "an outgoing receipt requires a state that saw destination acceptance"
        );
        if let Some(receipt) = &self.receipt {
            anyhow::ensure!(
                receipt.message_id == self.message_id,
                "outgoing receipt names another message"
            );
        }
        anyhow::ensure!(
            self.blocked.is_none() || self.state == OutgoingStateKind::Retained,
            "a terminal outgoing message cannot carry a forwarding obstacle"
        );
        // An observation exists only after destination acceptance, and it is
        // never removed or replaced, so its presence implies the state saw
        // acceptance: forwarded, or a cancellation state reached from it.
        anyhow::ensure!(
            self.observed.is_none()
                || matches!(
                    self.state,
                    OutgoingStateKind::Forwarded
                        | OutgoingStateKind::CancelPending
                        | OutgoingStateKind::Cancelled
                        | OutgoingStateKind::Unaccepted
                ),
            "an observed disposition requires destination acceptance"
        );
        if let Some(reason) = &self.terminal_reason {
            anyhow::ensure!(
                !reason.is_empty() && reason.len() <= 1024 && !reason.chars().any(char::is_control),
                "invalid outgoing terminal reason"
            );
        }
        anyhow::ensure!(
            self.retained_at_ms > 0 && self.updated_at_ms >= self.retained_at_ms,
            "invalid outgoing timestamps"
        );
        Ok(())
    }
}

/// The recipient identity in a local fetch request. The payload is signed by
/// the agent (or owner root) key, so the local socket account alone does not
/// choose the mailbox whose pickup is recorded.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LocalFetchPayload {
    /// Message whose contents the recipient requests.
    pub message_id: String,
    /// Exact recipient authorized to pick up the message.
    pub recipient: Destination,
    /// Node expected to validate the signature and record pickup.
    pub target_node: PublicKey,
}

impl LocalFetchPayload {
    pub(crate) fn validate(&self) -> anyhow::Result<()> {
        canonical_ulid(&self.message_id, "fetch message ID")?;
        Ok(())
    }
}

/// Local-only signature domain. This is deliberately not a v1
/// [`super::signing::Domain`] and never appears in the peer wire contract.
pub(crate) const LOCAL_FETCH_DOMAIN: &[u8] = b"ax/agent-messaging/local-fetch/v1\0";

/// Exact signed local fetch request. Proposed local interface.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LocalFetchRequest {
    /// Exact serialized payload authenticated by the signature.
    pub payload: Vec<u8>,
    /// Recipient’s signature over the fetch payload.
    pub signature: Vec<u8>,
}

impl LocalFetchRequest {
    /// Sign a fetch request with the key of its declared recipient.
    pub fn sign(payload: &LocalFetchPayload, key: &SigningKey) -> anyhow::Result<Self> {
        payload.validate()?;
        anyhow::ensure!(
            super::signing::public_key(key) == payload.recipient.recipient_key(),
            "fetch must be signed by its recipient"
        );
        let payload = serde_json::to_vec(payload)?;
        let signature = key
            .sign(&local_signing_bytes(LOCAL_FETCH_DOMAIN, &payload))
            .to_bytes()
            .to_vec();
        Ok(Self { payload, signature })
    }

    pub(crate) fn authenticate(&self) -> anyhow::Result<LocalFetchPayload> {
        let claimed: LocalFetchPayload = serde_json::from_slice(&self.payload)
            .map_err(|error| anyhow::anyhow!("local fetch payload: {error}"))?;
        claimed.validate()?;
        let key = VerifyingKey::from_bytes(&claimed.recipient.recipient_key().0)
            .map_err(|_| anyhow::anyhow!("invalid recipient key"))?;
        let signature = Signature::from_slice(&self.signature)
            .map_err(|_| anyhow::anyhow!("invalid local fetch signature encoding"))?;
        key.verify_strict(
            &local_signing_bytes(LOCAL_FETCH_DOMAIN, &self.payload),
            &signature,
        )
        .map_err(|_| anyhow::anyhow!("invalid local fetch signature"))?;
        Ok(claimed)
    }
}

fn local_signing_bytes(domain: &[u8], payload: &[u8]) -> Vec<u8> {
    let mut bytes = domain.to_vec();
    bytes.extend_from_slice(payload);
    bytes
}

/// Local-only owner authority domain. Owner operations are signed by the root
/// key over the local socket; the socket account alone is not owner authority.
pub(crate) const LOCAL_OWNER_DOMAIN: &[u8] = b"ax/agent-messaging/local-owner/v1\0";

/// Owner-authorized local operations. Proposed local interface; these are not
/// part of the six-operation v1 wire contract.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "operation", rename_all = "snake_case", deny_unknown_fields)]
pub enum LocalOwnerOperation {
    /// Read the effective automatic processing policy for a mailbox.
    ProcessingStatus {
        /// Mailbox whose processing policy is requested.
        mailbox: MailboxKey,
    },
    /// Enable or disable automatic processing, optionally replacing the
    /// bounded retry limits, the configured launch executable, the session a
    /// launch starts, the launch model and the senders whose mail may be
    /// processed automatically. An omitted field keeps the stored value; an
    /// empty `executable` or `model` clears it, and an explicit empty
    /// allowlist admits nobody.
    ///
    /// `expected_revision` is the policy revision the owner read before
    /// signing. The host applies the request only while the mailbox is still
    /// at that revision, and every change advances it, so a captured request
    /// can never be applied twice or after a later change.
    SetProcessing {
        /// Mailbox whose automatic processing policy is being edited.
        mailbox: MailboxKey,
        /// Whether the owner is enabling automatic handling.
        enabled: bool,
        /// Revision read by the caller before attempting this update.
        expected_revision: u64,
        /// Replacement retry limits, if provided.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        retry: Option<RetryLimits>,
        /// Owner-selected harness executable, if provided.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        executable: Option<String>,
        /// Replacement list of authors permitted to trigger automatic runs.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        allowed_senders: Option<Vec<AllowedSender>>,
        /// Replacement session selection policy, if provided.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        session: Option<ResumePolicy>,
        /// Replacement launch model, if provided.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        model: Option<String>,
    },
    /// Suppress further automatic attempts for active messages in a mailbox.
    StopProcessing {
        /// Mailbox whose automatic processing is being stopped.
        mailbox: MailboxKey,
        /// Whether to request cancellation of the currently assigned run.
        cancel_run: bool,
    },
    /// Discard every queued unfetched message in a mailbox, each committed
    /// with a recipient-signed `Cleared` terminal disposition under one
    /// operation ID. The receiving host signs as the mailbox; the owner's
    /// authenticated request is what authorizes acting for the mailbox.
    ClearMailbox {
        /// Mailbox whose queued unfetched messages are cleared.
        mailbox: MailboxKey,
    },
}

/// The exact signed owner-local payload. `root` and `node` bind the operation
/// to this host; the host rejects a payload signed by any other root.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LocalOwnerPayload {
    /// Owner root authorizing the local operation.
    pub root: PublicKey,
    /// Host node on which the signed instruction is valid.
    pub node: PublicKey,
    /// Policy or mailbox operation authorized by the owner.
    pub operation: LocalOwnerOperation,
}

impl LocalOwnerPayload {
    pub(crate) fn validate(&self) -> anyhow::Result<()> {
        let mailbox = match &self.operation {
            LocalOwnerOperation::ProcessingStatus { mailbox }
            | LocalOwnerOperation::SetProcessing { mailbox, .. }
            | LocalOwnerOperation::StopProcessing { mailbox, .. }
            | LocalOwnerOperation::ClearMailbox { mailbox } => mailbox,
        };
        anyhow::ensure!(
            mailbox.node == self.node,
            "owner operation mailbox belongs to another node"
        );
        if let LocalOwnerOperation::SetProcessing {
            retry,
            executable,
            allowed_senders,
            model,
            ..
        } = &self.operation
        {
            if let Some(retry) = retry {
                retry.validate()?;
            }
            // An empty value clears the stored one; anything else is one argv
            // element, never read by a shell.
            for (value, label, limit) in [
                (executable, "launch executable", 4096),
                (model, "launch model", super::records::MAX_MODEL_BYTES),
            ] {
                let Some(value) = value.as_deref().filter(|value| !value.is_empty()) else {
                    continue;
                };
                anyhow::ensure!(
                    !value.trim().is_empty() && value.len() <= limit,
                    "{label} is blank or longer than {limit} bytes"
                );
                anyhow::ensure!(
                    !value.chars().any(char::is_control),
                    "{label} contains control characters"
                );
            }
            if let Some(allowed_senders) = allowed_senders {
                anyhow::ensure!(
                    allowed_senders.len() <= super::records::MAX_ALLOWED_SENDERS,
                    "too many allowed senders"
                );
                for (index, sender) in allowed_senders.iter().enumerate() {
                    anyhow::ensure!(
                        !allowed_senders[..index].contains(sender),
                        "duplicate allowed sender"
                    );
                }
            }
        }
        Ok(())
    }
}

/// Exact signed owner-local request. Proposed local interface.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LocalOwnerRequest {
    /// Exact serialized policy operation authenticated by the signature.
    pub payload: Vec<u8>,
    /// Signature produced by the declared owner root.
    pub signature: Vec<u8>,
}

impl LocalOwnerRequest {
    /// Sign a local owner instruction for the named node and operation.
    pub fn sign(payload: &LocalOwnerPayload, key: &SigningKey) -> anyhow::Result<Self> {
        payload.validate()?;
        anyhow::ensure!(
            super::signing::public_key(key) == payload.root,
            "owner operation must be signed by its root key"
        );
        let payload = serde_json::to_vec(payload)?;
        let signature = key
            .sign(&local_signing_bytes(LOCAL_OWNER_DOMAIN, &payload))
            .to_bytes()
            .to_vec();
        Ok(Self { payload, signature })
    }

    /// Verify the signature and return the validated instruction.
    pub fn authenticate(&self) -> anyhow::Result<LocalOwnerPayload> {
        let claimed: LocalOwnerPayload = serde_json::from_slice(&self.payload)
            .map_err(|error| anyhow::anyhow!("local owner payload: {error}"))?;
        claimed.validate()?;
        let key = VerifyingKey::from_bytes(&claimed.root.0)
            .map_err(|_| anyhow::anyhow!("invalid owner root key"))?;
        let signature = Signature::from_slice(&self.signature)
            .map_err(|_| anyhow::anyhow!("invalid owner signature encoding"))?;
        key.verify_strict(
            &local_signing_bytes(LOCAL_OWNER_DOMAIN, &self.payload),
            &signature,
        )
        .map_err(|_| anyhow::anyhow!("invalid owner signature"))?;
        Ok(claimed)
    }
}

/// Effective automatic processing policy for one mailbox, including the
/// unjittered retry schedule the owner asked to see.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProcessingPolicyView {
    /// Mailbox to which this processing policy applies.
    pub mailbox: MailboxKey,
    /// Host-local registered agent name.
    pub agent: String,
    /// Registered workspace used for processing.
    pub workspace: PathBuf,
    /// Whether automatic processing is enabled.
    pub enabled: bool,
    /// Revision to supply when requesting a policy change.
    pub revision: u64,
    /// Resolved harness configuration for this mailbox.
    pub harness: HarnessConfiguration,
    /// Retry bounds applied to automatic runs.
    pub retry: RetryLimits,
    /// Nominal retry delays in milliseconds before jitter.
    pub delay_schedule_ms: Vec<u64>,
    /// Senders whose mail this mailbox processes automatically. Empty admits
    /// nobody: automatic processing is default-deny.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub allowed_senders: Vec<AllowedSender>,
    /// Whether this host can launch a session at all. The mailbox policy
    /// above says whether it may; this says whether anything would happen.
    /// Absent while the host is still starting.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub launch: Option<LaunchAvailability>,
    /// The program a launch of a built-in harness would run, and where that
    /// choice came from; for a hook harness, the launcher recorded at setup
    /// that the hook is given. Absent otherwise and from older hosts.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub launch_executable: Option<LaunchExecutable>,
    /// The session a launch starts. Absent from older hosts, which resume the
    /// previous session.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub session: Option<ResumePolicy>,
}

/// The program a built-in harness launch runs.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LaunchExecutable {
    /// Resolved executable path or the value handed to the adapter.
    pub path: String,
    /// Where the executable selection came from.
    pub source: LaunchExecutableSource,
}

/// Where a launch's program comes from, in precedence order.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LaunchExecutableSource {
    /// The owner's `ax admin processing enable --executable`.
    Owner,
    /// The launcher `ax agent setup` found the agent's session running.
    RecordedAtSetup,
    /// The harness's program name, looked up on the launch search path.
    SearchPath,
    /// A hook harness: the launcher `ax agent setup` recorded, passed to the
    /// hook as `AX_HARNESS_LAUNCHER`. The hook chooses the program, and its
    /// registration may name another.
    PassedToAdapter,
}

/// Whether the host has a working local execution target to launch sessions
/// through. A blocked host still notifies live attached sessions.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "state", rename_all = "snake_case", deny_unknown_fields)]
pub enum LaunchAvailability {
    /// The host can currently prepare a launch for this mailbox.
    Available,
    /// The host cannot currently prepare a launch for this mailbox.
    Blocked {
        /// Current reason that launch is blocked.
        reason: String,
    },
}

/// Result of one owner stop-processing request. `affected_messages` is every
/// message the request suppresses, and includes every member of a cancelled
/// supervised run.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StopProcessingResult {
    /// Mailbox whose queued or active processing was changed.
    pub mailbox: MailboxKey,
    /// Message IDs affected by the processing stop.
    pub affected_messages: Vec<String>,
    /// Attempt associated with the stop, if an attempt existed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub attempt_id: Option<String>,
    /// A cancel-run request is pending until the supervised job reports a
    /// terminal outcome. Observation, not a timer, clears this.
    pub cancellation_pending: bool,
}

/// Result of one owner clear-mailbox sweep. Every committed `Cleared`
/// disposition shares `operation_id`, so the sweep is one operation in the
/// records. `cleared` is empty when nothing was pending: clearing an empty or
/// already-cleared mailbox is a no-op.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ClearReceipt {
    /// Operation ID shared by the committed clearance.
    pub operation_id: String,
    /// IDs of queued messages cleared before pickup.
    pub cleared: Vec<String>,
}

/// Direction of a message relative to the local host.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LocalDirection {
    /// The host received the message for a local recipient.
    Incoming,
    /// The host accepted the message from a local sender.
    Outgoing,
}

/// Locally reported state of message transfer and pickup.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LocalState {
    /// Queued locally; no submission has been attempted and the forwarder has
    /// not received destination acceptance.
    Retained,
    /// A submission may have crossed the RPC boundary and the destination's
    /// acceptance is unknown. The forwarder retries the exact envelope to
    /// reconcile it. This is visible uncertainty, not a terminal outcome.
    Submitting,
    /// The destination host reported durable acceptance for an outgoing
    /// message.
    Forwarded,
    /// The forwarding window expired without destination acceptance.
    /// Acceptance is uncertain; the retained envelope is never deleted, and a
    /// cancellation that was never acknowledged keeps its signed request.
    Unaccepted,
    /// The destination host accepted the message durably.
    HostAccepted,
    /// The recipient picked up the message.
    Fetched,
    /// Cancellation completed with no possible submission, the destination
    /// acknowledged the cancellation request, or the destination definitively
    /// rejected the submission before accepting it.
    Cancelled,
    /// The author cancelled after a submission may have reached the
    /// destination. Payload forwarding stopped; the forwarder is delivering
    /// the signed cancellation, and the record becomes terminal when the
    /// destination acknowledges it or the forwarding window expires.
    CancellationPending,
    /// The recipient's owner cleared the queued message before pickup. This
    /// is a terminal recipient outcome, never a pickup: the message was
    /// discarded unread.
    Cleared,
}

/// Local status view used by `ax messages status` and `ax admin status`.
/// Proposed local interface; the peer-facing status remains [`super::rpc::MessageStatus`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LocalStatus {
    /// Identifier of the message on which this status reports.
    pub message_id: String,
    /// Conversation identifier signed on the message.
    pub conversation_id: String,
    /// Authenticated author of the original message.
    pub author: Author,
    /// Host that accepted the original submission.
    pub origin_node: PublicKey,
    /// Logical recipient in the signed envelope.
    pub destination: Destination,
    /// Whether this host is the origin or destination.
    pub direction: LocalDirection,
    /// Current locally known transfer or delivery state.
    pub state: LocalState,
    /// Local acceptance time in Unix milliseconds.
    pub accepted_at_ms: u64,
    /// Signed forwarding deadline in Unix milliseconds.
    pub forward_until: u64,
    /// Durable acceptance receipt for a forwarded outgoing message.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub receipt: Option<super::rpc::SendReceipt>,
    /// Typed obstacle while an outgoing message is queued.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub blocked: Option<ForwardingBlocked>,
    /// Automatic processing state, when this host has it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub processing: Option<ProcessingSummary>,
    /// Why a held incoming message is held, beyond `processing.held_reason`:
    /// the diagnostic the hold was decided with, when there was one. Local
    /// receiver state, never relayed to the sender.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub held_detail: Option<String>,
    /// The last live notice for an incoming message: when ax told an
    /// attached session to fetch it, and which session. Local receiver state;
    /// it shows "told a session, not yet fetched" apart from a bare pending.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub notice: Option<NoticeView>,
    /// The terminal recipient disposition. For an incoming message this is
    /// local receiver state; for an outgoing message it is the recipient's
    /// signed observation relayed from the destination host, never a local
    /// processing fact.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub disposition: Option<DispositionView>,
    /// Bounded explanation for a terminal sender-side outcome, such as a
    /// cancellation the destination refused because the message was already
    /// delivered.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub terminal_reason: Option<String>,
}

impl LocalStatus {
    /// Whether a local status row is terminal: no further action is possible
    /// or needed, so the default `ax admin status` listing hides it and
    /// `--all` includes it.
    ///
    /// A forwarded message whose destination reported a terminal disposition
    /// (a final reply or explicit no-further-action) is answered: it no longer
    /// needs sender attention, so it joins the terminal set instead of growing
    /// the default outstanding list without bound. A `Progress` observation
    /// or no observation at all stays outstanding.
    pub fn is_terminal_for_owner(&self) -> bool {
        matches!(
            self.state,
            LocalState::Cancelled | LocalState::Fetched | LocalState::Cleared
        ) || (self.state == LocalState::Forwarded
            && self
                .disposition
                .as_ref()
                .is_some_and(|view| view.kind != super::records::DispositionKind::Progress))
    }
}

/// When and to which session ax last sent a live fetch notice for one
/// message. The session is absent when the stored reference cannot be read.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NoticeView {
    /// When the notice was sent, in Unix milliseconds.
    pub notified_at_ms: u64,
    /// Adapter identifier for the session that was notified.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub harness: Option<String>,
    /// Opaque session identifier for the notified session.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub session_id: Option<String>,
}

/// One principal-scoped page of the durable event log, returned by
/// `ax messages watch`. Proposed local interface; the peer-facing contract has
/// no watch operation.
///
/// `events` are ordered by sequence. `next_cursor` is the position to resume
/// from, and `more` says a full page was returned so the caller should drain
/// again before waiting. `gap` is explicit: the requested cursor was older
/// than `minimum_retained_cursor`, so events at or before the boundary are
/// gone and the returned page starts at the boundary. The consumer must never
/// present that as continuity.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LocalWatchPage {
    /// Visible durable events in ascending sequence order.
    pub events: Vec<super::events::Event>,
    /// Cursor to supply on the next watch request.
    pub next_cursor: u64,
    /// Oldest boundary from which a continuous stream can resume.
    pub minimum_retained_cursor: u64,
    /// Last assigned event sequence when the page was read. A cursor at or
    /// above it is caught up.
    pub latest_sequence: u64,
    /// Whether earlier events in the requested range have been pruned.
    pub gap: bool,
    /// Whether the caller should drain another page before waiting.
    pub more: bool,
}

/// Identity and outbound peer availability reported by the local host.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LocalIdentity {
    /// Trusted owner root of the local host.
    pub root: PublicKey,
    /// Public key of the local node.
    pub node: PublicKey,
    /// Host time in Unix milliseconds.
    pub now_ms: u64,
    /// Whether this host composed an outbound peer transport. Proposed local
    /// interface: a CLI remote send asks the running host instead of
    /// inferring availability from the platform, so a host without a transport
    /// still fails before resolution and one with a transport can resolve.
    /// Absent in an older host's reply, which therefore reads as no transport.
    #[serde(default)]
    pub peer_transport: bool,
}

/// Immediate outcome of an explicit local retry.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LocalRetryOutcome {
    /// A local destination was delivered again (idempotently).
    LocalDelivery,
    /// The message stays queued for the sender-side forwarder, which retries
    /// from durable state; this call never performs the peer transfer itself.
    ForwardingDeferred,
    /// The row carries an author cancellation that was never acknowledged and
    /// its retained envelope is not re-sent against that intent; retry cannot
    /// reconcile it.
    CancellationRetained,
}

/// Result of an explicit local retry and the retained message state.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LocalRetryResult {
    /// Latest status of the original message.
    pub status: LocalStatus,
    /// Kind of work the request could perform or leave queued.
    pub outcome: LocalRetryOutcome,
}

/// Resolution of one peer mailbox name in this node's replicated directory.
/// Proposed local interface; never part of the peer wire contract.
///
/// `Current` names the exact mailbox key the signed envelope must carry.
/// `Removed` means the name belonged to a mailbox whose terminal removal
/// marker was admitted here. The removal is terminal for that mailbox key;
/// the name itself may be reused by a different key, so the resolver refreshes
/// a cached `Removed` once before treating it as final. `NotReceived` means no
/// directory state from that node has ever been replicated on this node, so
/// the name cannot be checked at all. The CLI maps each variant to a distinct
/// typed error; no variant ever falls back to a local registration or a
/// guessed key.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum RemoteMailbox {
    /// The name resolves to one exact mailbox.
    Current {
        /// Public key that an outgoing envelope must name.
        mailbox: PublicKey,
    },
    /// The known mailbox was removed.
    Removed,
    /// The directory has no current mailbox with this name.
    Unknown,
    /// The local host has received no directory state from the peer.
    NotReceived,
    /// Multiple current mailboxes advertise the requested name.
    Ambiguous {
        /// Candidate mailbox keys, with no selection made.
        mailboxes: Vec<PublicKey>,
    },
    /// No cached directory state resolved the name — or the cached exchange is
    /// recorded incomplete — and the bounded on-demand peer page exchange
    /// failed. The reason is a local diagnostic; no destination is ever
    /// inferred from a failed or incomplete exchange.
    Unreachable {
        /// Safe diagnostic from the failed peer directory refresh.
        reason: String,
    },
}

/// Resolve one peer mailbox name, refreshing the cached replica with exactly
/// one bounded peer page exchange whenever that cached answer may be stale.
///
/// Proposed local interface; the CLI's `HOST/AGENT` send reaches this through
/// the account-authenticated local socket, and the same call makes a
/// first-contact peer addressable without waiting for that peer to initiate a
/// connection (the connection-driven directory pull still applies).
///
/// A previous exchange may have committed some pages and then failed or timed
/// out, leaving durable partial state. That is recorded per owning node as an
/// incomplete exchange. While the marker is present no cached answer for the
/// node — including `Current` — is used: the resolver resumes the exchange
/// with the same one-shot budget and that re-read is the decision. If the
/// exchange cannot complete, the result is `Unreachable`; a possibly partial
/// directory is never used to sign a unique destination. A cached negative
/// name result (`Unknown`, `NotReceived`, `Removed` or `Ambiguous`) also gets
/// one bounded refresh. A removal is terminal for the removed mailbox key, not
/// for its reusable name: a cached `Removed` is refreshed once before it is
/// treated as final, as is a cached `Ambiguous` after the owning node fixes
/// duplicate names. A refresh that still shows no replacement keeps the old
/// key's exact-key tombstone (`Removed`, never `Unknown`), one that still
/// shows duplicates keeps `Ambiguous`, and only new resolutions observe a
/// changed answer; already signed or enqueued messages keep their resolved
/// key. There is one exchange per decision: a successful resume is final even
/// if the re-read is still negative. A previously completed cached directory
/// answers while the peer is unreachable: a failed refresh that committed no
/// page serves a cached `Removed` or `Ambiguous` unchanged, `Unknown` and
/// `NotReceived` return `Unreachable` instead of a guessed answer, and a
/// failed refresh that committed a page is itself recorded incomplete, so no
/// cached answer for that node is used.
pub(crate) async fn resolve_remote_mailbox(
    host: &V1MessagingHost,
    link: Option<&dyn super::forward::PeerLink>,
    node: PublicKey,
    name: &str,
) -> V1Result<RemoteMailbox> {
    let mut selection = host.resolve_remote_mailbox(node, name).await?;
    // The owning node's exchange may have stopped after committing a page.
    // Any cached answer is possibly partial until it resumes to the end.
    if host.directory_incomplete(node).await? {
        let Some(link) = link else {
            return Ok(RemoteMailbox::Unreachable {
                reason:
                    "the cached directory exchange is incomplete and no peer transport is available"
                        .into(),
            });
        };
        // Bounded so the CLI's local request cannot wait indefinitely on a
        // large or slow peer; one page call already carries a 30 s deadline,
        // and this caps the resume page loop.
        let exchange = tokio::time::timeout(
            RESOLUTION_EXCHANGE_TIMEOUT,
            super::forward::pull_peer_directory(host, link, node),
        )
        .await;
        return match exchange {
            Ok(Ok(())) => host.resolve_remote_mailbox(node, name).await,
            Ok(Err(error)) => Ok(RemoteMailbox::Unreachable {
                reason: bounded_reason(&error),
            }),
            Err(_) => Ok(RemoteMailbox::Unreachable {
                reason: "on-demand directory exchange timed out".into(),
            }),
        };
    }
    if is_cached_negative_name_result(&selection)
        && let Some(link) = link
    {
        // Exactly one refresh decision per resolution: a successful re-read
        // that is still negative is final here. Bounded so the CLI's local
        // request cannot wait indefinitely on a large or slow peer; one page
        // call already carries a 30 s deadline, and this caps the page loop
        // (including a retried exchange).
        let cached = selection.clone();
        let exchange = tokio::time::timeout(
            RESOLUTION_EXCHANGE_TIMEOUT,
            super::forward::pull_peer_directory(host, link, node),
        )
        .await;
        selection = match exchange {
            Ok(Ok(())) => host.resolve_remote_mailbox(node, name).await?,
            Ok(Err(error)) => failed_refresh(host, node, cached, bounded_reason(&error)).await?,
            Err(_) => {
                failed_refresh(
                    host,
                    node,
                    cached,
                    "on-demand directory exchange timed out".into(),
                )
                .await?
            }
        };
    }
    Ok(selection)
}

/// A cached name answer that does not name a destination key, and so may be
/// revised by a completed exchange with the owning node. `Current` is a
/// directory fact that only the owning node can invalidate; it triggers no
/// exchange of its own, but an incomplete-exchange marker overrides it.
fn is_cached_negative_name_result(selection: &RemoteMailbox) -> bool {
    matches!(
        selection,
        RemoteMailbox::Unknown
            | RemoteMailbox::NotReceived
            | RemoteMailbox::Removed
            | RemoteMailbox::Ambiguous { .. }
    )
}

/// The answer to serve when the one refresh attempt fails without committing
/// a page. A `Removed` or `Ambiguous` answer came from a directory exchange
/// that completed, so it stays valid while the owning node is unreachable: the
/// removal is terminal for the old key (a tombstone is never retargeted) and
/// the duplicate set is a fact about the cached replica. `Unknown` and
/// `NotReceived` never had an answer for the name, so claiming one now would
/// be a guess; the caller is told the directory could not be read instead.
fn cached_after_failed_refresh(cached: RemoteMailbox, reason: String) -> RemoteMailbox {
    match cached {
        RemoteMailbox::Removed => RemoteMailbox::Removed,
        RemoteMailbox::Ambiguous { mailboxes } => RemoteMailbox::Ambiguous { mailboxes },
        _ => RemoteMailbox::Unreachable { reason },
    }
}

/// The answer when the one refresh attempt failed. A failure that committed at
/// least one page leaves the owning node's incomplete-exchange marker behind,
/// so the cached answer may already be superseded and the directory could not
/// be read to the end: fail closed instead of serving it.
async fn failed_refresh(
    host: &V1MessagingHost,
    node: PublicKey,
    cached: RemoteMailbox,
    reason: String,
) -> V1Result<RemoteMailbox> {
    if host.directory_incomplete(node).await? {
        return Ok(RemoteMailbox::Unreachable { reason });
    }
    Ok(cached_after_failed_refresh(cached, reason))
}

const MAX_RESOLUTION_ERROR_BYTES: usize = 1024;
/// Total budget for the on-demand directory exchange behind one CLI name
/// resolution. The local socket client waits 40 s, so this leaves room for
/// the reply.
const RESOLUTION_EXCHANGE_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(20);

fn bounded_reason(error: &anyhow::Error) -> String {
    let mut reason = error.to_string();
    if reason.len() > MAX_RESOLUTION_ERROR_BYTES {
        let mut end = MAX_RESOLUTION_ERROR_BYTES;
        while !reason.is_char_boundary(end) {
            end -= 1;
        }
        reason.truncate(end);
    }
    reason
}

/// Local transport request. Proposed local interface, tagged like the
/// previous local API so selection and management clients keep their shape.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "method", rename_all = "snake_case", deny_unknown_fields)]
pub enum LocalRequest {
    /// Read the local node and root identities and transport availability.
    Identity,
    /// Register an agent mailbox on this host.
    Register {
        /// Key of the mailbox agent.
        agent: PublicKey,
        /// Requested host-local mailbox name.
        name: String,
        /// Workspace that will own this registration.
        workspace: PathBuf,
        /// Harness selected by setup.
        #[serde(default)]
        harness: String,
    },
    /// List this host’s retained agent registrations.
    Registrations,
    /// Record the harness launcher `ax agent setup` found for its own
    /// session. Proposed local interface; an older host rejects it, and setup
    /// then only warns.
    RecordLauncher {
        /// Key of the registered mailbox.
        agent: PublicKey,
        /// Workspace that owns the registration.
        workspace: PathBuf,
        /// Absolute path of the harness program found by setup.
        launcher: PathBuf,
    },
    /// Verify an active mailbox registration for the supplied workspace.
    CheckRegistration {
        /// Key of the mailbox to check.
        agent: PublicKey,
        /// Workspace claiming the registration.
        workspace: PathBuf,
    },
    /// Move a mailbox and its processing policy to another workspace.
    MoveAgent {
        /// Key of the mailbox to move.
        agent: PublicKey,
        /// Workspace currently holding the registration.
        from: PathBuf,
        /// Workspace that will hold the registration after the move.
        to: PathBuf,
        /// The move may replace another reachable session's attachment.
        #[serde(default)]
        takeover: bool,
        /// The caller's live harness session id, so the same session may move
        /// its own mailbox without a takeover.
        #[serde(default)]
        session: Option<String>,
    },
    /// Revoke an active mailbox registration.
    RemoveAgent {
        /// Key of the mailbox being revoked.
        agent: PublicKey,
        /// Workspace that holds the registration.
        workspace: PathBuf,
    },
    /// Associate a live harness session with an existing mailbox.
    Attach {
        /// Key of the mailbox being attached.
        agent: PublicKey,
        /// Workspace holding the existing registration.
        workspace: PathBuf,
        /// Structured attachment supplied by a built-in harness, when available.
        attachment: Option<Attachment>,
        /// Identifier of the Codex thread handling this mailbox, when applicable.
        #[serde(default)]
        codex_thread: Option<String>,
        /// Opaque session reference for a custom executable hook. Built-in
        /// adapters keep their structured attachment fields.
        #[serde(default)]
        session: Option<String>,
        /// Whether the caller permits replacing another reachable attachment.
        #[serde(default)]
        takeover: bool,
        /// Configuration context recorded by setup, so a long-running host can
        /// discover sessions whose harness configuration differs from its
        /// ambient environment. Older clients omit it.
        #[serde(default)]
        discovery: Option<crate::messaging::harness::DiscoveryContext>,
    },
    /// Probe what a mailbox's v1 binding records and whether its endpoint
    /// answers.
    StoredAttachment {
        /// Key of the mailbox whose attachment is being checked.
        agent: PublicKey,
        /// Workspace that owns the registration.
        workspace: PathBuf,
    },
    /// Resolve an active local mailbox by name.
    Resolve {
        /// Host-local mailbox name to resolve.
        name: String,
    },
    /// Resolve one peer mailbox name in the replicated directory. Proposed
    /// local interface used by the peer-addressed CLI send paths.
    RemoteMailbox {
        /// Owning node whose replicated directory is queried.
        node: PublicKey,
        /// Mailbox name to resolve on the remote node.
        name: String,
    },
    /// The name a mailbox goes by: its current descriptor in the directory
    /// (this node's own, or one replicated from another node), else its
    /// active registration on this node; `null` when neither names it. Read-only; fetch output uses it to name
    /// a sender, which the v1 wire does not carry. Proposed local interface.
    MailboxName {
        /// Owning node of the mailbox.
        node: PublicKey,
        /// Public key of the mailbox whose label is requested.
        agent: PublicKey,
    },
    /// Retain a signed message and enqueue the required delivery work.
    Enqueue {
        /// Exact signed message from the submitting author.
        envelope: Signed<Message>,
    },
    /// Fetch a message as the authenticated recipient.
    Fetch {
        /// Signed pickup request for this message.
        request: LocalFetchRequest,
    },
    /// Recipient pickup attributed to the supervised attempt that assigned
    /// the message. The attempt and mailbox generation are validated before
    /// attribution is recorded.
    FetchAttempt {
        /// Signed pickup request for this message.
        request: LocalFetchRequest,
        /// Attempt that assigned the message to the fetching session.
        attempt_id: String,
    },
    /// Owner-authorized automatic processing policy read or update.
    ProcessingPolicy {
        /// Signed owner instruction for the named mailbox policy.
        request: LocalOwnerRequest,
    },
    /// Owner-authorized suppression of further automatic attempts.
    StopProcessing {
        /// Signed instruction to stop processing on the mailbox.
        request: LocalOwnerRequest,
    },
    /// Owner-authorized clear of every queued unfetched message in one
    /// mailbox. The host signs each `Cleared` disposition with the mailbox's
    /// own key, loaded from the account's private agent-keys directory.
    ClearMailbox {
        /// Signed instruction to clear queued unfetched messages.
        request: LocalOwnerRequest,
    },
    /// Record a recipient disposition and optional signed reply.
    Reply {
        /// Signed disposition and reply material.
        request: ReplyRequest,
    },
    /// List queued incoming messages for a registered mailbox.
    Inbox {
        /// Key of the mailbox receiving the messages.
        agent: PublicKey,
        /// Workspace that owns the mailbox registration.
        workspace: PathBuf,
    },
    /// Read the retained status of a message.
    Status {
        /// Identifier of the message whose status is requested.
        id: String,
    },
    /// Read one principal-scoped page of the durable event log. The optional
    /// `id` narrows the page to one message's events; `agent` selects that
    /// local mailbox's scope and defaults to the local owner. `after_cursor`
    /// absent means "read the current position and tail from here", never a
    /// silent global replay. Proposed local interface.
    Watch {
        /// Optional filter for one message identifier.
        #[serde(default)]
        id: Option<String>,
        /// Mailbox key selecting a private event scope.
        #[serde(default)]
        agent: Option<PublicKey>,
        /// Sequence after which to resume the watch.
        #[serde(default)]
        after_cursor: Option<u64>,
    },
    /// List retained outgoing messages by author.
    List {
        /// Author whose outgoing messages are requested.
        author: Author,
    },
    /// Request cancellation of a previously submitted message.
    Cancel {
        /// Cancellation signed by the original author.
        request: Signed<CancelPayload>,
    },
    /// Retry work on the same retained message.
    Retry {
        /// Identifier of an existing message to retry.
        id: String,
    },
    /// Discover local harness sessions available to this account.
    Discover,
    /// One poll of the Claude Code hook waiter for the interactive session
    /// whose messaging socket is `socket`. The service validates the session,
    /// moves a mailbox attachment to the session's new ID after `/clear`,
    /// registers `waiter` as the session's one waiter (a newer waiter replaces
    /// an older one) and holds the request until a notice is ready or the
    /// hold ends. Local to this machine.
    SessionWait {
        /// Messaging endpoint of the interactive Claude process.
        socket: PathBuf,
        /// Session identifier reported by the hook.
        session_id: String,
        /// Workspace of the interactive session.
        workspace: PathBuf,
        /// The session's Claude configuration root when it is not the
        /// default `~/.claude`.
        #[serde(default)]
        claude_config_dir: Option<PathBuf>,
        /// Identifier that distinguishes this waiter from its replacements.
        waiter: u64,
    },
    /// The waiter printed notice `ack`, or is stopping without one. Either
    /// way it no longer waits for the session.
    SessionWaitDone {
        /// Waiter whose registration is being closed.
        waiter: u64,
        /// Notice identifier printed by the waiter, if any.
        #[serde(default)]
        ack: Option<u64>,
    },
    /// The names of the active Claude mailboxes in `workspace` whose live
    /// attachment names the interactive session's Claude process, including
    /// one saved under that process's session ID before `/clear`. The session
    /// is validated as for [`LocalRequest::SessionWait`]. Read-only: no
    /// attachment moves and no delivery state changes. Local to this
    /// machine.
    SessionMailboxes {
        /// Messaging endpoint of the interactive Claude process.
        socket: PathBuf,
        /// Session identifier reported by the hook.
        session_id: String,
        /// Workspace in which to find attached mailboxes.
        workspace: PathBuf,
        /// Alternate Claude configuration directory, when used by the session.
        #[serde(default)]
        claude_config_dir: Option<PathBuf>,
    },
}

/// The answer to one [`LocalRequest::SessionWait`] poll.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "outcome", rename_all = "snake_case", deny_unknown_fields)]
pub enum LocalSessionWait {
    /// A notice for the session: print it, confirm `id`, and stop.
    Notice {
        /// Notice ID to acknowledge.
        id: u64,
        /// Text for the attached session to print.
        text: String,
    },
    /// Nothing yet: poll again.
    Idle,
    /// Stop without printing: the session has no Claude mailbox in its
    /// workspace, it could not be validated, or a newer waiter serves it.
    Exit,
}

/// How long the service holds one hook waiter poll before answering that
/// nothing is due. It stays below the local client's reply deadline.
#[cfg_attr(not(unix), allow(dead_code))]
const SESSION_WAIT_HOLD: std::time::Duration = std::time::Duration::from_secs(25);

/// The local transport carries JSON frames and delegates them here; request
/// deserialization stays with the v1 contract so the platform transport has no
/// v1 dependency.
#[async_trait::async_trait]
impl crate::messaging::local::LocalHandler for LocalRuntime {
    async fn dispatch(&self, request: Value) -> Result<Value> {
        self.handle(serde_json::from_value::<LocalRequest>(request)?)
            .await
    }

    fn shutdown(&self) {
        // Held hook waiter polls answer at once so the listener can stop.
        #[cfg(unix)]
        self.harnesses.close_waiters();
    }
}

/// Overall bound on removing a fetched message's queued notice: one daemon
/// connection, the bounded queue listing and the deletes.
const NOTICE_WITHDRAW_BOUND: std::time::Duration = std::time::Duration::from_secs(5);

mod requests;

/// Local composition of the v1 host and same-account harness state. The host
/// owns every durable transition; this type only authenticates local requests
/// and calls host methods.
#[derive(Clone)]
pub struct LocalRuntime {
    host: V1MessagingHost,
    harnesses: Arc<Harnesses>,
    /// The account's private agent-keys directory, where `ax agent setup`
    /// wrote the local mailboxes' signing keys. The host holds the mailbox
    /// identities here the same way the CLI does: the owner's authenticated
    /// clear request authorizes the host to sign as one of them.
    agent_keys: PathBuf,
    /// The root-signed local registration grant. It authorizes this node to
    /// register local agents, and the node signs their public directory
    /// registrations from it. Host compositions that open this runtime always
    /// supply the grant their daemon already verified.
    grant: crate::messaging::provisioning::SignedGrant,
    /// The daemon's outbound peer link, when the composition has one. Remote
    /// name resolution uses it for a bounded page exchange when the cached
    /// directory cannot answer; a host without a link (Windows until package
    /// 7b) keeps every cached answer and never pretends to reach a peer.
    link: Option<Arc<dyn super::forward::PeerLink>>,
}

impl LocalRuntime {
    /// Open the local messaging service over its durable store and configured adapters.
    pub fn open(
        state_directory: &Path,
        host: V1MessagingHost,
        principal: crate::platform::principal::PlatformPrincipal,
        grant: crate::messaging::provisioning::SignedGrant,
        link: Option<Arc<super::forward::AsterPeerLink>>,
        agent_keys: PathBuf,
    ) -> Result<Self> {
        let harnesses = Harnesses::with_adapter_registry(
            state_directory,
            principal,
            host.adapters(),
            Some(host.store().clone()),
        )
        .map_err(|error| Error::new(ErrorKind::Failure, error.to_string()))?;
        Ok(Self {
            host,
            harnesses: Arc::new(harnesses),
            agent_keys,
            grant,
            link: link.map(|link| link as Arc<dyn super::forward::PeerLink>),
        })
    }

    /// The named local mailbox's signing key, read from the same
    /// `agent-keys/<hex>.key` file `ax agent setup` wrote and the CLI signs
    /// replies with. A mailbox whose key is absent here cannot be swept by
    /// this host; the clear command fails closed with that reason.
    fn mailbox_signing_key(&self, agent: PublicKey) -> Result<ed25519_dalek::SigningKey> {
        let path = self
            .agent_keys
            .join(format!("{}.key", hex::encode(agent.0)));
        let secret = zeroize::Zeroizing::new(
            crate::files::read_bounded(&path, 128, true).map_err(|error| {
                Error::new(
                    ErrorKind::Usage,
                    format!(
                        "the mailbox's agent signing key is unavailable on this host ({error}); \
                         the clear sweep runs on the host that holds the mailbox's agent-keys"
                    ),
                )
            })?,
        );
        let bytes: [u8; 32] = hex::decode(std::str::from_utf8(&secret)?.trim())
            .map_err(|_| Error::usage("invalid agent key"))?
            .try_into()
            .map_err(|_| Error::usage("invalid agent key"))?;
        let key = ed25519_dalek::SigningKey::from_bytes(&bytes);
        if PublicKey(key.verifying_key().to_bytes()) != agent {
            return Err(Error::usage("agent signing key does not match the mailbox"));
        }
        Ok(key)
    }

    /// The same session bindings the local interface uses, exposed to the
    /// processing scheduler for probing and one-shot notification. The
    /// scheduler never reads binding files directly.
    pub fn session_channel(&self) -> super::sessions::SessionBindings {
        super::sessions::SessionBindings(self.harnesses.clone())
    }

    /// Remove the fetched message's notice from its mailbox session's queue,
    /// if the session still holds it queued. The removal runs in a detached
    /// task bounded by [`NOTICE_WITHDRAW_BOUND`], after the host committed the
    /// pickup and released its operation lock, so it never delays or fails
    /// the fetch reply. It is best effort: a failure leaves the stale notice
    /// queued, and a later fetch of the same message returns it unchanged.
    fn withdraw_fetched_notice(&self, fetched: &super::rpc::FetchedMessage) {
        let Ok(message) = serde_json::from_slice::<Message>(fetched.message.payload_bytes()) else {
            return;
        };
        let Destination::Mailbox { agent, .. } = message.destination else {
            return;
        };
        self.withdraw_queued_notices(agent, &[message.id]);
    }

    /// Remove still-queued fetch notices for the cleared message IDs from the
    /// mailbox session's queue, the mirror of the fetched-message withdrawal:
    /// cleared mail is discarded, so notifying the session would invite
    /// fetching it. Best effort and bounded like the fetch path, after the
    /// sweep committed and released the operation lock.
    fn withdraw_clear_notices(&self, agent: PublicKey, message_ids: &[String]) {
        self.withdraw_queued_notices(agent, message_ids);
    }

    fn withdraw_queued_notices(&self, agent: PublicKey, message_ids: &[String]) {
        let host = self.host.clone();
        let harnesses = self.harnesses.clone();
        let message_ids = message_ids.to_vec();
        tokio::spawn(async move {
            let withdraw = async {
                let local = host
                    .local_agent(agent)
                    .await
                    .map_err(|error| anyhow::anyhow!("{error}"))?;
                for message_id in &message_ids {
                    harnesses.withdraw_notice(&local, message_id).await?;
                }
                anyhow::Ok(())
            };
            let error = match tokio::time::timeout(NOTICE_WITHDRAW_BOUND, withdraw).await {
                Ok(Ok(())) => return,
                Ok(Err(error)) => error.to_string(),
                Err(_) => "timed out".to_owned(),
            };
            tracing::debug!(
                target: "ax::messaging",
                message_ids = ?message_ids,
                %error,
                "queued notices for the terminal messages were not removed"
            );
        });
    }

    /// The active Claude mailboxes whose recorded workspace is `workspace`.
    #[cfg(unix)]
    async fn workspace_claude_mailboxes(&self, workspace: &Path) -> Result<Vec<LocalAgent>> {
        let Some(expected) = workspace.to_str() else {
            return Ok(Vec::new());
        };
        Ok(v1(self.host.agents().await)?
            .into_iter()
            .filter(|local| {
                local.active
                    && crate::messaging::harness::canonical_harness(&local.harness) == "claude"
                    && local.workspace.to_str().is_some_and(|recorded| {
                        crate::messaging::v1::adapters::same_workspace(recorded, expected)
                    })
            })
            .collect())
    }

    /// One Claude Code hook waiter poll. Only an active Claude mailbox in the
    /// session's workspace makes the session worth waiting for. A waiter that
    /// becomes the session's waiter wakes the processing scheduler, so a
    /// notice or offer already due reaches it without waiting for the next
    /// tick.
    #[cfg(unix)]
    async fn session_wait(
        &self,
        socket: PathBuf,
        session_id: String,
        workspace: PathBuf,
        claude_config_dir: Option<PathBuf>,
        waiter: u64,
    ) -> Result<LocalSessionWait> {
        let mailboxes = self.workspace_claude_mailboxes(&workspace).await?;
        if mailboxes.is_empty() {
            return Ok(LocalSessionWait::Exit);
        }
        let wake = self.host.processing_wake();
        Ok(self
            .harnesses
            .session_wait(
                crate::messaging::harness::unix::WaitRequest {
                    session: crate::messaging::harness::unix::HookSession {
                        socket,
                        session_id,
                        workspace,
                        claude_config_dir,
                    },
                    waiter,
                },
                &mailboxes,
                SESSION_WAIT_HOLD,
                move || wake.notify_one(),
            )
            .await)
    }

    #[cfg(not(unix))]
    async fn session_wait(
        &self,
        _socket: PathBuf,
        _session_id: String,
        _workspace: PathBuf,
        _claude_config_dir: Option<PathBuf>,
        _waiter: u64,
    ) -> Result<LocalSessionWait> {
        Ok(LocalSessionWait::Exit)
    }

    /// Publish this mailbox's public directory descriptor after a successful
    /// local registration. The node-signed registration and descriptor come
    /// from the verified grant and the retained local record; a repeated
    /// identical setup commits nothing.
    async fn publish_local_mailbox(&self, agent: PublicKey) -> Result<()> {
        self.host
            .publish_local_descriptor(agent, &self.grant)
            .await
            .map(|_| ())
            .map_err(|error| Error::new(ErrorKind::Failure, error.to_string()))
    }

    /// Attach local mailbox names to discovered sessions. A session reachable
    /// by more than one local mailbox is reported as ambiguous rather than
    /// guessing. The per-agent probes share the discovery operation budget: a
    /// wedged saved endpoint leaves the remaining mailboxes unattributed with
    /// a diagnostic instead of extending the call.
    async fn annotate(
        &self,
        discovery: SessionDiscovery,
        deadline: std::time::Instant,
    ) -> V1Result<SessionDiscovery> {
        let agents = self.host.active_agents().await?;
        let harnesses = self.harnesses.clone();
        annotate_with(discovery, agents, deadline, move |local| {
            let harnesses = harnesses.clone();
            Box::pin(async move { harnesses.target(local).await.map_err(V1Error::rejected) })
        })
        .await
    }
}

/// The budgeted annotation loop, separated from the runtime so the
/// whole-operation gating is directly testable. A resolver that does not
/// answer before the deadline leaves its mailbox unattributed; a resolver
/// error is a fact about that mailbox's saved record, so it is reported as a
/// diagnostic and the remaining mailboxes stay visible.
pub(crate) async fn annotate_with<F>(
    mut discovery: SessionDiscovery,
    agents: Vec<LocalAgent>,
    deadline: std::time::Instant,
    mut target: F,
) -> V1Result<SessionDiscovery>
where
    F: for<'a> FnMut(
        &'a LocalAgent,
    ) -> futures_util::future::BoxFuture<
        'a,
        V1Result<Option<crate::messaging::harness::SessionTarget>>,
    >,
{
    let mut not_annotated = 0usize;
    for local in agents {
        let remaining = crate::messaging::harness::remaining(deadline);
        if remaining.is_zero() {
            not_annotated += 1;
            continue;
        }
        let target = match tokio::time::timeout(remaining, target(&local)).await {
            Ok(Ok(target)) => target,
            Ok(Err(error)) => {
                discovery.diagnostics.push(format!(
                    "local mailbox {}: {}",
                    hex::encode(local.agent.0),
                    crate::messaging::v1::sessions::bounded_diagnostic(error)
                ));
                continue;
            }
            Err(_) => {
                not_annotated += 1;
                continue;
            }
        };
        let Some(target) = target else {
            continue;
        };
        let Some(session) = discovery.sessions.iter_mut().find(|s| s.target == target) else {
            continue;
        };
        if let Some(previous) = session.mailbox.take() {
            session.ambiguous_mailboxes.push(previous.name);
        }
        if session.ambiguous_mailboxes.is_empty() {
            session.mailbox = Some(SessionMailbox {
                name: local.name,
                agent: local.agent,
            });
        } else {
            session.ambiguous_mailboxes.push(local.name);
        }
    }
    if not_annotated > 0 {
        discovery.diagnostics.push(format!(
            "mailbox attribution stopped at the discovery operation ceiling; {not_annotated} local mailbox(es) were not checked"
        ));
    }
    Ok(discovery)
}

fn v1<T>(result: V1Result<T>) -> Result<T> {
    result.map_err(|error| Error::new(ErrorKind::Failure, error.to_string()))
}

/// A harness attach failure keeps its typed classification across the local
/// transport. Setup turns an attachment conflict or a mailbox-harness mismatch
/// into a failed setup outcome with structured details; every other harness
/// failure stays a generic failure, which setup still reports as before.
fn attach_failure(error: anyhow::Error) -> Error {
    if let Some(conflict) = error.downcast_ref::<SessionConflict>() {
        return Error::usage(conflict.to_string()).with_details(conflict.details());
    }
    if let Some(mismatch) = error.downcast_ref::<HarnessMismatch>() {
        return Error::usage(mismatch.to_string()).with_details(mismatch.details());
    }
    // Alternate Display keeps a wrapped transport cause (a Windows pipe open
    // error, for example) visible; a single-message Unix error renders
    // identically.
    Error::new(ErrorKind::Failure, format!("{error:#}"))
}
