//! Proposed JSON wire interface for the `ax.agent-messaging` v1 RPC surface.
//!
//! The service name and version are `SERVICE` and
//! `VERSION`. Every request and response struct is strict
//! (`deny_unknown_fields`); the experimental `ax.messaging` request types never
//! decode here and the removed experimental service has no matching method names.
//!
//! Responses use the ordinary serde encoding of `Result<T, V1Error>`, i.e.
//! `{"Ok": ...}` or `{"Err": {"code": ...}}`. A failed capability handshake is
//! an application-level `update_required` error, not a transport failure.
//!
//! The sender advertises its own v1 capability set in every `send` request.
//! The receiver validates it with `require_peer_v1`
//! before touching the store and returns the typed
//! [`V1Error::UpdateRequired`] otherwise. In the other direction, the
//! sender-side forwarder first calls `capabilities` with
//! `call_capabilities`, compares the response with
//! `require_peer_v1`, and only then calls
//! `call_send`; the typed update-required outcome is retained visibly on the
//! sender's status.
//!
//! [`TransportState`] reports the transport facts this receiver retains:
//! host acceptance, pickup and cancellation. Forwarding expiry, transport
//! failure and uncertain acceptance are sender-side facts recorded on the
//! local outgoing entry, not inferred here from a receiver status.
//!
//! The `directory_page` request and response shapes live in
//! `super::exchange`; this module holds the rest of the typed request set.

use std::time::Duration;

use anyhow::{Context, Result, anyhow};
use ax_runtime::sdk::rpc::{CallOptions, RpcSession, StreamHeader};
use serde::{Deserialize, Serialize};

use crate::messaging::keys::PublicKey;

use super::Capabilities;
use super::UpdateRequired;
use super::message::{Destination, Message};
use super::payloads::{CancelPayload, DispositionPayload, StatusPayload};
use super::records::{
    AttemptState, DispositionKind, FinishedReason, HeldReason, ProcessingState, ReplyReference,
};
use super::signing::Signed;

/// Maximum UTF-8 bytes retained in a rejected-request diagnostic.
const MAX_ERROR_REASON_BYTES: usize = 4096;

/// An empty capability request. The response is [`Capabilities`].
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct CapabilitiesRequest {}

/// One accepted-message submission. `capabilities` is the sender's advertised
/// v1 set; the receiver never interprets an absent or partial advertisement as
/// compatibility.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SendRequest {
    /// Operation and profile capabilities offered by the peer.
    pub capabilities: Capabilities,
    /// Exact signed message to admit at the destination.
    pub envelope: Signed<Message>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct StatusRequest {
    pub request: Signed<StatusPayload>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct CancelRequest {
    pub request: Signed<CancelPayload>,
}

/// A remote pickup request. The v1 peer contract carries no recipient
/// signature for these fields, so the request alone never authorizes pickup:
/// [`super::host::V1MessagingHost::fetch`] refuses it and only the
/// recipient-signed local fetch records delivery.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct FetchRequest {
    pub message_id: String,
    pub conversation_id: String,
    pub recipient: Destination,
    pub target_node: PublicKey,
}

impl FetchRequest {
    pub(crate) fn validate(&self) -> Result<()> {
        super::records::canonical_ulid(&self.message_id, "fetch message ID")?;
        super::records::canonical_ulid(&self.conversation_id, "fetch conversation ID")?;
        Ok(())
    }
}

/// A reply commit: the recipient-signed disposition plus the optional exact
/// reply envelope it references. The disposition signature is the recipient
/// authority; the transport caller only relays it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReplyRequest {
    /// Exact disposition signed by the recipient.
    pub disposition: Signed<DispositionPayload>,
    /// Optional signed reply associated with the disposition.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reply: Option<Signed<Message>>,
}

/// Transport fact from the independent status facts in the design.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TransportState {
    /// Destination committed the message durably.
    HostAccepted,
    /// Intended recipient picked up the message.
    Fetched,
    /// Destination committed cancellation.
    Cancelled,
}

/// Destination acknowledgement of durable acceptance or retained terminal state.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SendReceipt {
    /// Identifier of the message acknowledged.
    pub message_id: String,
    /// Current transport state retained at the destination.
    pub state: TransportState,
}

/// Processing fact: the durable state, its terminal reason, and the retry
/// accounting that explains when the next automatic attempt is due.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProcessingSummary {
    /// Current automatic processing state.
    pub state: ProcessingState,
    /// Why processing is terminal, when known.
    pub terminal_reason: Option<FinishedReason>,
    /// Why automatic processing is held, when known.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub held_reason: Option<HeldReason>,
    /// Number of attempts recorded for this message.
    #[serde(default)]
    pub attempt_count: u32,
    /// Next scheduled retry time, in Unix milliseconds.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub next_due_ms: Option<u64>,
}

/// Attempt fact: the current supervised attempt and its state. Exec internals
/// (job ids, output cursors) stay local.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AttemptSummary {
    /// Identifier of the retained processing attempt.
    pub attempt_id: String,
    /// Current phase of the attempt.
    pub state: AttemptState,
}

/// Disposition fact: the single terminal recipient observation. On the
/// receiver this is local state; the original author receives the same fact
/// from the destination host as signed bytes through the disposition
/// `super::observation` exchange. The initiating reply message carries the
/// recipient signature for the reply body.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DispositionView {
    /// Idempotency identifier of the recipient operation.
    pub operation_id: String,
    /// Kind of disposition recorded.
    pub kind: DispositionKind,
    /// Bounded explanation supplied with the disposition.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    /// Reference to the signed reply, if any.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reply: Option<ReplyReference>,
}

/// The four independent status facts returned for one accepted message.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MessageStatus {
    /// Identifier of the message being described.
    pub message_id: String,
    /// Durable transport and pickup status at the receiver.
    pub transport: TransportState,
    /// Receiver’s automatic processing summary.
    pub processing: ProcessingSummary,
    /// Most recent attempt summary, when retained.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub attempt: Option<AttemptSummary>,
    /// Recipient disposition summary, when retained.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub disposition: Option<DispositionView>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct CancelResult {
    pub message_id: String,
    /// True when this call committed the cancellation; a repeated cancel is
    /// idempotent and also reports the cancelled transport state.
    pub accepted: bool,
    pub state: TransportState,
}

/// A pickup result: the exact signed envelope plus the status after the
/// pickup was committed.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FetchedMessage {
    /// Exact signed message returned to its recipient.
    pub message: Signed<Message>,
    /// Receiver status after recording pickup.
    pub status: MessageStatus,
}

/// The retained result of one reply operation. Repeating the same operation ID
/// returns this value; an identical terminal disposition under a new operation
/// ID returns the original value unchanged.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReplyResult {
    /// Original message whose disposition was stored.
    pub message_id: String,
    /// Idempotency identifier of the operation accepted.
    pub operation_id: String,
    /// Kind of recipient outcome committed.
    pub disposition: DispositionKind,
    /// Identifier of the associated reply, when one was stored.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reply_id: Option<String>,
}

/// Application-level failure returned inside the RPC response. Transport
/// admission failures use the RPC status instead.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "code", rename_all = "snake_case", deny_unknown_fields)]
pub enum V1Error {
    /// The peer did not advertise the complete v1 operation and profile set.
    UpdateRequired {
        /// Protocol capabilities the destination requires.
        required: UpdateRequired,
    },
    /// A disposition was submitted before the recipient fetched the message.
    PickupRequired {
        /// Message that must be fetched before recording the disposition.
        message_id: String,
        /// Local fetch command the recipient can run.
        fetch_command: String,
    },
    /// The message is not retained by this receiver.
    UnknownMessage {
        /// Identifier requested by the peer.
        message_id: String,
    },
    /// The request failed validation or conflicts with retained state.
    Rejected {
        /// Bounded diagnostic explaining the refusal.
        reason: String,
    },
}

impl V1Error {
    /// Build a bounded rejection diagnostic. Validation messages may quote
    /// untrusted input, so the retained text is capped.
    pub(crate) fn rejected(error: impl std::fmt::Display) -> Self {
        let mut reason = error.to_string();
        if reason.len() > MAX_ERROR_REASON_BYTES {
            let mut end = MAX_ERROR_REASON_BYTES;
            while !reason.is_char_boundary(end) {
                end -= 1;
            }
            reason.truncate(end);
        }
        Self::Rejected { reason }
    }

    pub(crate) fn update_required(required: UpdateRequired) -> Self {
        Self::UpdateRequired { required }
    }
}

impl std::fmt::Display for V1Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::UpdateRequired { required } => write!(f, "{required}"),
            Self::PickupRequired {
                message_id,
                fetch_command,
            } => write!(
                f,
                "message {message_id} requires pickup before a disposition; run {fetch_command}"
            ),
            Self::UnknownMessage { message_id } => write!(f, "message {message_id} is unavailable"),
            Self::Rejected { reason } => write!(f, "{reason}"),
        }
    }
}

impl std::error::Error for V1Error {}

/// One service response. Serde encodes the standard `Ok`/`Err` variants.
pub(crate) type V1Result<T> = std::result::Result<T, V1Error>;

/// Deadline for one outbound capability handshake.
pub(crate) const CAPABILITIES_TIMEOUT: Duration = Duration::from_secs(30);
/// Deadline for one outbound send. A destination receipt is durable, so this
/// is a caller wait, not a transfer deadline.
pub(crate) const SEND_TIMEOUT: Duration = Duration::from_secs(30);
/// Deadline for one outbound cancellation.
pub(crate) const CANCEL_TIMEOUT: Duration = Duration::from_secs(30);

/// The removed-mailbox answer of a destination built before this sender
/// classified the absent and removed registrations separately. It names a
/// tombstone in every v1 build that emits it, so it keeps the terminal
/// classification across versions.
const LEGACY_SEND_MAILBOX_REMOVED: &str = "agent registration was removed";

/// A send failure the forwarder must distinguish. `UpdateRequired` is a typed
/// peer-contract outcome that owner status surfaces; `Refused` is a permanent
/// destination answer to this envelope (retrying it cannot change the outcome);
/// `NotRegistered` is a retryable answer about the destination mailbox state;
/// every other failure is transient transport/application state and is retried
/// under backoff.
#[derive(Debug)]
pub(crate) enum SendCallError {
    UpdateRequired(UpdateRequired),
    /// The destination permanently refused this envelope before storing it,
    /// for example because the destination mailbox was removed. Retrying the
    /// same envelope cannot change the answer.
    Refused {
        reason: String,
    },
    /// The destination has no local registration for the addressed mailbox.
    /// The mailbox can appear later (`register_agent`, a restored store), so
    /// the envelope stays queued and is retried on a later forwarding pass.
    /// This is not a peer failure: the destination answered, so the shared
    /// per-peer backoff stays untouched.
    NotRegistered {
        reason: String,
    },
    Other(anyhow::Error),
}

impl SendCallError {
    /// Classify one application-level send rejection. Only the named permanent
    /// refusal becomes terminal; an absent registration stays retryable; a
    /// quota, conflict or transient application failure stays retryable under
    /// backoff.
    ///
    /// v1 builds do not negotiate this classification: both builds advertise
    /// the same capability set, so an older destination's text must be read
    /// directly. `LEGACY_SEND_MAILBOX_REMOVED` is unambiguous (no build emits
    /// it for an absent registration), while `UNKNOWN_LOCAL_AGENT` is the
    /// answer both the current destination gives for an absent registration
    /// and the older destination gave for the same condition; it stays
    /// retryable, which is the safe direction for a genuinely ambiguous
    /// old-build answer.
    pub(crate) fn from_v1(error: V1Error) -> Self {
        match error {
            V1Error::UpdateRequired { required } => Self::UpdateRequired(required),
            V1Error::Rejected { reason }
                if reason == super::host::V1MessagingHost::SEND_MAILBOX_UNAVAILABLE
                    || reason == LEGACY_SEND_MAILBOX_REMOVED =>
            {
                Self::Refused { reason }
            }
            V1Error::Rejected { reason }
                if reason == super::host::V1MessagingHost::UNKNOWN_LOCAL_AGENT =>
            {
                Self::NotRegistered { reason }
            }
            error => Self::Other(anyhow!("send rejected: {error}")),
        }
    }
}

impl std::fmt::Display for SendCallError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::UpdateRequired(required) => write!(f, "{required}"),
            Self::Refused { reason } => write!(f, "{reason}"),
            Self::NotRegistered { reason } => write!(f, "{reason}"),
            Self::Other(error) => write!(f, "{error}"),
        }
    }
}

impl std::error::Error for SendCallError {}

/// A cancellation failure the forwarder must distinguish. The destination's
/// refusal of a cancellation for a message it already delivered is definitive
/// evidence of acceptance, not a transient failure: retrying it cannot change
/// the outcome. Every other failure stays retryable under backoff.
#[derive(Debug)]
pub(crate) enum CancelCallError {
    /// The destination retained the message and already fetched or finished
    /// it, so the cancellation cannot be applied.
    AlreadyDelivered,
    /// A transport or application failure that a later attempt may resolve.
    Other(anyhow::Error),
}

impl CancelCallError {
    /// Classify one application-level cancellation rejection.
    pub(crate) fn from_v1(error: V1Error) -> Self {
        match error {
            V1Error::Rejected { reason }
                if reason == super::host::V1MessagingHost::CANCEL_ALREADY_DELIVERED =>
            {
                Self::AlreadyDelivered
            }
            error => Self::Other(anyhow!("cancel rejected: {error}")),
        }
    }
}

impl std::fmt::Display for CancelCallError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::AlreadyDelivered => write!(
                f,
                "the destination already delivered the message; cancellation cannot be applied"
            ),
            Self::Other(error) => write!(f, "{error}"),
        }
    }
}

impl std::error::Error for CancelCallError {}

/// One unary call of the messaging v1 service in `session`, bounded by
/// `deadline` (which must be positive, as the deployed client required). A
/// non-OK trailer is an error whose text keeps the deployed client's form,
/// `RPC status N: message (details: [..])`; every other failure is the SDK's.
pub(crate) async fn session_unary(
    session: &RpcSession,
    method: &str,
    request: Vec<u8>,
    deadline: Duration,
) -> Result<Vec<u8>> {
    anyhow::ensure!(!deadline.is_zero(), "RPC deadline must be positive");
    let header = StreamHeader {
        service: super::SERVICE.into(),
        method: method.into(),
        version: super::VERSION as i32,
        call_id: 0,
        deadline: 0,
        serialization_mode: 0,
        metadata_keys: Vec::new(),
        metadata_values: Vec::new(),
        session_id: 0,
    };
    session
        .unary_with(&header, request, &CallOptions::new().deadline(deadline))
        .await
        .map_err(|error| match error {
            ax_runtime::sdk::Error::Rpc {
                code,
                message,
                details,
            } => anyhow!(
                "RPC status {code}: {message} (details: {:?})",
                details
                    .iter()
                    .map(|(key, value)| (key, value))
                    .collect::<Vec<_>>()
            ),
            other => anyhow::Error::new(other),
        })
}

/// Ask one enrolled peer for its advertised v1 capability set. The caller
/// compares the response with [`super::require_peer_v1`] before the first
/// send; an absent or malformed response is a transient failure here, never a
/// compatibility guess.
pub(crate) async fn call_capabilities(session: &RpcSession) -> Result<Capabilities> {
    let bytes = session_unary(
        session,
        "capabilities",
        serde_json::to_vec(&CapabilitiesRequest {})?,
        CAPABILITIES_TIMEOUT,
    )
    .await
    .context("capabilities call failed")?;
    let result: V1Result<Capabilities> =
        serde_json::from_slice(&bytes).context("capabilities response is malformed")?;
    result.map_err(|error| anyhow!("capabilities rejected: {error}"))
}

/// Submit one signed message over an enrolled session and return the
/// destination's transport receipt. A typed `update_required` rejection is
/// preserved for the forwarder's capability gate, a named permanent refusal is
/// preserved as terminal, and other application errors are transient failures.
pub(crate) async fn call_send(
    session: &RpcSession,
    request: &SendRequest,
) -> std::result::Result<SendReceipt, SendCallError> {
    let bytes = session_unary(
        session,
        "send",
        serde_json::to_vec(request).map_err(|error| SendCallError::Other(error.into()))?,
        SEND_TIMEOUT,
    )
    .await
    .map_err(|error| SendCallError::Other(anyhow!("send call failed: {error}")))?;
    let result: V1Result<SendReceipt> = serde_json::from_slice(&bytes)
        .map_err(|error| SendCallError::Other(anyhow!("send response is malformed: {error}")))?;
    result.map_err(SendCallError::from_v1)
}

/// Deliver one signed cancellation to an enrolled peer. The destination backs
/// the cancellation with a retained record even when the message has not
/// arrived, so a successful call is the acknowledgement the sender reports.
pub(crate) async fn call_cancel(
    session: &RpcSession,
    request: &CancelRequest,
) -> std::result::Result<CancelResult, CancelCallError> {
    let bytes = session_unary(
        session,
        "cancel",
        serde_json::to_vec(request).map_err(|error| CancelCallError::Other(error.into()))?,
        CANCEL_TIMEOUT,
    )
    .await
    .map_err(|error| CancelCallError::Other(anyhow!("cancel call failed: {error}")))?;
    let result: V1Result<CancelResult> = serde_json::from_slice(&bytes).map_err(|error| {
        CancelCallError::Other(anyhow!("cancel response is malformed: {error}"))
    })?;
    result.map_err(CancelCallError::from_v1)
}
