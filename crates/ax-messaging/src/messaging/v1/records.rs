//! Typed durable records for the messaging v1 store.
//!
//! Every value lives in the existing `records(kind, id, value)` table. The
//! kind is fixed by `Record::KIND`; each record documents its id layout.
//! Deserialization rejects unknown fields and every read and write runs
//! `Record::validate`, so a retained value is never trusted because it came
//! from the store.
//!
//! Records retain content and identity references; they do not contain
//! executable output, credentials or adapter state. Attempts keep the Exec
//! status snapshot only, never stdout or stderr.

use std::path::Path;

use anyhow::{Context, Result, anyhow, ensure};
use aster_exec_client::{ExecRequestV1, JobRefV1, JobStateV1};
use serde::{Deserialize, Serialize, de::DeserializeOwned};

use crate::messaging::keys::PublicKey;

use super::directory::MailboxDescriptor;
use super::payloads::DispositionPayload;
use super::{
    MAX_PREAMBLE_BYTES,
    message::{Author, Destination, Message},
    signing::Signed,
};

/// Layout revision shared by the records in this module. A record with any
/// other value is rejected; there is no automatic migration.
pub const RECORD_SCHEMA_VERSION: u32 = 1;

const MAX_IDENTIFIER_CHARS: usize = 128;
const MAX_ULID_CHARS: usize = 26;
pub(crate) const MAX_ALLOWED_SENDERS: usize = 1024;
const MAX_PARTICIPANTS: usize = 16;
const MAX_CONVERSATIONS: usize = 4096;
const MAX_ASSIGNED_MESSAGES: usize = 1024;
/// Retained incoming envelopes one mailbox may hold before a new peer
/// submission is refused. It follows the existing owner-conversation scale
/// rather than adding a configuration key. Every accepted envelope is already
/// bounded by `MAX_SIGNED_PAYLOAD_BYTES`, so a count bound also bounds retained
/// bytes; refusal never discards mail the host already accepted.
pub(crate) const MAX_RETAINED_ENVELOPES_PER_MAILBOX: usize = MAX_CONVERSATIONS;
const MAX_HARNESS_ARGUMENTS: usize = 64;
const MAX_HARNESS_ARGUMENT_BYTES: usize = 4096;
const MAX_HARNESS_TEXT_BYTES: usize = 4096;
/// Bound of an owner-configured launch model name.
pub(crate) const MAX_MODEL_BYTES: usize = 256;
const MAX_HARNESS_VERSION_BYTES: usize = 128;
const MAX_HARNESS_ID_CHARS: usize = 64;
const MAX_DISPOSITION_REASON_BYTES: usize = 4096;
const MAX_EXEC_FAILURE_MESSAGE_BYTES: usize = 4096;
const MAX_HELD_DETAIL_BYTES: usize = 1024;
const MAX_EXEC_CODE_BYTES: usize = 128;
const MAX_OPERATION_RESULT_BYTES: usize = 1024 * 1024;
pub(crate) const MAX_SIGNED_DIRECTORY_BYTES: usize = 64 * 1024;
const MAX_RETRY_ATTEMPTS: u32 = 100;
const MAX_RETRY_DELAY_MS: u64 = 7 * 24 * 60 * 60 * 1000;
const MAX_RETRY_BUDGET_MS: u64 = 30 * 24 * 60 * 60 * 1000;
const MAX_JITTER_PERCENT: u8 = 20;
const MAX_PROCESSING_ATTEMPTS: u32 = 1000;

/// The default fresh-fallback preamble from the supervision policy.
pub(crate) const DEFAULT_FALLBACK_PREAMBLE: &str =
    "ax was not able to restore the previous session.";

/// A durable record kind. The store key is `(KIND, storage_id())`.
pub(crate) trait Record:
    Clone + Serialize + DeserializeOwned + Into<StoredRecord> + Send + 'static
{
    const KIND: &'static str;
    const SCHEMA_VERSION: u32;

    /// The `id` half of the `(kind, id)` store key.
    fn storage_id(&self) -> String;
    fn schema_version(&self) -> u32;
    fn validate(&self) -> Result<()>;
}

// Keep the database write request tied to the same type that supplies its
// persisted kind. The variants are internal and are never serialized as tags.
macro_rules! stored_records {
    ($($name:ident),+ $(,)?) => {
        pub(crate) enum StoredRecord {
            $($name(Box<$name>)),+
        }

        impl StoredRecord {
            pub(super) fn kind(&self) -> &'static str {
                match self {
                    $(Self::$name(_) => $name::KIND),+
                }
            }

            pub(super) fn to_value(&self) -> serde_json::Result<serde_json::Value> {
                match self {
                    $(Self::$name(record) => serde_json::to_value(record)),+
                }
            }
        }

        $(impl From<$name> for StoredRecord {
            fn from(record: $name) -> Self {
                Self::$name(Box::new(record))
            }
        })+
    };
}

use super::local::{LocalAgent, OutgoingState};

stored_records!(
    MailboxPolicy,
    ConversationEntry,
    Processing,
    MailboxRun,
    Attempt,
    ProcessingStop,
    PendingCancellation,
    FetchAttribution,
    Disposition,
    TerminalDisposition,
    OperationResult,
    DirectoryEntry,
    DirectoryChangeRecord,
    DirectorySequence,
    DirectoryCursor,
    DirectoryIncomplete,
    LocalAgent,
    OutgoingState,
);

/// Exact agent mailbox. The store id is `node-hex/agent-hex`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MailboxKey {
    /// Owning node key of the mailbox.
    pub node: PublicKey,
    /// Agent key within the owning node.
    pub agent: PublicKey,
}

impl MailboxKey {
    pub(crate) fn storage_id(&self) -> String {
        format!("{}/{}", hex::encode(self.node.0), hex::encode(self.agent.0))
    }
}

/// The owner inbox identity: the existing root key and its receiving node.
/// The store id is `root-hex/node-hex`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct OwnerKey {
    pub root: PublicKey,
    pub node: PublicKey,
}

impl OwnerKey {
    pub(crate) fn storage_id(&self) -> String {
        format!("{}/{}", hex::encode(self.root.0), hex::encode(self.node.0))
    }
}

/// A sender that a mailbox policy admits. Entries name keys, never names, so a
/// renamed or replaced registration cannot inherit an allowance.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(
    tag = "kind",
    content = "key",
    rename_all = "snake_case",
    deny_unknown_fields
)]
pub enum AllowedSender {
    /// Messages signed by this owner root are eligible.
    Owner(PublicKey),
    /// Messages sent by this exact agent address are eligible.
    Agent {
        /// Owning node of the author’s mailbox.
        node: PublicKey,
        /// Key of the author’s mailbox.
        agent: PublicKey,
    },
}

/// Which session a launch for a mailbox starts: the owner's choice through
/// `ax admin processing enable --session`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ResumePolicy {
    /// Every launch starts a new session, and a launched session never
    /// becomes the mailbox's session. The default. `resume_previous` is the
    /// value every policy stored before the owner could choose carried; no
    /// command ever set it, so it was the implicit default and reads as this.
    #[default]
    #[serde(alias = "resume_previous")]
    Fresh,
    /// Resume the previous session; start fresh only when the saved session is
    /// confirmed unavailable.
    #[serde(rename = "resume")]
    ResumePrevious,
    /// Never start a fresh session; hold a mailbox without a saved session.
    ResumeOnly,
}

/// Structured local harness configuration. This is configuration data; no
/// adapter is executed, installed or resolved from a record.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HarnessConfiguration {
    /// Stable harness id: lowercase ASCII letter first, then letters, digits,
    /// `.`, `_` or `-`, up to 64 characters.
    pub harness: String,
    /// Adapter contract/implementation version, reported with attempts.
    pub adapter_version: String,
    /// Configured launch executable, if the adapter needs one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub executable: Option<String>,
    /// The owner's model for launched sessions, passed to the harness as one
    /// argument. `None` leaves the harness's own default.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub model: Option<String>,
    /// Adapter-specific arguments used in a prepared launch.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub arguments: Vec<String>,
    /// Absolute local workspace for a launch. Never a message-supplied path.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub workspace: Option<String>,
}

pub(crate) fn validate_harness_id(harness: &str) -> Result<()> {
    ensure!(
        (1..=MAX_HARNESS_ID_CHARS).contains(&harness.chars().count()),
        "harness id length is invalid"
    );
    let mut chars = harness.chars();
    ensure!(
        chars.next().is_some_and(|c| c.is_ascii_lowercase()),
        "harness id must begin with a lowercase ASCII letter"
    );
    ensure!(
        chars.all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || "._-".contains(c)),
        "harness id contains unsupported characters"
    );
    Ok(())
}

impl HarnessConfiguration {
    fn validate(&self) -> Result<()> {
        validate_harness_id(&self.harness)?;
        bounded_text(
            &self.adapter_version,
            MAX_HARNESS_VERSION_BYTES,
            "adapter version",
            false,
        )?;
        if let Some(executable) = &self.executable {
            bounded_text(executable, MAX_HARNESS_TEXT_BYTES, "executable", false)?;
        }
        if let Some(model) = &self.model {
            bounded_text(model, MAX_MODEL_BYTES, "model", false)?;
        }
        ensure!(
            self.arguments.len() <= MAX_HARNESS_ARGUMENTS,
            "too many harness arguments"
        );
        for argument in &self.arguments {
            ensure!(
                argument.len() <= MAX_HARNESS_ARGUMENT_BYTES,
                "harness argument is too long"
            );
            ensure!(
                !argument.contains('\0'),
                "harness argument contains a NUL byte"
            );
        }
        if let Some(workspace) = &self.workspace {
            bounded_text(workspace, MAX_HARNESS_TEXT_BYTES, "workspace", false)?;
            ensure!(
                Path::new(workspace).is_absolute(),
                "harness workspace must be absolute"
            );
        }
        Ok(())
    }
}

/// A saved harness session an attempt may resume. The session id is opaque to
/// the shared model (individual adapters validate their own syntax); the
/// workspace is the local absolute directory the session belongs to.
///
/// This reference is correlation data, not authority: resume still requires
/// the persisted private attachment, and the socket token never enters a
/// store record.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SessionReference {
    /// Harness adapter that can interpret the session reference.
    pub harness: String,
    /// Opaque identifier issued by the harness.
    pub session_id: String,
    /// Workspace in which the session was discovered or launched.
    pub workspace: String,
}

impl SessionReference {
    pub(crate) fn validate(&self) -> Result<()> {
        validate_harness_id(&self.harness)?;
        bounded_text(&self.session_id, 4096, "session ID", false)?;
        bounded_text(&self.workspace, MAX_HARNESS_TEXT_BYTES, "workspace", false)?;
        ensure!(
            Path::new(&self.workspace).is_absolute(),
            "session workspace must be absolute"
        );
        Ok(())
    }

    /// Canonical text identity of the session, used to remember which session
    /// a notice was delivered to. Deterministic JSON of the three fields, so
    /// the writer and the due-page comparison produce the same text; the
    /// struct has no optional fields, so field order is fixed.
    pub(crate) fn storage_key(&self) -> String {
        serde_json::to_string(self).expect("a session reference serializes")
    }
}

/// The configured preamble and retry guidance for a fresh fallback launch.
/// The text is delivered on the input channel, never in argv.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FreshFallbackSession {
    /// Instructions included when the adapter starts a replacement session.
    pub preamble: String,
    /// The supervised attempt whose terminal evidence confirmed that the saved
    /// session is unavailable, when one is known.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub previous_attempt: Option<String>,
}

impl FreshFallbackSession {
    fn validate(&self) -> Result<()> {
        ensure!(
            self.preamble.len() <= MAX_PREAMBLE_BYTES,
            "fallback preamble exceeds {MAX_PREAMBLE_BYTES} bytes"
        );
        ensure_text(&self.preamble, "fallback preamble")?;
        if let Some(attempt) = &self.previous_attempt {
            bounded_identifier(attempt, "previous attempt ID")?;
        }
        Ok(())
    }
}

/// The session launch intent frozen into an attempt. Submission recovery
/// reuses the exact stored launch request, and a later adapter launch plan can
/// rebuild the same argv/stdin from this record without re-probing.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(
    tag = "kind",
    content = "session",
    rename_all = "snake_case",
    deny_unknown_fields
)]
pub enum SessionIntent {
    /// No saved session; this is an initial launch and carries no restoration
    /// preamble.
    #[default]
    Initial,
    /// Resume the named saved session in its workspace.
    Resume(SessionReference),
    /// The saved session is confirmed unavailable. Start a fresh session and
    /// deliver the configured preamble plus retry guidance on stdin.
    FreshFallback(FreshFallbackSession),
}

impl SessionIntent {
    fn validate(&self) -> Result<()> {
        match self {
            Self::Initial => Ok(()),
            Self::Resume(reference) => reference.validate(),
            Self::FreshFallback(fallback) => fallback.validate(),
        }
    }

    /// The saved session this attempt would resume, if any. Used to decide
    /// whether confirmed missing-session evidence permits a fresh fallback.
    pub(crate) fn resumed(&self) -> Option<&SessionReference> {
        match self {
            Self::Resume(reference) => Some(reference),
            Self::Initial | Self::FreshFallback(_) => None,
        }
    }
}

/// A confirmed missing saved session that the next claim must not resume
/// again. The next claim consumes it as a fresh fallback unless the owner has
/// reattached a different session in the meantime.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct SessionFallback {
    pub session: SessionReference,
    /// The attempt whose terminal evidence confirmed the session is missing.
    pub failed_attempt: String,
}

impl SessionFallback {
    fn validate(&self) -> Result<()> {
        self.session.validate()?;
        bounded_identifier(&self.failed_attempt, "failed attempt ID")
    }
}

/// Failure classes a harness adapter reports from its own tested evidence.
/// ax never derives these from guessed exit-code meanings.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum HarnessFailureClass {
    /// Login/session authentication failed.
    Login,
    /// The adapter or harness denied a required local permission.
    Permission,
    /// The adapter configuration is invalid for this mailbox.
    InvalidConfiguration,
    /// The configured harness executable is missing.
    MissingExecutable,
    /// The harness confirmed the named saved session no longer exists.
    MissingSession,
}

/// Structured adapter evidence about a terminal failed attempt. `detail` is a
/// bounded adapter diagnostic; it never contains message bodies, stdout or
/// stderr copies, or credentials.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct HarnessFailureEvidence {
    pub class: HarnessFailureClass,
    pub detail: String,
    pub at_ms: u64,
}

impl HarnessFailureEvidence {
    pub(crate) fn validate(&self) -> Result<()> {
        bounded_text(
            &self.detail,
            MAX_EXEC_FAILURE_MESSAGE_BYTES,
            "harness failure detail",
            true,
        )
    }
}

/// Retry accounting defaults from the supervision policy: five submitted
/// attempts, 30-second doubling delay capped at five minutes, 0-20% persisted
/// jitter, and a 24-hour elapsed budget from the first automatic submission.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RetryLimits {
    /// Total submitted attempts per message, including the initial attempt.
    pub max_attempts: u32,
    /// Base wait after the first retryable failure, in milliseconds.
    pub initial_delay_ms: u64,
    /// Maximum base wait between attempts, in milliseconds.
    pub max_delay_ms: u64,
    /// Upper bound for sampled jitter (0-20 percent); the selected due time
    /// is persisted in the processing record.
    pub max_jitter_percent: u8,
    /// Time from the first automatic submission; pauses never reset it.
    pub elapsed_budget_ms: u64,
}

impl Default for RetryLimits {
    fn default() -> Self {
        Self {
            max_attempts: 5,
            initial_delay_ms: 30_000,
            max_delay_ms: 5 * 60 * 1000,
            max_jitter_percent: 20,
            elapsed_budget_ms: 24 * 60 * 60 * 1000,
        }
    }
}

impl RetryLimits {
    /// Base delay before attempt `attempt_count + 1`, before jitter. Attempt
    /// one is the initial submission, so the first retry (after one submitted
    /// attempt) waits `initial_delay_ms`.
    pub(crate) fn base_delay_ms(&self, attempt_count: u32) -> u64 {
        let shifts = attempt_count.saturating_sub(1).min(32);
        self.initial_delay_ms
            .saturating_mul(1u64 << shifts)
            .min(self.max_delay_ms)
    }

    /// The effective base schedule exposed to an owner. Jitter is sampled per
    /// message when a retry is scheduled and the selected due time is
    /// persisted, so the visible schedule is the unjittered bound.
    pub(crate) fn delay_schedule_ms(&self) -> Vec<u64> {
        (1..self.max_attempts)
            .map(|attempt| self.base_delay_ms(attempt))
            .collect()
    }

    pub(crate) fn validate(&self) -> Result<()> {
        ensure!(
            (1..=MAX_RETRY_ATTEMPTS).contains(&self.max_attempts),
            "retry attempt count is out of range"
        );
        ensure!(
            (1..=MAX_RETRY_DELAY_MS).contains(&self.initial_delay_ms),
            "initial retry delay is out of range"
        );
        ensure!(
            self.max_delay_ms >= self.initial_delay_ms && self.max_delay_ms <= MAX_RETRY_DELAY_MS,
            "maximum retry delay must be between the initial delay and seven days"
        );
        ensure!(
            self.max_jitter_percent <= MAX_JITTER_PERCENT,
            "retry jitter must be at most 20 percent"
        );
        ensure!(
            (1..=MAX_RETRY_BUDGET_MS).contains(&self.elapsed_budget_ms),
            "retry elapsed budget is out of range"
        );
        ensure!(
            self.max_delay_ms <= self.elapsed_budget_ms,
            "maximum retry delay exceeds the elapsed budget"
        );
        Ok(())
    }
}

/// Per-mailbox automatic processing policy. `startup_enabled` defaults to
/// false: launching a session for pending mail is off until the owner enables
/// it. Delivery is separate: a live attached session receives fetch notices
/// regardless of this flag, so it gates starting, never telling. The allowlist
/// is default-deny too: an empty `allowed_senders` admits no author at all,
/// so enabling processing without naming senders processes nothing.
///
/// `resume` is the owner's `--session` choice; a record without it, or with
/// the pre-choice `resume_previous`, reads as [`ResumePolicy::Fresh`].
/// `fallback_preamble` is record-level configuration: the claim path honors
/// it, but no signed owner operation or CLI selector sets it yet. A policy
/// without a preamble falls back to `DEFAULT_FALLBACK_PREAMBLE`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MailboxPolicy {
    /// Version of the retained policy record.
    pub schema_version: u32,
    /// Mailbox governed by this policy.
    pub mailbox: MailboxKey,
    /// Monotonic revision used for compare-and-set updates.
    pub revision: u64,
    /// Whether the owner allows automatic session startup.
    pub startup_enabled: bool,
    /// Authors allowed to trigger automatic handling.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub allowed_senders: Vec<AllowedSender>,
    /// Harness launch settings for this mailbox.
    pub harness: HarnessConfiguration,
    /// Whether to resume a known session or start a new one.
    #[serde(default)]
    pub resume: ResumePolicy,
    #[serde(
        default,
        deserialize_with = "preamble::deserialize",
        skip_serializing_if = "Option::is_none"
    )]
    /// Optional instructions for a replacement session after resume fails.
    pub fallback_preamble: Option<String>,
    /// Limits applied to automatic retries.
    pub retry: RetryLimits,
}

impl MailboxPolicy {
    /// A disabled mailbox policy with the supervision defaults.
    pub(crate) fn default_for(mailbox: MailboxKey, harness: HarnessConfiguration) -> Self {
        Self {
            schema_version: RECORD_SCHEMA_VERSION,
            mailbox,
            revision: 1,
            startup_enabled: false,
            allowed_senders: Vec::new(),
            harness,
            resume: ResumePolicy::Fresh,
            fallback_preamble: Some(DEFAULT_FALLBACK_PREAMBLE.to_owned()),
            retry: RetryLimits::default(),
        }
    }
}

impl Record for MailboxPolicy {
    const KIND: &'static str = "mailbox_policy";
    const SCHEMA_VERSION: u32 = RECORD_SCHEMA_VERSION;

    fn storage_id(&self) -> String {
        self.mailbox.storage_id()
    }

    fn schema_version(&self) -> u32 {
        self.schema_version
    }

    fn validate(&self) -> Result<()> {
        ensure_schema(self.schema_version, Self::KIND, Self::SCHEMA_VERSION)?;
        ensure!(self.revision > 0, "policy revision must be nonzero");
        ensure!(
            self.allowed_senders.len() <= MAX_ALLOWED_SENDERS,
            "too many allowed senders"
        );
        for (index, sender) in self.allowed_senders.iter().enumerate() {
            ensure!(
                !self.allowed_senders[..index].contains(sender),
                "duplicate allowed sender"
            );
        }
        self.harness.validate()?;
        if let Some(preamble) = &self.fallback_preamble {
            ensure!(
                preamble.len() <= MAX_PREAMBLE_BYTES,
                "fallback preamble exceeds {MAX_PREAMBLE_BYTES} bytes"
            );
            ensure_text(preamble, "fallback preamble")?;
        }
        self.retry.validate()
    }
}

mod preamble {
    use super::MAX_PREAMBLE_BYTES;
    use serde::{Deserialize, Deserializer, de::Error};

    pub(super) fn deserialize<'de, D: Deserializer<'de>>(
        deserializer: D,
    ) -> Result<Option<String>, D::Error> {
        let value = Option::<String>::deserialize(deserializer)?;
        if let Some(preamble) = &value
            && preamble.len() > MAX_PREAMBLE_BYTES
        {
            return Err(D::Error::custom(format!(
                "fallback preamble exceeds {MAX_PREAMBLE_BYTES} bytes"
            )));
        }
        Ok(value)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum Direction {
    Incoming,
    Outgoing,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum ParticipantRole {
    Author,
    OriginNode,
    DestinationNode,
    RecipientOwner,
    RecipientAgent,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct VerifiedParticipant {
    pub role: ParticipantRole,
    pub key: PublicKey,
}

/// One retained message envelope and the identities verified when it was
/// accepted. The key is the message id; the conversation id is indexed.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct ConversationEntry {
    pub schema_version: u32,
    pub message_id: String,
    pub conversation_id: String,
    /// The exact signed envelope bytes, including the original content.
    pub envelope: Signed<Message>,
    pub direction: Direction,
    pub participants: Vec<VerifiedParticipant>,
    /// Local acceptance time, written by the host that retained the envelope.
    /// Retention is measured from here, never from the signed `forward_until`
    /// (which the author controls). Zero only on records written before
    /// retention existed; those are never age-pruned.
    #[serde(default)]
    pub retained_at_ms: u64,
}

impl Record for ConversationEntry {
    const KIND: &'static str = "conversation_entry";
    const SCHEMA_VERSION: u32 = RECORD_SCHEMA_VERSION;

    fn storage_id(&self) -> String {
        self.message_id.clone()
    }

    fn schema_version(&self) -> u32 {
        self.schema_version
    }

    fn validate(&self) -> Result<()> {
        ensure_schema(self.schema_version, Self::KIND, Self::SCHEMA_VERSION)?;
        canonical_ulid(&self.message_id, "message ID")?;
        canonical_ulid(&self.conversation_id, "conversation ID")?;
        let message: Message = serde_json::from_slice(self.envelope.payload_bytes())
            .map_err(|_| anyhow!("conversation entry envelope is not a valid message"))?;
        message.validate()?;
        ensure!(
            message.id == self.message_id,
            "conversation entry message ID does not match its envelope"
        );
        ensure!(
            message.conversation_id == self.conversation_id,
            "conversation entry conversation ID does not match its envelope"
        );
        ensure!(
            !self.participants.is_empty() && self.participants.len() <= MAX_PARTICIPANTS,
            "conversation entry participant count is invalid"
        );
        for (index, participant) in self.participants.iter().enumerate() {
            ensure!(
                !self.participants[..index].contains(participant),
                "duplicate verified participant"
            );
        }
        Ok(())
    }
}

/// Independent processing state for one message. `finished` always carries a
/// reason; `stopped` records an explicit cancellation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProcessingState {
    /// The message is eligible to be considered for an automatic attempt.
    Pending,
    /// An attempt has claimed it before submission is confirmed.
    Reserved,
    /// The assigned processing attempt is running.
    Running,
    /// A retry is scheduled after a retryable failure.
    RetryWait,
    /// Automatic work is paused pending a condition or manual intervention.
    Held,
    /// Automatic processing recorded a completed disposition.
    Finished,
    /// Automatic processing was explicitly stopped.
    Stopped,
}

impl ProcessingState {
    pub(crate) fn is_active(self) -> bool {
        !matches!(self, Self::Finished | Self::Stopped)
    }
}

/// Reason automatic processing reached a finished state.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FinishedReason {
    /// A completed run picked up the message.
    FetchedRun,
    /// The recipient recorded a final reply.
    FinalReply,
    /// The recipient closed processing without further action.
    NoAction,
    /// Processing was explicitly cancelled.
    ExplicitCancel,
    /// The owner cleared the queued message before pickup. It is a terminal
    /// recipient outcome, never a pickup: the message was discarded unread.
    Cleared,
}

/// Why automatic processing is held. A held record is visible evidence and is
/// never retried automatically; explicit manual handling stays available.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HeldReason {
    /// The launch plan or owner configuration was unusable before submission.
    PreparationFailed,
    /// A recognized login, permission, invalid-configuration or
    /// missing-executable failure.
    FailureClass,
    /// The finite processing attempt budget is spent.
    AttemptsExhausted,
    /// The elapsed retry budget expired before another attempt could start.
    RetryBudgetExhausted,
    /// A successful run finished without the attempt fetching the message; the
    /// hand-off is incomplete and the message is not retried.
    IncompleteHandoff,
    /// The automatic reply chain reached its configured edge limit.
    ReplyChainLimit,
    /// A job outcome or reservation horizon could not be reconciled.
    ReconciliationRequired,
    /// The mailbox policy does not admit the message author.
    SenderNotAllowed,
    /// A resume-only mailbox has no saved session, or adapter evidence
    /// confirmed the saved session is missing and the policy forbids a fresh
    /// session. Setup from the intended session is required.
    SessionSetupRequired,
    /// The persisted attachment could not be probed, or the adapter reported a
    /// login, permission or configuration problem. The message is retained and
    /// is never treated as a closed session.
    SessionUnavailable,
    /// No usable local adapter is registered for this mailbox's harness id.
    /// The message is retained; ax never falls back to another harness.
    AdapterUnavailable,
}

/// Processing bookkeeping keyed by message id.
///
/// The first pickup receipt is delivery evidence and independent of
/// processing: an attributed supervised run leaves processing active until its
/// process outcome is settled, while the receipt still records that the
/// message was delivered.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Processing {
    pub schema_version: u32,
    pub message_id: String,
    pub recipient: super::message::Destination,
    pub state: ProcessingState,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub current_attempt: Option<String>,
    pub first_eligible_ms: u64,
    /// The first recipient pickup committed for this message. Repeat fetches
    /// and later attempts do not rewrite it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fetched_at_ms: Option<u64>,
    /// The most recent time a live attached session was told to fetch this
    /// message without a launch. The notice path never repeats a message to
    /// the same session past this marker; the launch path ignores it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub notified_at_ms: Option<u64>,
    /// Which session the notice went to, when `notified_at_ms` is set. A
    /// replacement session must be told again even though the message was
    /// noticed, so the notice query compares this against the currently
    /// attached session and treats a mismatch as unnotified.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub notified_session: Option<String>,
    /// Submitted attempts charged to this message, including the initial one.
    /// Preparation failures before the potentially-issued boundary are not
    /// charged.
    pub attempt_count: u32,
    /// The first time an attempt became potentially issued. The elapsed retry
    /// budget is measured from here and is never reset by a pause or restart.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub first_submitted_ms: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub next_due_ms: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub held_reason: Option<HeldReason>,
    /// The diagnostic the hold was decided with, when there was one: which
    /// session was unavailable, which adapter or launcher failed. Local
    /// state; it never crosses the peer contract. Older records omit it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub held_detail: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub terminal_reason: Option<FinishedReason>,
}

impl Record for Processing {
    const KIND: &'static str = "processing";
    const SCHEMA_VERSION: u32 = RECORD_SCHEMA_VERSION;

    fn storage_id(&self) -> String {
        self.message_id.clone()
    }

    fn schema_version(&self) -> u32 {
        self.schema_version
    }

    fn validate(&self) -> Result<()> {
        ensure_schema(self.schema_version, Self::KIND, Self::SCHEMA_VERSION)?;
        canonical_ulid(&self.message_id, "message ID")?;
        ensure!(
            self.attempt_count <= MAX_PROCESSING_ATTEMPTS,
            "processing attempt count is out of range"
        );
        ensure!(
            self.first_submitted_ms.is_none_or(|value| value > 0),
            "processing submission timestamp must be nonzero"
        );
        ensure!(
            self.fetched_at_ms.is_none_or(|value| value > 0),
            "processing pickup timestamp must be nonzero"
        );
        ensure!(
            self.notified_at_ms.is_none_or(|value| value > 0),
            "processing notification timestamp must be nonzero"
        );
        ensure!(
            self.notified_session.is_none() || self.notified_at_ms.is_some(),
            "a notified session requires a notification timestamp"
        );
        if let Some(session) = &self.notified_session {
            // The key is JSON text of a validated reference; escaping can
            // multiply its size several times over.
            bounded_text(session, 64 * 1024, "notified session", false)?;
        }
        if let Some(attempt) = &self.current_attempt {
            bounded_identifier(attempt, "current attempt ID")?;
        }
        ensure!(
            (self.state == ProcessingState::Held) == self.held_reason.is_some(),
            "only held processing carries a held reason"
        );
        ensure!(
            self.held_detail.is_none() || self.held_reason.is_some(),
            "only held processing carries a held detail"
        );
        if let Some(detail) = &self.held_detail {
            bounded_text(detail, MAX_HELD_DETAIL_BYTES, "held detail", false)?;
        }
        match self.state {
            ProcessingState::Reserved | ProcessingState::Running => {
                ensure!(
                    self.current_attempt.is_some(),
                    "active processing must name its current attempt"
                );
            }
            ProcessingState::RetryWait => {
                ensure!(
                    self.next_due_ms.is_some(),
                    "retry-wait processing must name its due time"
                );
                ensure!(
                    self.current_attempt.is_none(),
                    "retry-wait processing must release its attempt"
                );
            }
            ProcessingState::Pending
            | ProcessingState::Held
            | ProcessingState::Finished
            | ProcessingState::Stopped => {}
        }
        ensure!(
            self.state == ProcessingState::RetryWait || self.next_due_ms.is_none(),
            "only retry-wait processing carries a due time"
        );
        match (self.state, self.terminal_reason) {
            (ProcessingState::Finished, Some(FinishedReason::FetchedRun))
            | (ProcessingState::Finished, Some(FinishedReason::FinalReply))
            | (ProcessingState::Finished, Some(FinishedReason::NoAction))
            | (ProcessingState::Finished, Some(FinishedReason::Cleared))
            | (ProcessingState::Stopped, Some(FinishedReason::ExplicitCancel)) => Ok(()),
            (ProcessingState::Finished, None) => Err(anyhow!("finished processing needs a reason")),
            (ProcessingState::Finished, Some(FinishedReason::ExplicitCancel)) => {
                Err(anyhow!("finished processing cannot use the cancel reason"))
            }
            (ProcessingState::Stopped, _) => Err(anyhow!(
                "stopped processing must record an explicit cancellation"
            )),
            (_, Some(_)) => Err(anyhow!(
                "only finished or stopped processing carries a terminal reason"
            )),
            (_, None) => Ok(()),
        }
    }
}

impl Processing {
    /// True once recipient pickup has been committed. Delivery is independent
    /// of processing: a message picked up by an attributed supervised run
    /// keeps this receipt while processing continues or waits to retry.
    /// Records written before the receipt had its own field represent pickup
    /// as `finished`; every finished transition follows recipient pickup.
    pub(crate) fn is_delivered(&self) -> bool {
        self.fetched_at_ms.is_some() || self.state == ProcessingState::Finished
    }
}

/// The single durable generation for one mailbox, keyed by mailbox.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MailboxRun {
    /// Version of the retained mailbox run record.
    pub schema_version: u32,
    /// Mailbox whose automatic processing is serialized by this record.
    pub mailbox: MailboxKey,
    /// Generation that fences obsolete attempts.
    pub generation: u64,
    /// Identifier of the current attempt, when allocated.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub current_attempt: Option<String>,
    /// Revision of the attachment seen by the current run.
    pub attachment_revision: u64,
    /// The most recent supervised attempt that reached a known failed terminal
    /// outcome. Fresh-fallback retry guidance names it when no adapter evidence
    /// names a more exact attempt.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_failed_attempt: Option<String>,
    /// Set when adapter evidence confirmed the saved session is missing. The
    /// next claim consumes it as a fresh fallback instead of resuming the same
    /// session again.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) session_fallback: Option<SessionFallback>,
}

impl Record for MailboxRun {
    const KIND: &'static str = "mailbox_run";
    const SCHEMA_VERSION: u32 = RECORD_SCHEMA_VERSION;

    fn storage_id(&self) -> String {
        self.mailbox.storage_id()
    }

    fn schema_version(&self) -> u32 {
        self.schema_version
    }

    fn validate(&self) -> Result<()> {
        ensure_schema(self.schema_version, Self::KIND, Self::SCHEMA_VERSION)?;
        ensure!(self.generation > 0, "mailbox generation must be nonzero");
        if let Some(attempt) = &self.current_attempt {
            bounded_identifier(attempt, "current attempt ID")?;
        }
        if let Some(attempt) = &self.last_failed_attempt {
            bounded_identifier(attempt, "last failed attempt ID")?;
        }
        if let Some(fallback) = &self.session_fallback {
            fallback.validate()?;
        }
        Ok(())
    }
}

/// State of one durable automatic processing attempt.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AttemptState {
    /// Launch request was prepared and retained before submission.
    Prepared,
    /// Submission was attempted and the corresponding job is unconfirmed.
    SubmissionUnconfirmed,
    /// The attempt has an admitted job that has not been settled.
    Running,
    /// A terminal job state has been recorded for the attempt.
    Terminal,
    /// The backend definitively refused admission.
    AdmissionFailed,
    /// The attempt requires reconciliation before another can begin.
    ReconciliationRequired,
}

impl AttemptState {
    pub(crate) fn is_active(self) -> bool {
        matches!(
            self,
            Self::Prepared
                | Self::SubmissionUnconfirmed
                | Self::Running
                | Self::ReconciliationRequired
        )
    }
}

/// Why the host cannot safely settle this attempt automatically.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ReconciliationReason {
    /// The job or its definitive outcome could not be recovered.
    LostOutcome,
    /// The request reservation is past its safe retry horizon.
    HorizonExpired,
}

/// Compact Exec failure diagnostics. The `safe_message` is bounded and never
/// contains stdout or stderr.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExecFailureSummary {
    /// Stable category of the Exec failure.
    pub code: String,
    /// Bounded diagnostic suitable for the operator.
    pub message: String,
    /// Whether the underlying failure reports that a retry may succeed.
    pub retryable: bool,
    /// Failure observation time in Unix milliseconds.
    pub at_ms: u64,
}

impl ExecFailureSummary {
    fn validate(&self) -> Result<()> {
        bounded_text(&self.code, MAX_EXEC_CODE_BYTES, "Exec failure code", false)?;
        bounded_text(
            &self.message,
            MAX_EXEC_FAILURE_MESSAGE_BYTES,
            "Exec failure message",
            true,
        )
    }
}

/// Attempt state plus its retained status snapshot. `terminal` is the Exec
/// status summary only: exit code, signal, counters and timestamps. Output
/// bytes stay in Exec's retained output and are never copied here.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AttemptOutcome {
    /// Current phase of the automatic attempt.
    pub state: AttemptState,
    /// Most recent terminal job status, when observed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub terminal: Option<Box<JobStatusSummary>>,
    /// Admission or observation failure retained with the attempt.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub failure: Option<ExecFailureSummary>,
    /// Why the host cannot safely reconcile the attempt, when applicable.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reconciliation: Option<ReconciliationReason>,
}

impl AttemptOutcome {
    fn validate(&self) -> Result<()> {
        if let Some(failure) = &self.failure {
            failure.validate()?;
        }
        match self.state {
            AttemptState::Terminal => {
                let terminal = self
                    .terminal
                    .as_ref()
                    .ok_or_else(|| anyhow!("terminal attempt is missing its status snapshot"))?;
                ensure!(
                    terminal.state.is_terminal() && terminal.state != JobStateV1::Lost,
                    "terminal attempt must retain a known terminal outcome"
                );
                ensure!(
                    self.reconciliation.is_none(),
                    "terminal attempt cannot require reconciliation"
                );
                ensure!(
                    self.failure.is_none(),
                    "terminal attempt cannot also record a pre-terminal failure"
                );
            }
            AttemptState::ReconciliationRequired => {
                ensure!(
                    self.reconciliation.is_some(),
                    "reconciliation-required attempt needs a reason"
                );
                ensure!(
                    self.terminal.is_none(),
                    "reconciliation-required attempt cannot claim a terminal outcome"
                );
            }
            AttemptState::AdmissionFailed => {
                ensure!(
                    self.failure.is_some(),
                    "admission-failed attempt needs its diagnostic"
                );
                ensure!(
                    self.terminal.is_none() && self.reconciliation.is_none(),
                    "admission-failed attempt cannot claim a job outcome"
                );
            }
            AttemptState::Prepared
            | AttemptState::SubmissionUnconfirmed
            | AttemptState::Running => {
                ensure!(
                    self.terminal.is_none() && self.reconciliation.is_none(),
                    "active attempt cannot carry a terminal or reconciliation outcome"
                );
            }
        }
        ensure!(
            self.terminal.is_some() == (self.state == AttemptState::Terminal),
            "terminal snapshot and attempt state disagree"
        );
        Ok(())
    }
}

/// Retention of the Exec status fields needed after Exec output expires.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct JobStatusSummary {
    /// Reference used to query the retained Exec job.
    pub job: JobRefV1,
    /// Lifecycle state reported by Exec.
    pub state: JobStateV1,
    /// Authenticated caller that submitted the job.
    pub caller_id: String,
    /// Execution target that admitted the job.
    pub resolved_target: String,
    /// Operating-system identity selected for the payload.
    pub execution_identity: String,
    /// Job acceptance time in Unix milliseconds.
    pub accepted_at_ms: u64,
    /// Job start time in Unix milliseconds, when reported.
    pub started_at_ms: Option<u64>,
    /// Job completion time in Unix milliseconds, when reported.
    pub finished_at_ms: Option<u64>,
    /// Process exit code, when available.
    pub exit_code: Option<i32>,
    /// Signal that terminated the payload, when available.
    pub signal: Option<i32>,
    /// Stable reason for the terminal state, when available.
    pub reason_code: Option<String>,
    /// Next sequence after output accounted for by Exec.
    pub output_cursor: u64,
}

impl JobStatusSummary {
    fn validate(&self) -> Result<()> {
        bounded_text(&self.caller_id, MAX_HARNESS_TEXT_BYTES, "job caller", false)?;
        bounded_text(
            &self.resolved_target,
            MAX_HARNESS_TEXT_BYTES,
            "job target",
            false,
        )?;
        bounded_text(
            &self.execution_identity,
            MAX_HARNESS_TEXT_BYTES,
            "job execution identity",
            false,
        )?;
        if let Some(reason) = &self.reason_code {
            bounded_text(reason, MAX_EXEC_CODE_BYTES, "job reason code", false)?;
        }
        Ok(())
    }
}

/// The exact Exec request id and the job it created, if a job reference is
/// known.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExecReference {
    /// Request UUID retained for an exact retry.
    pub request_id: String,
    /// Admitted job reference, once the backend confirms one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub job: Option<JobRefV1>,
}

/// One supervised launch attempt, keyed by attempt id. The assigned message
/// ids, mailbox generation, exact Exec request, policy revision and adapter
/// version are immutable. `submission_counted` and the outcome may change:
/// the flag records that this attempt has been charged against the per-message
/// attempt budget and is cleared again only by definitive pre-launch evidence.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Attempt {
    /// Version of the retained attempt record.
    pub schema_version: u32,
    /// Stable identifier of this attempt.
    pub attempt_id: String,
    /// Mailbox on whose behalf the attempt runs.
    pub mailbox: MailboxKey,
    /// The mailbox generation this attempt was claimed under.
    pub generation: u64,
    /// IDs of the messages assigned to this attempt.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub messages: Vec<String>,
    /// Policy revision used to prepare the launch.
    pub policy_revision: u64,
    /// Stable harness id selected at claim time. The adapter implementation is
    /// always resolved locally by this id; a message never supplies it. Empty
    /// only for records written before the field existed, where a resumed
    /// session's harness is the best fallback.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub harness: String,
    /// Version of the adapter used to prepare the launch.
    pub adapter_version: String,
    /// Exact Exec request retained for admission or an exact retry.
    pub launch_request: ExecRequestV1,
    /// Durable link to the Exec request and admitted job.
    pub exec: ExecReference,
    /// Unix-millisecond deadline for a safe retry, when advertised.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reservation_horizon_ms: Option<u64>,
    /// True while this attempt is charged against the per-message attempt
    /// budget. A charge is retained once the attempt may have been issued.
    #[serde(default)]
    pub submission_counted: bool,
    /// The resolved session launch intent, frozen when the claim committed.
    /// Older fixtures without the field are an initial launch.
    #[serde(default, skip_serializing_if = "is_initial_session")]
    pub session: SessionIntent,
    /// Whether the session this attempt runs becomes the mailbox's session
    /// once the run succeeds: true under a resume policy, false under the
    /// fresh one. Frozen when the claim committed, so an owner change during
    /// the run does not decide it. Records written before the field existed
    /// read as false, as their policy now reads as fresh.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub capture_session: bool,
    /// Last observed attempt outcome.
    pub outcome: AttemptOutcome,
    /// Most recent retained Exec failure, if any.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_failure: Option<ExecFailureSummary>,
    /// Adapter-reported failure evidence for a terminal failed attempt. Kept
    /// separate from the Exec status snapshot so a late execution observation
    /// cannot erase it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) last_harness_failure: Option<HarnessFailureEvidence>,
}

fn is_initial_session(session: &SessionIntent) -> bool {
    *session == SessionIntent::Initial
}

impl Attempt {
    /// Harness id frozen at claim time. Records written before the field keep
    /// working: a resumed session names its adapter, and a fresh generic
    /// launch has no structured adapter anyway.
    pub(crate) fn harness_id(&self) -> Option<&str> {
        if !self.harness.is_empty() {
            Some(self.harness.as_str())
        } else {
            self.session
                .resumed()
                .map(|reference| reference.harness.as_str())
        }
    }
}

impl Record for Attempt {
    const KIND: &'static str = "attempt";
    const SCHEMA_VERSION: u32 = RECORD_SCHEMA_VERSION;

    fn storage_id(&self) -> String {
        self.attempt_id.clone()
    }

    fn schema_version(&self) -> u32 {
        self.schema_version
    }

    fn validate(&self) -> Result<()> {
        ensure_schema(self.schema_version, Self::KIND, Self::SCHEMA_VERSION)?;
        bounded_identifier(&self.attempt_id, "attempt ID")?;
        ensure!(
            self.generation > 0,
            "attempt mailbox generation must be nonzero"
        );
        ensure!(
            !self.messages.is_empty() && self.messages.len() <= MAX_ASSIGNED_MESSAGES,
            "attempt assigned message count is invalid"
        );
        for (index, message) in self.messages.iter().enumerate() {
            canonical_ulid(message, "assigned message ID")?;
            ensure!(
                !self.messages[..index].contains(message),
                "duplicate assigned message"
            );
        }
        ensure!(
            self.policy_revision > 0,
            "attempt policy revision must be nonzero"
        );
        if !self.harness.is_empty() {
            validate_harness_id(&self.harness)?;
        }
        bounded_text(
            &self.adapter_version,
            MAX_HARNESS_VERSION_BYTES,
            "adapter version",
            false,
        )?;
        self.launch_request
            .validate()
            .map_err(|error| anyhow!("invalid launch request: {}", error.safe_message))?;
        ensure!(
            self.launch_request.request_id == self.exec.request_id,
            "attempt Exec request reference does not match the exact launch request"
        );
        if let Some(job) = &self.exec.job {
            ensure!(
                job.target_id == self.launch_request.target_id,
                "attempt job target does not match the launch request target"
            );
        }
        if let Some(horizon) = self.reservation_horizon_ms {
            ensure!(horizon > 0, "attempt reservation horizon must be nonzero");
        }
        self.session.validate()?;
        self.outcome.validate()?;
        if let Some(failure) = &self.last_failure {
            failure.validate()?;
        }
        if let Some(evidence) = &self.last_harness_failure {
            evidence.validate()?;
            let failed = self.outcome.state == AttemptState::Terminal
                && self
                    .outcome
                    .terminal
                    .as_ref()
                    .is_some_and(|terminal| terminal.state == JobStateV1::Failed);
            ensure!(
                failed,
                "harness failure evidence requires an observed terminal failed attempt"
            );
        }
        if let Some(terminal) = &self.outcome.terminal {
            terminal.validate()?;
            ensure!(
                self.exec
                    .job
                    .as_ref()
                    .is_none_or(|job| job == &terminal.job),
                "attempt terminal summary names a different job"
            );
        }
        Ok(())
    }
}

/// Owner-local suppression of further automatic attempts for one message. The
/// record is written by stop-processing; `attempt_id` names the supervised run
/// that was active when the stop was requested, and `cancel_run` records that
/// the owner asked for explicit Exec cancellation of that whole run. A stop
/// never pretends to kill one message inside a shared process.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct ProcessingStop {
    pub schema_version: u32,
    pub message_id: String,
    pub mailbox: MailboxKey,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub attempt_id: Option<String>,
    pub cancel_run: bool,
    pub requested_at_ms: u64,
}

impl Record for ProcessingStop {
    const KIND: &'static str = "processing_stop";
    const SCHEMA_VERSION: u32 = RECORD_SCHEMA_VERSION;

    fn storage_id(&self) -> String {
        self.message_id.clone()
    }

    fn schema_version(&self) -> u32 {
        self.schema_version
    }

    fn validate(&self) -> Result<()> {
        ensure_schema(self.schema_version, Self::KIND, Self::SCHEMA_VERSION)?;
        canonical_ulid(&self.message_id, "stop message ID")?;
        if let Some(attempt) = &self.attempt_id {
            bounded_identifier(attempt, "stop attempt ID")?;
        }
        ensure!(
            self.cancel_run == self.attempt_id.is_some(),
            "stop cancellation and attempt disagree"
        );
        Ok(())
    }
}

/// Receiver-side cancellation retained before the message arrives.
///
/// The original author may cancel a message whose submission the sender
/// cannot confirm, for example after a lost acceptance receipt. If the cancel
/// reaches this host before the envelope, the intent is retained here and a
/// delayed submission for the same message ID is refused: it cannot revive
/// cancelled work. The record carries only the authenticated payload fields it
/// was created from; there is no message body to reference yet.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct PendingCancellation {
    pub schema_version: u32,
    pub message_id: String,
    pub conversation_id: String,
    pub author: Author,
    pub origin_node: PublicKey,
    pub destination: Destination,
    pub target_node: PublicKey,
    pub created_at_ms: u64,
}

impl Record for PendingCancellation {
    const KIND: &'static str = "pending_cancellation";
    const SCHEMA_VERSION: u32 = RECORD_SCHEMA_VERSION;

    fn storage_id(&self) -> String {
        self.message_id.clone()
    }

    fn schema_version(&self) -> u32 {
        self.schema_version
    }

    fn validate(&self) -> Result<()> {
        ensure_schema(self.schema_version, Self::KIND, Self::SCHEMA_VERSION)?;
        canonical_ulid(&self.message_id, "pending cancellation message ID")?;
        canonical_ulid(
            &self.conversation_id,
            "pending cancellation conversation ID",
        )?;
        ensure!(
            self.created_at_ms > 0,
            "invalid pending cancellation timestamp"
        );
        Ok(())
    }
}

/// Attempt-scoped pickup attribution, keyed by `attempt-id<US>message-id`.
/// This is separate from the message's first pickup receipt: a later retry can
/// establish its own attribution without rewriting that receipt.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct FetchAttribution {
    pub schema_version: u32,
    pub attempt_id: String,
    pub message_id: String,
    pub mailbox: MailboxKey,
    pub generation: u64,
    pub fetched_at_ms: u64,
}

impl FetchAttribution {
    pub(crate) fn storage_key(attempt_id: &str, message_id: &str) -> String {
        format!("{attempt_id}\u{1f}{message_id}")
    }
}

impl Record for FetchAttribution {
    const KIND: &'static str = "fetch_attribution";
    const SCHEMA_VERSION: u32 = RECORD_SCHEMA_VERSION;

    fn storage_id(&self) -> String {
        Self::storage_key(&self.attempt_id, &self.message_id)
    }

    fn schema_version(&self) -> u32 {
        self.schema_version
    }

    fn validate(&self) -> Result<()> {
        ensure_schema(self.schema_version, Self::KIND, Self::SCHEMA_VERSION)?;
        bounded_identifier(&self.attempt_id, "attribution attempt ID")?;
        canonical_ulid(&self.message_id, "attribution message ID")?;
        ensure!(
            self.generation > 0,
            "attribution mailbox generation must be nonzero"
        );
        ensure!(
            self.fetched_at_ms > 0,
            "attribution timestamp must be nonzero"
        );
        Ok(())
    }
}

/// Recipient disposition associated with a message or signed reply.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DispositionKind {
    /// Interim update that leaves the message open.
    Progress,
    /// Final response ending recipient processing.
    Final,
    /// Terminal outcome without further recipient action.
    NoAction,
    /// The recipient's owner cleared the queued message before pickup. The
    /// receiving host commits it on the owner's authenticated instruction;
    /// nothing was answered, so it never carries a reply.
    Cleared,
}

/// Reference binding a disposition to the exact signed reply.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReplyReference {
    /// Identifier of the signed reply.
    pub message_id: String,
    /// Lowercase hex SHA-256 of the exact signed reply bytes.
    pub digest: String,
}

/// One recipient disposition, keyed by `message-id<US>operation-id`. The
/// record is written only after the selected recipient authenticated it.
///
/// `signed` retains the exact signed disposition bytes the record was
/// committed from. It is the relayable evidence: a terminal disposition with
/// no retained signature (a row written before signed retention existed) is
/// never served to the original author. `validate`
/// re-verifies the signature under the record's recipient key and requires the
/// payload to agree with the record field by field, so a tampered record
/// cannot be served.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Disposition {
    pub schema_version: u32,
    pub message_id: String,
    pub operation_id: String,
    pub recipient: super::message::Destination,
    pub kind: DispositionKind,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reply: Option<ReplyReference>,
    /// Exact recipient-signed payload retained at commit time.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signed: Option<Signed<DispositionPayload>>,
}

impl Disposition {
    /// The store id for one disposition record.
    pub(crate) fn storage_key(message_id: &str, operation_id: &str) -> String {
        format!("{message_id}\u{1f}{operation_id}")
    }
}

impl Record for Disposition {
    const KIND: &'static str = "disposition";
    const SCHEMA_VERSION: u32 = RECORD_SCHEMA_VERSION;

    fn storage_id(&self) -> String {
        Self::storage_key(&self.message_id, &self.operation_id)
    }

    fn schema_version(&self) -> u32 {
        self.schema_version
    }

    fn validate(&self) -> Result<()> {
        ensure_schema(self.schema_version, Self::KIND, Self::SCHEMA_VERSION)?;
        canonical_ulid(&self.message_id, "message ID")?;
        bounded_identifier(&self.operation_id, "operation ID")?;
        if let Some(reason) = &self.reason {
            bounded_text(
                reason,
                MAX_DISPOSITION_REASON_BYTES,
                "disposition reason",
                true,
            )?;
        }
        match (self.kind, &self.reply) {
            (DispositionKind::Final, Some(reply)) => reply.validate()?,
            (DispositionKind::Final, None) => {
                return Err(anyhow!("final disposition requires its reply reference"));
            }
            (DispositionKind::NoAction, Some(_)) => {
                return Err(anyhow!("no-action disposition cannot carry a reply"));
            }
            (DispositionKind::Cleared, Some(_)) => {
                return Err(anyhow!("cleared disposition cannot carry a reply"));
            }
            (DispositionKind::Progress, Some(reply)) => reply.validate()?,
            (
                DispositionKind::Progress | DispositionKind::NoAction | DispositionKind::Cleared,
                None,
            ) => {}
        }
        if let Some(signed) = &self.signed {
            let verified = signed
                .authenticate(self.recipient.recipient_key())
                .context("retained disposition signature is invalid")?;
            let payload = verified.payload();
            ensure!(
                payload.message_id == self.message_id
                    && payload.operation_id == self.operation_id
                    && payload.recipient == self.recipient
                    && payload.kind == self.kind
                    && payload.reason == self.reason
                    && payload.reply == self.reply,
                "retained disposition signature disagrees with its record"
            );
        }
        Ok(())
    }
}

impl ReplyReference {
    fn validate(&self) -> Result<()> {
        canonical_ulid(&self.message_id, "reply message ID")?;
        lowercase_sha256(&self.digest, "reply digest")?;
        Ok(())
    }
}

/// The single final/no-action disposition for a message, keyed by message id.
/// The store rejects a reference to a progress disposition or to a record for
/// a different message.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct TerminalDisposition {
    pub schema_version: u32,
    pub message_id: String,
    pub disposition_id: String,
}

impl Record for TerminalDisposition {
    const KIND: &'static str = "terminal_disposition";
    const SCHEMA_VERSION: u32 = RECORD_SCHEMA_VERSION;

    fn storage_id(&self) -> String {
        self.message_id.clone()
    }

    fn schema_version(&self) -> u32 {
        self.schema_version
    }

    fn validate(&self) -> Result<()> {
        ensure_schema(self.schema_version, Self::KIND, Self::SCHEMA_VERSION)?;
        canonical_ulid(&self.message_id, "message ID")?;
        ensure!(
            !self.disposition_id.is_empty() && self.disposition_id.len() <= 512,
            "terminal disposition reference is invalid"
        );
        ensure!(
            !self.disposition_id.contains('\0'),
            "terminal disposition reference contains a NUL byte"
        );
        Ok(())
    }
}

/// Retained exact-command result keyed by `caller<US>operation-id`. The
/// request digest makes an id collision with different arguments visible.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct OperationResult {
    pub schema_version: u32,
    pub caller: String,
    pub operation_id: String,
    /// Lowercase hex SHA-256 of the exact request arguments.
    pub request_digest: String,
    pub result: serde_json::Value,
    /// Local completion time, written with the result. Retention is measured
    /// from here. Zero only on records written before retention existed; those
    /// are never age-pruned.
    #[serde(default)]
    pub completed_at_ms: u64,
}

impl OperationResult {
    pub(crate) fn storage_key(caller: &str, operation_id: &str) -> String {
        format!("{caller}\u{1f}{operation_id}")
    }
}

impl Record for OperationResult {
    const KIND: &'static str = "operation_result";
    const SCHEMA_VERSION: u32 = RECORD_SCHEMA_VERSION;

    fn storage_id(&self) -> String {
        Self::storage_key(&self.caller, &self.operation_id)
    }

    fn schema_version(&self) -> u32 {
        self.schema_version
    }

    fn validate(&self) -> Result<()> {
        ensure_schema(self.schema_version, Self::KIND, Self::SCHEMA_VERSION)?;
        bounded_identifier(&self.caller, "operation caller")?;
        bounded_identifier(&self.operation_id, "operation ID")?;
        lowercase_sha256(&self.request_digest, "request digest")?;
        let encoded = serde_json::to_vec(&self.result)
            .map_err(|_| anyhow!("operation result is not valid JSON"))?;
        ensure!(
            encoded.len() <= MAX_OPERATION_RESULT_BYTES,
            "operation result exceeds {MAX_OPERATION_RESULT_BYTES} bytes"
        );
        Ok(())
    }
}

/// Public directory state for an owning node's mailbox. Signed records are
/// retained as the exact bytes that were verified; this module does not parse
/// or interpret them. The key is `node-hex` or `node-hex/agent-hex`.
///
/// `change_sequence` is the owning node's directory change sequence at which
/// this entry's current state was committed. It is retained beside the entry
/// so an idempotent replay returns the original sequence and a replica can
/// check that its cursor and its entries agree.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct DirectoryEntry {
    pub schema_version: u32,
    pub node: PublicKey,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mailbox: Option<PublicKey>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub registration_revision: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub descriptor_revision: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub change_sequence: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signed_registration: Option<Vec<u8>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signed_descriptor: Option<Vec<u8>>,
    /// A removal marker is retained so a stale peer cannot restore the entry.
    pub removed: bool,
}

impl DirectoryEntry {
    pub(crate) fn storage_key(node: PublicKey, mailbox: Option<PublicKey>) -> String {
        match mailbox {
            Some(agent) => format!("{}/{}", hex::encode(node.0), hex::encode(agent.0)),
            None => hex::encode(node.0),
        }
    }
}

impl Record for DirectoryEntry {
    const KIND: &'static str = "directory_entry";
    const SCHEMA_VERSION: u32 = RECORD_SCHEMA_VERSION;

    fn storage_id(&self) -> String {
        Self::storage_key(self.node, self.mailbox)
    }

    fn schema_version(&self) -> u32 {
        self.schema_version
    }

    fn validate(&self) -> Result<()> {
        ensure_schema(self.schema_version, Self::KIND, Self::SCHEMA_VERSION)?;
        for (blob, label) in [
            (&self.signed_registration, "signed registration"),
            (&self.signed_descriptor, "signed descriptor"),
        ] {
            if let Some(blob) = blob {
                ensure!(!blob.is_empty(), "{label} is empty");
                ensure!(
                    blob.len() <= MAX_SIGNED_DIRECTORY_BYTES,
                    "{label} exceeds {MAX_SIGNED_DIRECTORY_BYTES} bytes"
                );
            }
        }
        if self.removed {
            ensure!(
                self.signed_descriptor.is_none(),
                "removal marker cannot carry a current descriptor"
            );
            if self.mailbox.is_some() {
                ensure!(
                    self.descriptor_revision.is_some(),
                    "removal marker is missing its descriptor revision"
                );
                ensure!(
                    self.change_sequence.is_some(),
                    "removal marker is missing its change sequence"
                );
            }
        } else {
            ensure!(
                self.signed_registration.is_some(),
                "directory entry is missing its signed registration"
            );
            ensure!(
                self.registration_revision.is_some(),
                "directory entry is missing its registration revision"
            );
            if self.descriptor_revision.is_some() {
                ensure!(
                    self.signed_descriptor.is_some(),
                    "directory entry is missing its signed descriptor"
                );
            }
        }
        if self.signed_descriptor.is_some() {
            ensure!(
                self.descriptor_revision.is_some(),
                "directory entry is missing its descriptor revision"
            );
        }
        if self.descriptor_revision.is_some() {
            ensure!(
                self.change_sequence.is_some_and(|sequence| sequence > 0),
                "directory entry is missing its change sequence"
            );
        }
        Ok(())
    }
}

/// One committed public directory change, retained with the exact signed
/// descriptor bytes of that sequence. The owning node keeps these because a
/// [`DirectoryEntry`] holds only the current state: a peer that is behind must
/// replay every intermediate sequence contiguously, and a descriptor revision
/// that has since been superseded cannot be reconstructed from public facts.
/// The key is `node-hex/agent-hex/change-sequence`.
///
/// `registration` is the signed agent registration wire only for the mailbox's
/// first retained change, so an ordinary page does not repeat registration
/// bytes. A removal retains its signed marker here even though the entry
/// deliberately drops the current-descriptor blob.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct DirectoryChangeRecord {
    pub schema_version: u32,
    pub node: PublicKey,
    pub mailbox: PublicKey,
    pub change_sequence: u64,
    pub revision: u64,
    pub removed: bool,
    pub signed_descriptor: Vec<u8>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub registration: Option<Vec<u8>>,
}

impl DirectoryChangeRecord {
    pub(crate) fn storage_key(node: PublicKey, mailbox: PublicKey, change_sequence: u64) -> String {
        format!(
            "{}/{}/{}",
            hex::encode(node.0),
            hex::encode(mailbox.0),
            change_sequence
        )
    }
}

impl Record for DirectoryChangeRecord {
    const KIND: &'static str = "directory_change";
    const SCHEMA_VERSION: u32 = RECORD_SCHEMA_VERSION;

    fn storage_id(&self) -> String {
        Self::storage_key(self.node, self.mailbox, self.change_sequence)
    }

    fn schema_version(&self) -> u32 {
        self.schema_version
    }

    fn validate(&self) -> Result<()> {
        ensure_schema(self.schema_version, Self::KIND, Self::SCHEMA_VERSION)?;
        ensure!(
            self.change_sequence > 0,
            "directory change sequence must be nonzero"
        );
        ensure!(
            self.revision > 0,
            "directory change revision must be nonzero"
        );
        ensure!(
            !self.signed_descriptor.is_empty()
                && self.signed_descriptor.len() <= MAX_SIGNED_DIRECTORY_BYTES,
            "signed descriptor exceeds {MAX_SIGNED_DIRECTORY_BYTES} bytes"
        );
        if let Some(registration) = &self.registration {
            ensure!(!registration.is_empty(), "signed registration is empty");
            ensure!(
                registration.len() <= MAX_SIGNED_DIRECTORY_BYTES,
                "signed registration exceeds {MAX_SIGNED_DIRECTORY_BYTES} bytes"
            );
        }
        // The retained bytes must describe this exact change even before any
        // signature check; a store value that disagrees with its key is
        // corruption, not a descriptor to serve.
        let signed: Signed<MailboxDescriptor> = serde_json::from_slice(&self.signed_descriptor)
            .map_err(|_| anyhow!("directory change descriptor is malformed"))?;
        let descriptor: MailboxDescriptor = serde_json::from_slice(signed.payload_bytes())
            .map_err(|_| anyhow!("directory change descriptor payload is malformed"))?;
        ensure!(
            descriptor.node == self.node
                && descriptor.mailbox == self.mailbox
                && descriptor.revision == self.revision
                && descriptor.removed == self.removed,
            "directory change descriptor disagrees with its retained identity"
        );
        Ok(())
    }
}

/// The owning node's durable, monotonically increasing directory change
/// sequence. One record per owning node; it is advanced in the same
/// transaction as the entry and event it numbers. A retained entry names the
/// sequence at which its state was committed.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct DirectorySequence {
    pub schema_version: u32,
    pub node: PublicKey,
    pub last_sequence: u64,
}

impl DirectorySequence {
    pub(crate) fn storage_key(node: PublicKey) -> String {
        hex::encode(node.0)
    }
}

impl Record for DirectorySequence {
    const KIND: &'static str = "directory_sequence";
    const SCHEMA_VERSION: u32 = RECORD_SCHEMA_VERSION;

    fn storage_id(&self) -> String {
        Self::storage_key(self.node)
    }

    fn schema_version(&self) -> u32 {
        self.schema_version
    }

    fn validate(&self) -> Result<()> {
        ensure_schema(self.schema_version, Self::KIND, Self::SCHEMA_VERSION)?;
        ensure!(self.last_sequence > 0, "directory sequence is zero");
        Ok(())
    }
}

/// Per-peer, per-owning-node directory cursor.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct DirectoryCursor {
    pub schema_version: u32,
    pub peer: PublicKey,
    pub owning_node: PublicKey,
    pub last_applied_sequence: u64,
    pub snapshot_generation: u64,
}

impl DirectoryCursor {
    pub(crate) fn storage_key(peer: PublicKey, owning_node: PublicKey) -> String {
        format!("{}/{}", hex::encode(peer.0), hex::encode(owning_node.0))
    }
}

impl Record for DirectoryCursor {
    const KIND: &'static str = "directory_cursor";
    const SCHEMA_VERSION: u32 = RECORD_SCHEMA_VERSION;

    fn storage_id(&self) -> String {
        Self::storage_key(self.peer, self.owning_node)
    }

    fn schema_version(&self) -> u32 {
        self.schema_version
    }

    fn validate(&self) -> Result<()> {
        ensure_schema(self.schema_version, Self::KIND, Self::SCHEMA_VERSION)?;
        Ok(())
    }
}

/// Per-owning-node marker that this replica's directory exchange for the node
/// has committed a page without reaching the owning node's end of history.
///
/// It is written in the same store transaction as a committed page change (or
/// as the cursor reset that forces a fresh exchange), so a crash between a
/// page commit and the marker write cannot leave partial directory state
/// unmarked. It is deleted when an exchange completes (a page
/// reports no more changes, or a complete snapshot is applied). The store id
/// is the owning node hex.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct DirectoryIncomplete {
    pub schema_version: u32,
    pub node: PublicKey,
}

impl DirectoryIncomplete {
    pub(crate) fn storage_key(node: PublicKey) -> String {
        hex::encode(node.0)
    }
}

impl Record for DirectoryIncomplete {
    const KIND: &'static str = "directory_incomplete";
    const SCHEMA_VERSION: u32 = RECORD_SCHEMA_VERSION;

    fn storage_id(&self) -> String {
        Self::storage_key(self.node)
    }

    fn schema_version(&self) -> u32 {
        self.schema_version
    }

    fn validate(&self) -> Result<()> {
        ensure_schema(self.schema_version, Self::KIND, Self::SCHEMA_VERSION)
    }
}

fn ensure_schema(version: u32, kind: &str, expected: u32) -> Result<()> {
    ensure!(
        version == expected,
        "unsupported {kind} schema version {version}; expected {expected}"
    );
    Ok(())
}

/// A hold diagnostic as the processing record keeps it: one line of at most
/// [`MAX_HELD_DETAIL_BYTES`], control characters replaced by spaces. `None`
/// for blank text.
pub(crate) fn held_detail(detail: &str) -> Option<String> {
    let mut text: String = detail
        .trim()
        .chars()
        .map(|c| if c.is_control() { ' ' } else { c })
        .collect();
    if text.len() > MAX_HELD_DETAIL_BYTES {
        let mut end = MAX_HELD_DETAIL_BYTES;
        while !text.is_char_boundary(end) {
            end -= 1;
        }
        text.truncate(end);
    }
    let text = text.trim_end();
    (!text.is_empty()).then(|| text.to_owned())
}

pub(crate) fn bounded_identifier(value: &str, label: &str) -> Result<()> {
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

pub(crate) fn bounded_text(
    value: &str,
    max_bytes: usize,
    label: &str,
    allow_newlines: bool,
) -> Result<()> {
    ensure!(!value.trim().is_empty(), "{label} is empty");
    ensure!(value.len() <= max_bytes, "{label} is too long");
    ensure_text(value, label)?;
    if !allow_newlines {
        ensure!(
            !value.contains('\n') && !value.contains('\t'),
            "{label} contains whitespace controls"
        );
    }
    Ok(())
}

fn ensure_text(value: &str, label: &str) -> Result<()> {
    ensure!(
        !value
            .chars()
            .any(|c| c.is_control() && c != '\n' && c != '\t'),
        "{label} contains control characters"
    );
    Ok(())
}

pub(crate) fn canonical_ulid(value: &str, label: &str) -> Result<()> {
    ensure!(
        value.len() == MAX_ULID_CHARS,
        "{label} must be a canonical ULID"
    );
    let parsed =
        ulid::Ulid::from_string(value).map_err(|_| anyhow!("{label} must be a canonical ULID"))?;
    ensure!(
        parsed.to_string() == value,
        "{label} must be a canonical ULID"
    );
    Ok(())
}

pub(crate) fn lowercase_sha256(value: &str, label: &str) -> Result<()> {
    ensure!(
        value.len() == 64
            && value
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)),
        "{label} must be 64 lowercase hex characters"
    );
    Ok(())
}
