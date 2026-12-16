//! Custom executable-hook harness adapters.
//!
//! A hook is owner-configured, out-of-process and speaks one versioned JSON
//! request/response per invocation over stdin/stdout. ax never builds a shell
//! command from message data: the configured executable is started with an
//! explicit argv, the request travels on stdin, stderr is diagnostics only and
//! the response is one bounded JSON object.
//!
//! ## Trust statement
//!
//! An executable hook is **not** a sandbox. It runs with the authority of the
//! local execution account (the account running the ax daemon), exactly like
//! any other program that account starts. Registration is an owner decision
//! made in a private local configuration file; an incoming message can never
//! name an executable, harness implementation or environment value. The
//! `side_effect_free` declaration used by the dry run is a configuration
//! trust statement, not an OS-enforced isolation boundary.
//!
//! ## Proposed surface and deferred guarantees
//!
//! Registration is the bounded `[adapters.NAME]` table of
//! `<messaging state directory>/adapters.toml` read by the daemon when it
//! starts. The one registration command is `ax agent adapters install
//! opencode`, for the opencode hook ax ships (`crates/ax/adapters/opencode`);
//! any other hook is registered by editing the file. There is no CLI dry run;
//! the registry-level dry run is the reviewable contract. The hook's own `capabilities`
//! operation declares supported platforms; ax compares that list with the
//! current OS at load. Adapter-specific configuration schemas beyond the
//! bounded request input are not interpreted by ax.
//!
//! A hook captures a supervised session only through `reconcile_session`; its
//! terminal stdout is owned by Exec and is not parsed here. Failure
//! classification remains Exec/ax supervision; a hook cannot rewrite a failed
//! attempt. Notification of an attempt outcome back into the live harness
//! stays on the existing paths. Real Claude/Codex qualification, Windows
//! platform extraction and embedded interpreter runtimes are separate work.
//!
//! ## Additive request fields are negotiated, never assumed
//!
//! The request envelope carries an optional `notice` field only when the hook
//! declared the `stale_notice` capability in its own `capabilities` report.
//! A hook that does not declare it never receives the field, so a strict
//! parser cannot be broken by a surface it did not opt into; unknown optional
//! fields remain rejected, and the capability declaration is the negotiation.
//! The notice itself is bounded, escaped and omitted entirely when absent.
//! In the same way, the `prepare_launch` input carries the owner's `model`
//! only for a hook that declared `launch_model`, and only when one is set.
//!
//! ## Values ax adds outside the request
//!
//! For `inspect_attachment`, `notify` and `prepare_launch` ax sets
//! `HOOK_LAUNCHER_ENV` in the hook process's environment when `ax agent
//! setup` recorded the harness program the mailbox's own session was running
//! (see `messaging::harness::launcher`). It is an absolute path from the
//! agent's local registration, never from a message. A hook may prefer it to
//! its own search and should rank an owner-configured program above it, as
//! the owner's `--executable` outranks it for the built-in harnesses. Being an
//! environment value, it never reaches a strict JSON parser.
//!
//! Hook processes inherit only the account paths, locale and OS variables
//! needed to find programs and local harness state. Owners can set additional
//! variables explicitly in the adapter's `environment` table.
//!
//! A `prepare_launch` plan's environment starts from ax's own launch
//! environment (the account's harness tool directories with this binary's
//! directory first on `PATH`, and the ax home and profile selection), so the
//! `ax` commands a launched session is told to run reach this host; the
//! owner-configured keys the plan names are applied over it.
//!
//! Contract version 1. Bounds: one invocation has a bounded deadline
//! (default 15 s, configured within 0.1-30 s), bounded stdout (default 4 MiB,
//! configured within 4 KiB-8 MiB) and bounded stderr diagnostics. Error
//! results carry a stable code, a bounded diagnostic and a
//! `transient | blocked | uncertain` classification; ax alone decides whether
//! to retry.

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::time::Duration;

use anyhow::{Result, ensure};
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use serde_json::Value;

use crate::messaging::v1::records::{SessionReference, validate_harness_id};

use super::AdapterCapabilities;

mod sessions;

pub(crate) use sessions::HookSessions;
pub(crate) use sessions::SavedHookSession;

/// Wire contract version spoken by an executable hook.
pub(crate) const HOOK_CONTRACT_VERSION: u32 = 1;
/// Default deadline for one hook invocation.
pub(crate) const DEFAULT_HOOK_TIMEOUT_MS: u64 = 15_000;
/// Lowest configurable deadline. Tests and local tooling need short bounds.
pub(crate) const MIN_HOOK_TIMEOUT_MS: u64 = 100;
/// Highest configurable deadline.
pub(crate) const MAX_HOOK_TIMEOUT_MS: u64 = 30_000;
/// Default stdout bound for one hook invocation.
pub(crate) const DEFAULT_HOOK_OUTPUT_LIMIT_BYTES: usize = 4 * 1024 * 1024;
/// Lowest configurable stdout bound.
pub(crate) const MIN_HOOK_OUTPUT_LIMIT_BYTES: usize = 4 * 1024;
/// Highest configurable stdout bound.
pub(crate) const MAX_HOOK_OUTPUT_LIMIT_BYTES: usize = 8 * 1024 * 1024;
/// Bounded stderr retained as diagnostics; never parsed as protocol.
pub(crate) const MAX_HOOK_STDERR_BYTES: usize = 64 * 1024;
/// Bounded serialized request written to the hook's stdin.
pub(crate) const MAX_HOOK_REQUEST_BYTES: usize = 1024 * 1024;
/// Bounded launch stdin accepted from a `prepare_launch` result.
pub(crate) const MAX_HOOK_LAUNCH_STDIN_BYTES: usize = 16 * 1024;
/// Maximum hook registrations in one configuration file.
pub(crate) const MAX_HOOK_ADAPTERS: usize = 32;
/// Maximum size of the owner-local adapter configuration file.
pub const MAX_HOOK_CONFIG_BYTES: usize = 64 * 1024;
/// Maximum entries in a configured argv or response argv.
pub(crate) const MAX_HOOK_ARGV: usize = 64;
/// Maximum bytes of one configured or returned argument.
pub(crate) const MAX_HOOK_ARG_BYTES: usize = 4096;
/// Maximum owner-configured environment entries.
pub(crate) const MAX_HOOK_ENVIRONMENT: usize = 64;
/// Maximum bytes of one environment value.
pub(crate) const MAX_HOOK_ENV_VALUE_BYTES: usize = 4096;
/// Hook-process environment variable naming the launcher `ax agent setup`
/// recorded for the mailbox's harness, when there is one.
pub(crate) const HOOK_LAUNCHER_ENV: &str = "AX_HARNESS_LAUNCHER";

fn hook_environment(
    read: impl Fn(&str) -> Option<std::ffi::OsString>,
) -> impl Iterator<Item = (&'static str, std::ffi::OsString)> {
    const COMMON: &[&str] = &["PATH", "LANG", "LC_ALL", "LC_CTYPE"];
    #[cfg(unix)]
    const PLATFORM: &[&str] = &[
        "HOME",
        "USER",
        "LOGNAME",
        "TMPDIR",
        "XDG_CONFIG_HOME",
        "XDG_DATA_HOME",
        "XDG_CACHE_HOME",
        "XDG_STATE_HOME",
        "XDG_RUNTIME_DIR",
    ];
    #[cfg(windows)]
    const PLATFORM: &[&str] = &[
        "SystemRoot",
        "WINDIR",
        "COMSPEC",
        "PATHEXT",
        "TEMP",
        "TMP",
        "USERPROFILE",
        "APPDATA",
        "LOCALAPPDATA",
    ];
    #[cfg(not(any(unix, windows)))]
    const PLATFORM: &[&str] = &[];
    COMMON
        .iter()
        .chain(PLATFORM)
        .filter_map(move |&key| read(key).map(|value| (key, value)))
}

/// One operation in the hook contract.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum HookOperation {
    Capabilities,
    DiscoverSessions,
    InspectAttachment,
    Notify,
    PrepareLaunch,
    ReconcileSession,
}

impl HookOperation {
    /// Operations that must not change external state. Only these may run
    /// during a dry run, and only when the hook declares them side-effect-free.
    pub(crate) fn is_planning(self) -> bool {
        !matches!(self, Self::Notify)
    }

    pub(crate) fn as_str(self) -> &'static str {
        match self {
            Self::Capabilities => "capabilities",
            Self::DiscoverSessions => "discover_sessions",
            Self::InspectAttachment => "inspect_attachment",
            Self::Notify => "notify",
            Self::PrepareLaunch => "prepare_launch",
            Self::ReconcileSession => "reconcile_session",
        }
    }
}

impl std::fmt::Display for HookOperation {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(self.as_str())
    }
}

/// How ax should treat a hook-reported failure. The hook never decides retry
/// policy; it only classifies its own observation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum HookFailureClass {
    Transient,
    Blocked,
    Uncertain,
}

impl HookFailureClass {
    pub(crate) fn as_adapter(self) -> AdapterFailureClass {
        match self {
            Self::Transient => AdapterFailureClass::Transient,
            Self::Blocked => AdapterFailureClass::Blocked,
            Self::Uncertain => AdapterFailureClass::Uncertain,
        }
    }
}

/// Classification of an adapter failure observed by ax.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AdapterFailureClass {
    /// The operation definitely did not take effect and may be retried.
    Transient,
    /// The operation is unusable until local configuration or authority
    /// changes; retrying it automatically would not help.
    Blocked,
    /// The operation may have taken effect; retrying risks duplicate side
    /// effects and requires reconciliation first.
    Uncertain,
}

/// A bounded adapter diagnostic. `unsupported` distinguishes a declared-missing
/// capability from an execution failure so callers can keep the retained
/// message with the existing unsupported result.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AdapterError {
    /// Stable hook error code.
    pub code: String,
    /// Bounded diagnostic for the operator.
    pub diagnostic: String,
    /// Classification used by the host’s retry policy.
    pub classification: AdapterFailureClass,
    /// Whether the adapter does not support the requested operation.
    pub unsupported: bool,
}

impl AdapterError {
    pub(crate) fn blocked(code: impl Into<String>, diagnostic: impl Into<String>) -> Self {
        Self {
            code: code.into(),
            diagnostic: diagnostic.into(),
            classification: AdapterFailureClass::Blocked,
            unsupported: false,
        }
    }

    pub(crate) fn transient(code: impl Into<String>, diagnostic: impl Into<String>) -> Self {
        Self {
            code: code.into(),
            diagnostic: diagnostic.into(),
            classification: AdapterFailureClass::Transient,
            unsupported: false,
        }
    }

    pub(crate) fn uncertain(code: impl Into<String>, diagnostic: impl Into<String>) -> Self {
        Self {
            code: code.into(),
            diagnostic: diagnostic.into(),
            classification: AdapterFailureClass::Uncertain,
            unsupported: false,
        }
    }

    pub(crate) fn unsupported(harness: &str, operation: HookOperation) -> Self {
        Self {
            code: "unsupported_operation".into(),
            diagnostic: format!(
                "the {harness} adapter does not declare {operation} support; the message is retained"
            ),
            classification: AdapterFailureClass::Blocked,
            unsupported: true,
        }
    }

    pub(crate) fn unavailable(harness: &str, detail: impl std::fmt::Display) -> Self {
        Self {
            code: "adapter_unavailable".into(),
            diagnostic: format!("no usable local adapter for harness {harness}: {detail}"),
            classification: AdapterFailureClass::Blocked,
            unsupported: false,
        }
    }
}

impl std::fmt::Display for AdapterError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(formatter, "{}: {}", self.code, self.diagnostic)
    }
}

impl std::error::Error for AdapterError {}

/// Wire request envelope. The exact shape is the contract; unknown required
/// fields are rejected by the hook and by ax's own tests. `notice` is additive
/// and optional, and ax sends it ONLY to a hook that declared the
/// `stale_notice` capability; a hook that does not declare it never sees the
/// field and its parser is unaffected.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct HookRequest {
    pub version: u32,
    pub operation: HookOperation,
    pub request_id: String,
    pub mailbox: HookMailbox,
    pub attempt: Option<String>,
    pub input: Value,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub notice: Option<HookStaleNotice>,
}

/// Maximum bytes of a notice's rendered text.
pub(crate) const MAX_HOOK_NOTICE_TEXT_BYTES: usize = 16 * 1024;
/// Maximum bytes of a notice's remedy line.
pub(crate) const MAX_HOOK_NOTICE_REMEDY_BYTES: usize = 8 * 1024;
/// Maximum listed pending message ids in one notice.
pub(crate) const MAX_HOOK_NOTICE_MESSAGE_IDS: usize = 5;

/// A bounded one-time stale-binding notice for the hook's own session.
///
/// The host computes this from its own observation (the binding's stored
/// endpoint is definitely absent while the hook reports the session live at a
/// different endpoint) and carries it on a state-check request, but only for a
/// hook that declared the `stale_notice` capability. The in-session hook
/// adapter is the surface that shows it to the agent; a hook that does not
/// declare or does not read the field keeps working unchanged. `text` is the
/// complete human-readable notice so a minimal adapter can print it verbatim,
/// while the structured fields let a richer adapter render its own form.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct HookStaleNotice {
    pub agent: String,
    pub harness: String,
    pub session_id: String,
    pub workspace: String,
    pub stored_socket: String,
    pub observed_socket: String,
    /// The setup command that re-attaches this session, and the statement that
    /// repeating setup preserves the mailbox identity.
    pub remedy: String,
    /// The whole bounded notice, ready to show to the agent.
    pub text: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub message_ids: Vec<String>,
    /// Due messages seen in the bounded inbox page, when it could be read.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pending_count: Option<u32>,
    /// Whether the inbox page was full, so `pending_count` is a lower bound.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub pending_more: bool,
}

impl HookStaleNotice {
    /// Build the bounded notice. Every free-form value is escaped and capped;
    /// the whole record is additionally size-checked before it is sent.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn new(
        agent: &str,
        harness: &str,
        session_id: &str,
        workspace: &str,
        stored_socket: &str,
        observed_socket: &str,
        message_ids: Vec<String>,
        pending: Option<(u32, bool)>,
    ) -> Self {
        let agent = bounded_notice_field(agent, 256);
        let harness = bounded_notice_field(harness, 128);
        let session_id = bounded_notice_field(session_id, 4096);
        let workspace = bounded_notice_field(workspace, 4096);
        let stored_socket = bounded_notice_field(stored_socket, 4096);
        let observed_socket = bounded_notice_field(observed_socket, 4096);
        let message_ids: Vec<String> = message_ids
            .into_iter()
            .take(MAX_HOOK_NOTICE_MESSAGE_IDS)
            .map(|id| bounded_notice_field(&id, 128))
            .collect();
        let (pending_count, pending_more) = match pending {
            Some((count, more)) => (Some(count), more),
            None => (None, false),
        };
        let remedy = bounded_notice_field(
            &format!(
                "Run `ax agent setup --name {} --workspace {} --session {}` from this session; repeating setup preserves the mailbox identity.",
                crate::messaging::harness::quote(&agent),
                crate::messaging::harness::quote(&workspace),
                crate::messaging::harness::quote(&session_id),
            ),
            MAX_HOOK_NOTICE_REMEDY_BYTES,
        );
        let mut text = format!(
            "Mailbox `{agent}` ({harness} session {session_id}) has a stale saved attachment: the endpoint it recorded ({stored_socket}) is unreachable, while this session is live at {observed_socket}. {remedy}"
        );
        if let Some(count) = pending_count {
            let listed = if message_ids.is_empty() {
                String::new()
            } else {
                format!(" ({})", message_ids.join(", "))
            };
            let qualifier = if pending_more { "at least " } else { "" };
            text.push_str(&format!(
                " {qualifier}{count} message(s) are due for this mailbox{listed}; fetch each with `ax messages fetch <ID>` after re-attaching."
            ));
        }
        text = bounded_notice_field(&text, MAX_HOOK_NOTICE_TEXT_BYTES);
        Self {
            agent,
            harness,
            session_id,
            workspace,
            stored_socket,
            observed_socket,
            remedy,
            text,
            message_ids,
            pending_count,
            pending_more,
        }
    }
}

/// Whether a hook-reported endpoint names a local address. Unix sockets are
/// absolute filesystem paths; Windows endpoints are local named pipes
/// (`\\.\pipe\...`), which are a device-namespace path rather than a
/// drive-absolute one.
pub(crate) fn hook_endpoint_is_absolute(socket: &Path) -> bool {
    socket.is_absolute() || is_local_named_pipe(socket)
}

#[cfg(windows)]
fn is_local_named_pipe(socket: &Path) -> bool {
    let text = socket.to_string_lossy();
    let prefix = r"\\.\pipe\";
    text.len() > prefix.len()
        && text
            .get(..prefix.len())
            .is_some_and(|head| head.eq_ignore_ascii_case(prefix))
}

#[cfg(not(windows))]
fn is_local_named_pipe(_socket: &Path) -> bool {
    false
}

/// Escape control bytes and cap one notice field, never splitting a UTF-8
/// sequence. Backslashes are preserved: they are ordinary characters in the
/// Windows paths this notice carries, not escapes.
fn bounded_notice_field(value: &str, limit: usize) -> String {
    let mut text = crate::messaging::harness::visible(value);
    if text.len() > limit {
        let mut cut = limit;
        while !text.is_char_boundary(cut) {
            cut -= 1;
        }
        text.truncate(cut);
    }
    text
}

/// Public identities only; the hex form is stable for hooks in every language.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct HookMailbox {
    pub node: String,
    pub agent: String,
}

impl HookMailbox {
    pub(crate) fn from_key(node: &[u8; 32], agent: &[u8; 32]) -> Self {
        Self {
            node: hex::encode(node),
            agent: hex::encode(agent),
        }
    }
}

/// Wire response envelope.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct HookResponse {
    pub version: u32,
    pub request_id: String,
    pub outcome: HookOutcome,
    #[serde(default)]
    pub result: Option<Value>,
    #[serde(default)]
    pub error: Option<HookErrorBody>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum HookOutcome {
    Accepted,
    Started,
    Deferred,
    Blocked,
    Failed,
    Uncertain,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct HookErrorBody {
    pub code: String,
    pub diagnostic: String,
    pub classification: HookFailureClass,
}

impl HookResponse {
    fn error(&self, stderr: &[u8]) -> AdapterError {
        let body = self.error.clone();
        let (code, diagnostic, classification) = match body {
            Some(body) => (body.code, body.diagnostic, body.classification.as_adapter()),
            None => (
                format!("hook_{:?}", self.outcome).to_lowercase(),
                format!(
                    "the hook reported {:?} without an error record",
                    self.outcome
                ),
                match self.outcome {
                    HookOutcome::Blocked => AdapterFailureClass::Blocked,
                    HookOutcome::Uncertain => AdapterFailureClass::Uncertain,
                    _ => AdapterFailureClass::Transient,
                },
            ),
        };
        let mut diagnostic = diagnostic;
        let diagnostics = String::from_utf8_lossy(stderr);
        let diagnostics = diagnostics.trim();
        if !diagnostics.is_empty() {
            diagnostic.push_str("; stderr: ");
            diagnostic.push_str(diagnostics);
        }
        AdapterError {
            code: bounded_label(&code, 128),
            diagnostic: bounded_diagnostic(&diagnostic),
            classification,
            unsupported: false,
        }
    }

    pub(crate) fn is_success(&self) -> bool {
        matches!(
            self.outcome,
            HookOutcome::Accepted | HookOutcome::Started | HookOutcome::Deferred
        )
    }
}

/// Capability report returned by the hook's own `capabilities` operation. It is
/// the source of truth for dispatch.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct HookCapabilityReport {
    pub contract_version: u32,
    pub adapter_version: String,
    pub capabilities: HookCapabilityFlags,
    #[serde(default)]
    pub platforms: Vec<String>,
    #[serde(default)]
    pub side_effect_free: Vec<HookOperation>,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub(crate) struct HookCapabilityFlags {
    pub session_discovery: bool,
    pub attachment_inspection: bool,
    pub live_notification: bool,
    pub fresh_launch: bool,
    pub resume: bool,
    pub session_reconciliation: bool,
    /// The hook accepts the optional one-time stale-binding `notice` field on
    /// a state-check request. Undeclared means the host never sends it.
    pub stale_notice: bool,
    /// The hook accepts the optional `model` field of the `prepare_launch`
    /// input and passes it to its harness. Undeclared means the host never
    /// sends it, and refuses a mailbox model for the harness.
    pub launch_model: bool,
}

impl From<HookCapabilityFlags> for AdapterCapabilities {
    fn from(flags: HookCapabilityFlags) -> Self {
        Self {
            session_discovery: flags.session_discovery,
            attachment_inspection: flags.attachment_inspection,
            live_notification: flags.live_notification,
            fresh_launch: flags.fresh_launch,
            resume: flags.resume,
            session_reconciliation: flags.session_reconciliation,
            stale_notice: flags.stale_notice,
            launch_model: flags.launch_model,
        }
    }
}

impl HookCapabilityFlags {
    pub(crate) fn operations(self) -> BTreeSet<HookOperation> {
        let mut operations = BTreeSet::from([HookOperation::Capabilities]);
        if self.session_discovery {
            operations.insert(HookOperation::DiscoverSessions);
        }
        if self.attachment_inspection {
            operations.insert(HookOperation::InspectAttachment);
        }
        if self.live_notification {
            operations.insert(HookOperation::Notify);
        }
        if self.fresh_launch || self.resume {
            operations.insert(HookOperation::PrepareLaunch);
        }
        if self.session_reconciliation {
            operations.insert(HookOperation::ReconcileSession);
        }
        operations
    }
}

/// One session reported by an executable hook.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HookSession {
    /// Opaque session ID assigned by the harness.
    pub session_id: String,
    /// Workspace reported by the hook for this session.
    pub workspace: String,
    /// Whether the hook currently considers the session reachable.
    #[serde(default)]
    pub live: bool,
    /// The endpoint this hook currently uses for the session, when it has one.
    /// Optional and additive; the host records it as the binding's saved
    /// endpoint so a later state check can detect that it went stale.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub socket: Option<PathBuf>,
}

impl HookSession {
    pub(crate) fn validate(&self) -> Result<()> {
        validate_session_id(&self.session_id)?;
        ensure!(
            Path::new(&self.workspace).is_absolute(),
            "hook session workspace must be absolute"
        );
        bounded_text(&self.workspace, 4096, "hook session workspace", false)?;
        if let Some(socket) = &self.socket {
            ensure!(
                hook_endpoint_is_absolute(socket),
                "hook session endpoint must be an absolute local path"
            );
            bounded_text(
                socket.to_string_lossy().as_ref(),
                4096,
                "hook session endpoint",
                false,
            )?;
        }
        Ok(())
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct HookSessionInput {
    pub session_id: String,
    pub workspace: String,
}

impl HookSessionInput {
    pub(crate) fn from_reference(reference: &SessionReference) -> Self {
        Self {
            session_id: reference.session_id.clone(),
            workspace: reference.workspace.clone(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct HookDiscoverInput {}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct HookInspectInput {
    pub session: HookSessionInput,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct HookNotifyInput {
    pub session: HookSessionInput,
    pub messages: Vec<String>,
    pub fetch: HookFetchNotice,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct HookFetchNotice {
    /// `None` on the no-launch pending-notice path: no attempt exists yet, so
    /// the receiver must not render an attempt-scoped fetch command.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub attempt: Option<String>,
    pub workspace: String,
    pub agent: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum HookIntent {
    Initial,
    Resume,
    FreshFallback,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct HookPrepareInput {
    pub intent: HookIntent,
    #[serde(default)]
    pub session: Option<HookSessionInput>,
    pub workspace: String,
    pub agent: String,
    pub messages: Vec<String>,
    #[serde(default)]
    pub preamble: Option<String>,
    #[serde(default)]
    pub previous_attempt: Option<String>,
    /// The owner's launch model, one argument for the harness. Sent only to
    /// a hook that declared `launch_model`, and only when set.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub model: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct HookReconcileInput {
    #[serde(default)]
    pub session: Option<HookSessionInput>,
    pub workspace: String,
    #[serde(default)]
    pub launch_request_id: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct HookLaunchResult {
    pub executable: String,
    #[serde(default)]
    pub argv: Vec<String>,
    pub cwd: String,
    #[serde(default)]
    pub environment: BTreeMap<String, String>,
    #[serde(default)]
    pub stdin: String,
}

/// Outcome of checking a saved session attachment.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HookAttachmentState {
    /// The hook confirmed that the session is live and addressable.
    Reachable,
    /// The hook confirmed that the attachment is missing.
    Missing,
    /// The hook could not determine whether the attachment is reachable.
    Unknown,
}

/// Result of a hook’s live attachment inspection.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HookInspectResult {
    /// The hook’s reported attachment state.
    pub state: HookAttachmentState,
    /// Optional diagnostic explaining the inspection outcome.
    #[serde(default)]
    pub diagnostic: Option<String>,
    /// The endpoint this hook currently uses for the inspected session, when
    /// it has one. Optional and additive: an older hook omits it, and a result
    /// without it can never be compared with a saved endpoint. ax never
    /// connects to this value; it only compares it with the saved endpoint and
    /// reports the observation.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub socket: Option<PathBuf>,
}

impl HookInspectResult {
    /// Reject an unusable reported endpoint instead of storing it.
    pub(crate) fn validate(&self) -> Result<()> {
        if let Some(socket) = &self.socket {
            ensure!(
                hook_endpoint_is_absolute(socket),
                "hook session endpoint must be an absolute local path"
            );
            bounded_text(
                socket.to_string_lossy().as_ref(),
                4096,
                "hook session endpoint",
                false,
            )?;
        }
        Ok(())
    }
}

/// Whether the hook could reconcile a harness session.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HookSessionState {
    /// The hook identified the session.
    Present,
    /// The hook determined that the session no longer exists.
    Missing,
    /// The hook could not establish whether a session exists.
    Unknown,
}

/// Result of a hook’s session reconciliation.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HookReconcileResult {
    /// Reported state of the session.
    pub state: HookSessionState,
    /// The reconciled session when the hook identifies one.
    #[serde(default)]
    pub session: Option<HookSession>,
    /// Optional diagnostic explaining the reconciliation outcome.
    #[serde(default)]
    pub diagnostic: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct HookDiscoverResult {
    pub sessions: Vec<HookSession>,
}

/// One owner-configured adapter registration. Field bounds are enforced at
/// load; message data never contributes to any of them.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct HookRegistration {
    /// Absolute path to the hook executable. `argv[0]` is never a shell.
    pub executable: PathBuf,
    #[serde(default)]
    pub argv: Vec<String>,
    /// Optional fixed working directory. When absent, the mailbox workspace is
    /// used for launch planning and the session workspace for session
    /// operations.
    #[serde(default)]
    pub cwd: Option<PathBuf>,
    /// Contract version this registration expects. Must match
    /// [`HOOK_CONTRACT_VERSION`] and the hook's own report.
    pub contract_version: u32,
    #[serde(default)]
    pub timeout_ms: Option<u64>,
    #[serde(default)]
    pub output_limit_bytes: Option<usize>,
    /// Owner-configured environment values passed to the hook process. Values
    /// must not be long-lived credentials; the execution account environment
    /// or its keychain is the place for secrets.
    #[serde(default)]
    pub environment: BTreeMap<String, String>,
}

impl HookRegistration {
    fn timeout(&self) -> u64 {
        self.timeout_ms.unwrap_or(DEFAULT_HOOK_TIMEOUT_MS)
    }

    fn output_limit(&self) -> usize {
        self.output_limit_bytes
            .unwrap_or(DEFAULT_HOOK_OUTPUT_LIMIT_BYTES)
    }

    fn validate(&self, id: &str) -> Result<()> {
        validate_harness_id(id)?;
        ensure!(
            id != "claude" && id != "codex",
            "configuration cannot replace the built-in {id} adapter"
        );
        ensure!(
            self.contract_version == HOOK_CONTRACT_VERSION,
            "harness {id} declares unsupported contract version {}",
            self.contract_version
        );
        ensure!(
            (MIN_HOOK_TIMEOUT_MS..=MAX_HOOK_TIMEOUT_MS).contains(&self.timeout()),
            "harness {id} timeout must be within {MIN_HOOK_TIMEOUT_MS}..={MAX_HOOK_TIMEOUT_MS} ms"
        );
        ensure!(
            (MIN_HOOK_OUTPUT_LIMIT_BYTES..=MAX_HOOK_OUTPUT_LIMIT_BYTES)
                .contains(&self.output_limit()),
            "harness {id} output limit is out of bounds"
        );
        ensure!(
            self.executable.is_absolute(),
            "harness {id} executable must be an absolute path"
        );
        bounded_text(
            self.executable.to_string_lossy().as_ref(),
            4096,
            "hook executable",
            false,
        )?;
        ensure!(
            self.argv.len() <= MAX_HOOK_ARGV,
            "harness {id} configures too many arguments"
        );
        for argument in &self.argv {
            bounded_text(argument, MAX_HOOK_ARG_BYTES, "hook argument", true)?;
        }
        if let Some(cwd) = &self.cwd {
            ensure!(
                cwd.is_absolute(),
                "harness {id} working directory must be absolute"
            );
            ensure!(
                cwd.is_dir(),
                "harness {id} working directory does not exist or is not a directory"
            );
        }
        ensure!(
            self.environment.len() <= MAX_HOOK_ENVIRONMENT,
            "harness {id} configures too many environment entries"
        );
        for (key, value) in &self.environment {
            validate_environment_key(key)?;
            bounded_text(value, MAX_HOOK_ENV_VALUE_BYTES, "environment value", true)?;
        }
        Ok(())
    }
}

/// One loaded hook registration with its cached capability report.
pub(crate) struct HookAdapter {
    pub id: String,
    pub registration: HookRegistration,
    pub capabilities: AdapterCapabilities,
    pub operations: BTreeSet<HookOperation>,
    pub side_effect_free: BTreeSet<HookOperation>,
    pub adapter_version: String,
    pub diagnostic: Option<String>,
}

impl HookAdapter {
    pub(crate) async fn load(id: String, registration: HookRegistration) -> Result<Self> {
        registration.validate(&id)?;
        let mut adapter = Self {
            id,
            registration,
            capabilities: AdapterCapabilities::default(),
            operations: BTreeSet::from([HookOperation::Capabilities]),
            side_effect_free: BTreeSet::new(),
            adapter_version: String::new(),
            diagnostic: None,
        };
        if let Err(error) = adapter.probe().await {
            adapter.diagnostic = Some(error.diagnostic);
        }
        Ok(adapter)
    }

    pub(crate) fn available(&self) -> bool {
        self.diagnostic.is_none()
    }

    pub(crate) fn requires(&self, operation: HookOperation) -> Result<(), AdapterError> {
        if operation == HookOperation::Capabilities || self.operations.contains(&operation) {
            return Ok(());
        }
        Err(AdapterError::unsupported(&self.id, operation))
    }

    async fn probe(&mut self) -> Result<(), AdapterError> {
        let mailbox = HookMailbox::from_key(&[0; 32], &[0; 32]);
        let response = self
            .invoke(
                HookOperation::Capabilities,
                mailbox,
                None,
                serde_json::json!({}),
                None,
                None,
                None,
            )
            .await?;
        let report: HookCapabilityReport = accepted_result(&response, &self.id)?;
        if report.contract_version != self.registration.contract_version {
            return Err(self.protocol(format!(
                "the hook speaks contract version {} but the registration expects {}",
                report.contract_version, self.registration.contract_version
            )));
        }
        bounded_text(&report.adapter_version, 128, "adapter version", false)
            .map_err(|error| self.protocol(error.to_string()))?;
        if !report.platforms.is_empty()
            && !report
                .platforms
                .iter()
                .any(|platform| platform == std::env::consts::OS)
        {
            return Err(self.protocol(format!(
                "the hook does not support platform {}",
                std::env::consts::OS
            )));
        }
        let operations = report.capabilities.operations();
        for operation in &report.side_effect_free {
            if !operation.is_planning() {
                return Err(
                    self.protocol(format!("{operation} cannot be declared side-effect-free"))
                );
            }
            if !operations.contains(operation) {
                return Err(self.protocol(format!(
                    "{operation} is declared side-effect-free but not supported"
                )));
            }
        }
        self.capabilities = report.capabilities.into();
        self.operations = operations;
        self.side_effect_free = report.side_effect_free.into_iter().collect();
        self.adapter_version = report.adapter_version;
        Ok(())
    }

    fn protocol(&self, detail: impl std::fmt::Display) -> AdapterError {
        AdapterError::blocked(
            "hook_protocol",
            bounded_diagnostic(&format!("{}: {detail}", self.id)),
        )
    }

    /// Invoke one operation. Capability dispatch happens here, before spawning
    /// anything: a declared-missing operation never reaches the hook.
    pub(crate) async fn call(
        &self,
        operation: HookOperation,
        mailbox: HookMailbox,
        attempt: Option<String>,
        input: Value,
        cwd: Option<&Path>,
    ) -> Result<HookResponse, AdapterError> {
        self.call_with_notice(operation, mailbox, attempt, input, cwd, None, None)
            .await
    }

    /// Invoke one operation with an optional bounded one-time notice carried on
    /// the request envelope. The notice is additive: a hook that does not read
    /// it keeps working, and an absent notice is omitted from the JSON.
    /// `launcher` is the mailbox's recorded launcher, passed to the hook
    /// process as [`HOOK_LAUNCHER_ENV`].
    #[allow(clippy::too_many_arguments)]
    pub(crate) async fn call_with_notice(
        &self,
        operation: HookOperation,
        mailbox: HookMailbox,
        attempt: Option<String>,
        input: Value,
        cwd: Option<&Path>,
        notice: Option<HookStaleNotice>,
        launcher: Option<&Path>,
    ) -> Result<HookResponse, AdapterError> {
        if !self.available() {
            return Err(AdapterError::unavailable(
                &self.id,
                self.diagnostic.as_deref().unwrap_or("registration failed"),
            ));
        }
        self.requires(operation)?;
        self.invoke(operation, mailbox, attempt, input, cwd, notice, launcher)
            .await
    }

    #[allow(clippy::too_many_arguments)]
    async fn invoke(
        &self,
        operation: HookOperation,
        mailbox: HookMailbox,
        attempt: Option<String>,
        input: Value,
        cwd: Option<&Path>,
        notice: Option<HookStaleNotice>,
        launcher: Option<&Path>,
    ) -> Result<HookResponse, AdapterError> {
        let request_id = ulid::Ulid::new().to_string();
        let request = HookRequest {
            version: HOOK_CONTRACT_VERSION,
            operation,
            request_id: request_id.clone(),
            mailbox,
            attempt,
            input,
            notice,
        };
        let payload = serde_json::to_vec(&request)
            .map_err(|error| AdapterError::blocked("hook_request", error.to_string()))?;
        if payload.len() > MAX_HOOK_REQUEST_BYTES {
            return Err(AdapterError::blocked(
                "hook_request_too_large",
                "the hook request exceeds its bound",
            ));
        }
        let cwd = self.resolve_cwd(cwd)?;
        let timeout = Duration::from_millis(self.registration.timeout());
        let output_limit = self.registration.output_limit();
        let mut command = tokio::process::Command::new(&self.registration.executable);
        command
            .args(&self.registration.argv)
            .current_dir(&cwd)
            .env_clear()
            .envs(hook_environment(|key| std::env::var_os(key)))
            .envs(&self.registration.environment)
            .env_remove(HOOK_LAUNCHER_ENV)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .kill_on_drop(true);
        // Set only from the local registration record, after the owner's
        // configured values, so neither the daemon's own environment nor the
        // registration can stand in for it.
        if let Some(launcher) = launcher.filter(|launcher| launcher.is_absolute()) {
            command.env(HOOK_LAUNCHER_ENV, launcher);
        }
        let mut child = command.spawn().map_err(|error| {
            AdapterError::blocked(
                "hook_spawn",
                bounded_diagnostic(&format!(
                    "cannot start {}: {error}",
                    self.registration.executable.display()
                )),
            )
        })?;
        let exchange = async {
            if let Some(mut stdin) = child.stdin.take() {
                use tokio::io::AsyncWriteExt;
                stdin.write_all(&payload).await?;
                // Dropping stdin closes it; the hook sees a complete request.
            }
            let stdout = child
                .stdout
                .take()
                .ok_or_else(|| std::io::Error::other("missing hook stdout"))?;
            let stderr_pipe = child
                .stderr
                .take()
                .ok_or_else(|| std::io::Error::other("missing hook stderr"))?;
            let (stdout, stderr) = tokio::join!(
                read_bounded_pipe(stdout, output_limit),
                read_bounded_pipe(stderr_pipe, MAX_HOOK_STDERR_BYTES)
            );
            let stdout = stdout?;
            let stderr = stderr?;
            if stdout.exceeded {
                // Stop a hook that is still writing beyond the bound instead
                // of waiting for it to fill the pipe.
                let _ = child.kill().await;
            }
            let status = child.wait().await?;
            Ok::<_, std::io::Error>((stdout, stderr, status))
        };
        let result = match tokio::time::timeout(timeout, exchange).await {
            Ok(result) => result,
            Err(_) => {
                return Err(AdapterError::uncertain(
                    "hook_timeout",
                    format!(
                        "{} did not answer {operation} within {} ms",
                        self.id,
                        self.registration.timeout()
                    ),
                ));
            }
        };
        let (stdout, stderr_result, status) = result.map_err(|error| {
            AdapterError::uncertain(
                "hook_io",
                bounded_diagnostic(&format!("{} could not be run: {error}", self.id)),
            )
        })?;
        let stderr_bytes = stderr_result.bytes;
        let stdout_bytes = stdout.bytes;
        if stdout.exceeded {
            return Err(AdapterError::blocked(
                "hook_output_limit",
                format!(
                    "{} exceeded the {} byte output limit for {operation}",
                    self.id, output_limit
                ),
            ));
        }
        if stdout_bytes.iter().all(u8::is_ascii_whitespace) {
            return Err(exit_error(self, &status, &stderr_bytes, operation));
        }
        // Exactly one JSON object: `from_slice` rejects trailing records,
        // comments and garbage after the first value.
        let response: HookResponse = serde_json::from_slice(&stdout_bytes)
            .map_err(|error| self.protocol(format!("invalid {operation} response: {error}")))?;
        if response.version != HOOK_CONTRACT_VERSION {
            return Err(self.protocol(format!(
                "unsupported response contract version {}",
                response.version
            )));
        }
        if response.request_id != request_id {
            return Err(self.protocol(format!(
                "response request id does not match the {operation} request"
            )));
        }
        match response.outcome {
            HookOutcome::Accepted | HookOutcome::Deferred => {
                ensure_error_absent(&response, self, operation)?;
            }
            HookOutcome::Started => {
                if operation != HookOperation::Notify {
                    return Err(self.protocol(format!(
                        "{operation} cannot report a started outcome; a planning hook must not launch a harness"
                    )));
                }
                ensure_error_absent(&response, self, operation)?;
            }
            HookOutcome::Blocked | HookOutcome::Failed => {
                if response.error.is_none() {
                    return Err(self.protocol(format!(
                        "{operation} reported {} without an error record",
                        outcome_name(response.outcome)
                    )));
                }
            }
            HookOutcome::Uncertain => {
                if let Some(error) = &response.error
                    && error.classification != HookFailureClass::Uncertain
                {
                    return Err(self.protocol(format!(
                        "{operation} reported uncertain with a non-uncertain classification"
                    )));
                }
            }
        }
        Ok(response)
    }

    fn resolve_cwd(&self, fallback: Option<&Path>) -> Result<PathBuf, AdapterError> {
        let cwd = match (&self.registration.cwd, fallback) {
            (Some(cwd), _) => cwd.clone(),
            (None, Some(fallback)) => fallback.to_owned(),
            (None, None) => std::env::current_dir().map_err(|error| {
                AdapterError::blocked("hook_cwd", format!("no working directory: {error}"))
            })?,
        };
        if !cwd.is_absolute() || !cwd.is_dir() {
            return Err(AdapterError::blocked(
                "hook_cwd",
                format!(
                    "the {} adapter working directory {} is not an absolute existing directory",
                    self.id,
                    cwd.display()
                ),
            ));
        }
        Ok(cwd)
    }

    /// Validate and convert a `prepare_launch` result against local
    /// configuration. Environment keys must be owner-configured; values come
    /// from that configuration, never from the response or message metadata.
    pub(crate) fn launch_plan(
        &self,
        result: HookLaunchResult,
    ) -> Result<super::LaunchPlan, AdapterError> {
        let executable = result.executable;
        if !Path::new(&executable).is_absolute() {
            return Err(self.plan_error("the launch executable must be an absolute path"));
        }
        if executable.chars().any(char::is_control) || executable.len() > 4096 {
            return Err(self.plan_error("the launch executable is invalid"));
        }
        let path = Path::new(&executable);
        let metadata = std::fs::metadata(path).map_err(|error| {
            self.plan_error(&format!("the launch executable is unusable: {error}"))
        })?;
        if !metadata.is_file() {
            return Err(self.plan_error("the launch executable is not a regular file"));
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            if metadata.permissions().mode() & 0o111 == 0 {
                return Err(self.plan_error("the launch executable is not executable"));
            }
        }
        if result.argv.len() > MAX_HOOK_ARGV {
            return Err(self.plan_error("the launch plan has too many arguments"));
        }
        for argument in &result.argv {
            if argument.len() > MAX_HOOK_ARG_BYTES || argument.chars().any(|c| c == '\0') {
                return Err(self.plan_error("a launch argument exceeds its bound"));
            }
        }
        let cwd = PathBuf::from(&result.cwd);
        if !cwd.is_absolute() || !cwd.is_dir() {
            return Err(self
                .plan_error("the launch working directory is not an absolute existing directory"));
        }
        if result.environment.len() > MAX_HOOK_ENVIRONMENT {
            return Err(self.plan_error("the launch plan has too many environment entries"));
        }
        let mut environment = BTreeMap::new();
        for key in result.environment.keys() {
            validate_environment_key(key).map_err(|error| self.plan_error(&error.to_string()))?;
            let value = self.registration.environment.get(key).ok_or_else(|| {
                self.plan_error(&format!(
                    "environment key {key} is not owner-configured for this adapter"
                ))
            })?;
            environment.insert(key.clone(), value.clone());
        }
        if result.stdin.len() > MAX_HOOK_LAUNCH_STDIN_BYTES {
            return Err(self.plan_error("the launch stdin exceeds its bound"));
        }
        Ok(super::LaunchPlan {
            executable,
            argv: result.argv,
            cwd,
            environment,
            stdin: result.stdin.into_bytes(),
        })
    }

    fn plan_error(&self, detail: &str) -> AdapterError {
        AdapterError::blocked(
            "hook_launch_plan",
            bounded_diagnostic(&format!("{} launch plan: {detail}", self.id)),
        )
    }
}

fn ensure_error_absent(
    response: &HookResponse,
    adapter: &HookAdapter,
    operation: HookOperation,
) -> Result<(), AdapterError> {
    if response.error.is_some() {
        return Err(adapter.protocol(format!(
            "{operation} reported {} with an error record",
            outcome_name(response.outcome)
        )));
    }
    Ok(())
}

fn outcome_name(outcome: HookOutcome) -> &'static str {
    match outcome {
        HookOutcome::Accepted => "accepted",
        HookOutcome::Started => "started",
        HookOutcome::Deferred => "deferred",
        HookOutcome::Blocked => "blocked",
        HookOutcome::Failed => "failed",
        HookOutcome::Uncertain => "uncertain",
    }
}

fn exit_error(
    adapter: &HookAdapter,
    status: &std::process::ExitStatus,
    stderr: &[u8],
    operation: HookOperation,
) -> AdapterError {
    let diagnostics = String::from_utf8_lossy(stderr);
    let diagnostics = diagnostics.trim();
    let detail = if diagnostics.is_empty() {
        format!("{} produced no response for {operation}", adapter.id)
    } else {
        format!(
            "{} produced no response for {operation}; stderr: {diagnostics}",
            adapter.id
        )
    };
    if status.success() {
        adapter.protocol(detail)
    } else {
        AdapterError::transient("hook_exit", bounded_diagnostic(&detail))
    }
}

struct PipeRead {
    bytes: Vec<u8>,
    exceeded: bool,
}

async fn read_bounded_pipe(
    mut reader: impl tokio::io::AsyncRead + Unpin,
    limit: usize,
) -> std::io::Result<PipeRead> {
    use tokio::io::AsyncReadExt;
    let mut bytes = Vec::new();
    let mut buffer = [0u8; 8192];
    loop {
        let count = reader.read(&mut buffer).await?;
        if count == 0 {
            break;
        }
        if bytes.len() + count > limit {
            // Keep the retained prefix bounded; the caller rejects the
            // invocation rather than parsing a truncated record.
            return Ok(PipeRead {
                bytes,
                exceeded: true,
            });
        }
        bytes.extend_from_slice(&buffer[..count]);
    }
    Ok(PipeRead {
        bytes,
        exceeded: false,
    })
}

pub(crate) fn accepted_result<T: DeserializeOwned>(
    response: &HookResponse,
    harness: &str,
) -> Result<T, AdapterError> {
    if response.outcome == HookOutcome::Deferred {
        return Err(AdapterError::transient(
            "hook_deferred",
            format!("the {harness} adapter deferred the operation"),
        ));
    }
    if response.outcome != HookOutcome::Accepted {
        return Err(response.error(&[]));
    }
    let result = response.result.clone().ok_or_else(|| {
        AdapterError::blocked(
            "hook_protocol",
            format!("the {harness} adapter omitted the result record"),
        )
    })?;
    serde_json::from_value(result).map_err(|error| {
        AdapterError::blocked(
            "hook_protocol",
            bounded_diagnostic(&format!("the {harness} adapter result is invalid: {error}")),
        )
    })
}

pub(crate) fn success_result<T: DeserializeOwned>(
    response: &HookResponse,
    harness: &str,
) -> Result<T, AdapterError> {
    if !response.is_success() {
        return Err(response.error(&[]));
    }
    accepted_result(response, harness)
}

pub(crate) fn response_error(response: &HookResponse, harness: &str) -> AdapterError {
    if response.is_success() {
        return AdapterError::blocked(
            "hook_protocol",
            format!("the {harness} adapter reported an unexpected success"),
        );
    }
    response.error(&[])
}

pub(crate) fn validate_session_id(value: &str) -> Result<()> {
    ensure!(
        !value.is_empty() && value.len() <= 4096,
        "session id length is invalid"
    );
    ensure!(
        !value.chars().any(char::is_control),
        "session id contains control characters"
    );
    Ok(())
}

fn validate_environment_key(key: &str) -> Result<()> {
    ensure!(
        !key.is_empty() && key.len() <= 128,
        "environment key is invalid"
    );
    let mut characters = key.chars();
    ensure!(
        characters
            .next()
            .is_some_and(|c| c.is_ascii_alphabetic() || c == '_'),
        "environment key must begin with a letter or underscore"
    );
    ensure!(
        characters.all(|c| c.is_ascii_alphanumeric() || c == '_'),
        "environment key contains unsupported characters"
    );
    Ok(())
}

fn bounded_text(value: &str, limit: usize, label: &str, allow_newlines: bool) -> Result<()> {
    ensure!(!value.trim().is_empty(), "{label} is empty");
    ensure!(value.len() <= limit, "{label} is too long");
    ensure!(
        !value
            .chars()
            .any(|c| c.is_control() && !(allow_newlines && matches!(c, '\n' | '\t'))),
        "{label} contains control characters"
    );
    Ok(())
}

fn bounded_label(value: &str, limit: usize) -> String {
    let mut label: String = value
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.'))
        .take(limit)
        .collect();
    if label.is_empty() {
        label.push_str("hook_error");
    }
    label
}

pub(crate) fn bounded_diagnostic(value: &str) -> String {
    let mut text: String = value.chars().flat_map(char::escape_default).collect();
    if text.len() > 1024 {
        let mut cut = 1024;
        while !text.is_char_boundary(cut) {
            cut -= 1;
        }
        text.truncate(cut);
    }
    text
}

/// Convert a hook-reported session reference from its wire form.
pub(crate) fn session_reference(
    harness: &str,
    session: &HookSession,
) -> Result<SessionReference, AdapterError> {
    session.validate().map_err(|error| {
        AdapterError::blocked("hook_protocol", bounded_diagnostic(&error.to_string()))
    })?;
    let reference = SessionReference {
        harness: harness.to_owned(),
        session_id: session.session_id.clone(),
        workspace: session.workspace.clone(),
    };
    reference.validate().map_err(|error| {
        AdapterError::blocked("hook_protocol", bounded_diagnostic(&error.to_string()))
    })?;
    Ok(reference)
}
