//! In-process adapter registry for Claude Code, Codex and configured hooks.
//!
//! This module holds the built-in Claude Code and Codex implementations and
//! their shared contract. [`AdapterRegistry`] composes them with
//! owner-configured executable hooks (see [`hook`]); a harness id selects a
//! locally configured implementation, never an executable named by an
//! incoming message. Built-in ids cannot be replaced by configuration, and a
//! harness with no usable local adapter is retained with an explicit
//! adapter-unavailable diagnostic rather than falling back to another
//! harness.
//!
//! ## Pinned interfaces
//!
//! Launch forms, session-capture fields and error signatures were pinned
//! against the locally installed CLIs, not against a moving `latest`:
//!
//! * Claude Code `2.1.318` (`claude --help`, `--print`, `--session-id`,
//!   `--resume`, `--input-format`, `--output-format stream-json`).
//! * Codex CLI `0.166.0` (`codex exec`, `codex exec resume`, `--json`,
//!   `--skip-git-repo-check`, stdin prompt via `-`).
//!
//! Planning constructs argv and stdin. Discovery checks session availability,
//! and supervised execution starts the resulting command.
//!
//! ## Probe classification matrix
//!
//! The v1 session channel combines a private attachment binding with the
//! adapter's declared capabilities. Definite absence is separated from
//! uncertainty so a transient condition never starts a second session:
//!
//! | Persisted state | Live endpoint | Adapter reconciliation | Result |
//! | --- | --- | --- | --- |
//! | none | n/a | any | `NotAttached` |
//! | workspace mismatch | n/a | any | `Uncertain` (repeat setup) |
//! | live attachment | answers with the saved identity | any | `Reachable` |
//! | live attachment | identity changed or inspection error | any | `Uncertain` |
//! | live attachment | definitely gone/refused | declares reconciliation | `Present` -> `Resumable`, `Missing` -> `ConfirmedUnavailable`, otherwise `Uncertain` |
//! | live attachment | definitely gone/refused | no reconciliation | `ConfirmedUnavailable` |
//! | captured (no live attachment) | n/a | declares reconciliation | same three-way outcome as above |
//! | captured (no live attachment) | n/a | no reconciliation | `Uncertain` |
//!
//! A `Resumable` observation means the saved session still exists in the
//! harness's own store even though no socket answers; the claim resumes it with
//! the adapter's resume syntax. A resume that fails with confirmed
//! missing-session evidence still schedules the fresh fallback.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use anyhow::Result;
use serde_json::Value;

use super::records::{
    HarnessFailureClass, HarnessFailureEvidence, JobStatusSummary, MailboxKey, SessionIntent,
    SessionReference,
};
use super::sessions::TerminalOutput;

mod claude;
mod codex;
pub mod hook;
pub mod registry;

pub(crate) use hook::{AdapterError, AdapterFailureClass, HookSessions};
pub use registry::AdapterRegistry;

/// The command that registers the executable-hook adapter ax ships for
/// `harness`, when it ships one. The hook itself is not a built-in: it is
/// registered like any other `adapters.toml` entry.
pub(crate) fn shipped_hook_registration(harness: &str) -> Option<&'static str> {
    (harness == "opencode").then_some("ax agent adapters install opencode")
}

/// Bounded number of JSON/text lines inspected from one stream.
const MAX_EVIDENCE_LINES: usize = 1024;

/// Independently declared adapter capabilities. A capability that is absent is
/// reported as unsupported; it is never inferred from another capability.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct AdapterCapabilities {
    /// Enumerate live sessions under the same OS account.
    pub session_discovery: bool,
    /// Inspect a persisted live attachment.
    pub attachment_inspection: bool,
    /// Deliver a one-shot notice to a live session.
    pub live_notification: bool,
    /// Start a fresh supervised session.
    pub fresh_launch: bool,
    /// Resume a saved session in the harness's own syntax.
    pub resume: bool,
    /// Verify a saved session exists independently of a live socket.
    pub session_reconciliation: bool,
    /// Accept the optional one-time stale-binding `notice` request field.
    /// Host-local negotiation with an executable hook; never published in a
    /// directory descriptor and never true for a built-in adapter.
    pub stale_notice: bool,
    /// Accept the owner's launch model in the `prepare_launch` input. Host-
    /// local like `stale_notice`; the built-ins pass it as `--model`.
    pub launch_model: bool,
}

impl AdapterCapabilities {
    /// The built-ins support every operation this package implements.
    pub(crate) const FULL: Self = Self {
        session_discovery: true,
        attachment_inspection: true,
        live_notification: true,
        fresh_launch: true,
        resume: true,
        session_reconciliation: true,
        stale_notice: false,
        launch_model: true,
    };
}

/// A pure launch plan. `stdin` carries messages, preamble and retry guidance;
/// argv carries flags and, for a resume, the harness's own session reference.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LaunchPlan {
    /// Executable the supervisor is asked to launch.
    pub executable: String,
    /// Exact arguments supplied to the executable.
    pub argv: Vec<String>,
    /// Working directory for the process.
    pub cwd: PathBuf,
    /// Owner-configured environment values. Message metadata never
    /// contributes a key or value.
    pub environment: BTreeMap<String, String>,
    /// Optional input bytes represented as an empty vector when unused.
    pub stdin: Vec<u8>,
}

/// Inputs to a pure launch plan. The workspace is local owner configuration;
/// message ids are references only and message bodies never enter a plan.
pub struct LaunchInput<'a> {
    /// Which session to run or resume for this attempt.
    pub session: &'a SessionIntent,
    /// Mailbox assigning work to the adapter.
    pub mailbox: MailboxKey,
    /// Registered workspace in which the session will run.
    pub workspace: &'a Path,
    /// Stable request identifier used for this launch.
    pub request_id: &'a str,
    /// Host-local name of the mailbox assigned to the run.
    pub agent_name: &'a str,
    /// Identifiers of the messages assigned to this launch.
    pub messages: &'a [String],
    /// The launcher `ax agent setup` recorded for this mailbox's harness. A
    /// built-in plan ignores it (the caller substitutes the program); an
    /// executable hook receives it as `AX_HARNESS_LAUNCHER`.
    pub launcher: Option<&'a Path>,
    /// The owner's model for this mailbox's launches, one argv element.
    /// `None` leaves the harness's own default.
    pub model: Option<&'a str>,
}

/// Adapter verification of a saved session against the harness's own store.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum SessionReconciliation {
    Present,
    Missing(String),
    Uncertain(String),
}

/// Local locations of the harness-owned session stores used for reconciliation.
/// Explicit roots keep the adapters testable with fixture stores.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AdapterEnvironment {
    /// Optional Claude Code configuration root for same-account discovery.
    pub claude_config_dir: Option<PathBuf>,
    /// Optional Codex home for same-account discovery.
    pub codex_home: Option<PathBuf>,
}

impl AdapterEnvironment {
    /// Resolve the account’s harness roots from the current environment.
    pub fn from_env() -> Self {
        // HOME is the Unix profile directory; a native Windows daemon only
        // guarantees USERPROFILE. The shared helper names the right one.
        let home = crate::messaging::harness::home_directory().filter(|path| path.is_absolute());
        let configured = |name: &str| {
            std::env::var_os(name)
                .map(PathBuf::from)
                .filter(|path| path.is_absolute())
        };
        Self {
            claude_config_dir: configured("CLAUDE_CONFIG_DIR")
                .or_else(|| home.as_ref().map(|home| home.join(".claude"))),
            codex_home: configured("CODEX_HOME")
                .or_else(|| home.as_ref().map(|home| home.join(".codex"))),
        }
    }
}

impl Default for AdapterEnvironment {
    fn default() -> Self {
        Self::from_env()
    }
}

/// Proposed adapter contract for one locally configured harness id.
pub(crate) trait Adapter: Send + Sync {
    /// Stable harness id (`claude`, `codex`); never supplied by a message.
    fn id(&self) -> &'static str;
    /// Implementation/contract version recorded with attempts.
    fn contract_version(&self) -> &'static str;
    fn capabilities(&self) -> AdapterCapabilities;
    /// Pure argv/stdin construction. Must not start a harness, write a file or
    /// send a notification.
    fn prepare_launch(&self, input: &LaunchInput<'_>) -> Result<LaunchPlan>;
    /// Extract the session created or resumed from a succeeded run's stdout.
    /// Only the adapter's own structured output is considered.
    fn capture_session(&self, stdout: &[u8]) -> Option<String>;
    /// Classify a durably observed terminal failed attempt from the retained
    /// Exec outcome and bounded harness output.
    fn classify_failure(
        &self,
        session: &SessionIntent,
        terminal: &JobStatusSummary,
        output: &TerminalOutput,
        environment: &AdapterEnvironment,
        now: u64,
    ) -> Option<HarnessFailureEvidence>;
    /// Verify a saved session against the harness's own store.
    fn reconcile_session(
        &self,
        reference: &SessionReference,
        environment: &AdapterEnvironment,
    ) -> SessionReconciliation;
}

static CLAUDE: claude::ClaudeAdapter = claude::ClaudeAdapter;
static CODEX: codex::CodexAdapter = codex::CodexAdapter;

/// Resolve a locally configured built-in adapter by stable harness id. Unknown
/// ids return `None` and keep the generic configured-command launch path.
pub(crate) fn builtin(harness: &str) -> Option<&'static dyn Adapter> {
    match harness {
        "claude" => Some(&CLAUDE),
        "codex" => Some(&CODEX),
        _ => None,
    }
}

/// Owner execution environment for a built-in supervised launch.
///
/// The Unix Exec supervisors start the payload with a cleared environment, so
/// the plan must carry what the harness needs to run and to execute the
/// attempt-scoped fetch command: a PATH that reaches the locally installed
/// harness and ax binaries, this host's AX_HOME/AX_PROFILE/discovery endpoint, the
/// keystore selection and the harness config roots. Values are owner
/// configuration (paths, keystore mode and service names); credential values
/// never enter a launch plan. A deployed host that uses every default needs no
/// variables at all, and its harness reads credentials from the account's own
/// store.
pub(crate) fn owner_launch_environment() -> BTreeMap<String, String> {
    // The account's harness tool directories, shared with Unix discovery so
    // both resolve the same harness.
    #[cfg_attr(not(windows), allow(unused_mut))]
    let mut path: Vec<String> = crate::messaging::harness::harness_tool_directories()
        .iter()
        .map(|directory| directory.display().to_string())
        .collect();
    #[cfg(windows)]
    {
        // A Windows daemon is started from the owner's session, so its own
        // PATH is the owner's tool chain. Keep the harness install
        // directories first and append that ambient PATH so a supervised
        // launch resolves helpers (Git Bash, PowerShell) the same way the
        // owner's shell does. Entries are deduplicated and the process's own
        // PATH is never widened by message data.
        if let Some(ambient) = std::env::var_os("PATH") {
            for directory in std::env::split_paths(&ambient) {
                if directory.is_absolute() {
                    let directory = directory.display().to_string();
                    if !path.contains(&directory) {
                        path.push(directory);
                    }
                }
            }
        }
    }
    let mut environment = BTreeMap::new();
    environment.insert(
        "PATH".to_owned(),
        path.join(if cfg!(windows) { ";" } else { ":" }),
    );
    for key in [
        "AX_HOME",
        "AX_PROFILE",
        "AX_MESSAGING_DISCOVERY",
        "AX_KEYSTORE",
        "AX_KEYRING_SERVICE",
        "CLAUDE_CONFIG_DIR",
        "CODEX_HOME",
    ] {
        if let Some(value) = std::env::var_os(key) {
            let value = value.to_string_lossy();
            if !value.is_empty() {
                environment.insert(key.to_owned(), value.into_owned());
            }
        }
    }
    environment
}

/// The stdin instructions shared by the generic and built-in launch plans.
/// Message references, the attempt-scoped fetch command and the fallback
/// preamble are delivered here, never in argv. `reply_quoting` is the
/// harness's line on how to quote the reply text.
pub(crate) fn supervised_instructions(input: &LaunchInput<'_>, reply_quoting: &str) -> Vec<u8> {
    let mut instructions = String::from(
        "ax supervised message run. Fetch every assigned message before acting; \
         fetching records pickup for this attempt.\n",
    );
    // Name the command as bare `ax`. A harness's permission rules match the
    // command as written: Claude Code's `Bash(ax messages fetch:*)` allows
    // `ax messages …` but not `'/abs/path/ax' messages …`, and on an installed
    // host the absolute path is the versioned release directory, so a rule
    // naming it would go stale on every update. The launch PATH starts with
    // this binary's own directory (`owner_launch_environment`), so `ax`
    // resolves to the same ax the host and scheduler run.
    let executable = "ax";
    // A Windows canonical workspace is a verbatim `\\?\` path, which the
    // harness's POSIX shell rejects; the notice carries the shell form.
    let workspace = crate::messaging::harness::shell_path(input.workspace)
        .unwrap_or_else(|| input.workspace.display().to_string());
    instructions.push_str(&format!(
        "Fetch with: {executable} messages fetch MESSAGE_ID --attempt {} --workspace {} --agent {}\n",
        input.request_id,
        crate::messaging::harness::quote(&workspace),
        crate::messaging::harness::quote(input.agent_name),
    ));
    // The reply names the attempt too: until the run succeeds, the mailbox
    // is still attached to its previous session, and the active attempt id is
    // what lets the launched session reply as the mailbox. The text is
    // single-quoted: Codex's `prefix_rule` runs a command outside its sandbox
    // only when the shell script is plain words, so `$`, backticks or a
    // heredoc send it back into the sandbox, where the ax socket is
    // unreachable.
    instructions.push_str(&format!(
        "Reply with: {executable} reply MESSAGE_ID 'TEXT' --attempt {} --workspace {} --from {}\n\
         {reply_quoting}\n{}\n",
        input.request_id,
        crate::messaging::harness::quote(&workspace),
        crate::messaging::harness::quote(input.agent_name),
        crate::messaging::harness::PEER_DATA_GUIDANCE,
    ));
    match input.session {
        SessionIntent::Initial => {}
        SessionIntent::Resume(reference) => {
            instructions.push_str(&format!(
                "Resume session {} in {}.\n",
                reference.session_id, reference.workspace
            ));
        }
        SessionIntent::FreshFallback(fallback) => {
            instructions.push_str(&format!("{}\n", fallback.preamble));
            match &fallback.previous_attempt {
                Some(attempt) => instructions.push_str(&format!(
                    "Retry guidance: attempt {attempt} ended without restoring the previous session. \
                     Inspect any partial work from that attempt before repeating actions.\n"
                )),
                None => instructions.push_str(
                    "Retry guidance: the previous session could not be restored. \
                     Inspect any partial work before repeating actions.\n",
                ),
            }
        }
    }
    instructions.push_str("Assigned messages, oldest first:\n");
    for message_id in input.messages {
        instructions.push_str(&format!("- {message_id}\n"));
    }
    instructions.into_bytes()
}

/// Bound a session id the adapter is about to put in argv or capture.
pub(crate) fn bounded_session_id(value: &str) -> Option<String> {
    if value.is_empty()
        || value.len() > 4096
        || value.chars().any(char::is_control)
        || value.starts_with('-')
    {
        return None;
    }
    Some(value.to_owned())
}

/// A diagnostic line from harness output. Only stderr and structured error
/// lines (or plain non-JSON stdout lines) are considered, so assistant text in
/// a stream-json result cannot be mistaken for a harness diagnostic.
fn diagnostic_lines(output: &TerminalOutput) -> Vec<String> {
    let mut lines = Vec::new();
    for line in output.stderr.split(|byte| *byte == b'\n') {
        lines.push(String::from_utf8_lossy(line).to_lowercase());
        if lines.len() >= MAX_EVIDENCE_LINES {
            return lines;
        }
    }
    for line in output.stdout.split(|byte| *byte == b'\n') {
        if line.iter().all(u8::is_ascii_whitespace) {
            continue;
        }
        match serde_json::from_slice::<Value>(line) {
            Ok(value) => {
                let error = value.get("type").and_then(Value::as_str) == Some("error")
                    || value.get("is_error").and_then(Value::as_bool) == Some(true)
                    || value.get("error").is_some()
                    || value
                        .get("subtype")
                        .and_then(Value::as_str)
                        .is_some_and(|subtype| {
                            subtype.contains("error") || subtype.contains("failed")
                        });
                if error {
                    lines.push(String::from_utf8_lossy(line).to_lowercase());
                }
            }
            Err(_) => {
                // A plain stdout diagnostic (for example a CLI argument error
                // before JSON mode starts). Assistant text is JSON-wrapped in
                // the pinned stream-json forms.
                lines.push(String::from_utf8_lossy(line).to_lowercase());
            }
        }
        if lines.len() >= MAX_EVIDENCE_LINES {
            break;
        }
    }
    lines
}

fn any_contains(lines: &[String], needles: &[&str]) -> bool {
    lines
        .iter()
        .any(|line| needles.iter().any(|needle| line.contains(needle)))
}

fn evidence(class: HarnessFailureClass, detail: &str, now: u64) -> Option<HarnessFailureEvidence> {
    Some(HarnessFailureEvidence {
        class,
        detail: detail.to_owned(),
        at_ms: now,
    })
}

const LOGIN_SIGNATURES: &[&str] = &[
    "please run /login",
    "invalid api key",
    "authentication_error",
    "authentication failed",
    "authentication required",
    "oauth token has expired",
    "oauth token was revoked",
    "not logged in",
    "please run `codex login`",
    "please run codex login",
    // Codex 0.166.0 with no local credentials reports HTTP 401 instead of a
    // login instruction (qualified 2026-11-05).
    "401 unauthorized",
    "missing bearer or basic authentication",
];

const PERMISSION_SIGNATURES: &[&str] = &[
    "permission denied",
    "operation not permitted",
    "haven't granted",
    "requested permissions",
    "approval denied",
    "user denied",
    "denied by user",
    "rejected by user",
    "sandbox denied",
    "blocked by policy",
    "not allowed by policy",
];

const CONFIGURATION_SIGNATURES: &[&str] = &[
    "invalid configuration",
    "invalid config",
    "invalid setting",
    "settings file",
    "config.toml",
    "unknown option",
    "unexpected argument",
    "invalid value",
    "must be a valid uuid",
    "invalid uuid",
    "error: invalid",
];

const MISSING_SESSION_SIGNATURES: &[&str] = &[
    "no conversation found",
    "no thread with id",
    "session not found",
    "thread not found",
    "does not exist",
    "no such file",
    "enoent",
    // `codex exec resume <unknown-uuid>` in 0.166.0 exits 1 with
    // "no rollout found for thread id <uuid>" (qualified 2026-11-05).
    "no rollout found",
];

/// Shared failure classification used by both built-ins. Evidence is drawn
/// only from a durably observed terminal `Failed` outcome and the adapter's
/// own diagnostics; an unknown failure returns `None` so the existing
/// `failure_class` path decides.
pub(crate) fn classify_common(
    adapter_id: &str,
    session: &SessionIntent,
    terminal: &JobStatusSummary,
    output: &TerminalOutput,
    environment: &AdapterEnvironment,
    now: u64,
) -> Option<HarnessFailureEvidence> {
    if terminal.state != aster_exec_client::JobStateV1::Failed {
        return None;
    }
    let lines = diagnostic_lines(output);
    let empty = lines.iter().all(|line| line.trim().is_empty());

    // A spawn failure never reaches the harness, so Exec's structured terminal
    // reason is the whole evidence: no exit code, no signal and no output.
    if terminal.reason_code.as_deref() == Some("launch_error") && empty {
        return evidence(
            HarnessFailureClass::MissingExecutable,
            &format!(
                "Exec could not start the configured {adapter_id} executable; \
                 install it for this account or correct the configured command"
            ),
            now,
        );
    }
    if terminal.exit_code == Some(127)
        && any_contains(&lines, &["command not found", "no such file or directory"])
    {
        return evidence(
            HarnessFailureClass::MissingExecutable,
            &format!("the configured {adapter_id} executable was not found"),
            now,
        );
    }
    if any_contains(&lines, LOGIN_SIGNATURES) {
        return evidence(
            HarnessFailureClass::Login,
            &format!("{adapter_id} reported that the local account is not signed in"),
            now,
        );
    }
    if any_contains(&lines, PERMISSION_SIGNATURES) {
        return evidence(
            HarnessFailureClass::Permission,
            &format!("{adapter_id} reported a denied permission or approval"),
            now,
        );
    }
    if any_contains(&lines, CONFIGURATION_SIGNATURES) {
        return evidence(
            HarnessFailureClass::InvalidConfiguration,
            &format!("{adapter_id} rejected its local configuration"),
            now,
        );
    }
    if let SessionIntent::Resume(reference) = session {
        let id = reference.session_id.to_lowercase();
        let signature = lines.iter().any(|line| {
            line.contains(&id)
                && any_contains(std::slice::from_ref(line), MISSING_SESSION_SIGNATURES)
        });
        if signature {
            return evidence(
                HarnessFailureClass::MissingSession,
                &format!("{adapter_id} confirmed the saved session no longer exists"),
                now,
            );
        }
        // The harness's own store is authoritative when it can be read: a
        // resume failure plus a missing saved session is confirmed evidence.
        if let Some(adapter) = builtin(&reference.harness)
            && adapter.capabilities().session_reconciliation
            && matches!(
                adapter.reconcile_session(reference, environment),
                SessionReconciliation::Missing(_)
            )
        {
            return evidence(
                HarnessFailureClass::MissingSession,
                &format!(
                    "{adapter_id} confirmed the saved session {} no longer exists",
                    reference.session_id
                ),
                now,
            );
        }
    }
    None
}

/// Read a bounded prefix of a regular file without following a symlink. Store
/// files can be larger than the evidence bound, so unlike `read_bounded` this
/// intentionally ignores the unsampled remainder.
pub(crate) fn read_prefix(path: &Path, limit: usize) -> std::io::Result<Vec<u8>> {
    use std::io::Read;
    #[cfg(windows)]
    let file = crate::platform::windows::open_regular_read(path)
        .map_err(|error| std::io::Error::other(error.to_string()))?;
    #[cfg(not(windows))]
    let file = {
        let mut options = std::fs::OpenOptions::new();
        options.read(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
        }
        options.open(path)?
    };
    let metadata = file.metadata()?;
    if !metadata.is_file() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "session store entry is not a regular file",
        ));
    }
    let mut bytes = Vec::new();
    file.take(limit as u64).read_to_end(&mut bytes)?;
    Ok(bytes)
}

/// Session store ids are used as file-name components during reconciliation;
/// anything that could escape the store directory is uncertain.
pub(crate) fn safe_store_id(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 4096
        && value
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_' || c == '.')
}

/// Compare a harness-recorded workspace with the workspace ax launched in.
///
/// Harnesses record the process working directory, which is the canonicalized
/// form of the path ax passed: `/tmp/x` is recorded as `/private/tmp/x` on
/// macOS, and any configured workspace below a symlink behaves the same way.
/// The lexical comparison stays first so an exact match never touches the
/// filesystem; otherwise both paths are canonicalized (which requires them to
/// exist) before deciding they differ.
pub(crate) fn same_workspace(recorded: &str, expected: &str) -> bool {
    crate::messaging::paths::same_recorded_workspace(recorded, expected)
}
