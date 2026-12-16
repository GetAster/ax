#![deny(missing_docs)]
//! Versioned Exec v1 request and result types. IDs are not bearer authority.
//!
//! Byte fields (`stdin_bytes`, output chunk `bytes`) are standard base64
//! strings in JSON.

use serde::{Deserialize, Serialize};

/// Bound for one local helper or supervisor message: an encoded request
/// frame plus sealed launch metadata.
pub const MAX_LOCAL_MESSAGE_BYTES: usize = MAX_REQUEST_FRAME_BYTES + 256 * 1024;

/// RPC service name used to address Exec v1.
pub const SERVICE_NAME: &str = "aster.exec.Exec";
/// Wire version used in the RPC service descriptor.
pub const SERVICE_VERSION: u32 = 1;
/// Legacy finite timeout for explicit configurations; omitted requests have no deadline.
pub const DEFAULT_TIMEOUT_MS: u64 = 30 * 60 * 1_000;
/// Largest representable explicit deadline; hosts may impose a smaller ceiling.
pub const MAX_TIMEOUT_MS: u64 = u64::MAX;
/// Default output retention budget per job, in bytes.
pub const DEFAULT_OUTPUT_BYTES: u64 = 16 * 1024 * 1024;
/// Largest output retention budget a request may specify.
pub const MAX_OUTPUT_BYTES: u64 = 256 * 1024 * 1024;
/// Standard age-based retention window for captured output.
pub const OUTPUT_RETENTION_MS: u64 = 24 * 60 * 60 * 1_000;
/// Standard age-based retention window for request records.
pub const REQUEST_RETENTION_MS: u64 = 7 * 24 * 60 * 60 * 1_000;
/// Default interval before cancellation escalates to a forced stop.
pub const DEFAULT_CANCEL_GRACE_MS: u32 = 5_000;
/// Largest cancellation grace interval the protocol allows.
pub const MAX_CANCEL_GRACE_MS: u32 = 60_000;
/// How long a supervisor keeps draining inherited output after the direct child
/// exits. A descendant that holds the pipes or the payload cgroup past this
/// bound must not keep the job alive; the job finalizes and its retained output
/// is marked truncated when the pipes never reached EOF.
pub const OUTPUT_DRAIN_GRACE_MS: u64 = 2_000;
/// Largest byte budget for a page of retained output.
pub const MAX_PAGE_BYTES: u32 = 1024 * 1024;
/// Smallest byte budget for a page of retained output.
pub const MIN_PAGE_BYTES: u32 = 4096;
/// Largest decoded stdin payload allowed on an Exec request.
pub const MAX_STDIN_BYTES: usize = 1024 * 1024;
/// Maximum number of explicit environment overrides.
pub const MAX_ENV_ENTRIES: usize = 64;
/// Maximum combined UTF-8 size of environment keys and values.
pub const MAX_ENV_BYTES: usize = 128 * 1024;
/// Maximum combined UTF-8 size of the executable name and arguments.
pub const MAX_ARGV_BYTES: usize = 256 * 1024;
/// Bound on a request's raw content: identifiers, paths, argv, environment
/// and stdin.
pub const MAX_REQUEST_BYTES: usize = 2 * 1024 * 1024;
/// Bound on an encoded request frame. It covers base64 stdin and JSON string
/// escaping of up to six bytes per byte of argv and environment.
pub const MAX_REQUEST_FRAME_BYTES: usize = 4 * 1024 * 1024;
/// Output paging charges each chunk this much beyond its bytes, so a page's
/// encoded size stays within 4/3 of its byte budget however small its chunks.
pub const OUTPUT_CHUNK_OVERHEAD_BYTES: usize = 96;
/// Bound on an on-behalf-of chain's text; equals Aster's delegation
/// `MAX_CHAIN_BYTES`, which verification enforces again.
pub const MAX_ON_BEHALF_OF_CHAIN_BYTES: usize = 24 * 1024;
/// Domain separator for [`ExecRequestV1::on_behalf_digest`].
pub const REQUEST_DIGEST_DOMAIN: &[u8] = b"aster.exec.request.v1\0";

/// Serde adapters that carry bytes as standard base64 strings rather than
/// JSON number arrays, which cost up to four bytes per byte.
pub mod base64_bytes {
    use base64::Engine;
    use base64::engine::general_purpose::STANDARD;
    use serde::{Deserialize, Deserializer, Serializer, de::Error};

    /// Serialize required bytes as a standard base64 string.
    pub fn serialize<S: Serializer>(bytes: &[u8], serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&STANDARD.encode(bytes))
    }

    /// Decode a standard base64 string into required bytes.
    pub fn deserialize<'de, D: Deserializer<'de>>(deserializer: D) -> Result<Vec<u8>, D::Error> {
        let text = String::deserialize(deserializer)?;
        STANDARD.decode(text).map_err(D::Error::custom)
    }

    /// Serde helpers for optional byte fields, with absence encoded as null.
    pub mod option {
        use super::*;

        /// Serialize optional bytes as a base64 string or null.
        pub fn serialize<S: Serializer>(
            bytes: &Option<Vec<u8>>,
            serializer: S,
        ) -> Result<S::Ok, S::Error> {
            match bytes {
                Some(bytes) => super::serialize(bytes, serializer),
                None => serializer.serialize_none(),
            }
        }

        /// Decode a base64 string or null into optional bytes.
        pub fn deserialize<'de, D: Deserializer<'de>>(
            deserializer: D,
        ) -> Result<Option<Vec<u8>>, D::Error> {
            Option::<String>::deserialize(deserializer)?
                .map(|text| STANDARD.decode(text).map_err(D::Error::custom))
                .transpose()
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
/// Reference to an execution target advertised by the node.
pub struct TargetRefV1 {
    /// Stable identifier returned by the target listing.
    pub target_id: String,
}

#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
/// Operating system that runs the requested process.
pub enum TargetOsV1 {
    /// Linux process environment.
    Linux,
    /// macOS process environment.
    Macos,
    /// Windows process environment.
    Windows,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(tag = "kind", content = "name", rename_all = "snake_case")]
/// Execution environment advertised by a target.
pub enum TargetEnvironmentV1 {
    /// Runs directly on the target operating system.
    Native,
    /// Runs in the named Windows Subsystem for Linux distribution.
    WslDistribution(String),
    /// Uses an existing OCI container.
    ExecInsideOci,
    /// Starts an OCI container for each job.
    PerJobOci,
}

#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
/// Syntax used by the executable and working-directory paths.
pub enum PathFlavorV1 {
    /// POSIX paths, using forward-slash separators.
    Posix,
    /// Windows paths, including drive and UNC paths.
    Windows,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
/// Named execution profile and the guarantees it advertises.
pub struct AvailableProfileV1 {
    /// Profile name used when submitting a job.
    pub id: String,
    /// Execution conditions the target advertises for the profile.
    pub guarantees: GuaranteesV1,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
/// Backend status, available execution profiles and target limits.
pub struct TargetCapabilitiesV1 {
    /// Identifier used to submit work to this target.
    pub target_id: String,
    /// Identity of the node that serves the target.
    pub node_id: String,
    /// Operating system where the payload runs.
    pub os: TargetOsV1,
    /// Machine architecture of the process environment.
    pub architecture: String,
    /// Execution environment associated with the target.
    pub environment: TargetEnvironmentV1,
    /// Path syntax accepted by the target.
    pub path_flavor: PathFlavorV1,
    /// Operator-facing name for the target execution account.
    pub account_alias: String,
    /// Operating-system identity of the execution account.
    pub os_principal: String,
    /// Profiles the caller may request, with their advertised guarantees.
    pub profiles: Vec<AvailableProfileV1>,
    /// Identifiers of additional execution capabilities exposed by the target.
    pub adapters: Vec<String>,
    /// Zero means no execution deadline ceiling.
    pub max_execution_timeout_ms: u64,
    /// Largest output retention budget accepted by this backend.
    pub max_output_bytes: u64,
    /// Largest decoded stdin payload accepted by this backend.
    pub max_stdin_bytes: u64,
    /// How long request records are kept before age-based pruning. Zero means
    /// the backend applies no age-based pruning and records are retained until
    /// removed by other means; callers must not assume a fixed horizon.
    pub request_retention_ms: u64,
    /// How long output records are kept before age-based pruning. Zero means
    /// the backend applies no age-based pruning.
    pub output_retention_ms: u64,
    /// Whether the backend reports that it can admit work.
    pub backend_ready: bool,
    /// Reported reason the backend cannot admit work, when available.
    pub unavailable_reason: Option<String>,
    /// The release of the software serving this target, such as the ax
    /// version of an ax host. Absent from hosts that predate the field.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub runner_version: Option<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
/// Request to execute one program through an authorized target.
pub struct ExecRequestV1 {
    /// Caller-generated UUID. Reuse the same UUID and request for an exact retry.
    pub request_id: String,
    /// Target selected from the host’s advertised execution targets.
    pub target_id: String,
    /// Requested execution profile. Omission selects the target’s default.
    pub profile: Option<String>,
    /// Working directory expressed in the target’s path syntax.
    pub cwd: String,
    /// Program to start. The target resolves it under its execution policy.
    pub executable: String,
    /// Arguments passed to the executable, excluding the executable itself.
    pub argv: Vec<String>,
    /// Explicit environment additions and replacements supplied to the job.
    pub environment_overrides: std::collections::BTreeMap<String, String>,
    #[serde(default, with = "base64_bytes::option")]
    /// Optional input bytes delivered to the payload before closing stdin.
    pub stdin_bytes: Option<Vec<u8>>,
    /// None runs until completion/cancellation, subject to owner/grant ceilings.
    pub execution_timeout_ms: Option<u64>,
    /// Optional retained-output budget. Omission uses the backend default.
    pub output_limit_bytes: Option<u64>,
    /// Submit for another principal under its Exec grant, narrowed by an
    /// action chain the principal (or its delegate) issued to this caller.
    /// Absent means the caller submits under its own grant.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub on_behalf_of: Option<OnBehalfOfV1>,
}

/// The principal whose grant applies and the action chain that lets the
/// authenticated caller use it. `principal` only selects which grant to
/// read; the chain must be anchored at that key or the request is denied.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct OnBehalfOfV1 {
    /// Principal node identity: 64 lowercase hex characters.
    pub principal: String,
    /// Action chain text, `aster-chain-v1~<leaf>~...~<top>`: the leaf names
    /// the caller and the top link is issued by `principal`.
    pub chain: String,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
/// Retained job reference returned after the service accepts a request.
pub struct JobRefV1 {
    /// Job identifier assigned by the service.
    pub job_id: String,
    /// Execution target that owns the job.
    pub target_id: String,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
/// Read a bounded page from a job’s retained output.
pub struct OutputRequestV1 {
    /// Job whose stdout and stderr are requested.
    pub job: JobRefV1,
    /// First output sequence to read, starting at zero.
    pub cursor: u64,
    /// Requested page budget in bytes, including per-chunk overhead.
    pub max_bytes: u32,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
/// Subscribe to a job’s state changes and retained output.
pub struct WatchRequestV1 {
    /// Job to observe.
    pub job: JobRefV1,
    /// First output sequence to request, starting at zero.
    pub cursor: u64,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
/// Ask the service to stop an accepted job.
pub struct CancelRequestV1 {
    /// Job to cancel.
    pub job: JobRefV1,
    /// Optional time before escalation, in milliseconds.
    pub grace_ms: Option<u32>,
}

#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
/// Lifecycle state reported by the execution backend.
pub enum JobStateV1 {
    /// The request has been durably accepted.
    Accepted,
    /// The supervisor is launching the payload.
    Starting,
    /// The payload was launched and has no terminal outcome yet.
    Running,
    /// The payload completed successfully.
    Succeeded,
    /// The payload or its launch failed.
    Failed,
    /// The job was stopped by cancellation.
    Cancelled,
    /// The execution deadline ended the job.
    TimedOut,
    /// The backend can no longer establish the payload’s outcome.
    Lost,
}

impl JobStateV1 {
    /// Return whether this state ends the job lifecycle.
    pub fn is_terminal(self) -> bool {
        matches!(
            self,
            Self::Succeeded | Self::Failed | Self::Cancelled | Self::TimedOut | Self::Lost
        )
    }

    /// Check whether a change to the next state is valid.
    pub fn can_transition_to(self, next: Self) -> bool {
        matches!(
            (self, next),
            (Self::Accepted, Self::Starting | Self::Failed | Self::Lost)
                | (Self::Starting, Self::Running | Self::Failed | Self::Lost)
                | (
                    Self::Running,
                    Self::Succeeded | Self::Failed | Self::Cancelled | Self::TimedOut | Self::Lost
                )
        )
    }
}

#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
/// Captured standard stream that produced an output chunk.
pub enum OutputStreamV1 {
    /// The process’s standard output.
    Stdout,
    /// The process’s standard error.
    Stderr,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
/// One retained output fragment in the job’s sequence.
pub struct OutputChunkV1 {
    /// Zero-based output sequence across both captured streams.
    pub sequence: u64,
    /// Stream from which the fragment was captured.
    pub stream: OutputStreamV1,
    #[serde(with = "base64_bytes")]
    /// Raw output bytes, encoded as standard base64 in JSON.
    pub bytes: Vec<u8>,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
/// Page of retained output and the cursor needed to continue reading.
pub struct OutputPageV1 {
    /// Output fragments in sequence order.
    pub chunks: Vec<OutputChunkV1>,
    /// First output sequence to request on the next page.
    pub next_cursor: u64,
    /// Whether the retained output is incomplete.
    pub truncated: bool,
    /// Whether no further output remains to be read from this job.
    pub eof: bool,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
/// Acknowledgement of a cancellation request.
pub struct CancelReceiptV1 {
    /// Job addressed by the request.
    pub job: JobRefV1,
    /// Receipt time in milliseconds since the Unix epoch.
    pub accepted_at_ms: u64,
    /// Whether the job had already ended when cancellation was requested.
    pub already_terminal: bool,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(tag = "kind", content = "value", rename_all = "snake_case")]
/// Event delivered by the watch stream.
pub enum JobEventV1 {
    /// A sequenced fragment of captured stdout or stderr.
    OutputChunk(OutputChunkV1),
    /// A job status snapshot carrying its current state and output cursor.
    StateChanged(Box<JobStatusV1>),
}

#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
/// Network access enforced by the execution profile.
pub enum NetworkGuaranteeV1 {
    /// Uses the execution account’s network access.
    Inherited,
    /// Blocks network access.
    Denied,
    /// Allows network access only through the identified proxy.
    ProxyOnly,
}

#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
/// Filesystem access enforced by the execution profile.
pub enum FilesystemGuaranteeV1 {
    /// Uses the execution account’s filesystem permissions.
    Inherited,
    /// Limits filesystem access under the identified policy.
    Allowlist,
}

#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
/// Mechanism for supervising the payload and its descendants.
pub enum DescendantScopeV1 {
    /// Supervision through a Linux control group.
    Cgroup,
    /// Supervision through a Windows Job Object.
    JobObject,
    /// Supervision through the containing runtime unit.
    Container,
    /// Best-effort process group and subreaper tracking.
    ProcessGroupSubreaperBestEffort,
    /// Best-effort process group tracking.
    ProcessGroupBestEffort,
}

#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
/// Events the backend claims a running job can survive.
pub enum RestartSurvivalV1 {
    /// The backend advertises no survival guarantee.
    None,
    /// The job can outlive the submitting client’s connection.
    ClientDisconnect,
    /// The job can outlive a restart of the Exec API process.
    ApiRestart,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
/// Resource ceilings applied by the supervisor, when configured.
pub struct ResourceLimitsV1 {
    /// CPU time budget in milliseconds per second.
    pub cpu_millis_per_second: Option<u32>,
    /// Memory budget in bytes.
    pub memory_bytes: Option<u64>,
    /// Maximum number of processes or tasks allowed by the backend.
    pub processes: Option<u32>,
    /// Maximum file size in bytes where enforced.
    pub file_bytes: Option<u64>,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
/// Execution guarantees selected for a profile or recorded on a job.
pub struct GuaranteesV1 {
    /// Name of the resolved execution profile.
    pub profile: String,
    /// Name of the backend implementing the guarantees.
    pub provider: String,
    /// Network policy applied to the payload.
    pub network: NetworkGuaranteeV1,
    /// Identifier of the selected network proxy, where applicable.
    pub proxy_id: Option<String>,
    /// Filesystem policy applied to the payload.
    pub filesystem: FilesystemGuaranteeV1,
    /// Identifier of the selected filesystem policy, where applicable.
    pub filesystem_policy_id: Option<String>,
    /// Operating-system identity under which the payload runs.
    pub execution_identity: String,
    /// Resource ceilings enforced by this profile.
    pub resource_limits: ResourceLimitsV1,
    /// How the backend supervises and stops descendants.
    pub descendant_scope: DescendantScopeV1,
    /// Which disconnect or restart events the job can survive.
    pub restart_survival: RestartSurvivalV1,
}

/// `reason_code` for a payload whose process exited on its own with a zero
/// status. The supervisors stamp this and `REASON_NONZERO_EXIT` on terminal
/// status; ax's messaging layer keys its retry classification off the same
/// vocabulary, so the strings live in the contract once rather than as
/// literals at each emit and match site.
pub const REASON_NORMAL_EXIT: &str = "exited";

/// `reason_code` for a payload whose process exited on its own with a
/// non-zero status.
pub const REASON_NONZERO_EXIT: &str = "nonzero_exit";

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
/// Current or terminal job state, as reported by the supervising backend.
pub struct JobStatusV1 {
    /// Reference used for subsequent observation and cancellation.
    pub job: JobRefV1,
    /// Current lifecycle state.
    pub state: JobStateV1,
    /// The authenticated submitter, who may observe and cancel the job.
    pub caller_id: String,
    /// For an on-behalf-of submission, the principal whose grant the job runs
    /// under. Its revocation cancels the job.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub principal_id: Option<String>,
    /// Target determined at admission.
    pub resolved_target: String,
    /// Operating-system identity selected for the payload.
    pub execution_identity: String,
    /// Time of acceptance in milliseconds since the Unix epoch.
    pub accepted_at_ms: u64,
    /// Time the payload started, when known, in Unix milliseconds.
    pub started_at_ms: Option<u64>,
    /// Time the job ended, when known, in Unix milliseconds.
    pub finished_at_ms: Option<u64>,
    /// Process exit code, when one was reported.
    pub exit_code: Option<i32>,
    /// Termination signal, when reported by the platform.
    pub signal: Option<i32>,
    /// Machine-readable terminal classification. A payload that exits on its
    /// own is stamped [`REASON_NORMAL_EXIT`] or [`REASON_NONZERO_EXIT`];
    /// supervisor-decided outcomes carry their own reasons (`cancelled`,
    /// `deadline`, `lifetime_helper_lost`, ...). Some platforms leave it
    /// empty for a plain process exit.
    pub reason_code: Option<String>,
    /// Next sequence after the output the backend has accounted for.
    pub output_cursor: u64,
    /// Execution guarantees recorded for this job.
    pub guarantees: GuaranteesV1,
}

#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
/// Stable application error code returned by Exec v1.
pub enum ExecErrorCodeV1 {
    /// Request syntax, fields or bounds are invalid.
    InvalidArgument,
    /// The service could not establish the caller’s identity.
    Unauthenticated,
    /// An authenticated caller lacks the required authority.
    PermissionDenied,
    /// The authorization policy could not be consulted.
    PolicyUnavailable,
    /// The requested execution target is unavailable.
    TargetUnavailable,
    /// The requested profile cannot be used on the target.
    ProfileUnavailable,
    /// The backend does not implement the requested operation.
    UnsupportedOperation,
    /// The requested program could not be resolved or opened.
    ExecutableNotFound,
    /// The target cannot use the requested working directory.
    CwdInvalid,
    /// An admission, storage or supervision capacity limit was reached.
    ResourceExhausted,
    /// The operation exceeded its allotted deadline.
    DeadlineExceeded,
    /// The request ID already names a different submission.
    RequestConflict,
    /// No accessible job matches the reference.
    JobNotFound,
    /// The requested output cursor precedes the retained window.
    OutputExpired,
    /// The required audit sink is unavailable.
    AuditUnavailable,
    /// The process supervisor could not be reached.
    SupervisorUnavailable,
    /// The execution backend reported an operation failure.
    BackendFailure,
    /// The service failed to fulfill its internal contract.
    Internal,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
/// Typed application error safe to return over the Exec RPC boundary.
pub struct ExecErrorV1 {
    /// Stable category for programmatic error handling.
    pub code: ExecErrorCodeV1,
    /// Diagnostic text intended for the caller.
    pub safe_message: String,
    /// Related submission request ID, if present.
    pub request_id: Option<String>,
    /// Related retained job ID, if present.
    pub job_id: Option<String>,
    /// Whether the service indicates a repeat of the operation might succeed.
    pub retryable: bool,
    /// Suggested wait before a retry, in milliseconds, when supplied.
    pub retry_after_ms: Option<u64>,
}

impl ExecErrorV1 {
    /// Construct a non-retryable invalid-argument error without identifiers.
    pub fn invalid(message: impl Into<String>) -> Self {
        Self {
            code: ExecErrorCodeV1::InvalidArgument,
            safe_message: message.into(),
            request_id: None,
            job_id: None,
            retryable: false,
            retry_after_ms: None,
        }
    }
}

impl std::fmt::Display for ExecErrorV1 {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{:?}: {}", self.code, self.safe_message)
    }
}
impl std::error::Error for ExecErrorV1 {}

impl ExecRequestV1 {
    /// Validate identifiers, syntax and protocol bounds before submission.
    pub fn validate(&self) -> Result<(), ExecErrorV1> {
        if uuid::Uuid::parse_str(&self.request_id).is_err()
            || self.target_id.is_empty()
            || self.executable.is_empty()
            || self.cwd.is_empty()
        {
            return Err(ExecErrorV1::invalid("missing or invalid required field"));
        }
        if self
            .execution_timeout_ms
            .is_some_and(|timeout| timeout < 1_000)
            || self.output_limit_bytes.unwrap_or(DEFAULT_OUTPUT_BYTES) > MAX_OUTPUT_BYTES
            || self
                .stdin_bytes
                .as_ref()
                .is_some_and(|v| v.len() > MAX_STDIN_BYTES)
            || self.environment_overrides.len() > MAX_ENV_ENTRIES
        {
            return Err(ExecErrorV1::invalid("request exceeds v1 limits"));
        }
        if let Some(on_behalf) = &self.on_behalf_of
            && (on_behalf.principal.len() != 64
                || !on_behalf
                    .principal
                    .bytes()
                    .all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f'))
                || on_behalf.chain.is_empty()
                || on_behalf.chain.len() > MAX_ON_BEHALF_OF_CHAIN_BYTES)
        {
            return Err(ExecErrorV1::invalid("invalid on-behalf-of authority"));
        }
        let env_bytes: usize = self
            .environment_overrides
            .iter()
            .map(|(key, value)| key.len() + value.len())
            .sum();
        let argv_bytes: usize =
            self.executable.len() + self.argv.iter().map(String::len).sum::<usize>();
        let request_bytes = self.request_id.len()
            + self.target_id.len()
            + self.profile.as_ref().map_or(0, String::len)
            + self.cwd.len()
            + env_bytes
            + argv_bytes
            + self.stdin_bytes.as_ref().map_or(0, Vec::len)
            + self.on_behalf_of.as_ref().map_or(0, |on_behalf| {
                on_behalf.principal.len() + on_behalf.chain.len()
            });
        if env_bytes > MAX_ENV_BYTES
            || argv_bytes > MAX_ARGV_BYTES
            || request_bytes > MAX_REQUEST_BYTES
            || self.environment_overrides.iter().any(|(key, value)| {
                key.is_empty() || key.contains('=') || key.contains('\0') || value.contains('\0')
            })
            || self.executable.contains('\0')
            || self.cwd.contains('\0')
            || self.argv.iter().any(|arg| arg.contains('\0'))
        {
            return Err(ExecErrorV1::invalid("invalid or oversized request fields"));
        }
        Ok(())
    }

    /// Submit for `principal` under the action chain it (or its delegate)
    /// issued to the submitting node.
    pub fn on_behalf(mut self, principal: impl Into<String>, chain: impl Into<String>) -> Self {
        self.on_behalf_of = Some(OnBehalfOfV1 {
            principal: principal.into(),
            chain: chain.into(),
        });
        self
    }

    /// The digest an action link's `request` claim binds, so a principal can
    /// authorize exactly one request: BLAKE3 over `"aster.exec.request.v1\0"`
    /// followed by the compact `serde_json` encoding of the request exactly as
    /// the client sends it, without `on_behalf_of`. That encoding has fields
    /// in declaration order, `null` for absent options, sorted environment
    /// keys and stdin as standard base64. The server computes it before
    /// resolving defaults, so a client digests the same field values it
    /// submits, including `request_id`.
    pub fn on_behalf_digest(&self) -> Result<[u8; 32], ExecErrorV1> {
        let mut unsigned = self.clone();
        unsigned.on_behalf_of = None;
        let bytes = serde_json::to_vec(&unsigned)
            .map_err(|_| ExecErrorV1::invalid("invalid request encoding"))?;
        let mut hasher = blake3::Hasher::new();
        hasher.update(REQUEST_DIGEST_DOMAIN);
        hasher.update(&bytes);
        Ok(*hasher.finalize().as_bytes())
    }

    /// Validate and hash the request with its resolved profile for exact-retry comparison.
    pub fn canonical_digest(&self, resolved_profile: &str) -> Result<[u8; 32], ExecErrorV1> {
        self.validate()?;
        let mut canonical = self.clone();
        canonical.profile = Some(resolved_profile.to_owned());
        let bytes = serde_json::to_vec(&canonical)
            .map_err(|_| ExecErrorV1::invalid("invalid request encoding"))?;
        Ok(*blake3::hash(&bytes).as_bytes())
    }
}
