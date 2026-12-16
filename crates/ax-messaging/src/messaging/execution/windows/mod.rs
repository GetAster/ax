//! Native Windows execution backend with a detached supervisor for each job.
//!
//! The supervisor is this same binary's hidden `internal windows-supervisor`
//! entry point. It owns the payload process, a kill-on-close Windows Job
//! Object, stdout/stderr capture and cancellation, and writes a small durable
//! job directory:
//!
//! ```text
//! <state>/local-exec/jobs/<request-id>/
//!   spec.json        request, caller and target written before the spawn
//!   supervisor.json  supervisor process identity written after the spawn
//!   status.json      atomically replaced job status
//!   output.log       checksummed append-only stdout/stderr frames
//!   cancel.json      cancellation request observed by the supervisor
//!   supervisor.log   supervisor diagnostics
//!   audit-outcome.json  terminal `exec.outcome.v1` record (any terminal
//!                       observation, including a synthesised Lost)
//!   audit-outcome.acked durable-admission marker written by the audit consumer
//! ```
//!
//! The supervisor survives a daemon restart; the payload stays in its Job
//! Object and is terminated by the OS when the last job handle closes, so an
//! abandoned run never executes unobserved. Only process state is recorded
//! here: a running Exec job is not messaging pickup, and no message is fetched
//! by this module.
//!
//! Admission: a [`WindowsExecutionTarget`] is constructible only from a
//! root-signed, active registration grant naming this node. The caller and
//! target it binds are that node identity, and every request must name the
//! same target with no on-behalf-of authority. This is the local authority the
//! Windows host configuration carries; it is not an `ExecGrantV1` and does not
//! claim the Unix Exec service's grant admission.
//!
//! Limits and guarantees: no CPU, memory or process quota is applied, network
//! and filesystem access are inherited from the daemon account, and the
//! descendant scope is a Job Object assigned immediately after the payload
//! spawn (a descendant created in that interval can escape). Cancellation and
//! the execution deadline terminate the whole job; Windows has no portable
//! graceful signal for a console harness.

use aster_exec::contract::{
    AvailableProfileV1, DEFAULT_OUTPUT_BYTES, DescendantScopeV1, FilesystemGuaranteeV1,
    GuaranteesV1, MAX_CANCEL_GRACE_MS, MAX_OUTPUT_BYTES, MAX_PAGE_BYTES, MAX_STDIN_BYTES,
    NetworkGuaranteeV1, PathFlavorV1, ResourceLimitsV1, RestartSurvivalV1, TargetCapabilitiesV1,
    TargetEnvironmentV1, TargetOsV1,
};
use aster_exec::service::ExecAudit;
use aster_exec::unix_millis as now_ms;
use aster_exec_client::{
    CancelReceiptV1, ExecRequestV1, JobRefV1, JobStateV1, JobStatusV1, OutputPageV1,
};
use async_trait::async_trait;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::ffi::OsString;
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use super::{
    BackendFailure, BackendFailureKind, BackendResult, ExecBackend, FollowOutcome, FollowReason,
    RecoveryOutcome,
};
use crate::messaging::keys::PublicKey;
use crate::messaging::provisioning::{SignedGrant, validate as validate_grant};
use crate::platform::principal::PlatformPrincipal;

pub mod exec_runtime;
mod outcome;
pub mod supervisor;

/// Durable layout revision for the job directory.
pub(super) const JOB_LAYOUT_VERSION: u32 = 1;
pub(super) const SPEC_FILE: &str = "spec.json";
pub(super) const SUPERVISOR_FILE: &str = "supervisor.json";
pub(super) const STATUS_FILE: &str = "status.json";
pub(super) const OUTPUT_FILE: &str = "output.log";
pub(super) const CANCEL_FILE: &str = "cancel.json";
pub(super) const SUPERVISOR_LOG_FILE: &str = "supervisor.log";

/// Largest accepted spec or status file. Both are small JSON records; stdin
/// itself is carried inside the spec and is bounded by the Exec contract.
const MAX_SPEC_BYTES: u64 = 2 * 1024 * 1024;
const MAX_STATUS_BYTES: u64 = 256 * 1024;

/// How long a submission waits for the supervisor's first status. The
/// supervisor reports only after the payload spawn outcome is known, so a
/// timeout means the outcome is genuinely unconfirmed.
const SUBMIT_READY_TIMEOUT: Duration = Duration::from_secs(10);
const SUBMIT_POLL_INTERVAL: Duration = Duration::from_millis(25);
const FOLLOW_POLL_INTERVAL: Duration = Duration::from_millis(50);

/// Output frames use the shared `aster_exec::spool` framing, so the Exec
/// service, the Unix supervisors and this backend read and write one format.
pub(super) const MAX_FRAME_BYTES: usize = aster_exec::spool::MAX_FRAME_BYTES;

/// The request and admission evidence a supervisor needs. It is written
/// before the payload spawn and is the record `recover_exact` consults.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct SupervisorSpec {
    pub(super) version: u32,
    pub(super) job: JobRefV1,
    pub(super) caller_id: String,
    pub(super) execution_identity: String,
    pub(super) accepted_at_ms: u64,
    pub(super) request: ExecRequestV1,
}

impl SupervisorSpec {
    fn output_limit(&self) -> u64 {
        self.request
            .output_limit_bytes
            .unwrap_or(DEFAULT_OUTPUT_BYTES)
            .min(MAX_OUTPUT_BYTES)
    }
}

/// The supervisor's own process identity. The creation time is compared with
/// the live process so a restarted host never mistakes PID reuse for a running
/// supervision.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct SupervisorIdentity {
    pub(super) version: u32,
    pub(super) pid: u32,
    /// Milliseconds since the Unix epoch; zero when the platform query failed.
    pub(super) started_at_ms: u64,
}

/// The durable status record. It is replaced atomically, so readers never see
/// a half-written document.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct StatusFile {
    pub(super) version: u32,
    pub(super) job: JobStatusV1,
    pub(super) output_truncated: bool,
    pub(super) supervisor: SupervisorIdentity,
}

/// How the backend starts a supervisor. Production re-executes this binary's
/// hidden internal command; tests point the same protocol at the test binary.
#[derive(Clone, Debug)]
pub(super) enum SupervisorLaunch {
    /// `ax internal windows-supervisor --spec <path>`.
    Ax,
    /// Program plus argument prefix; the spec path is appended last.
    Program {
        program: PathBuf,
        args: Vec<OsString>,
    },
}

/// How often the messaging class reconciles retained terminal outcomes. It
/// matches the Exec v1 service's reconciliation interval: the messaging class
/// has no maintain loop of its own, so this sweep stands in for it.
const MESSAGING_AUDIT_SWEEP_INTERVAL: Duration = Duration::from_secs(10);

/// One authorized Windows local execution target.
pub struct WindowsExecutionTarget {
    pub(crate) caller: String,
    pub(crate) target: String,
    backend: WindowsExecBackend,
}

impl WindowsExecutionTarget {
    /// Compose the target from the host's verified registration grant.
    ///
    /// The grant is re-authenticated here rather than trusted from the caller,
    /// and only an active grant naming this node can produce a target. The
    /// caller and target are therefore the root-authorized node identity, not
    /// a string supplied by a caller.
    ///
    /// `audit` is the durable sink this supervision class owns. The messaging
    /// class has no Exec v1 service, so nothing else drains its terminal
    /// outcomes; the composition layer supplies the same local audit the
    /// owner-side Unix target composes, keeping the audit module an owner of
    /// the composition edge rather than a dependency of messaging.
    pub fn open(
        state_directory: &Path,
        root: PublicKey,
        node: PublicKey,
        grant: &SignedGrant,
        principal: &PlatformPrincipal,
        audit: Arc<dyn ExecAudit>,
    ) -> std::result::Result<Self, String> {
        Self::open_inner(
            state_directory,
            root,
            node,
            grant,
            principal,
            SupervisorLaunch::Ax,
            audit,
        )
    }

    fn open_inner(
        state_directory: &Path,
        root: PublicKey,
        node: PublicKey,
        grant: &SignedGrant,
        principal: &PlatformPrincipal,
        launch: SupervisorLaunch,
        audit: Arc<dyn ExecAudit>,
    ) -> std::result::Result<Self, String> {
        let account_alias = principal
            .windows_sid()
            .ok_or_else(|| {
                "Windows local execution requires a Windows account principal".to_string()
            })?
            .to_owned();
        validate_grant(grant, root.0, node.0, None)
            .map_err(|error| format!("registration grant unavailable: {error}"))?;
        let directory = state_directory.join("local-exec");
        crate::platform::windows::create_private_directory(&directory)
            .map_err(|error| format!("local execution directory unavailable: {error}"))?;
        crate::platform::windows::verify_private_directory(&directory)
            .map_err(|error| format!("local execution directory must be private: {error}"))?;
        let jobs = directory.join("jobs");
        crate::platform::windows::create_private_directory(&jobs)
            .map_err(|error| format!("local execution jobs directory unavailable: {error}"))?;
        crate::platform::windows::verify_private_directory(&jobs)
            .map_err(|error| format!("local execution jobs directory must be private: {error}"))?;
        let identity = hex::encode(node.0);
        let backend = WindowsExecBackend::new(
            jobs,
            identity.clone(),
            identity.clone(),
            account_alias,
            launch,
            Some(audit),
        );
        Ok(Self {
            caller: identity.clone(),
            target: identity,
            backend,
        })
    }

    /// Reconcile retained audit outcomes and keep publishing them while the
    /// messaging scheduler owns this local target.
    pub async fn start_audit_sweep(&self) -> super::LocalTargetHandle {
        let backend = self.backend();
        if let Err(failure) = backend.reconcile_audit_outcomes().await {
            eprintln!(
                "ax Windows host: messaging audit reconciliation failed: {}",
                failure.message
            );
        }
        let sweeper = backend.clone();
        tokio::spawn(async move {
            // A persistent fault (unreadable directory, full disk) repeats on
            // every pass; report the change, not the repetition.
            let mut last_reported: Option<String> = None;
            loop {
                tokio::time::sleep(MESSAGING_AUDIT_SWEEP_INTERVAL).await;
                if let Err(failure) = sweeper.reconcile_audit_outcomes().await {
                    let message = format!("{}: {}", failure.code, failure.message);
                    if last_reported.as_deref() != Some(message.as_str()) {
                        eprintln!(
                            "ax Windows host: messaging audit reconciliation failed: {message}"
                        );
                        last_reported = Some(message);
                    }
                } else {
                    last_reported = None;
                }
            }
        });
        super::LocalTargetHandle {
            backend: Arc::new(backend),
            caller: self.caller.clone(),
            target: self.target.clone(),
        }
    }

    /// A backend value bound to this target.
    pub(crate) fn backend(&self) -> WindowsExecBackend {
        self.backend.clone()
    }
}

/// The composed Windows Exec backend. It holds no live process state: every
/// observation comes from the durable job directory, so a restarted daemon can
/// recover the same job.
#[derive(Clone)]
pub(crate) struct WindowsExecBackend {
    jobs: PathBuf,
    caller: String,
    target: String,
    execution_identity: String,
    launch: SupervisorLaunch,
    /// The durable audit sink for this supervision class, when the class owns
    /// one. The host composition supplies it for the messaging target: nothing
    /// else drains that job root, so a terminal status must be admitted here
    /// before it leaves. The Exec v1 runtime leaves this unset — its service
    /// admits and acknowledges through `survey`/`ack_outcome` instead, and
    /// admitting twice would duplicate the audit.
    audit: Option<Arc<dyn ExecAudit>>,
    /// Per-job output readers. Each reader keeps the frame offsets it has
    /// already scanned, so serving pages does not rescan the file from frame
    /// zero on every call.
    output_readers: Arc<Mutex<HashMap<PathBuf, aster_exec::spool::SpoolReader>>>,
    /// Serializes the publish-admit-acknowledge sequence. The audit sweep is a
    /// second observer of the same job root, so a caller observation and a
    /// sweep pass can race on one terminal status; without this lock both
    /// could read the outcome before either acknowledges it and admit the
    /// event twice.
    terminal_admission: Arc<tokio::sync::Mutex<()>>,
}

impl WindowsExecBackend {
    pub(super) fn new(
        jobs: PathBuf,
        caller: String,
        target: String,
        execution_identity: String,
        launch: SupervisorLaunch,
        audit: Option<Arc<dyn ExecAudit>>,
    ) -> Self {
        Self {
            jobs,
            caller,
            target,
            execution_identity,
            launch,
            audit,
            output_readers: Arc::new(Mutex::new(HashMap::new())),
            terminal_admission: Arc::new(tokio::sync::Mutex::new(())),
        }
    }

    fn failure(
        kind: BackendFailureKind,
        code: &str,
        message: impl Into<String>,
        job_id: Option<&str>,
        retryable: bool,
    ) -> BackendFailure {
        BackendFailure {
            kind,
            code: code.into(),
            message: message.into(),
            request_id: job_id.map(str::to_owned),
            job_id: job_id.map(str::to_owned),
            retryable,
        }
    }

    fn unresolved(code: &str, message: impl Into<String>) -> BackendFailure {
        Self::failure(BackendFailureKind::Unresolved, code, message, None, true)
    }

    fn not_launched(code: &str, message: impl Into<String>) -> BackendFailure {
        Self::failure(BackendFailureKind::NotLaunched, code, message, None, true)
    }

    /// Serve one output page through the shared spool reader. The reader is
    /// kept per job so each frame is scanned once for its byte offset; a page
    /// at cursor N seeks straight to that frame instead of walking every
    /// earlier one. A concurrent supervisor append is picked up by `refresh`,
    /// and a torn tail stays unpublished until the writer completes it.
    fn read_output_page(
        &self,
        paths: &JobPaths,
        cursor: u64,
        max_bytes: u32,
        terminal: bool,
        truncated: bool,
    ) -> io::Result<OutputPageV1> {
        let mut readers = crate::platform::unpoisoned(self.output_readers.lock());
        if !readers.contains_key(&paths.output) {
            // Readers only exist for retained jobs; bound the cache without
            // depending on a retention hook this backend does not own.
            if readers.len() >= 256 {
                readers.clear();
            }
            let file = crate::platform::windows::open_private_read(&paths.output)
                .map_err(|error| io::Error::new(io::ErrorKind::NotFound, error.to_string()))?;
            // The supervisor's retention window is the job's configured
            // output limit; the retained request is the durable record of it.
            // Evicted frames stay in the file until the supervisor compacts,
            // so the reader needs the same cap to publish the same window.
            // When the spec cannot be read there is no honest window: the
            // default cap both drops retained output (a configured limit
            // above it) and publishes beyond the limit (a configured limit
            // below it), and a cached guess would pin the wrong window for
            // the rest of the process. Fail the page instead; the next read
            // retries the spec before a reader is cached.
            let Some(limit) = self.read_spec(paths).map(|spec| spec.output_limit()) else {
                return Err(io::Error::other(
                    "the retained job spec is unreadable, so the retention window cannot be determined",
                ));
            };
            readers.insert(
                paths.output.clone(),
                aster_exec::spool::SpoolReader::open(file, limit)?,
            );
        }
        let reader = readers
            .get_mut(&paths.output)
            .expect("reader inserted above");
        reader.refresh()?;
        reader.page(cursor, max_bytes, terminal, truncated)
    }

    fn paths(&self, job_id: &str) -> BackendResult<JobPaths> {
        if job_id.is_empty()
            || job_id.len() > 128
            || !job_id
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-' || byte == b'_')
        {
            return Err(Self::failure(
                BackendFailureKind::NotLaunched,
                "invalid_argument",
                "execution job identity is not a safe path component",
                None,
                false,
            ));
        }
        let directory = self.jobs.join(job_id);
        Ok(JobPaths {
            directory: directory.clone(),
            spec: directory.join(SPEC_FILE),
            supervisor: directory.join(SUPERVISOR_FILE),
            status: directory.join(STATUS_FILE),
            output: directory.join(OUTPUT_FILE),
            cancel: directory.join(CANCEL_FILE),
            log: directory.join(SUPERVISOR_LOG_FILE),
        })
    }

    fn check_job(&self, job: &JobRefV1) -> BackendResult<()> {
        if job.target_id != self.target {
            return Err(Self::failure(
                BackendFailureKind::Unresolved,
                "job_not_found",
                "the job belongs to another execution target",
                Some(&job.job_id),
                false,
            ));
        }
        Ok(())
    }

    /// Read the status record, or `None` when the supervisor has not written
    /// one yet.
    fn read_status(&self, paths: &JobPaths) -> BackendResult<Option<StatusFile>> {
        let Some(bytes) = read_private_optional(&paths.status, MAX_STATUS_BYTES)? else {
            return Ok(None);
        };
        let status: StatusFile = serde_json::from_slice(&bytes).map_err(|error| {
            Self::unresolved(
                "supervisor_status",
                format!("retained Windows job status is invalid: {error}"),
            )
        })?;
        if status.version != JOB_LAYOUT_VERSION {
            return Err(Self::unresolved(
                "supervisor_status",
                format!(
                    "unsupported Windows job status version {}; a migration is required",
                    status.version
                ),
            ));
        }
        Ok(Some(status))
    }

    fn read_spec(&self, paths: &JobPaths) -> Option<SupervisorSpec> {
        let bytes = read_private_optional(&paths.spec, MAX_SPEC_BYTES).ok()??;
        serde_json::from_slice(&bytes).ok()
    }

    fn read_supervisor(&self, paths: &JobPaths) -> Option<SupervisorIdentity> {
        let bytes = read_private_optional(&paths.supervisor, MAX_STATUS_BYTES).ok()??;
        serde_json::from_slice(&bytes).ok()
    }

    /// Apply supervisor liveness to one status record.
    ///
    /// A dead supervisor cannot have left its payload running: the
    /// kill-on-close job object terminates every member when the last handle
    /// closes. The job is therefore `Lost`, never a fabricated terminal
    /// success or a silent restart.
    ///
    /// The supervisor writes its terminal status synchronously before it
    /// exits, so a status read followed by a negative liveness probe can
    /// straddle the final write. Status records only move forward
    /// (accepted/starting/running to terminal) and are replaced atomically, so
    /// a record read after the death probe is at least as advanced as the first
    /// one: re-read once and use it. Only a second non-terminal read is
    /// evidence that the supervisor died mid-run. `ProcessCreation::Unavailable`
    /// is not negative: a transient process-query failure must not synthesize a
    /// lost outcome for a live run.
    fn with_liveness(
        &self,
        paths: &JobPaths,
        status: StatusFile,
    ) -> BackendResult<(JobStatusV1, bool)> {
        if status.job.state.is_terminal() || supervisor_alive(&status.supervisor) {
            return Ok((status.job, status.output_truncated));
        }
        let status = self.read_status(paths)?.unwrap_or(status);
        if status.job.state.is_terminal() {
            return Ok((status.job, status.output_truncated));
        }
        let truncated = status.output_truncated;
        let mut job = status.job;
        job.state = JobStateV1::Lost;
        job.finished_at_ms = Some(now_ms());
        job.reason_code = Some("supervisor_lost".into());
        job.exit_code = None;
        job.signal = None;
        Ok((job, truncated))
    }

    /// The status a recorded supervisor identity implies. A live supervisor
    /// may still be starting; a dead one cannot have left a payload running,
    /// and it writes its terminal status synchronously before exiting, so the
    /// status is re-read once before the loss is synthesised. This one helper
    /// serves both the first read and the re-read after a stale specification,
    /// so the two observations cannot drift apart.
    fn identity_status(
        &self,
        paths: &JobPaths,
        identity: &SupervisorIdentity,
    ) -> BackendResult<(JobStatusV1, bool)> {
        if supervisor_alive(identity) {
            let job_id = paths
                .directory
                .file_name()
                .map(|name| name.to_string_lossy().into_owned())
                .unwrap_or_default();
            return Ok((self.starting_status(&job_id, self.read_spec(paths)), false));
        }
        if let Some(status) = self.read_status(paths)? {
            return self.with_liveness(paths, status);
        }
        Ok((self.lost_status(paths, "supervisor_lost"), false))
    }

    /// The effective status for a job directory, with the terminal audit
    /// outcome published as a side effect of observation.
    ///
    /// Both supervision classes observe through this one function: the
    /// messaging scheduler's local-exec target and the Exec v1 runtime's
    /// survey. A terminal outcome — including the synthesised `Lost` above —
    /// is therefore retained for both, never only for the RPC service's jobs.
    async fn effective_status(
        &self,
        paths: &JobPaths,
    ) -> BackendResult<Option<(JobStatusV1, bool)>> {
        let observed = self.observed_status(paths)?;
        if let Some((status, _)) = &observed {
            self.publish_terminal(paths, status).await?;
        }
        Ok(observed)
    }

    /// Publish the durable audit outcome for a terminal status about to leave
    /// this backend.
    ///
    /// Every terminal status returned by this backend passes here: the
    /// observation chokepoint, the submission ready-wait, and both synthesized
    /// `Lost` branches of `observe`. A status the caller would otherwise settle
    /// without an audit record fails as `supervisor_state` instead of being
    /// silently dropped; when there is no job directory to publish into, the
    /// call fails rather than returning the status.
    ///
    /// When this class owns an audit sink (the messaging scheduler's target),
    /// the same call admits the outcome to the durable local audit and records
    /// the acknowledgement marker, exactly as the Exec service's maintain loop
    /// does for its own jobs. A failed admission fails the observation: a
    /// terminal status never leaves this backend before its audit evidence is
    /// durable. The order is admit-then-acknowledge, so a crash between the
    /// two replays the outcome into a safe duplicate, and an acknowledged
    /// outcome is never re-admitted.
    async fn publish_terminal(&self, paths: &JobPaths, status: &JobStatusV1) -> BackendResult<()> {
        if !status.state.is_terminal() {
            return Ok(());
        }
        let _admission = self.terminal_admission.lock().await;
        outcome::publish(&paths.directory, status).map_err(|failure| {
            // Losing the durable outcome would be silent audit loss; report
            // it like any other unreadable job state.
            Self::unresolved("supervisor_state", failure.safe_message)
        })?;
        let Some(audit) = &self.audit else {
            return Ok(());
        };
        // `retained` publishes if needed and returns `None` once the durable
        // acknowledgement marker exists, so an acknowledged outcome is never
        // replayed.
        let Some(bytes) = outcome::retained(&paths.directory, status)
            .map_err(|failure| Self::unresolved("supervisor_state", failure.safe_message))?
        else {
            return Ok(());
        };
        let event: aster_exec::service::AuditEvent =
            serde_json::from_slice(&bytes).map_err(|error| {
                Self::unresolved(
                    "audit_unavailable",
                    format!("stored Windows Exec audit outcome is invalid: {error}"),
                )
            })?;
        audit.admit(event).await.map_err(|failure| {
            Self::unresolved(
                "audit_unavailable",
                format!(
                    "Windows Exec audit outcome cannot be admitted: {}",
                    failure.safe_message
                ),
            )
        })?;
        outcome::acknowledge(&paths.directory)
            .map_err(|failure| Self::unresolved("audit_unavailable", failure.safe_message))?;
        Ok(())
    }

    /// Admit and acknowledge terminal outcomes that no observation consumes.
    ///
    /// The messaging class has no Exec v1 service maintain loop, so its
    /// admission is otherwise demand-driven: a job whose attempt stopped
    /// observing before the supervisor wrote its terminal status — or a
    /// terminal attempt settled without observation after a restart — would
    /// retain an unread `audit-outcome.json` forever. Every retained job is
    /// observed the way a caller would observe it: a terminal status is
    /// published, admitted to this class's audit sink and acknowledged, while
    /// a non-terminal job is left to its supervisor. Each entry is handled
    /// independently and the first failure is reported after the sweep, so one
    /// unreadable job directory never hides the rest.
    pub(crate) async fn reconcile_audit_outcomes(&self) -> BackendResult<()> {
        let entries = std::fs::read_dir(&self.jobs).map_err(|error| {
            Self::unresolved(
                "supervisor_state",
                format!("Windows Exec job directory is unreadable: {error}"),
            )
        })?;
        let mut first_error = None;
        for entry in entries {
            let entry = match entry {
                Ok(entry) => entry,
                Err(error) => {
                    first_error.get_or_insert_with(|| {
                        Self::unresolved(
                            "supervisor_state",
                            format!("Windows Exec job entry is unreadable: {error}"),
                        )
                    });
                    continue;
                }
            };
            let is_directory = match entry.file_type() {
                Ok(file_type) => file_type.is_dir(),
                Err(error) => {
                    first_error.get_or_insert_with(|| {
                        Self::unresolved(
                            "supervisor_state",
                            format!("Windows Exec job entry type is unreadable: {error}"),
                        )
                    });
                    continue;
                }
            };
            if !is_directory {
                continue;
            }
            let name = entry.file_name().to_string_lossy().into_owned();
            let Ok(paths) = self.paths(&name) else {
                continue;
            };
            if let Err(failure) = self.effective_status(&paths).await {
                first_error.get_or_insert(failure);
            }
        }
        match first_error {
            Some(failure) => Err(failure),
            None => Ok(()),
        }
    }

    /// Observe a status the supervisor has already written. This is the
    /// submission ready-wait's view: unlike `effective_status`, it never
    /// synthesizes from the spec before the supervisor's first report, but it
    /// applies the same liveness rule (a written non-terminal status from a
    /// dead supervisor is a synthesized `Lost`) and the same terminal
    /// publication contract.
    async fn written_status(&self, paths: &JobPaths) -> BackendResult<Option<JobStatusV1>> {
        let Some(status) = self.read_status(paths)? else {
            return Ok(None);
        };
        let (status, _) = self.with_liveness(paths, status)?;
        self.publish_terminal(paths, &status).await?;
        Ok(Some(status))
    }

    /// The effective status for a job directory.
    ///
    /// `None` means no execution evidence exists. A directory that never got a
    /// spec is safe to treat as not submitted; a spec without a status is
    /// uncertain and is held as `Starting` while its launch window is open and
    /// settled as `Lost` after it.
    fn observed_status(&self, paths: &JobPaths) -> BackendResult<Option<(JobStatusV1, bool)>> {
        if let Some(status) = self.read_status(paths)? {
            return self.with_liveness(paths, status).map(Some);
        }
        if let Some(identity) = self.read_supervisor(paths) {
            return self.identity_status(paths, &identity).map(Some);
        }
        if let Some(spec) = self.read_spec(paths) {
            // The spec is durable before the supervisor is spawned and before
            // its identity record is written. Without an identity the launch
            // is still in flight inside its horizon (or died before
            // recording itself), so a concurrent duplicate must see Starting,
            // never a terminal Lost.
            let job_id = paths
                .directory
                .file_name()
                .map(|name| name.to_string_lossy().into_owned())
                .unwrap_or_default();
            let accepted_at_ms = spec.accepted_at_ms;
            if crate::messaging::execution::spec_only_state(accepted_at_ms, now_ms())
                == crate::messaging::execution::SpecOnlyState::InFlight
            {
                return Ok(Some((self.starting_status(&job_id, Some(spec)), false)));
            }
            if let Some(status) = self.read_status(paths)? {
                return self.with_liveness(paths, status).map(Some);
            }
            if let Some(identity) = self.read_supervisor(paths) {
                return self.identity_status(paths, &identity).map(Some);
            }
            return Ok(Some((self.lost_status(paths, "launch_timeout"), false)));
        }
        if paths.spec.exists() {
            // An unreadable spec is not evidence of a retained job.
            return Ok(Some((
                self.lost_status(paths, "supervisor_state_missing"),
                false,
            )));
        }
        Ok(None)
    }

    fn status_shell(&self, job_id: &str) -> JobStatusV1 {
        JobStatusV1 {
            job: JobRefV1 {
                job_id: job_id.to_owned(),
                target_id: self.target.clone(),
            },
            state: JobStateV1::Accepted,
            caller_id: self.caller.clone(),
            principal_id: None,
            resolved_target: self.target.clone(),
            execution_identity: self.execution_identity.clone(),
            accepted_at_ms: now_ms(),
            started_at_ms: None,
            finished_at_ms: None,
            exit_code: None,
            signal: None,
            reason_code: None,
            output_cursor: 0,
            guarantees: self.guarantees(),
        }
    }

    fn starting_status(&self, job_id: &str, spec: Option<SupervisorSpec>) -> JobStatusV1 {
        let mut status = self.status_shell(job_id);
        apply_spec(&mut status, spec.as_ref());
        status.state = JobStateV1::Starting;
        status
    }

    fn lost_status(&self, paths: &JobPaths, reason: &str) -> JobStatusV1 {
        let spec = self.read_spec(paths);
        let job_id = spec
            .as_ref()
            .map(|spec| spec.job.job_id.clone())
            .unwrap_or_else(|| {
                paths
                    .directory
                    .file_name()
                    .map(|name| name.to_string_lossy().into_owned())
                    .unwrap_or_default()
            });
        let mut status = self.status_shell(&job_id);
        apply_spec(&mut status, spec.as_ref());
        status.state = JobStateV1::Lost;
        status.finished_at_ms = Some(now_ms());
        status.reason_code = Some(reason.into());
        status
    }

    fn guarantees(&self) -> GuaranteesV1 {
        guarantees_for(&self.execution_identity)
    }

    /// Spawn the detached supervisor for one job. The job directory and spec
    /// are durable before this call, so a waiting recover scan can tell an
    /// unconfirmed submission from one that definitely never happened.
    fn spawn_supervisor(&self, paths: &JobPaths) -> io::Result<std::process::Child> {
        use std::os::windows::process::CommandExt;
        /// A supervised payload must never flash a console window or attach to
        /// the daemon's console.
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        let mut command = match &self.launch {
            SupervisorLaunch::Ax => {
                let executable = std::env::current_exe()?;
                let mut command = std::process::Command::new(executable);
                command
                    .arg("internal")
                    .arg("windows-supervisor")
                    .arg("--spec");
                command
            }
            SupervisorLaunch::Program { program, args } => {
                let mut command = std::process::Command::new(program);
                command.args(args);
                command
            }
        };
        let log = crate::platform::windows::open_private_file(&paths.log)
            .map_err(|error| io::Error::other(error.to_string()))?;
        let mut log = log;
        log.seek(SeekFrom::End(0))?;
        command
            .arg(&paths.spec)
            .current_dir(&self.jobs)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::from(log))
            .creation_flags(CREATE_NO_WINDOW);
        // The supervisor's own std handles are explicit. Clearing the ambient
        // inherit flag for the duration of the spawn keeps the daemon's
        // pipeline handles from reaching the supervisor.
        crate::platform::windows::spawn_detached(&mut command)
    }

    fn write_supervisor_identity(&self, paths: &JobPaths, child: &std::process::Child) {
        let identity = SupervisorIdentity {
            version: JOB_LAYOUT_VERSION,
            pid: child.id(),
            started_at_ms: crate::platform::windows::process_creation_time_ms(child.id())
                .unwrap_or(0),
        };
        if let Ok(bytes) = serde_json::to_vec(&identity) {
            let _ = write_private_new(&paths.supervisor, &bytes);
        }
    }

    /// Submit with the durable job identity and authenticated caller the
    /// caller needs. The messaging driver names the request and the local
    /// target identity; the Exec service supplies its own job ID and the RPC
    /// caller. Everything after this point is keyed by `job_id`, including
    /// the retained spec and every status the supervisor writes.
    pub(super) async fn submit_job(
        &self,
        request: &ExecRequestV1,
        job_id: &str,
        caller_id: &str,
        accepted_at_ms: u64,
    ) -> BackendResult<JobStatusV1> {
        if request.target_id != self.target {
            return Err(Self::failure(
                BackendFailureKind::NotLaunched,
                "target_mismatch",
                format!(
                    "request target {} differs from the bound local execution target {}",
                    request.target_id, self.target
                ),
                Some(job_id),
                false,
            ));
        }
        let paths = self.paths(job_id)?;
        if paths.directory.exists() {
            // A repeated exact request returns the retained job instead of
            // launching a second process.
            return match self.effective_status(&paths).await? {
                Some((status, _)) => Ok(status),
                None => Err(Self::unresolved(
                    "submission_unconfirmed",
                    "a job directory exists without a durable spawn record; reconcile this exact request",
                )),
            };
        }
        crate::platform::windows::create_private_directory(&paths.directory).map_err(|error| {
            Self::not_launched(
                "supervisor_unavailable",
                format!("cannot create the Windows job directory: {error}"),
            )
        })?;
        if let Err(error) = crate::platform::windows::verify_private_directory(&paths.directory) {
            let _ = std::fs::remove_dir_all(&paths.directory);
            return Err(Self::not_launched(
                "supervisor_unavailable",
                format!("the Windows job directory is not private: {error}"),
            ));
        }
        let spec = SupervisorSpec {
            version: JOB_LAYOUT_VERSION,
            job: JobRefV1 {
                job_id: job_id.to_owned(),
                target_id: request.target_id.clone(),
            },
            caller_id: caller_id.to_owned(),
            execution_identity: self.execution_identity.clone(),
            accepted_at_ms,
            request: request.clone(),
        };
        let bytes = match serde_json::to_vec(&spec) {
            Ok(bytes) => bytes,
            Err(error) => {
                let _ = std::fs::remove_dir_all(&paths.directory);
                return Err(Self::not_launched(
                    "invalid_argument",
                    format!("cannot encode the Windows job specification: {error}"),
                ));
            }
        };
        if let Err(error) = write_private_new(&paths.spec, &bytes) {
            let _ = std::fs::remove_dir_all(&paths.directory);
            return Err(Self::not_launched(
                "supervisor_unavailable",
                format!("cannot write the Windows job specification: {error}"),
            ));
        }
        if let Err(error) = crate::platform::windows::create_private_file_new(&paths.output) {
            let _ = std::fs::remove_dir_all(&paths.directory);
            return Err(Self::not_launched(
                "supervisor_unavailable",
                format!("cannot create the Windows output log: {error}"),
            ));
        }
        let mut child = match self.spawn_supervisor(&paths) {
            Ok(child) => child,
            Err(error) => {
                // CreateProcess failed, so nothing was launched. Removing the
                // directory keeps a later recover scan from treating this
                // request as possibly submitted.
                let _ = std::fs::remove_dir_all(&paths.directory);
                return Err(Self::not_launched(
                    "supervisor_unavailable",
                    format!("cannot start the Windows Exec supervisor: {error}"),
                ));
            }
        };
        self.write_supervisor_identity(&paths, &child);
        let deadline = tokio::time::Instant::now() + SUBMIT_READY_TIMEOUT;
        loop {
            if let Some(status) = self.written_status(&paths).await? {
                return Ok(status);
            }
            match child.try_wait() {
                Ok(Some(status)) => {
                    return Err(Self::unresolved(
                        "supervisor_unavailable",
                        format!(
                            "the Windows Exec supervisor exited ({status}) before reporting job state"
                        ),
                    ));
                }
                Ok(None) => {}
                Err(error) => {
                    return Err(Self::unresolved(
                        "supervisor_unavailable",
                        format!("cannot observe the Windows Exec supervisor: {error}"),
                    ));
                }
            }
            if tokio::time::Instant::now() >= deadline {
                return Err(Self::unresolved(
                    "supervisor_unavailable",
                    "the Windows Exec supervisor did not report job state before the submission deadline",
                ));
            }
            tokio::time::sleep(SUBMIT_POLL_INTERVAL).await;
        }
    }
}

#[async_trait]
impl ExecBackend for WindowsExecBackend {
    async fn capabilities(&self, target: &str) -> BackendResult<TargetCapabilitiesV1> {
        if target != self.target {
            return Err(Self::failure(
                BackendFailureKind::NotLaunched,
                "target_mismatch",
                format!(
                    "requested target {target} differs from the composed local target {}",
                    self.target
                ),
                None,
                false,
            ));
        }
        let ready = if self.jobs.is_dir()
            && crate::platform::windows::verify_private_directory(&self.jobs).is_ok()
        {
            write_probe(&self.jobs)
        } else {
            false
        };
        Ok(TargetCapabilitiesV1 {
            target_id: self.target.clone(),
            node_id: self.target.clone(),
            os: TargetOsV1::Windows,
            architecture: std::env::consts::ARCH.into(),
            environment: TargetEnvironmentV1::Native,
            path_flavor: PathFlavorV1::Windows,
            account_alias: self.execution_identity.clone(),
            os_principal: self.execution_identity.clone(),
            profiles: vec![AvailableProfileV1 {
                id: "open".into(),
                guarantees: self.guarantees(),
            }],
            adapters: vec![],
            runner_version: Some(crate::VERSION.into()),
            max_execution_timeout_ms: 0,
            max_output_bytes: MAX_OUTPUT_BYTES,
            max_stdin_bytes: MAX_STDIN_BYTES as u64,
            // This backend has no age-based sweep: finished request and output
            // records accumulate until removed manually. Zero advertises no
            // time-based retention rather than a window that is never enforced.
            request_retention_ms: 0,
            output_retention_ms: 0,
            backend_ready: ready,
            unavailable_reason: (!ready).then(|| {
                "the Windows local execution directory is unavailable or not private".into()
            }),
        })
    }

    async fn recover_exact(&self, request: &ExecRequestV1) -> BackendResult<RecoveryOutcome> {
        if request.target_id != self.target {
            return Err(Self::failure(
                BackendFailureKind::NotLaunched,
                "target_mismatch",
                "the request names another execution target",
                Some(&request.request_id),
                false,
            ));
        }
        let paths = self.paths(&request.request_id)?;
        if !paths.directory.exists() {
            return Ok(RecoveryOutcome::NotSubmitted);
        }
        match self.effective_status(&paths).await? {
            Some((status, _)) => Ok(RecoveryOutcome::Found(Box::new(status))),
            None => Ok(RecoveryOutcome::Unresolved(Self::unresolved(
                "submission_unconfirmed",
                "a job directory exists without a durable spawn record; reconcile this exact request",
            ))),
        }
    }

    async fn submit_exact(&self, request: &ExecRequestV1) -> BackendResult<JobStatusV1> {
        self.submit_job(request, &request.request_id, &self.caller, now_ms())
            .await
    }

    async fn observe(&self, job: &JobRefV1) -> BackendResult<JobStatusV1> {
        self.check_job(job)?;
        let paths = self.paths(&job.job_id)?;
        if !paths.directory.exists() {
            let status = self.lost_status(&paths, "job_directory_missing");
            // There is no directory to retain the outcome in: the contract is
            // that a terminal status never leaves the backend without its
            // record, so this fails closed instead of settling silently.
            self.publish_terminal(&paths, &status).await?;
            return Ok(status);
        }
        match self.effective_status(&paths).await? {
            Some((status, _)) => {
                if status.job.job_id != job.job_id || status.job.target_id != job.target_id {
                    return Err(Self::unresolved(
                        "supervisor_status",
                        "retained Windows job status names another job",
                    ));
                }
                Ok(status)
            }
            None => {
                // A directory created before its durable spec is a host crash
                // between the two writes. The synthesized Lost must carry its
                // outcome record like any observed terminal status.
                let status = self.lost_status(&paths, "supervisor_state_missing");
                self.publish_terminal(&paths, &status).await?;
                Ok(status)
            }
        }
    }

    async fn follow(&self, job: &JobRefV1, wait_ms: u64) -> BackendResult<FollowOutcome> {
        let deadline = tokio::time::Instant::now() + Duration::from_millis(wait_ms.max(1));
        loop {
            let status = self.observe(job).await?;
            if status.state.is_terminal() {
                return Ok(FollowOutcome {
                    status,
                    reason: FollowReason::Terminal,
                });
            }
            if tokio::time::Instant::now() >= deadline {
                return Ok(FollowOutcome {
                    status,
                    reason: FollowReason::WaitExpired,
                });
            }
            tokio::time::sleep(FOLLOW_POLL_INTERVAL).await;
        }
    }

    async fn output(
        &self,
        job: &JobRefV1,
        cursor: u64,
        max_bytes: u32,
    ) -> BackendResult<OutputPageV1> {
        self.check_job(job)?;
        if !(MAX_FRAME_BYTES as u32..=MAX_PAGE_BYTES).contains(&max_bytes) {
            return Err(Self::failure(
                BackendFailureKind::Unresolved,
                "invalid_argument",
                "output page size is outside the v1 bounds",
                Some(&job.job_id),
                false,
            ));
        }
        let paths = self.paths(&job.job_id)?;
        let (terminal, truncated) = match self.effective_status(&paths).await {
            Ok(Some((status, truncated))) => (status.state.is_terminal(), truncated),
            Ok(None) => (false, false),
            Err(error) => return Err(error),
        };
        self.read_output_page(&paths, cursor, max_bytes, terminal, truncated)
            .map_err(|error| {
                Self::unresolved(
                    "retained_output_unavailable",
                    format!("retained Windows job output is unavailable: {error}"),
                )
            })
    }

    async fn cancel(
        &self,
        job: &JobRefV1,
        grace_ms: Option<u32>,
    ) -> BackendResult<CancelReceiptV1> {
        self.check_job(job)?;
        if grace_ms.is_some_and(|grace| grace > MAX_CANCEL_GRACE_MS) {
            return Err(Self::failure(
                BackendFailureKind::Unresolved,
                "invalid_argument",
                "cancel grace exceeds the v1 limit",
                Some(&job.job_id),
                false,
            ));
        }
        let paths = self.paths(&job.job_id)?;
        let status = match self.effective_status(&paths).await? {
            Some((status, _)) => status,
            None => {
                return Err(Self::unresolved(
                    "job_not_found",
                    "no retained Windows job exists for this request",
                ));
            }
        };
        if status.state.is_terminal() {
            return Ok(CancelReceiptV1 {
                job: job.clone(),
                accepted_at_ms: now_ms(),
                already_terminal: true,
            });
        }
        // The supervisor polls this marker and terminates the job object.
        // Windows has no graceful console signal, so `grace_ms` is recorded
        // but the termination itself is immediate.
        if !paths.cancel.exists() {
            let marker = serde_json::json!({
                "requested_at_ms": now_ms(),
                "grace_ms": grace_ms,
            });
            let bytes = serde_json::to_vec(&marker).unwrap_or_default();
            if let Err(error) = write_private_new(&paths.cancel, &bytes)
                && !paths.cancel.exists()
            {
                return Err(Self::unresolved(
                    "supervisor_unavailable",
                    format!("cannot record the Windows cancellation request: {error}"),
                ));
            }
        }
        Ok(CancelReceiptV1 {
            job: job.clone(),
            accepted_at_ms: now_ms(),
            already_terminal: false,
        })
    }
}

/// Derived file locations for one job.
pub(super) struct JobPaths {
    pub(super) directory: PathBuf,
    pub(super) spec: PathBuf,
    pub(super) supervisor: PathBuf,
    pub(super) status: PathBuf,
    pub(super) output: PathBuf,
    pub(super) cancel: PathBuf,
    pub(super) log: PathBuf,
}

/// The guarantees this backend can actually make. No resource quota is
/// applied; the payload inherits the daemon account's network and filesystem
/// access, and cancellation is scoped to the Job Object.
pub(super) fn guarantees_for(execution_identity: &str) -> GuaranteesV1 {
    GuaranteesV1 {
        profile: "open".into(),
        provider: "windows-job-object".into(),
        network: NetworkGuaranteeV1::Inherited,
        proxy_id: None,
        filesystem: FilesystemGuaranteeV1::Inherited,
        filesystem_policy_id: None,
        execution_identity: execution_identity.to_owned(),
        resource_limits: ResourceLimitsV1 {
            cpu_millis_per_second: None,
            memory_bytes: None,
            processes: None,
            file_bytes: None,
        },
        descendant_scope: DescendantScopeV1::JobObject,
        restart_survival: RestartSurvivalV1::ApiRestart,
    }
}

/// Copy the identity facts a retained specification names into a status shell.
/// The supervisor's first status and the backend's synthesized Starting/Lost
/// statuses must agree on every one of these fields; deriving them once keeps
/// a spec-only job from reporting a different caller, principal or identity
/// depending on which side observed it.
pub(super) fn apply_spec(status: &mut JobStatusV1, spec: Option<&SupervisorSpec>) {
    let Some(spec) = spec else {
        return;
    };
    status.job = spec.job.clone();
    status.caller_id = spec.caller_id.clone();
    // An on-behalf-of submission runs under the named principal's grant; the
    // principal is part of the retained request, so status and cancellation
    // keep checking the same authority after a restart.
    status.principal_id = spec
        .request
        .on_behalf_of
        .as_ref()
        .map(|on_behalf| on_behalf.principal.clone());
    status.execution_identity = spec.execution_identity.clone();
    status.accepted_at_ms = spec.accepted_at_ms;
}

fn supervisor_alive(identity: &SupervisorIdentity) -> bool {
    creation_state_is_alive(
        identity,
        crate::platform::windows::process_creation_state(identity.pid),
    )
}

/// A supervisor is dead only when the platform proves it. `Unavailable` means
/// the process may exist but could not be queried; treating that as death
/// would synthesize a lost outcome for a live run after a transient
/// `OpenProcess` or `GetProcessTimes` failure. A readable creation time that
/// differs from the recorded one is PID reuse, which is a verified mismatch.
fn creation_state_is_alive(
    identity: &SupervisorIdentity,
    creation: crate::platform::windows::ProcessCreation,
) -> bool {
    match creation {
        crate::platform::windows::ProcessCreation::Time(created) => {
            identity.started_at_ms == 0 || created == identity.started_at_ms
        }
        crate::platform::windows::ProcessCreation::Unavailable => true,
        crate::platform::windows::ProcessCreation::Gone => false,
    }
}

/// A private readiness probe: the directory must accept a new private file.
fn write_probe(directory: &Path) -> bool {
    let path = directory.join(format!(".probe-{}", uuid::Uuid::new_v4().simple()));
    let created = crate::platform::windows::create_private_file_new(&path).is_ok();
    if created {
        let _ = std::fs::remove_file(&path);
    }
    created
}

/// Read a private file that may not exist yet. A missing file is `None`; any
/// other error is a backend failure because the job directory is expected to
/// be readable by this account.
fn read_private_optional(path: &Path, limit: u64) -> BackendResult<Option<Vec<u8>>> {
    if std::fs::symlink_metadata(path).is_err() {
        return Ok(None);
    }
    let file = crate::platform::windows::open_private_read(path).map_err(|error| {
        WindowsExecBackend::unresolved(
            "supervisor_state",
            format!("private Windows job state is unavailable: {error}"),
        )
    })?;
    let mut bytes = Vec::new();
    file.take(limit + 1)
        .read_to_end(&mut bytes)
        .map_err(|error| {
            WindowsExecBackend::unresolved(
                "supervisor_state",
                format!("private Windows job state is unreadable: {error}"),
            )
        })?;
    if bytes.len() as u64 > limit {
        return Err(WindowsExecBackend::unresolved(
            "supervisor_state",
            "private Windows job state exceeds its bound",
        ));
    }
    Ok(Some(bytes))
}

/// Create a new private file with exactly `bytes`. An existing path is an
/// error and is never overwritten.
pub(super) fn write_private_new(path: &Path, bytes: &[u8]) -> io::Result<()> {
    let mut file = crate::platform::windows::create_private_file_new(path)
        .map_err(|error| io::Error::other(error.to_string()))?;
    file.write_all(bytes)?;
    file.sync_all()
}
