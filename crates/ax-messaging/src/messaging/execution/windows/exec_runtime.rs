//! Aster Exec v1 runtime for the native Windows job-object supervisor.
//!
//! The messaging scheduler and the Exec service share one supervision
//! mechanism: a detached `internal windows-supervisor` process owns the
//! payload, its kill-on-close Job Object, output capture, cancellation and the
//! retained job directory. This adapter maps that machinery onto
//! [`ExecRuntime`], the only platform seam the Exec v1 service knows.
//!
//! Differences from the messaging `WindowsExecBackend` driver:
//!
//! * the Exec service assigns a job ID independent of the request ID, and the
//!   authenticated caller is the remote RPC caller, not the local target
//!   identity. Both are written into the retained spec before the spawn so
//!   every later status carries the same authority; and
//! * jobs live under their own root (`<state>/exec/jobs`), so an Exec survey
//!   never sees or cancels a messaging processing job.
//!
//! The advertised "open" profile runs the payload with the host account's OS
//! permissions. No network or filesystem restriction is applied; this is not a
//! sandbox. Cancellation and the execution deadline terminate the whole Job
//! Object. A job survives the host process exiting because the supervisor is
//! detached, but not a machine reboot.

use super::{
    BackendFailure, ExecBackend, SupervisorLaunch, WindowsExecBackend, guarantees_for, outcome,
};
use aster_exec::contract::{
    DescendantScopeV1, ExecErrorCodeV1, ExecErrorV1, GuaranteesV1, OutputPageV1,
    TargetCapabilitiesV1,
};
use aster_exec::service::ExecRuntime;
use aster_exec_client::{
    CancelReceiptV1, CancelRequestV1, ExecRequestV1, JobRefV1, JobStatusV1, OutputRequestV1,
};
use async_trait::async_trait;
use std::path::Path;

/// The native Windows Exec runtime. It holds no process state: every
/// observation is read from the durable job directory, so a restarted host
/// recovers the same jobs.
#[doc(hidden)]
pub struct WindowsExecRuntime {
    backend: WindowsExecBackend,
    target: String,
    execution_identity: String,
}

impl WindowsExecRuntime {
    /// Compose the runtime below `state_directory` (`exec/jobs`). The job root
    /// must be a private directory owned by the host account; failure is a
    /// concrete diagnostic, never an unsupervised fallback.
    #[doc(hidden)]
    pub fn open(
        state_directory: &Path,
        target: String,
        execution_identity: String,
    ) -> std::result::Result<Self, String> {
        Self::open_inner(
            state_directory,
            target,
            execution_identity,
            SupervisorLaunch::Ax,
        )
    }

    /// Compose the runtime so its detached supervisor is `program` with the
    /// hidden `internal windows-supervisor --spec` argument prefix. The host
    /// uses [`Self::open`]; this entry point exists for an out-of-process test
    /// binary that is not the `ax` executable.
    #[doc(hidden)]
    pub fn open_with_program(
        state_directory: &Path,
        target: String,
        execution_identity: String,
        program: std::path::PathBuf,
    ) -> std::result::Result<Self, String> {
        Self::open_inner(
            state_directory,
            target,
            execution_identity,
            SupervisorLaunch::Program {
                program,
                args: vec![
                    std::ffi::OsString::from("internal"),
                    std::ffi::OsString::from("windows-supervisor"),
                    std::ffi::OsString::from("--spec"),
                ],
            },
        )
    }

    fn open_inner(
        state_directory: &Path,
        target: String,
        execution_identity: String,
        launch: SupervisorLaunch,
    ) -> std::result::Result<Self, String> {
        let root = state_directory.join("exec");
        crate::platform::windows::create_private_directory(&root)
            .map_err(|error| format!("Exec state directory unavailable: {error}"))?;
        crate::platform::windows::verify_private_directory(&root)
            .map_err(|error| format!("Exec state directory must be private: {error}"))?;
        let jobs = root.join("jobs");
        crate::platform::windows::create_private_directory(&jobs)
            .map_err(|error| format!("Exec jobs directory unavailable: {error}"))?;
        crate::platform::windows::verify_private_directory(&jobs)
            .map_err(|error| format!("Exec jobs directory must be private: {error}"))?;
        let backend = WindowsExecBackend::new(
            jobs,
            target.clone(),
            target.clone(),
            execution_identity.clone(),
            launch,
            // The Exec v1 service owns this class's audit: its maintenance
            // pass drains `survey` outcomes and acknowledges each one after
            // durable admission. Admitting here too would duplicate them.
            None,
        );
        Ok(Self {
            backend,
            target,
            execution_identity,
        })
    }

    /// The target identity this runtime serves.
    pub fn target_id(&self) -> &str {
        &self.target
    }

    /// The local account alias every job runs as.
    pub fn account_alias(&self) -> &str {
        &self.execution_identity
    }

    fn guarantees(&self) -> GuaranteesV1 {
        guarantees_for(&self.execution_identity)
    }

    /// A job the runtime never retained is `JobNotFound`, matching the Unix
    /// runtimes. Synthesizing `Lost` here would both deny the owner access
    /// (the shell caller is unknown) and misreport a duplicate submission
    /// that races the first launch's directory creation.
    fn ensure_retained(&self, job: &JobRefV1) -> std::result::Result<(), ExecErrorV1> {
        let paths = self.backend.paths(&job.job_id).map_err(exec_error)?;
        if paths.directory.exists() {
            return Ok(());
        }
        Err(ExecErrorV1 {
            code: ExecErrorCodeV1::JobNotFound,
            safe_message: "no retained Windows job exists for this job ID".into(),
            request_id: None,
            job_id: Some(job.job_id.clone()),
            retryable: false,
            retry_after_ms: None,
        })
    }
}

fn exec_error(failure: BackendFailure) -> ExecErrorV1 {
    let code = match failure.code.as_str() {
        "invalid_argument" | "target_mismatch" => ExecErrorCodeV1::InvalidArgument,
        "cwd_invalid" => ExecErrorCodeV1::CwdInvalid,
        "executable_not_found" => ExecErrorCodeV1::ExecutableNotFound,
        "job_not_found" | "job_directory_missing" => ExecErrorCodeV1::JobNotFound,
        "retained_output_unavailable" | "output_expired" => ExecErrorCodeV1::OutputExpired,
        _ => ExecErrorCodeV1::SupervisorUnavailable,
    };
    ExecErrorV1 {
        code,
        safe_message: failure.message,
        request_id: failure.request_id,
        job_id: failure.job_id,
        retryable: failure.retryable,
        retry_after_ms: None,
    }
}

#[async_trait]
impl ExecRuntime for WindowsExecRuntime {
    async fn capabilities(&self) -> std::result::Result<TargetCapabilitiesV1, ExecErrorV1> {
        self.backend
            .capabilities(&self.target)
            .await
            .map_err(exec_error)
    }

    async fn launch(
        &self,
        request: ExecRequestV1,
        authorized: aster_exec::authorization::AuthorizedSubmit,
        job_id: String,
        _digest: [u8; 32],
        caller: String,
        accepted_at_ms: u64,
    ) -> std::result::Result<JobStatusV1, ExecErrorV1> {
        if Path::new(&request.cwd) != authorized.cwd {
            return Err(ExecErrorV1::invalid(
                "working directory differs from admission",
            ));
        }
        let mut status = self
            .backend
            .submit_job(&request, &job_id, &caller, accepted_at_ms)
            .await
            .map_err(exec_error)?;
        // The ceiling admits the "open" profile only; keep the returned
        // guarantees aligned with the admitted profile even if the retained
        // record is later read by a different composition.
        status.guarantees.profile = authorized.profile;
        status.guarantees.execution_identity = self.execution_identity.clone();
        Ok(status)
    }

    async fn status(&self, job: &JobRefV1) -> std::result::Result<JobStatusV1, ExecErrorV1> {
        self.ensure_retained(job)?;
        self.backend.observe(job).await.map_err(exec_error)
    }

    async fn output(
        &self,
        request: &OutputRequestV1,
    ) -> std::result::Result<OutputPageV1, ExecErrorV1> {
        self.ensure_retained(&request.job)?;
        self.backend
            .output(&request.job, request.cursor, request.max_bytes)
            .await
            .map_err(exec_error)
    }

    async fn cancel(
        &self,
        request: &CancelRequestV1,
    ) -> std::result::Result<CancelReceiptV1, ExecErrorV1> {
        self.ensure_retained(&request.job)?;
        self.backend
            .cancel(&request.job, request.grace_ms)
            .await
            .map_err(exec_error)
    }

    /// One pass over this runtime's own job root. A job that cannot be read
    /// fails the whole survey so the service falls back to probing each
    /// reservation, instead of hiding revocation targets.
    async fn survey(
        &self,
    ) -> std::result::Result<(Vec<JobStatusV1>, Vec<(String, Vec<u8>)>), ExecErrorV1> {
        let unavailable = |message: String| ExecErrorV1 {
            code: ExecErrorCodeV1::SupervisorUnavailable,
            safe_message: message,
            request_id: None,
            job_id: None,
            retryable: true,
            retry_after_ms: None,
        };
        let entries = match std::fs::read_dir(&self.backend.jobs) {
            Ok(entries) => entries,
            Err(error) => {
                return Err(unavailable(format!(
                    "Windows Exec job directory is unreadable: {error}"
                )));
            }
        };
        let mut jobs = Vec::new();
        let mut outcomes = Vec::new();
        for entry in entries {
            let entry = entry.map_err(|error| {
                unavailable(format!("Windows Exec job entry is unreadable: {error}"))
            })?;
            let file_type = entry.file_type().map_err(|error| {
                unavailable(format!(
                    "Windows Exec job entry type is unreadable: {error}"
                ))
            })?;
            if !file_type.is_dir() {
                continue;
            }
            let name = entry.file_name().to_string_lossy().into_owned();
            let Ok(paths) = self.backend.paths(&name) else {
                continue;
            };
            if let Some((status, _truncated)) = self
                .backend
                .effective_status(&paths)
                .await
                .map_err(exec_error)?
            {
                // The backend publishes the shared `exec.outcome.v1` record on
                // every terminal observation; this service is its consumer and
                // replays each record exactly once, as it does for a Unix job
                // (including a synthesized Lost).
                if status.state.is_terminal()
                    && let Some(bytes) = outcome::retained(&paths.directory, &status)?
                {
                    outcomes.push((name, bytes));
                }
                jobs.push(status);
            }
        }
        Ok((jobs, outcomes))
    }

    /// Acknowledge one durable audit outcome after the sink admitted it. The
    /// outcome record stays as evidence; a separate marker keeps a crash
    /// between admission and this call a safe duplicate of the audit.
    async fn ack_outcome(&self, job_id: &str) -> std::result::Result<(), ExecErrorV1> {
        let paths = self.backend.paths(job_id).map_err(exec_error)?;
        outcome::acknowledge(&paths.directory)
    }
}

/// A readiness snapshot for the Windows host's machine-readable record. It
/// answers what the runtime can do now; it does not claim that a remote caller
/// was admitted. The private job directory and a write probe are the backend
/// readiness check.
pub async fn readiness_probe(runtime: &WindowsExecRuntime) -> Option<serde_json::Value> {
    let capabilities = runtime.capabilities().await.ok()?;
    if !capabilities.backend_ready {
        return None;
    }
    Some(serde_json::json!({
        "ready": true,
        "os": "windows",
        "target_id": capabilities.target_id,
        "account_alias": capabilities.account_alias,
        "provider": runtime.guarantees().provider,
        "profiles": capabilities.profiles.iter().map(|profile| profile.id.clone()).collect::<Vec<_>>(),
        "descendant_scope": DescendantScopeV1::JobObject,
    }))
}
