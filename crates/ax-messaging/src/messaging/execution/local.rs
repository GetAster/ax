//! Production [`ExecBackend`] over the authorized in-process Exec service.
//!
//! Every operation goes through the same public caller-authenticated methods
//! the RPC surface uses, so admission, the local ceiling, the root grant and
//! the cancellation audit apply identically. No privileged runtime call is
//! reachable from here.
use super::{
    BackendFailure, BackendFailureKind, BackendResult, ExecBackend, FollowOutcome, FollowReason,
    RecoveryOutcome,
};
use aster_exec::service::{ExecCaller, ExecService};
use aster_exec_client::{
    CancelReceiptV1, ExecErrorCodeV1, ExecErrorV1, ExecRequestV1, JobEventV1, JobRefV1,
    JobStatusV1, OutputPageV1, OutputRequestV1, TargetCapabilitiesV1, TargetRefV1, WatchRequestV1,
};
use async_trait::async_trait;
use std::{sync::Arc, time::Duration};

/// One composed local target. The caller is the owner-side local principal;
/// the target must be the service's own local target identity.
#[derive(Clone)]
pub(crate) struct LocalExecBackend {
    service: Arc<ExecService>,
    caller: ExecCaller,
    target: String,
}

impl LocalExecBackend {
    pub(crate) fn new(
        service: Arc<ExecService>,
        caller: impl Into<String>,
        target: impl Into<String>,
    ) -> Result<Self, ExecErrorV1> {
        Ok(Self {
            service,
            caller: ExecCaller::node(caller)?,
            target: target.into(),
        })
    }

    fn failure(failure: ExecErrorV1) -> BackendFailure {
        BackendFailure::from_exec(failure)
    }
}

#[async_trait]
impl ExecBackend for LocalExecBackend {
    async fn capabilities(&self, target: &str) -> BackendResult<TargetCapabilitiesV1> {
        if target != self.target {
            return Err(BackendFailure {
                kind: BackendFailureKind::NotLaunched,
                code: "target_mismatch".into(),
                message: format!(
                    "requested target {target} differs from the composed local target {}",
                    self.target
                ),
                request_id: None,
                job_id: None,
                retryable: false,
            });
        }
        self.service
            .capabilities(
                &self.caller,
                &TargetRefV1 {
                    target_id: target.to_owned(),
                },
            )
            .await
            .map_err(Self::failure)
    }

    async fn recover_exact(&self, request: &ExecRequestV1) -> BackendResult<RecoveryOutcome> {
        match self
            .service
            .recover_direct_submission(self.caller.id(), request)
            .await
        {
            Ok(Some(status)) => Ok(RecoveryOutcome::Found(Box::new(status))),
            Ok(None) => Ok(RecoveryOutcome::NotSubmitted),
            Err(failure) if failure.code == ExecErrorCodeV1::SupervisorUnavailable => {
                Ok(RecoveryOutcome::Unresolved(Self::failure(failure)))
            }
            // A current admission denial says nothing about whether the
            // earlier exact submission launched. Hold the attempt rather than
            // reporting a pre-launch failure that would permit a replacement
            // request ID.
            Err(failure) => Err(Self::failure(failure)),
        }
    }

    async fn submit_exact(&self, request: &ExecRequestV1) -> BackendResult<JobStatusV1> {
        self.service
            .submit_as(&self.caller, request.clone())
            .await
            .map_err(Self::failure)
    }

    async fn observe(&self, job: &JobRefV1) -> BackendResult<JobStatusV1> {
        self.service
            .status(&self.caller, job)
            .await
            .map_err(Self::failure)
    }

    async fn follow(&self, job: &JobRefV1, wait_ms: u64) -> BackendResult<FollowOutcome> {
        // The output-bearing watch is the Exec surface for following a job:
        // status, output and terminal completion are decided by Exec, and the
        // caller's wait only bounds this call.
        let mut stream = self.service.watch(
            self.caller.clone(),
            WatchRequestV1 {
                job: job.clone(),
                cursor: 0,
            },
        );
        let deadline = tokio::time::Instant::now() + Duration::from_millis(wait_ms.max(1));
        let mut last = None;
        loop {
            match tokio::time::timeout_at(deadline, stream.next()).await {
                Err(_) => {
                    let status = match last {
                        Some(status) => status,
                        None => self.observe(job).await?,
                    };
                    return Ok(FollowOutcome {
                        status,
                        reason: FollowReason::WaitExpired,
                    });
                }
                Ok(None) => {
                    // The watch only ends after terminal output or an error;
                    // ask Exec rather than infer a terminal state.
                    let status = self.observe(job).await?;
                    let reason = if status.state.is_terminal() {
                        FollowReason::Terminal
                    } else {
                        FollowReason::WaitExpired
                    };
                    return Ok(FollowOutcome { status, reason });
                }
                Ok(Some(Err(failure))) => return Err(Self::failure(failure)),
                Ok(Some(Ok(JobEventV1::StateChanged(status)))) => {
                    if status.state.is_terminal() {
                        return Ok(FollowOutcome {
                            status: *status,
                            reason: FollowReason::Terminal,
                        });
                    }
                    last = Some(*status);
                }
                Ok(Some(Ok(JobEventV1::OutputChunk(_)))) => {}
            }
        }
    }

    async fn output(
        &self,
        job: &JobRefV1,
        cursor: u64,
        max_bytes: u32,
    ) -> BackendResult<OutputPageV1> {
        self.service
            .output(
                &self.caller,
                &OutputRequestV1 {
                    job: job.clone(),
                    cursor,
                    max_bytes,
                },
            )
            .await
            .map_err(Self::failure)
    }

    async fn cancel(
        &self,
        job: &JobRefV1,
        grace_ms: Option<u32>,
    ) -> BackendResult<CancelReceiptV1> {
        self.service
            .cancel(
                &self.caller,
                &aster_exec_client::CancelRequestV1 {
                    job: job.clone(),
                    grace_ms,
                },
            )
            .await
            .map_err(Self::failure)
    }
}

/// Write a launcher that dispatches a requested supervisor fixture in the test binary.
#[cfg(feature = "test-support")]
pub fn test_supervisor(directory: &std::path::Path, selector: &str) -> std::path::PathBuf {
    use std::os::unix::fs::PermissionsExt;
    let executable = std::fs::canonicalize(std::env::current_exe().unwrap()).unwrap();
    let quoted = executable.to_string_lossy().replace('\'', "'\\''");
    let path = directory.join("test-supervisor");
    std::fs::write(
        &path,
        format!(
            "#!/bin/sh\nexec env AX_LOCAL_EXEC_SPEC=\"$1\" '{quoted}' --exact {selector} --ignored --nocapture\n"
        ),
    )
    .unwrap();
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o700)).unwrap();
    path
}

/// Private entry point the launchd/systemd fixture invokes as the
/// supervisor process.
#[cfg(feature = "test-support")]
pub fn run_test_supervisor() {
    let path = std::path::PathBuf::from(
        std::env::var_os("AX_LOCAL_EXEC_SPEC").expect("fixture specification"),
    );
    let bytes = std::fs::read(path).unwrap();
    #[cfg(target_os = "macos")]
    aster_exec::macos_supervisor::run(serde_json::from_slice(&bytes).unwrap()).unwrap();
    #[cfg(target_os = "linux")]
    aster_exec::linux_supervisor::run_user(serde_json::from_slice(&bytes).unwrap()).unwrap();
}
