//! Async service adapter for the fixed privileged local helper.
use crate::{
    authorization::AuthorizedSubmit,
    contract::*,
    linux_helper::{self, HelperRequestV1 as Q, HelperResponseV1 as R},
    service::{ExecRuntime, error, job_call_failure},
};
use async_trait::async_trait;
use std::path::PathBuf;
/// Exec runtime adapter for the Linux process supervisor.
pub struct LinuxRuntime {
    /// Socket for the privileged helper when the user backend is absent.
    pub socket: PathBuf,
    /// In-process same-account backend in user mode, when configured.
    pub user_backend: Option<std::sync::Arc<linux_helper::UserBackend>>,
    /// Capabilities advertised by the execution target.
    pub target_capabilities: TargetCapabilitiesV1,
    /// Execution conditions implemented by the configured backend.
    pub guarantees: GuaranteesV1,
}
impl LinuxRuntime {
    async fn call(&self, q: Q) -> Result<R, ExecErrorV1> {
        let socket = self.socket.clone();
        let user = self.user_backend.clone();
        let operation = match &q {
            Q::Output { .. } => "output",
            Q::Status { .. } => "status",
            Q::Launch { .. } => "launch",
            Q::Cancel { .. } => "cancel",
            _ => "control",
        };
        let job_id = match &q {
            Q::Status { job_id }
            | Q::Output { job_id, .. }
            | Q::Cancel { job_id, .. }
            | Q::AckOutcome { job_id }
            | Q::Watch { job_id } => Some(job_id.clone()),
            Q::Launch { status, .. } => Some(status.job.job_id.clone()),
            _ => None,
        };
        // The in-process user backend's own answer about one job; the
        // privileged helper sends that answer as a response instead, so a
        // failed call to it is always a failure to reach it.
        let answered =
            user.is_some() && matches!(q, Q::Status { .. } | Q::Output { .. } | Q::Cancel { .. });
        let response = tokio::task::spawn_blocking(move || match user {
            Some(backend) => backend.call(q),
            None => linux_helper::call(&socket, &q),
        })
        .await
        .map_err(|_| {
            error(
                ExecErrorCodeV1::SupervisorUnavailable,
                "helper worker unavailable",
            )
        })?
        .map_err(|failure| {
            let mapped = job_call_failure(failure.kind(), answered);
            if mapped.code == ExecErrorCodeV1::JobNotFound {
                return mapped;
            }
            if matches!(failure.kind(), std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut) {
                tracing::debug!(target: "aster::exec", operation, job_id, io_kind = ?failure.kind(), os_error = failure.raw_os_error(), detail = %failure, "Exec helper observation unresolved");
            } else {
                tracing::warn!(target: "aster::exec", operation, job_id, io_kind = ?failure.kind(), os_error = failure.raw_os_error(), detail = %failure, "Exec helper call failed");
            }
            mapped
        })?;
        match response {
            R::Error(error) => Err(error),
            response => Ok(response),
        }
    }
    fn unexpected() -> ExecErrorV1 {
        error(
            ExecErrorCodeV1::SupervisorUnavailable,
            "unexpected helper response",
        )
    }
}
#[async_trait]
impl ExecRuntime for LinuxRuntime {
    async fn subscribe(
        &self,
        job: &JobRefV1,
    ) -> Result<Option<Box<dyn crate::service::RuntimeChanges>>, ExecErrorV1> {
        if self.user_backend.is_none() && !matches!(self.call(Q::WatchSupport).await, Ok(R::Ack)) {
            return Ok(None);
        }

        let socket = self.socket.clone();
        let user = self.user_backend.clone();
        let job_id = job.job_id.clone();
        let subscription = tokio::task::spawn_blocking(move || {
            let stream = match user {
                Some(backend) => backend.subscribe(&job_id),
                None => (|| {
                    use std::io::Write;
                    let mut stream = std::os::unix::net::UnixStream::connect(socket)?;
                    stream.set_write_timeout(Some(std::time::Duration::from_secs(2)))?;
                    stream.write_all(
                        &serde_json::to_vec(&Q::Watch { job_id }).map_err(std::io::Error::other)?,
                    )?;
                    stream.shutdown(std::net::Shutdown::Write)?;
                    Ok(stream)
                })(),
            }
            .map_err(|error| linux_helper::safe_error(&error))?;
            crate::linux_watch::Subscription::open(stream)
        })
        .await
        .map_err(|_| {
            error(
                ExecErrorCodeV1::SupervisorUnavailable,
                "job notification worker unavailable",
            )
        })??;
        Ok(Some(Box::new(subscription)))
    }
    async fn capabilities(&self) -> Result<TargetCapabilitiesV1, ExecErrorV1> {
        let mut caps = self.target_capabilities.clone();
        caps.backend_ready = self.call(Q::Ping).await.is_ok();
        caps.adapters.retain(|adapter| adapter != "push-watch");
        if caps.backend_ready
            && (self.user_backend.is_some()
                || matches!(self.call(Q::WatchSupport).await, Ok(R::Ack)))
        {
            caps.adapters.push("push-watch".into());
        }
        if caps.backend_ready {
            match self.call(Q::PrivilegePolicy).await? {
                R::PrivilegePolicy { allow_sudo } => {
                    caps.adapters.retain(|adapter| adapter != "sudo");
                    if allow_sudo {
                        caps.adapters.push("sudo".into());
                    }
                }
                _ => return Err(Self::unexpected()),
            }
        }
        if !caps.backend_ready {
            caps.unavailable_reason = Some("execution backend unavailable".into());
        }
        Ok(caps)
    }
    async fn launch(
        &self,
        request: ExecRequestV1,
        authorized: AuthorizedSubmit,
        job_id: String,
        digest: [u8; 32],
        caller: String,
        accepted_at_ms: u64,
    ) -> Result<JobStatusV1, ExecErrorV1> {
        if std::path::Path::new(&request.cwd) != authorized.cwd {
            return Err(ExecErrorV1::invalid(
                "working directory differs from admission",
            ));
        }
        let mut guarantees = self.guarantees.clone();
        guarantees.profile = authorized.profile;
        let status = JobStatusV1 {
            job: JobRefV1 {
                job_id,
                target_id: request.target_id.clone(),
            },
            state: JobStateV1::Accepted,
            caller_id: caller,
            principal_id: request
                .on_behalf_of
                .as_ref()
                .map(|on_behalf| on_behalf.principal.clone()),
            resolved_target: request.target_id.clone(),
            execution_identity: authorized.account_alias,
            accepted_at_ms,
            started_at_ms: None,
            finished_at_ms: None,
            exit_code: None,
            signal: None,
            reason_code: None,
            output_cursor: 0,
            guarantees,
        };
        match self
            .call(Q::Launch {
                request: Box::new(request),
                status: Box::new(status),
                request_digest: digest,
            })
            .await?
        {
            R::Status(s) => Ok(*s),
            _ => Err(Self::unexpected()),
        }
    }
    async fn status(&self, job: &JobRefV1) -> Result<JobStatusV1, ExecErrorV1> {
        match self
            .call(Q::Status {
                job_id: job.job_id.clone(),
            })
            .await?
        {
            R::Status(s) if s.job == *job => Ok(*s),
            _ => Err(Self::unexpected()),
        }
    }
    async fn output(&self, r: &OutputRequestV1) -> Result<OutputPageV1, ExecErrorV1> {
        match self
            .call(Q::Output {
                job_id: r.job.job_id.clone(),
                cursor: r.cursor,
                max_bytes: r.max_bytes,
            })
            .await?
        {
            R::Output(p) => Ok(p),
            _ => Err(Self::unexpected()),
        }
    }
    async fn cancel(&self, r: &CancelRequestV1) -> Result<CancelReceiptV1, ExecErrorV1> {
        match self
            .call(Q::Cancel {
                job_id: r.job.job_id.clone(),
                grace_ms: r.grace_ms,
            })
            .await?
        {
            R::Cancel(p) => Ok(p),
            _ => Err(Self::unexpected()),
        }
    }
    /// Live jobs and pending outcomes in one helper pass. Fails if any job
    /// could not be read, so the caller falls back to checking each
    /// reservation it holds.
    async fn survey(&self) -> Result<(Vec<JobStatusV1>, Vec<(String, Vec<u8>)>), ExecErrorV1> {
        let jobs = match self.call(Q::Enumerate).await? {
            R::Jobs {
                jobs,
                complete: true,
            } => jobs,
            R::Jobs { .. } => {
                return Err(error(
                    ExecErrorCodeV1::SupervisorUnavailable,
                    "some Exec jobs could not be read",
                ));
            }
            _ => return Err(Self::unexpected()),
        };
        let outcomes = match self.call(Q::PendingOutcomes).await? {
            R::Outcomes(outcomes) => outcomes
                .into_iter()
                .map(|pending| (pending.job_id, pending.outcome))
                .collect(),
            _ => return Err(Self::unexpected()),
        };
        Ok((jobs, outcomes))
    }
    async fn ack_outcome(&self, job_id: &str) -> Result<(), ExecErrorV1> {
        match self
            .call(Q::AckOutcome {
                job_id: job_id.into(),
            })
            .await?
        {
            R::Ack => Ok(()),
            _ => Err(Self::unexpected()),
        }
    }
}
