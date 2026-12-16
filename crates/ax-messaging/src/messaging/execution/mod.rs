//! Authorized Exec submission, reconciliation, status and cancellation.
//!
//! The driver owns the durable attempt record and never talks to a privileged
//! Exec helper or runtime directly: `ExecBackend` is the only execution
//! path. On Unix the production backend goes through the authorized Exec
//! service and its grant admission; on Windows the backend is the native
//! job-object supervisor in `windows`, admitted by the host's verified
//! registration grant. The core is platform-neutral; the durable store
//! adapter lives in `records`.
//!
//! One record kind, `execution_attempt`, is keyed by the Exec request ID and
//! retains the complete request, its exact-content digest and the original
//! reservation horizon. The messaging v1 store schema will replace this
//! layout; keeping one small record makes that migration mechanical.
//!
//! The processing layer composes the driver; until then only tests construct
//! it.

use aster_exec_client::{
    CancelReceiptV1, ExecRequestV1, JobRefV1, JobStateV1, JobStatusV1, OutputPageV1,
    TargetCapabilitiesV1,
};
#[cfg(unix)]
use aster_exec_client::{ExecErrorCodeV1, ExecErrorV1};
use async_trait::async_trait;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{fmt, sync::Arc};
use tokio::sync::Mutex;

/// Groups compatible execution requests into one batch.
mod batch;
#[cfg(unix)]
mod local;
#[cfg(unix)]
pub mod target;
#[cfg(all(unix, feature = "test-support"))]
pub use local::{run_test_supervisor, test_supervisor};
mod records;
#[cfg(windows)]
pub mod windows;

#[cfg(unix)]
pub(crate) use local::LocalExecBackend;
#[cfg(windows)]
pub use windows::WindowsExecutionTarget;

/// Compose the driver's durable store adapter over the messaging store's one
/// serialized connection. The record family is deliberately separate from the
/// typed v1 records; both live in the same database.
pub(crate) fn records_for(store: crate::messaging::v1::db::Store) -> Arc<dyn ExecutionStore> {
    Arc::new(records::StoreRecords::new(store))
}

/// The single durable record kind this driver owns.
pub(crate) const RECORD_KIND: &str = "execution_attempt";
/// Persisted execution record layout revision.
pub(crate) const RECORD_VERSION: u32 = 1;

/// The advertised request retention is reduced by this safety margin before
/// it becomes a local horizon, matching the existing caller journal. The
/// horizon is anchored once and never extended by a retry.
const RESERVATION_MARGIN_MS: u64 = 60_000;

/// How long a durable job specification without a recorded supervisor identity
/// may be reported `Starting` before the launch is settled.
///
/// The window is deliberately longer than a backend's submission deadline. A
/// specification exists before any supervisor does, so a duplicate submission
/// in that window must observe `Starting`, never a terminal loss; once the
/// window passes, no launch can still be in flight and the residue of an
/// interrupted submission must not pin an execution slot forever.
///
/// The native Windows backend is the only supervisor that writes a
/// specification before it writes its identity. The deadline logic is kept
/// platform-neutral (and tested here) so the age rule itself has no
/// platform-specific copy.
#[cfg_attr(not(windows), allow(dead_code))]
pub(crate) const SPEC_LAUNCH_HORIZON_MS: u64 = 60_000;

/// What a job directory that holds only a specification means.
#[cfg_attr(not(windows), allow(dead_code))]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum SpecOnlyState {
    /// The supervisor may still be starting and about to record itself.
    InFlight,
    /// No launch can still be in flight; the job settled without one.
    Settled,
}

/// Classify a specification-only job by age. Trusting either of the two
/// records alone is wrong: both are written asynchronously and a read can miss
/// a write that lands during the observation. Age is the only evidence that
/// does not depend on winning that race.
#[cfg_attr(not(windows), allow(dead_code))]
pub(crate) fn spec_only_state(accepted_at_ms: u64, now_ms: u64) -> SpecOnlyState {
    if now_ms.saturating_sub(accepted_at_ms) > SPEC_LAUNCH_HORIZON_MS {
        SpecOnlyState::Settled
    } else {
        SpecOnlyState::InFlight
    }
}

/// One backend failure. The kind is what makes recovery safe: only an
/// `AdmissionFailed` request may be replaced by a new request ID, and an
/// `Unresolved` submission must be reconciled exactly.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct BackendFailure {
    pub kind: BackendFailureKind,
    pub code: String,
    pub message: String,
    pub request_id: Option<String>,
    pub job_id: Option<String>,
    pub retryable: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum BackendFailureKind {
    /// The request definitely did not create a job and was not sent, so the
    /// same request ID remains safe to submit.
    NotLaunched,
    /// Exec confirmed admission failed before launch. The old reservation
    /// cannot launch; retry policy may submit a new request ID.
    AdmissionFailed,
    /// The job may exist or may still run. Reconcile with the same request
    /// ID; never launch a replacement.
    Unresolved,
}

impl BackendFailure {
    /// Classify an error returned by the authorized Exec service. The service
    /// rewrites every post-admission launch failure to `SupervisorUnavailable`
    /// and reports every other returned error before launch. The authorized
    /// service path is the Unix local backend, which shares this gate.
    #[cfg(unix)]
    pub(crate) fn from_exec(failure: ExecErrorV1) -> Self {
        let kind = if failure.code == ExecErrorCodeV1::SupervisorUnavailable {
            BackendFailureKind::Unresolved
        } else {
            BackendFailureKind::AdmissionFailed
        };
        Self {
            kind,
            code: serde_json::to_value(failure.code)
                .ok()
                .and_then(|value| value.as_str().map(str::to_owned))
                .unwrap_or_else(|| format!("{:?}", failure.code)),
            message: failure.safe_message,
            request_id: failure.request_id,
            job_id: failure.job_id,
            retryable: failure.retryable,
        }
    }
}

/// The result of asking Exec about a request whose job receipt was never
/// attached.
#[derive(Clone, Debug, PartialEq)]
pub(crate) enum RecoveryOutcome {
    /// No reservation exists for this exact request. Submitting it is safe.
    NotSubmitted,
    /// The reservation exists and Exec returned its current status.
    Found(Box<JobStatusV1>),
    /// The launch outcome cannot be established yet.
    Unresolved(BackendFailure),
}

/// One follow step. A caller's wait policy never changes job state.
#[derive(Clone, Debug, PartialEq)]
pub(crate) struct FollowOutcome {
    pub status: JobStatusV1,
    pub reason: FollowReason,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum FollowReason {
    Terminal,
    WaitExpired,
}

pub(crate) type BackendResult<T> = Result<T, BackendFailure>;

/// The only execution path the driver has. Production implementations must
/// use the authorized Exec service; tests supply a controllable backend.
#[async_trait]
pub(crate) trait ExecBackend: Send + Sync {
    async fn capabilities(&self, target: &str) -> BackendResult<TargetCapabilitiesV1>;
    async fn recover_exact(&self, request: &ExecRequestV1) -> BackendResult<RecoveryOutcome>;
    async fn submit_exact(&self, request: &ExecRequestV1) -> BackendResult<JobStatusV1>;
    async fn observe(&self, job: &JobRefV1) -> BackendResult<JobStatusV1>;
    /// Wait up to `wait_ms` for the job. An implementation returns
    /// [`FollowReason::WaitExpired`] without changing job state when the wait
    /// ends; only Exec may declare a terminal outcome.
    async fn follow(&self, job: &JobRefV1, wait_ms: u64) -> BackendResult<FollowOutcome>;
    /// Read one bounded page of retained output. Called only for adapter
    /// evidence after a terminal observation; the page never changes job state.
    async fn output(
        &self,
        job: &JobRefV1,
        cursor: u64,
        max_bytes: u32,
    ) -> BackendResult<OutputPageV1>;
    async fn cancel(&self, job: &JobRefV1, grace_ms: Option<u32>)
    -> BackendResult<CancelReceiptV1>;
}

/// The platform-neutral local execution handle the composition layer builds
/// from its platform target. Messaging treats execution only through
/// `ExecBackend`; which backend implementation a platform qualifies is the
/// composition layer's decision.
pub struct LocalTargetHandle {
    pub(crate) backend: Arc<dyn ExecBackend>,
    pub(crate) caller: String,
    pub(crate) target: String,
}

/// Durable access to this driver's records. The production implementation
/// reuses the messaging store's `records(kind,id,value)` table.
#[async_trait]
pub(crate) trait ExecutionStore: Send + Sync {
    async fn get_record(&self, request_id: &str) -> anyhow::Result<Option<AttemptRecord>>;
    async fn put_record(
        &self,
        record: &AttemptRecord,
        create_only: bool,
    ) -> anyhow::Result<AttemptRecord>;
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct AttemptRecord {
    pub version: u32,
    pub request: ExecRequestV1,
    pub request_digest: String,
    pub caller: String,
    pub target: String,
    pub request_retention_ms: Option<u64>,
    pub horizon_ms: Option<u64>,
    pub state: AttemptState,
    pub job: Option<JobRefV1>,
    pub last_status: Option<JobStatusV1>,
    pub last_failure: Option<FailureRecord>,
    pub cancel: Option<CancelRecord>,
    pub created_at_ms: u64,
    pub updated_at_ms: u64,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(tag = "phase", rename_all = "snake_case")]
pub(crate) enum AttemptState {
    /// Persisted, definitely not submitted.
    Prepared,
    /// Marked potentially issued before the external submit call.
    SubmissionUnconfirmed,
    /// A job reference is known and its last observation is non-terminal.
    Accepted,
    /// A known terminal job outcome. `Lost` is not terminal.
    Terminal,
    /// Exec confirmed admission failed before launch; this request ID is dead.
    AdmissionFailed,
    /// Evidence is insufficient to act; hold rather than replace or restart.
    ReconciliationRequired { reason: ReconciliationReason },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum ReconciliationReason {
    /// Exec reported the job outcome as lost.
    LostOutcome,
    /// The original reservation horizon passed without a reliable job reference.
    HorizonExpired,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct FailureRecord {
    pub kind: BackendFailureKind,
    pub code: String,
    pub message: String,
    pub request_id: Option<String>,
    pub job_id: Option<String>,
    pub retryable: bool,
    pub at_ms: u64,
}

impl FailureRecord {
    fn new(failure: &BackendFailure, at_ms: u64) -> Self {
        Self {
            kind: failure.kind,
            code: failure.code.clone(),
            message: failure.message.clone(),
            request_id: failure.request_id.clone(),
            job_id: failure.job_id.clone(),
            retryable: failure.retryable,
            at_ms,
        }
    }

    fn to_backend(&self) -> BackendFailure {
        BackendFailure {
            kind: self.kind,
            code: self.code.clone(),
            message: self.message.clone(),
            request_id: self.request_id.clone(),
            job_id: self.job_id.clone(),
            retryable: self.retryable,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct CancelRecord {
    pub requested_at_ms: u64,
    pub receipt: Option<CancelReceiptV1>,
    pub last_failure: Option<FailureRecord>,
}

#[derive(Clone, Debug, PartialEq)]
pub(crate) struct Submission {
    pub record: AttemptRecord,
}

#[derive(Clone, Debug, PartialEq)]
pub(crate) struct Recovery {
    pub record: AttemptRecord,
}

#[derive(Clone, Debug, PartialEq)]
pub(crate) struct Observation {
    pub record: AttemptRecord,
    /// Absent when no job reference has been established.
    pub status: Option<JobStatusV1>,
}

#[derive(Clone, Debug, PartialEq)]
pub(crate) struct CancelOutcome {
    pub record: AttemptRecord,
    pub receipt: Option<CancelReceiptV1>,
    pub already_terminal: bool,
}

#[derive(Debug)]
pub(crate) enum ExecutionError {
    Invalid(String),
    Store(String),
    UnknownRequest(String),
    RequestConflict {
        request_id: String,
    },
    /// An owner-local cancellation suppresses an attempt that was never submitted.
    Cancelled {
        request_id: String,
    },
    /// A known pre-launch failure is retained; a new request ID is permitted.
    AdmissionFailed(BackendFailure),
    /// The submission may have reached Exec; retry only the exact request.
    SubmissionUnconfirmed(BackendFailure),
    /// Hold and expose evidence; do not restart or replace the job.
    ReconciliationRequired {
        request_id: String,
        reason: ReconciliationReason,
    },
    Backend(BackendFailure),
}

impl fmt::Display for ExecutionError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Invalid(message) => write!(formatter, "{message}"),
            Self::Store(message) => write!(formatter, "execution record unavailable: {message}"),
            Self::UnknownRequest(id) => write!(formatter, "unknown execution attempt {id}"),
            Self::RequestConflict { request_id } => write!(
                formatter,
                "request ID {request_id} is recorded with different arguments; recover the original request"
            ),
            Self::Cancelled { request_id } => {
                write!(formatter, "execution attempt {request_id} was cancelled")
            }
            Self::AdmissionFailed(failure) => write!(
                formatter,
                "Exec admission failed before launch ({}): {}; a new request ID is permitted",
                failure.code, failure.message
            ),
            Self::SubmissionUnconfirmed(failure) => write!(
                formatter,
                "Exec submission outcome is unconfirmed ({}): {}; reconcile with the same request ID",
                failure.code, failure.message
            ),
            Self::ReconciliationRequired { request_id, reason } => write!(
                formatter,
                "execution attempt {request_id} requires reconciliation ({reason:?}); do not restart or replace it"
            ),
            Self::Backend(failure) => write!(
                formatter,
                "Exec backend unavailable ({}): {}",
                failure.code, failure.message
            ),
        }
    }
}

impl std::error::Error for ExecutionError {}

/// Authorized submission, reconciliation, observation and cancellation of one
/// local execution target.
pub(crate) struct ExecutionDriver {
    backend: Arc<dyn ExecBackend>,
    records: Arc<dyn ExecutionStore>,
    caller: String,
    target: String,
    clock: Arc<dyn Fn() -> u64 + Send + Sync>,
    /// Durable transitions are serialized until the v1 store owns claims.
    transition: Mutex<()>,
}

impl ExecutionDriver {
    pub(crate) fn new(
        backend: Arc<dyn ExecBackend>,
        records: Arc<dyn ExecutionStore>,
        caller: impl Into<String>,
        target: impl Into<String>,
        clock: Arc<dyn Fn() -> u64 + Send + Sync>,
    ) -> Self {
        Self {
            backend,
            records,
            caller: caller.into(),
            target: target.into(),
            clock,
            transition: Mutex::new(()),
        }
    }

    fn now(&self) -> u64 {
        (self.clock)()
    }

    /// An independent driver over the same backend, records, caller and
    /// target. Each mailbox run gets one so a long external submit in one
    /// mailbox cannot serialize unrelated supervised runs. Attempts are owned
    /// by one mailbox, so per-instance transition serialization is sufficient.
    pub(crate) fn isolated(&self) -> Self {
        Self {
            backend: self.backend.clone(),
            records: self.records.clone(),
            caller: self.caller.clone(),
            target: self.target.clone(),
            clock: self.clock.clone(),
            transition: Mutex::new(()),
        }
    }

    /// The authorized local target every submitted request must name.
    pub(crate) fn target(&self) -> &str {
        &self.target
    }

    /// Read one retained attempt without changing it.
    pub(crate) async fn attempt(&self, request_id: &str) -> Result<AttemptRecord, ExecutionError> {
        self.load(request_id).await
    }

    /// Submit the exact request. The record is durable before any external
    /// call; the potentially-issued boundary is durable before the submit
    /// call. An already accepted request returns its retained job.
    pub(crate) async fn submit_exact(
        &self,
        request: ExecRequestV1,
    ) -> Result<Submission, ExecutionError> {
        request
            .validate()
            .map_err(|failure| ExecutionError::Invalid(failure.safe_message))?;
        if request.on_behalf_of.is_some() {
            return Err(ExecutionError::Invalid(
                "automatic execution submits as the bound local principal, not on behalf of another principal"
                    .into(),
            ));
        }
        if request.target_id != self.target {
            return Err(ExecutionError::Invalid(format!(
                "request target {} differs from the bound local execution target {}",
                request.target_id, self.target
            )));
        }
        let digest = exact_digest(&request)?;
        let _transition = self.transition.lock().await;
        let mut record = match self
            .records
            .get_record(&request.request_id)
            .await
            .map_err(store_failure)?
        {
            Some(existing) => {
                check_same_attempt(&existing, &request, &digest, &self.caller)?;
                existing
            }
            None => {
                let now = self.now();
                let record = AttemptRecord {
                    version: RECORD_VERSION,
                    request: request.clone(),
                    request_digest: digest.clone(),
                    caller: self.caller.clone(),
                    target: request.target_id.clone(),
                    request_retention_ms: None,
                    horizon_ms: None,
                    state: AttemptState::Prepared,
                    job: None,
                    last_status: None,
                    last_failure: None,
                    cancel: None,
                    created_at_ms: now,
                    updated_at_ms: now,
                };
                match self.records.put_record(&record, true).await {
                    Ok(saved) => saved,
                    Err(error) => {
                        // A concurrent creator won the record. Continue only
                        // when it recorded the same exact attempt.
                        let existing = self
                            .records
                            .get_record(&request.request_id)
                            .await
                            .map_err(store_failure)?
                            .ok_or_else(|| store_failure(error))?;
                        check_same_attempt(&existing, &request, &digest, &self.caller)?;
                        existing
                    }
                }
            }
        };
        if record.version != RECORD_VERSION {
            return Err(unsupported_version(&record));
        }

        match record.state {
            AttemptState::Accepted | AttemptState::Terminal => {
                return Ok(Submission { record });
            }
            AttemptState::AdmissionFailed => {
                return Err(ExecutionError::AdmissionFailed(retained_failure(
                    &record,
                    BackendFailureKind::AdmissionFailed,
                )));
            }
            AttemptState::ReconciliationRequired { reason } => {
                return Err(ExecutionError::ReconciliationRequired {
                    request_id: request.request_id,
                    reason,
                });
            }
            AttemptState::Prepared | AttemptState::SubmissionUnconfirmed => {}
        }
        if record
            .cancel
            .as_ref()
            .is_some_and(|cancel| cancel.receipt.is_none())
        {
            return Err(ExecutionError::Cancelled {
                request_id: request.request_id,
            });
        }
        if record
            .horizon_ms
            .is_some_and(|horizon| self.now() >= horizon)
        {
            record.state = AttemptState::ReconciliationRequired {
                reason: ReconciliationReason::HorizonExpired,
            };
            let record = self.save(record).await?;
            return Err(ExecutionError::ReconciliationRequired {
                request_id: record.request.request_id,
                reason: ReconciliationReason::HorizonExpired,
            });
        }

        // The record exists before this first external call. Capabilities are
        // deliberately not cached across attempts: a changed target must be
        // observed before issuance.
        if record.horizon_ms.is_none() {
            let now = self.now();
            let capabilities = match self.backend.capabilities(&self.target).await {
                Ok(capabilities) => capabilities,
                Err(failure) => {
                    record.last_failure = Some(FailureRecord::new(&failure, now));
                    self.save(record).await?;
                    return Err(ExecutionError::Backend(failure));
                }
            };
            if !capabilities.backend_ready {
                let failure = BackendFailure {
                    kind: BackendFailureKind::NotLaunched,
                    code: "backend_unavailable".into(),
                    message: capabilities
                        .unavailable_reason
                        .clone()
                        .unwrap_or_else(|| "execution backend is not ready".into()),
                    request_id: None,
                    job_id: None,
                    retryable: true,
                };
                record.last_failure = Some(FailureRecord::new(&failure, now));
                self.save(record).await?;
                return Err(ExecutionError::Backend(failure));
            }
            record.request_retention_ms = Some(capabilities.request_retention_ms);
            // Zero advertises no age-based pruning; MAX keeps the anchored
            // horizon from ever expiring instead of misreading no pruning as
            // already-pruned.
            record.horizon_ms = Some(if capabilities.request_retention_ms == 0 {
                u64::MAX
            } else {
                now.saturating_add(
                    capabilities
                        .request_retention_ms
                        .saturating_sub(RESERVATION_MARGIN_MS),
                )
            });
            record = self.save(record).await?;
        }
        if record
            .horizon_ms
            .is_some_and(|horizon| self.now() >= horizon)
        {
            record.state = AttemptState::ReconciliationRequired {
                reason: ReconciliationReason::HorizonExpired,
            };
            let record = self.save(record).await?;
            return Err(ExecutionError::ReconciliationRequired {
                request_id: record.request.request_id,
                reason: ReconciliationReason::HorizonExpired,
            });
        }

        // Potentially issued from here on: durable before the external call.
        record.state = AttemptState::SubmissionUnconfirmed;
        let mut record = self.save(record).await?;

        match self.backend.submit_exact(&record.request).await {
            Ok(status) => {
                if status.job.target_id != record.target {
                    let failure = BackendFailure {
                        kind: BackendFailureKind::Unresolved,
                        code: "target_mismatch".into(),
                        message: "submission returned a job for a different target; acceptance remains unconfirmed".into(),
                        request_id: Some(record.request.request_id.clone()),
                        job_id: Some(status.job.job_id.clone()),
                        retryable: true,
                    };
                    record.last_failure = Some(FailureRecord::new(&failure, self.now()));
                    self.save(record).await?;
                    return Err(ExecutionError::SubmissionUnconfirmed(failure));
                }
                let record = self.apply_status(record, status).await?;
                Ok(Submission { record })
            }
            Err(failure) => {
                record.last_failure = Some(FailureRecord::new(&failure, self.now()));
                match failure.kind {
                    BackendFailureKind::Unresolved => {
                        record.state = AttemptState::SubmissionUnconfirmed;
                        self.save(record).await?;
                        Err(ExecutionError::SubmissionUnconfirmed(failure))
                    }
                    BackendFailureKind::AdmissionFailed => {
                        record.state = AttemptState::AdmissionFailed;
                        self.save(record).await?;
                        Err(ExecutionError::AdmissionFailed(failure))
                    }
                    BackendFailureKind::NotLaunched => {
                        // Nothing was sent; the same exact request stays safe.
                        record.state = AttemptState::Prepared;
                        self.save(record).await?;
                        Err(ExecutionError::Backend(failure))
                    }
                }
            }
        }
    }

    /// Reconcile a stored attempt. A prepared attempt is definitely not
    /// submitted; anything uncertain is checked with Exec under the same
    /// request ID. This never creates a replacement job.
    pub(crate) async fn recover_exact(&self, request_id: &str) -> Result<Recovery, ExecutionError> {
        let _transition = self.transition.lock().await;
        let mut record = self.load(request_id).await?;
        match record.state {
            AttemptState::Prepared => return Ok(Recovery { record }),
            AttemptState::Terminal => return Ok(Recovery { record }),
            AttemptState::AdmissionFailed => {
                return Err(ExecutionError::AdmissionFailed(retained_failure(
                    &record,
                    BackendFailureKind::AdmissionFailed,
                )));
            }
            AttemptState::ReconciliationRequired { reason } => {
                return Err(ExecutionError::ReconciliationRequired {
                    request_id: request_id.to_owned(),
                    reason,
                });
            }
            AttemptState::Accepted | AttemptState::SubmissionUnconfirmed => {}
        }
        if let Some(job) = record.job.clone() {
            let status = self
                .backend
                .observe(&job)
                .await
                .map_err(ExecutionError::Backend)?;
            let record = self.apply_status(record, status).await?;
            return Ok(Recovery { record });
        }
        if record
            .horizon_ms
            .is_some_and(|horizon| self.now() >= horizon)
        {
            record.state = AttemptState::ReconciliationRequired {
                reason: ReconciliationReason::HorizonExpired,
            };
            self.save(record).await?;
            return Err(ExecutionError::ReconciliationRequired {
                request_id: request_id.to_owned(),
                reason: ReconciliationReason::HorizonExpired,
            });
        }
        match self.backend.recover_exact(&record.request).await {
            Ok(RecoveryOutcome::NotSubmitted) => {
                record.state = AttemptState::Prepared;
                record.last_failure = None;
                let record = self.save(record).await?;
                Ok(Recovery { record })
            }
            Ok(RecoveryOutcome::Found(status)) => {
                let record = self.apply_status(record, *status).await?;
                Ok(Recovery { record })
            }
            Ok(RecoveryOutcome::Unresolved(failure)) => {
                record.last_failure = Some(FailureRecord::new(&failure, self.now()));
                self.save(record).await?;
                Err(ExecutionError::SubmissionUnconfirmed(failure))
            }
            Err(failure) => {
                record.last_failure = Some(FailureRecord::new(&failure, self.now()));
                self.save(record).await?;
                Err(ExecutionError::Backend(failure))
            }
        }
    }

    /// Wait for the known job under the caller's wait policy. A wait that
    /// expires changes neither the job nor the attempt's terminal state. The
    /// transition lock is released while waiting so cancellation and
    /// observation of other attempts are not blocked by a caller's wait.
    pub(crate) async fn follow(
        &self,
        request_id: &str,
        wait_ms: u64,
    ) -> Result<Observation, ExecutionError> {
        let job = {
            let _transition = self.transition.lock().await;
            let record = self.load(request_id).await?;
            let Some(job) = record.job.clone() else {
                return Ok(Observation {
                    record,
                    status: None,
                });
            };
            if record.state == AttemptState::Terminal {
                return Ok(Observation {
                    status: record.last_status.clone(),
                    record,
                });
            }
            job
        };
        let outcome = self
            .backend
            .follow(&job, wait_ms)
            .await
            .map_err(ExecutionError::Backend)?;
        let _transition = self.transition.lock().await;
        let record = self.load(request_id).await?;
        let record = self.apply_status(record, outcome.status.clone()).await?;
        Ok(Observation {
            record,
            status: Some(outcome.status),
        })
    }

    /// Read one bounded page of retained output for the known job. Adapter
    /// evidence and session capture use this after a terminal observation; the
    /// read never changes the job or the attempt record. Output stays in Exec.
    pub(crate) async fn output(
        &self,
        job: &JobRefV1,
        cursor: u64,
        max_bytes: u32,
    ) -> Result<OutputPageV1, ExecutionError> {
        if job.target_id != self.target {
            return Err(ExecutionError::Invalid(
                "output job belongs to another execution target".into(),
            ));
        }
        self.backend
            .output(job, cursor, max_bytes)
            .await
            .map_err(ExecutionError::Backend)
    }

    /// Request cancellation of the known job and retain the receipt. An
    /// attempt without a job records the cancellation request so a delayed
    /// submit is refused.
    pub(crate) async fn cancel(
        &self,
        request_id: &str,
        grace_ms: Option<u32>,
    ) -> Result<CancelOutcome, ExecutionError> {
        let _transition = self.transition.lock().await;
        let mut record = self.load(request_id).await?;
        let now = self.now();
        record.cancel.get_or_insert(CancelRecord {
            requested_at_ms: now,
            receipt: None,
            last_failure: None,
        });
        let Some(job) = record.job.clone() else {
            let record = self.save(record).await?;
            return Ok(CancelOutcome {
                record,
                receipt: None,
                already_terminal: false,
            });
        };
        match self.backend.cancel(&job, grace_ms).await {
            Ok(receipt) => {
                if receipt.job != job {
                    return Err(ExecutionError::Backend(BackendFailure {
                        kind: BackendFailureKind::Unresolved,
                        code: "job_mismatch".into(),
                        message: "cancellation receipt names a different job".into(),
                        request_id: Some(request_id.to_owned()),
                        job_id: Some(receipt.job.job_id),
                        retryable: true,
                    }));
                }
                let cancel = record
                    .cancel
                    .as_mut()
                    .expect("cancellation record was inserted");
                cancel.receipt = Some(receipt.clone());
                cancel.last_failure = None;
                let record = self.save(record).await?;
                Ok(CancelOutcome {
                    record,
                    receipt: Some(receipt.clone()),
                    already_terminal: receipt.already_terminal,
                })
            }
            Err(failure) => {
                let cancel = record
                    .cancel
                    .as_mut()
                    .expect("cancellation record was inserted");
                cancel.last_failure = Some(FailureRecord::new(&failure, now));
                self.save(record).await?;
                Err(ExecutionError::Backend(failure))
            }
        }
    }

    async fn load(&self, request_id: &str) -> Result<AttemptRecord, ExecutionError> {
        let record = self
            .records
            .get_record(request_id)
            .await
            .map_err(store_failure)?
            .ok_or_else(|| ExecutionError::UnknownRequest(request_id.to_owned()))?;
        if record.version != RECORD_VERSION {
            return Err(unsupported_version(&record));
        }
        if record.caller != self.caller || record.target != self.target {
            return Err(ExecutionError::Store(format!(
                "execution attempt {request_id} belongs to another caller or target"
            )));
        }
        Ok(record)
    }

    async fn save(&self, mut record: AttemptRecord) -> Result<AttemptRecord, ExecutionError> {
        record.updated_at_ms = self.now();
        self.records
            .put_record(&record, false)
            .await
            .map_err(store_failure)
    }

    async fn apply_status(
        &self,
        mut record: AttemptRecord,
        status: JobStatusV1,
    ) -> Result<AttemptRecord, ExecutionError> {
        if status.job.target_id != record.target
            || record.job.as_ref().is_some_and(|job| job != &status.job)
        {
            return Err(ExecutionError::Backend(BackendFailure {
                kind: BackendFailureKind::Unresolved,
                code: "job_mismatch".into(),
                message: "Exec returned a status for a different job".into(),
                request_id: Some(record.request.request_id.clone()),
                job_id: Some(status.job.job_id),
                retryable: true,
            }));
        }
        record.job = Some(status.job.clone());
        record.last_status = Some(status.clone());
        record.state = match status.state {
            // A lost outcome is evidence to hold, not a terminal success or a
            // reason to launch a replacement.
            JobStateV1::Lost => AttemptState::ReconciliationRequired {
                reason: ReconciliationReason::LostOutcome,
            },
            // A definitive terminal status resolves the hold; anything short
            // of it keeps the evidence exposed and the attempt held.
            state if state.is_terminal() => AttemptState::Terminal,
            _ => match &record.state {
                AttemptState::ReconciliationRequired { reason } => {
                    AttemptState::ReconciliationRequired { reason: *reason }
                }
                _ => AttemptState::Accepted,
            },
        };
        self.save(record).await
    }
}

fn check_same_attempt(
    record: &AttemptRecord,
    request: &ExecRequestV1,
    digest: &str,
    caller: &str,
) -> Result<(), ExecutionError> {
    if record.version != RECORD_VERSION {
        return Err(unsupported_version(record));
    }
    if record.request_digest != digest
        || record.request != *request
        || record.caller != caller
        || record.target != request.target_id
    {
        return Err(ExecutionError::RequestConflict {
            request_id: request.request_id.clone(),
        });
    }
    Ok(())
}

fn retained_failure(record: &AttemptRecord, fallback: BackendFailureKind) -> BackendFailure {
    record
        .last_failure
        .as_ref()
        .map(FailureRecord::to_backend)
        .unwrap_or_else(|| BackendFailure {
            kind: fallback,
            code: "retained_failure".into(),
            message: "the retained attempt recorded a pre-launch failure without diagnostics"
                .into(),
            request_id: Some(record.request.request_id.clone()),
            job_id: record.job.as_ref().map(|job| job.job_id.clone()),
            retryable: false,
        })
}

fn unsupported_version(record: &AttemptRecord) -> ExecutionError {
    ExecutionError::Store(format!(
        "unsupported {RECORD_KIND} record version {}; a store migration is required",
        record.version
    ))
}

fn store_failure(error: anyhow::Error) -> ExecutionError {
    ExecutionError::Store(error.to_string())
}

/// Digest of the exact serialized request. This is a local immutability
/// check, not the Exec service's canonical authorization digest.
fn exact_digest(request: &ExecRequestV1) -> Result<String, ExecutionError> {
    let bytes = serde_json::to_vec(request)
        .map_err(|error| ExecutionError::Invalid(format!("invalid request encoding: {error}")))?;
    Ok(hex::encode(Sha256::digest(bytes)))
}
