use super::*;

/// Admission and operation authority are independent checks. Only
/// [`AdmissionError::Denied`] is a definite denial.
#[async_trait]
pub trait EnrollmentAdmission: Send + Sync {
    /// Check whether this authenticated public key is still admitted.
    async fn check(&self, caller: &[u8; 32]) -> Result<(), AdmissionError>;

    /// Verify against the same live native authority as enrollment. An
    /// admission-only implementation cannot authorize delegated actions.
    async fn verify_action(
        &self,
        _actor: &str,
        _chain: &str,
        _principal: &str,
        _audience: &str,
    ) -> Result<VerifiedAction, ExecErrorV1> {
        Err(error(
            ExecErrorCodeV1::PermissionDenied,
            "native delegation verifier unavailable",
        ))
    }

    /// Only evidence from the checked enrollment session; never caller metadata.
    fn peer_evidence(&self, _caller: &[u8; 32]) -> Option<VerifiedAdmissionEvidence> {
        None
    }
}
#[async_trait]
impl EnrollmentAdmission for NativeAdmission {
    async fn check(&self, caller: &[u8; 32]) -> Result<(), AdmissionError> {
        NativeAdmission::check(self, caller).await
    }
    fn peer_evidence(&self, caller: &[u8; 32]) -> Option<VerifiedAdmissionEvidence> {
        self.evidence(caller)
    }
    async fn verify_action(
        &self,
        actor: &str,
        chain: &str,
        principal: &str,
        audience: &str,
    ) -> Result<VerifiedAction, ExecErrorV1> {
        NativeAdmission::verify_action(self, actor, chain, principal, audience)
            .await
            .map_err(|reason| {
                error(
                    ExecErrorCodeV1::PermissionDenied,
                    &format!("on-behalf-of chain rejected: {reason}"),
                )
            })
    }
}

/// Admission for the one principal that executes on this same node. That
/// principal has no authenticated remote peer session, so `check_peer` alone
/// cannot admit it. For it alone, when there is no session, the node's own
/// enrollment credential is verified for the principal against the same pinned
/// root, audience, registrations and revocation records a remote chain is
/// checked against; the verified evidence is root-authored policy, not a
/// locally inserted permission. A definite denial still wins, and every other
/// caller keeps the ordinary session requirement.
pub struct LocalPrincipalAdmission {
    admission: NativeAdmission,
    principal: [u8; 32],
}

impl LocalPrincipalAdmission {
    /// Treat the local principal through the node’s bound enrollment evidence.
    pub fn new(admission: NativeAdmission, principal: [u8; 32]) -> Self {
        Self {
            admission,
            principal,
        }
    }
}

#[async_trait]
impl EnrollmentAdmission for LocalPrincipalAdmission {
    async fn check(&self, caller: &[u8; 32]) -> Result<(), AdmissionError> {
        if caller != &self.principal {
            return self.admission.check(caller).await;
        }
        self.admission
            .node()
            .check_local_principal(caller)
            .await
            .map(|_| ())
            .map_err(Into::into)
    }
    async fn verify_action(
        &self,
        actor: &str,
        chain: &str,
        principal: &str,
        audience: &str,
    ) -> Result<VerifiedAction, ExecErrorV1> {
        EnrollmentAdmission::verify_action(&self.admission, actor, chain, principal, audience).await
    }
}
/// Authenticate the current exact-root leaf on cold admission and background
/// refresh. `PermissionDenied` is a definite denial; any other error means the
/// grant could not be evaluated.
#[async_trait]
pub trait GrantProvider: Send + Sync {
    /// Read the current operation authority for this caller and target.
    async fn current(
        &self,
        caller: [u8; 32],
        target: [u8; 32],
        now_seconds: u64,
    ) -> Result<ExecGrantV1, ExecErrorV1>;

    /// None is reserved for a verified absence with no root-policy history.
    /// Providers that cannot distinguish absence from denial never fall back.
    async fn lookup(
        &self,
        caller: [u8; 32],
        target: [u8; 32],
        now: u64,
    ) -> Result<Option<ExecGrantV1>, ExecErrorV1> {
        self.current(caller, target, now).await.map(Some)
    }

    /// The audience every grant carries, when fixed. On-behalf-of chains are
    /// then authenticated before any grant is read for the principal they
    /// name; otherwise after, against the grant's audience.
    fn audience(&self) -> Option<String> {
        None
    }
}
/// Grant provider backed by a root policy document and local cache.
pub struct DocsGrantProvider {
    /// Local store of observed grant decisions and denial watermarks.
    pub store: Arc<ExecGrantStore>,
    /// Policy document from which to refresh the exact root-authored records.
    pub document: ax_runtime::sdk::Doc,
}
#[async_trait]
impl GrantProvider for DocsGrantProvider {
    async fn current(
        &self,
        caller: [u8; 32],
        target: [u8; 32],
        now: u64,
    ) -> Result<ExecGrantV1, ExecErrorV1> {
        self.lookup(caller, target, now)
            .await?
            .ok_or_else(|| error(ExecErrorCodeV1::PermissionDenied, "Exec grant absent"))
    }

    async fn lookup(
        &self,
        caller: [u8; 32],
        target: [u8; 32],
        now: u64,
    ) -> Result<Option<ExecGrantV1>, ExecErrorV1> {
        let exists = self
            .store
            .root_entry_exists(&self.document, &caller, &target)
            .await
            .map_err(grant_error)?;
        let read = self.store.read_leaf(&self.document, &caller, &target).await;
        let store = self.store.clone();
        tokio::task::spawn_blocking(move || store.lookup_leaf(&caller, &target, exists, read, now))
            .await
            .map_err(|_| GrantError::PolicyUnavailable)
            .and_then(|result| result)
            .map_err(grant_error)
    }

    fn audience(&self) -> Option<String> {
        Some(self.store.audience().to_owned())
    }
}
pub(super) fn grant_error(failure: GrantError) -> ExecErrorV1 {
    match failure {
        GrantError::Denied => error(ExecErrorCodeV1::PermissionDenied, "Exec grant denied"),
        _ => error(
            ExecErrorCodeV1::PolicyUnavailable,
            "current Exec policy unavailable",
        ),
    }
}
/// Production admission uses the shipped durable Aster outbox.
#[async_trait]
pub trait ExecAudit: Send + Sync {
    /// Record an admission or outcome before it is acknowledged by the service.
    async fn admit(&self, event: AuditEvent) -> Result<(), ExecErrorV1>;
}
#[async_trait]
impl ExecAudit for AuditOutbox {
    async fn admit(&self, event: AuditEvent) -> Result<(), ExecErrorV1> {
        // The outbox frames `{"version":1,"event":...}` itself, as ax did for
        // the C ABI's outbox.
        self.submit(ax_runtime::sdk::audit_outbox::AuditEvent {
            timestamp_ms: event.timestamp_ms,
            kind: event.kind,
            payload: event.payload,
        })
        .await
        .map(|_| ())
        .map_err(|_| {
            error(
                ExecErrorCodeV1::AuditUnavailable,
                "durable Exec audit unavailable",
            )
        })
    }
}
/// Basic runners retain job state without requiring a separate compliance log.
pub struct NoAudit;
#[async_trait]
impl ExecAudit for NoAudit {
    async fn admit(&self, _event: AuditEvent) -> Result<(), ExecErrorV1> {
        Ok(())
    }
}
/// Lifetime owner owns jobs beyond the lifetime of RPC futures.
#[async_trait]
pub trait RuntimeChanges: Send {
    /// Observe the generation before reading state, so a concurrent commit cannot be missed.
    fn mark_seen(&mut self);
    /// Wait until the supervisor publishes a new state or output generation.
    async fn changed(&mut self) -> Result<(), ExecErrorV1>;
}

/// Job supervision and retained output used by the Exec service.
#[async_trait]
pub trait ExecRuntime: Send + Sync {
    /// Subscribe to changes for a job, when supported by the backend.
    async fn subscribe(
        &self,
        _job: &JobRefV1,
    ) -> Result<Option<Box<dyn RuntimeChanges>>, ExecErrorV1> {
        Ok(None)
    }

    /// Resolve the request under the effective grant and the local ceiling.
    async fn authorize_submit(
        &self,
        ceiling: &LocalCeilingV1,
        caller: &str,
        grant: &ExecGrantV1,
        request: &ExecRequestV1,
    ) -> Result<AuthorizedSubmit, ExecErrorV1> {
        ceiling.authorize_submit(caller, grant, request)
    }
    /// Report the target’s current capabilities and readiness.
    async fn capabilities(&self) -> Result<TargetCapabilitiesV1, ExecErrorV1>;
    /// Launch the previously authorized request under the supplied job reference.
    async fn launch(
        &self,
        request: ExecRequestV1,
        authorized: AuthorizedSubmit,
        job_id: String,
        digest: [u8; 32],
        caller: String,
        accepted_at_ms: u64,
    ) -> Result<JobStatusV1, ExecErrorV1>;
    /// Read the supervisor’s retained status for a job.
    async fn status(&self, job: &JobRefV1) -> Result<JobStatusV1, ExecErrorV1>;
    /// Read a bounded page of output retained for a job.
    async fn output(&self, request: &OutputRequestV1) -> Result<OutputPageV1, ExecErrorV1>;
    /// Ask the supervisor to stop a job and acknowledge the request.
    async fn cancel(&self, request: &CancelRequestV1) -> Result<CancelReceiptV1, ExecErrorV1>;
    /// One pass over the runtime's state: live job statuses (may include
    /// terminal jobs; callers filter) plus terminal audit outcomes awaiting
    /// replay. A runtime with nothing to report returns empty collections.
    /// Merged so the periodic reconcile walks the job state once, not twice.
    async fn survey(&self) -> Result<(Vec<JobStatusV1>, Vec<(String, Vec<u8>)>), ExecErrorV1>;
    /// Mark a queued audit outcome as recorded so maintenance stops replaying it.
    async fn ack_outcome(&self, job_id: &str) -> Result<(), ExecErrorV1>;
    /// Whether the lifetime owner currently loads a supervisor service for
    /// `job` (on macOS, its launchd label). The default is "unknown", which
    /// settles nothing: a wrong "loaded" answer abandons a job that may
    /// still start, and an abandonment must never be wrong.
    async fn supervisor_loaded(&self, _job: &JobRefV1) -> Result<bool, ExecErrorV1> {
        Ok(true)
    }
}
