//! Authenticated Exec admission. Requests contain no caller identity.
//!
//! Wire contract: `aster.exec.Exec`, version 1, over authenticated Iroh RPC.
//! Unary request frames contain UTF-8 JSON of the versioned contract structs;
//! responses contain serde JSON `Result<T, ExecErrorV1>` (`{"Ok": ...}` or
//! `{"Err": ...}`). `submit` returns `JobRefV1`. `watch` emits one such result
//! per `JobEventV1` frame and ends with an OK RPC trailer. `targets` is an
//! additive discovery convenience. Business errors use the typed JSON envelope;
//! malformed framing/transport failures use RPC status. This explicitly uses
//! JSON payloads rather than generated Fory serialization.
pub use crate::native_authority::{
    AdmissionError, AuditEvent, NativeAdmission, VerifiedAction, VerifiedAdmissionEvidence,
};
use crate::{
    authorization::{AuthorizedSubmit, LocalCeilingV1},
    contract::*,
    ledger::{LedgerError, RequestLedger, ReservationPhase, request_key},
    policy::{
        ExecGrantStore, ExecGrantV1, ExecOperationV1, GrantError, MAX_ISSUED_AT_SKEW_SECONDS,
        grant_subject, is_user_principal, parse_node_id as identity_bytes,
    },
    unix_millis as now_ms,
};
use async_trait::async_trait;
use ax_runtime::sdk::{
    audit_outbox::AuditOutbox,
    enrollment::{EnrollmentRevoked, RecvError, Revocations},
    rpc::{Call, CallContext, RawDescriptor, RawMethod, RpcStatus, ServiceDispatch, StatusCode},
};
use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Arc, Mutex as StdMutex, RwLock, Weak};
use std::time::{Duration, Instant};
use tokio::sync::{Mutex, mpsc};

mod authority;
mod providers;
mod watch;
pub use authority::ExecCaller;
use authority::{
    Authority, AuthoritySnapshot, InflightAdmission, PeerAuthority, Standing, WatchPermit,
    not_enrolled, unauthenticated,
};
pub use providers::{
    DocsGrantProvider, EnrollmentAdmission, ExecAudit, ExecRuntime, GrantProvider,
    LocalPrincipalAdmission, NoAudit, RuntimeChanges,
};
pub use watch::WatchStream;

/// Maximum number of enrolled peers tracked for authority refresh.
pub const MAX_AUTHORITY_PEERS: usize = 1024;
/// Maximum number of peers refreshed in one maintenance pass.
pub const MAX_REFRESH_PEERS: usize = 128;
/// A positive authority snapshot older than this denies calls.
pub const AUTHORITY_FRESHNESS: Duration = Duration::from_secs(30);
/// Running jobs survive this long while their owner's policy cannot be
/// evaluated. A definite denial cancels them at once.
pub const UNKNOWN_STANDING_GRACE: Duration = Duration::from_secs(300);
const DENIAL_FRESHNESS: Duration = Duration::from_secs(1);
const AUTHORITY_READ_TIMEOUT: Duration = Duration::from_secs(5);
const MAX_CONCURRENT_REFRESHES: usize = 16;
const RECONCILE_INTERVAL: Duration = Duration::from_secs(10);
const RECONCILE_DEADLINE: Duration = Duration::from_secs(60);
/// After this long, an accepted launch that is no longer in flight has
/// either created its job or never will.
const LAUNCH_SETTLE: Duration = Duration::from_secs(120);
const WATCH_IDLE_TIMEOUT: Duration = Duration::from_secs(300);
const MAX_WATCHES_PER_CALLER: usize = 4;
const MAX_WATCHES: usize = 64;
/// Events buffered between the watch decision loop and either the RPC writer
/// or an in-process consumer.
const WATCH_EVENT_BUFFER: usize = 32;
/// The action-chain operation that allows an on-behalf-of submission.
pub const EXEC_SUBMIT_OPERATION: &str = "exec.submit";

/// Create an Exec service error with no retry recommendation or identifiers.
pub fn error(code: ExecErrorCodeV1, message: &str) -> ExecErrorV1 {
    ExecErrorV1 {
        code,
        safe_message: message.into(),
        request_id: None,
        job_id: None,
        retryable: matches!(
            code,
            ExecErrorCodeV1::PolicyUnavailable
                | ExecErrorCodeV1::AuditUnavailable
                | ExecErrorCodeV1::SupervisorUnavailable
        ),
        retry_after_ms: None,
    }
}

/// The error for a local job backend call about one job that failed with an
/// I/O error of `kind`. `answered` says the error is the backend's own answer
/// (an in-process backend), not a failure to reach it. A backend that answered
/// `NotFound` holds no record of the job, which is job-not-found, as the macOS
/// runtime reports it, so reconcile can settle a reservation for it. Anything
/// else leaves the job's state unknown: a retryable supervisor-unavailable.
pub fn job_call_failure(kind: std::io::ErrorKind, answered: bool) -> ExecErrorV1 {
    if answered && kind == std::io::ErrorKind::NotFound {
        error(ExecErrorCodeV1::JobNotFound, "job not found")
    } else {
        error(
            ExecErrorCodeV1::SupervisorUnavailable,
            "Exec helper unavailable",
        )
    }
}

/// Exec admission, request reservation and supervision exposed over RPC.
#[derive(Clone)]
pub struct ExecService {
    ceiling: LocalCeilingV1,
    enrollment: Arc<dyn EnrollmentAdmission>,
    grants: Arc<dyn GrantProvider>,
    audit: Arc<dyn ExecAudit>,
    runtime: Arc<dyn ExecRuntime>,
    ledger: Arc<RequestLedger>,
    inflight: Arc<StdMutex<BTreeSet<String>>>,
    watchers: Arc<StdMutex<BTreeMap<String, usize>>>,
    authority: Arc<RwLock<AuthoritySnapshot>>,
    /// When each live job owner last had a settled standing, for the
    /// [`UNKNOWN_STANDING_GRACE`] decision. Pruned to current owners.
    owners_settled: Arc<StdMutex<BTreeMap<String, Instant>>>,
    cold_refresh: Arc<Mutex<BTreeMap<String, Weak<Mutex<()>>>>>,
    reconcile_lock: Arc<Mutex<()>>,
}
impl ExecService {
    /// Compose the service from host policy, admission, grants, audit and supervision.
    pub fn new(
        ceiling: LocalCeilingV1,
        enrollment: Arc<dyn EnrollmentAdmission>,
        grants: Arc<dyn GrantProvider>,
        audit: Arc<dyn ExecAudit>,
        runtime: Arc<dyn ExecRuntime>,
        ledger: RequestLedger,
    ) -> Self {
        Self {
            ceiling,
            enrollment,
            grants,
            audit,
            runtime,
            ledger: Arc::new(ledger),
            inflight: Arc::new(StdMutex::new(BTreeSet::new())),
            watchers: Arc::new(StdMutex::new(BTreeMap::new())),
            authority: Arc::new(RwLock::new(AuthoritySnapshot::default())),
            owners_settled: Arc::new(StdMutex::new(BTreeMap::new())),
            cold_refresh: Arc::new(Mutex::new(BTreeMap::new())),
            reconcile_lock: Arc::new(Mutex::new(())),
        }
    }

    /// Apply one item of the enrollment's revocation stream. A revoked peer
    /// is denied at its next call; `Lagged` means revocations were missed,
    /// so every cached caller is rechecked before its next call. A closed
    /// stream is fatal to maintenance.
    fn apply_revocation(
        &self,
        next: Result<EnrollmentRevoked, RecvError>,
    ) -> Result<(), ExecErrorV1> {
        match next {
            Ok(revoked) => self.invalidate_peer(&hex::encode(revoked.peer)),
            Err(RecvError::Lagged(_)) => self.invalidate_all(),
            Err(RecvError::Closed) => {
                return Err(error(
                    ExecErrorCodeV1::Internal,
                    "enrollment revocation stream closed",
                ));
            }
        }
        Ok(())
    }

    /// Run the background work a serving Exec node needs until one part
    /// stops, and return why. The host should treat a return as fatal.
    ///
    /// - every `refresh_interval`: refresh cached caller authority;
    /// - every ten seconds: reconcile running jobs with policy, prune the
    ///   ledger and replay audit outcomes;
    /// - on each enrollment revocation: invalidate the caller and reconcile.
    ///   A lagged receiver missed revocations, so every cached caller is
    ///   rechecked before its next call.
    ///
    /// `revocations` comes from the serving node's
    /// [`Enrollment::revocations`](ax_runtime::sdk::enrollment::Enrollment::revocations).
    /// Every other consumer on the node (another Exec target, the workspace
    /// monitor) takes its own receiver there.
    pub async fn maintain(
        &self,
        refresh_interval: Duration,
        mut revocations: Revocations,
    ) -> ExecErrorV1 {
        let revoke = async {
            loop {
                if let Err(failure) = self.apply_revocation(revocations.recv().await) {
                    return failure;
                }
                self.reconcile_logged("Exec revocation reconciliation")
                    .await;
            }
        };
        self.maintain_with_revocations(refresh_interval, revoke)
            .await
    }

    async fn maintain_with_revocations(
        &self,
        refresh_interval: Duration,
        revoke: impl std::future::Future<Output = ExecErrorV1>,
    ) -> ExecErrorV1 {
        let refresh = async {
            let mut tick = tokio::time::interval(refresh_interval);
            tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
            loop {
                tick.tick().await;
                self.refresh_authority().await;
            }
        };
        let reconcile = async {
            let mut tick = tokio::time::interval(RECONCILE_INTERVAL);
            tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
            loop {
                tick.tick().await;
                self.reconcile_logged("Exec reconciliation").await;
            }
        };
        tokio::select! {
            failure = revoke => failure,
            never = refresh => never,
            never = reconcile => never,
        }
    }

    async fn reconcile_logged(&self, context: &str) {
        match tokio::time::timeout(RECONCILE_DEADLINE, self.reconcile_policy()).await {
            Ok(Ok(_)) => {}
            Ok(Err(failure)) => {
                tracing::warn!(target: "aster::exec", context, code = ?failure.code, reason = %failure.safe_message, "Exec reconciliation failed")
            }
            Err(_) => {
                tracing::warn!(target: "aster::exec", context, "Exec reconciliation deadline exceeded")
            }
        }
    }

    /// Read the actor's enrollment and the principal's grant (the same node
    /// unless acting on another's behalf). A definite denial from either
    /// wins; otherwise any unevaluated part leaves the standing unknown. A
    /// user principal acting as itself (the owner of a job submitted through
    /// a gateway) has no enrollment: its grant alone decides.
    async fn read_standing(&self, authority: &Authority, target: [u8; 32]) -> Standing {
        let Some(principal) = grant_subject(&authority.principal) else {
            return Standing::Denied(unauthenticated());
        };
        let enrollment = match identity_bytes(&authority.actor) {
            Some(actor) => self.enrollment.check(&actor).await,
            None if authority.actor == authority.principal => Ok(()),
            None => return Standing::Denied(unauthenticated()),
        };
        if let Err(AdmissionError::Denied(_)) = enrollment {
            return Standing::Denied(error(
                ExecErrorCodeV1::PermissionDenied,
                "enrollment admission revoked",
            ));
        }
        let grant = match self.grants.lookup(principal, target, now_ms() / 1000).await {
            Ok(Some(grant)) => grant,
            Ok(None) => {
                if let Err(failure) = &enrollment {
                    return Standing::Unknown(if matches!(failure, AdmissionError::NotAdmitted) {
                        not_enrolled()
                    } else {
                        error(
                            ExecErrorCodeV1::PolicyUnavailable,
                            "enrollment policy unavailable",
                        )
                    });
                }
                if authority.actor == authority.principal {
                    match self.credential_authority(&principal) {
                        Some(grant) => grant,
                        None => {
                            return Standing::Denied(error(
                                ExecErrorCodeV1::PermissionDenied,
                                "Exec scope required",
                            ));
                        }
                    }
                } else {
                    return Standing::Denied(error(
                        ExecErrorCodeV1::PermissionDenied,
                        "root Exec grant required",
                    ));
                }
            }
            Err(failure) if failure.code == ExecErrorCodeV1::PermissionDenied => {
                return Standing::Denied(failure);
            }
            Err(failure) => return Standing::Unknown(failure),
        };
        match enrollment {
            Ok(()) => Standing::Allowed(grant),
            Err(AdmissionError::NotAdmitted) => Standing::NotEnrolled(grant),
            Err(_) => Standing::Unknown(error(
                ExecErrorCodeV1::PolicyUnavailable,
                "enrollment policy unavailable",
            )),
        }
    }

    /// In-memory authority from the currently verified credential or registration.
    /// Revision zero distinguishes it from root records (whose revision is positive).
    /// It is never published or stored as a grant and cannot delegate to others.
    fn credential_authority(&self, caller: &[u8; 32]) -> Option<ExecGrantV1> {
        if !self.ceiling.credential_scopes {
            return None;
        }
        let evidence = self.enrollment.peer_evidence(caller)?;
        if evidence.subject() != caller {
            return None;
        }
        let audience = self.grants.audience()?;
        if !evidence.audience().contains(&audience) {
            return None;
        }
        let scopes = evidence.claims().scopes.as_ref()?;
        let operations: Vec<_> = ExecOperationV1::ALL
            .into_iter()
            .filter(|op| {
                (scopes.contains(crate::policy::EXEC_SCOPE) || scopes.contains(op.scope()))
                    && self.ceiling.enabled_operations.contains(op)
            })
            .collect();
        if operations.is_empty() {
            return None;
        }
        Some(ExecGrantV1 {
            version: 1,
            issuer: hex::encode(evidence.issuer()),
            audience,
            caller: hex::encode(caller),
            target: self.ceiling.target_id.clone(),
            revision: 0,
            issued_at: evidence.issued_at(),
            not_before: evidence.not_before(),
            expires_at: evidence.expires_at(),
            status: crate::policy::GrantStatusV1::Active,
            account_alias: self.ceiling.account_alias.clone(),
            profiles: self.ceiling.enabled_profiles.iter().cloned().collect(),
            operations,
            cwd_roots: self
                .ceiling
                .cwd_roots
                .iter()
                .map(|p| p.to_string_lossy().into_owned())
                .collect(),
            max_timeout_ms: self.ceiling.max_timeout_ms,
            max_output_bytes: self.ceiling.max_output_bytes,
            cancel_on_revocation: true,
            reauthorizes_revision: None,
            require_request_digest: false,
        })
    }

    /// Refresh one caller now, outside its next call, and return what that
    /// call would receive.
    pub async fn refresh_peer(&self, caller: &str) -> Result<(), ExecErrorV1> {
        self.refresh_standing(caller)
            .await
            .call_result()
            .map(|_| ())
    }

    /// Refresh one authority key (see [`Authority::key`]) outside the RPC hot
    /// path and record the result. A refresh that started before a newer
    /// recorded one is discarded.
    async fn refresh_standing(&self, caller: &str) -> Standing {
        let started = Instant::now();
        let authority = Authority::parse(caller);
        let Some(target_bytes) = identity_bytes(&self.ceiling.target_id) else {
            return Standing::Unknown(ExecErrorV1::invalid("invalid target identity"));
        };
        let standing = tokio::time::timeout(
            AUTHORITY_READ_TIMEOUT,
            self.read_standing(&authority, target_bytes),
        )
        .await
        .unwrap_or_else(|_| {
            Standing::Unknown(error(
                ExecErrorCodeV1::PolicyUnavailable,
                "Exec authority refresh timed out",
            ))
        });
        let mut snapshot = crate::unpoisoned(self.authority.write());
        if let Some(existing) = snapshot.peers.get(caller)
            && existing.refreshed_at > started
        {
            return existing.standing.clone();
        }
        snapshot.reserve(caller);
        if matches!(standing, Standing::Allowed(_)) {
            snapshot.observed.insert(caller.into());
        } else {
            snapshot.observed.remove(caller);
        }
        let last_used = snapshot
            .peers
            .get(caller)
            .map_or(started, |entry| entry.last_used);
        snapshot.peers.insert(
            caller.into(),
            PeerAuthority {
                refreshed_at: started,
                last_used,
                standing: standing.clone(),
            },
        );
        standing
    }

    /// Immediately deny a revoked caller, including where it acts for another
    /// principal. An older in-flight refresh cannot replace this denial.
    pub fn invalidate_peer(&self, caller: &str) {
        let mut snapshot = crate::unpoisoned(self.authority.write());
        let mut keys: Vec<String> = snapshot
            .peers
            .keys()
            .filter(|key| Authority::parse(key).actor == caller)
            .cloned()
            .collect();
        if !keys.iter().any(|key| key == caller) {
            keys.push(caller.to_owned());
        }
        let now = Instant::now();
        for key in keys {
            snapshot.observed.remove(&key);
            snapshot.reserve(&key);
            snapshot.peers.insert(
                key,
                PeerAuthority {
                    refreshed_at: now,
                    last_used: now,
                    standing: Standing::Denied(error(
                        ExecErrorCodeV1::PermissionDenied,
                        "enrollment admission revoked",
                    )),
                },
            );
        }
    }

    /// Force every cached caller to be read again before its next call.
    pub fn invalidate_all(&self) {
        let mut snapshot = crate::unpoisoned(self.authority.write());
        let now = Instant::now();
        for entry in snapshot.peers.values_mut() {
            entry.refreshed_at = now;
            entry.standing = Standing::Unknown(error(
                ExecErrorCodeV1::PolicyUnavailable,
                "Exec authority is being rechecked",
            ));
        }
    }

    /// Refresh a rotating window of recently admitted callers so warm calls
    /// stay within [`AUTHORITY_FRESHNESS`]. Each read has its own deadline
    /// and reads run with bounded concurrency.
    pub async fn refresh_authority(&self) {
        let callers: Vec<String> = {
            let mut snapshot = crate::unpoisoned(self.authority.write());
            let all: Vec<String> = snapshot.observed.iter().cloned().collect();
            let window = all
                .iter()
                .cycle()
                .skip(snapshot.refresh_offset)
                .take(all.len().min(MAX_REFRESH_PEERS))
                .cloned()
                .collect();
            snapshot.refresh_offset = if all.is_empty() {
                0
            } else {
                (snapshot.refresh_offset + MAX_REFRESH_PEERS) % all.len()
            };
            window
        };
        self.refresh_many(callers).await;
    }

    async fn refresh_many(&self, callers: Vec<String>) -> BTreeMap<String, Standing> {
        let mut queue = callers.into_iter();
        let mut tasks = tokio::task::JoinSet::new();
        let mut standings = BTreeMap::new();
        loop {
            while tasks.len() < MAX_CONCURRENT_REFRESHES {
                let Some(caller) = queue.next() else { break };
                let service = self.clone();
                tasks.spawn(async move {
                    let standing = service.refresh_standing(&caller).await;
                    (caller, standing)
                });
            }
            match tasks.join_next().await {
                Some(Ok((caller, standing))) => {
                    standings.insert(caller, standing);
                }
                Some(Err(panic)) => {
                    tracing::error!(target: "aster::exec", error = %panic, "Exec authority refresh task failed")
                }
                None => break,
            }
        }
        standings
    }

    /// The authority a follow-up call on `job` runs under: a forwarded user
    /// acts through the edge of this call (which must be enrolled), a node
    /// under the job's own authority.
    fn job_authority(caller: &ExecCaller, job: &JobStatusV1) -> Authority {
        match caller.forwarded {
            Some(_) => caller.authority(),
            None => Authority::of_job(job),
        }
    }

    /// Checks that need no policy read: the caller's identity, the target,
    /// the owner's local ceiling and its denied callers.
    /// A user principal reaches here only through [`ExecCaller::forwarded`]
    /// or as the owner of a job submitted that way.
    fn precheck(&self, caller: &str, target: &str, op: ExecOperationV1) -> Result<(), ExecErrorV1> {
        if identity_bytes(caller).is_none() && !is_user_principal(caller) {
            return Err(unauthenticated());
        }
        if target != self.ceiling.target_id
            || self.ceiling.version != 1
            || self.ceiling.denied_callers.contains(caller)
            || !self.ceiling.enabled_operations.contains(&op)
        {
            return Err(error(
                ExecErrorCodeV1::PermissionDenied,
                "Exec operation denied",
            ));
        }
        Ok(())
    }

    /// Authorize `op` under the principal's grant for the actor. Both must
    /// pass the local ceiling; only the actor's enrollment is checked.
    async fn authorize_as(
        &self,
        authority: &Authority,
        target: &str,
        op: ExecOperationV1,
    ) -> Result<ExecGrantV1, ExecErrorV1> {
        self.precheck(&authority.actor, target, op)?;
        if authority.principal != authority.actor {
            self.precheck(&authority.principal, target, op)?;
        }
        let key = authority.key();
        let caller = key.as_str();
        if self.needs_cold_refresh(caller) {
            // Only first calls for the same peer share an authority read.
            // A slow peer cannot serialize cold admission for other peers.
            let peer_lock = {
                let mut locks = self.cold_refresh.lock().await;
                if locks.len() >= MAX_AUTHORITY_PEERS {
                    locks.retain(|_, lock| lock.strong_count() > 0);
                }
                if let Some(lock) = locks.get(caller).and_then(Weak::upgrade) {
                    lock
                } else {
                    if locks.len() >= MAX_AUTHORITY_PEERS {
                        return Err(error(
                            ExecErrorCodeV1::ResourceExhausted,
                            "too many concurrent authority refreshes",
                        ));
                    }
                    let lock = Arc::new(Mutex::new(()));
                    locks.insert(caller.to_owned(), Arc::downgrade(&lock));
                    lock
                }
            };
            let _refresh = peer_lock.lock().await;
            if self.needs_cold_refresh(caller) {
                self.refresh_standing(caller).await;
            }
        }
        let grant = {
            let mut snapshot = crate::unpoisoned(self.authority.write());
            let entry = snapshot.peers.get_mut(caller).ok_or_else(|| {
                error(
                    ExecErrorCodeV1::PolicyUnavailable,
                    "Exec authority snapshot warming",
                )
            })?;
            if entry.refreshed_at.elapsed() > AUTHORITY_FRESHNESS {
                return Err(error(
                    ExecErrorCodeV1::PolicyUnavailable,
                    "Exec authority snapshot expired",
                ));
            }
            entry.last_used = Instant::now();
            entry.standing.call_result()?
        };
        self.check_grant(&grant, &authority.principal, op)?;
        Ok(grant)
    }

    /// A caller with no entry, or whose last result was a failure more than
    /// [`DENIAL_FRESHNESS`] ago, is read again before this call.
    fn needs_cold_refresh(&self, caller: &str) -> bool {
        crate::unpoisoned(self.authority.read())
            .peers
            .get(caller)
            .is_none_or(|entry| {
                // Startup reconciliation runs before callers reconnect. A
                // missing session is not a policy denial worth caching across
                // the next RPC: enrollment may have completed in between.
                matches!(entry.standing, Standing::NotEnrolled(_))
                    || matches!(&entry.standing, Standing::Allowed(grant) if grant.revision == 0)
                    || !matches!(entry.standing, Standing::Allowed(_))
                        && entry.refreshed_at.elapsed() > DENIAL_FRESHNESS
            })
    }

    /// Time-dependent grant checks, applied on every use of a snapshot.
    /// `caller` is the grant holder: the principal of the authority.
    fn check_grant(
        &self,
        grant: &ExecGrantV1,
        caller: &str,
        op: ExecOperationV1,
    ) -> Result<(), ExecErrorV1> {
        let now = now_ms() / 1000;
        if !grant.cancel_on_revocation
            || grant.version != 1
            || grant.status != crate::policy::GrantStatusV1::Active
            || grant.issued_at > now.saturating_add(MAX_ISSUED_AT_SKEW_SECONDS)
            || grant.not_before.is_some_and(|time| now < time)
            || grant.expires_at.is_some_and(|time| now >= time)
            || grant.caller != caller
            || grant.target != self.ceiling.target_id
            || grant.account_alias != self.ceiling.account_alias
            || !grant.operations.contains(&op)
        {
            return Err(error(
                ExecErrorCodeV1::PermissionDenied,
                "Exec operation denied",
            ));
        }
        Ok(())
    }

    /// Whether a live job's owner has lost authority, from a fresh read.
    fn should_cancel(&self, owner: &str, standing: &Standing) -> bool {
        let settled_at = {
            let mut settled = crate::unpoisoned(self.owners_settled.lock());
            let entry = settled.entry(owner.to_owned()).or_insert_with(Instant::now);
            if standing.is_settled() {
                *entry = Instant::now();
            }
            *entry
        };
        match standing {
            Standing::Allowed(grant) | Standing::NotEnrolled(grant) => self
                .check_grant(
                    grant,
                    &Authority::parse(owner).principal,
                    ExecOperationV1::Submit,
                )
                .is_err(),
            Standing::Denied(_) => true,
            Standing::Unknown(_) => settled_at.elapsed() >= UNKNOWN_STANDING_GRACE,
        }
    }
    /// A job's submitter may use it under the job's authority: its own grant,
    /// or the principal's grant for an on-behalf-of job. The submitter's own
    /// grant never authorizes another principal's job.
    async fn owned(
        &self,
        caller: &ExecCaller,
        job: &JobRefV1,
        op: ExecOperationV1,
    ) -> Result<JobStatusV1, ExecErrorV1> {
        caller.check_expiry()?;
        self.precheck(caller.id(), &job.target_id, op)?;
        let status = match self.runtime.status(job).await {
            Ok(status) => status,
            Err(failure) => {
                // Only an authorized caller learns why the lookup failed.
                self.authorize_as(&caller.authority(), &job.target_id, op)
                    .await?;
                return Err(failure);
            }
        };
        if status.caller_id != caller.id() || status.job != *job {
            return Err(error(
                ExecErrorCodeV1::PermissionDenied,
                "job access denied",
            ));
        }
        self.authorize_as(&Self::job_authority(caller, &status), &job.target_id, op)
            .await?;
        Ok(status)
    }
    async fn existing_submission(
        &self,
        key: &str,
        old: crate::ledger::Reservation,
        request: &ExecRequestV1,
        digest: [u8; 32],
    ) -> Result<JobStatusV1, ExecErrorV1> {
        if old.digest != digest {
            return Err(error(
                ExecErrorCodeV1::RequestConflict,
                "request ID content conflict",
            ));
        }
        if let Some(failure) = old.admission_error {
            return Err(failure);
        }
        let active_admission = self
            .inflight
            .lock()
            .map_err(|_| error(ExecErrorCodeV1::Internal, "admission state unavailable"))?
            .contains(&old.job_id);
        if old.phase == ReservationPhase::Preparing {
            if active_admission {
                let mut pending = error(
                    ExecErrorCodeV1::SupervisorUnavailable,
                    "request admission is still in progress; retry with the same request ID",
                );
                pending.request_id = Some(request.request_id.clone());
                pending.job_id = Some(old.job_id);
                return Err(pending);
            }
            let mut failure = error(
                ExecErrorCodeV1::AuditUnavailable,
                "previous admission was interrupted before launch; use a new request ID",
            );
            failure.request_id = Some(request.request_id.clone());
            failure.job_id = Some(old.job_id.clone());
            failure.retryable = false;
            return match self.ledger.fail_preparing(key, failure.clone(), now_ms()) {
                Ok(_) => Err(failure),
                // Another admission advanced it meanwhile; report its state.
                Err(LedgerError::InvalidTransition) => {
                    let mut pending = error(
                        ExecErrorCodeV1::SupervisorUnavailable,
                        "request admission changed; retry with the same request ID",
                    );
                    pending.request_id = Some(request.request_id.clone());
                    pending.job_id = Some(old.job_id);
                    Err(pending)
                }
                Err(other) => Err(ledger_error(other)),
            };
        }
        // Accepted launch outcomes are ambiguous across a helper restart or
        // lost response. Keep the durable reservation and its capacity until
        // the lifetime owner proves a terminal result; never claim failure.
        self.runtime
            .status(&JobRefV1 {
                job_id: old.job_id.clone(),
                target_id: request.target_id.clone(),
            })
            .await
            .map_err(|_| {
                let mut unresolved = error(
                    ExecErrorCodeV1::SupervisorUnavailable,
                    "previous launch outcome is unresolved; retry this request ID or inspect the job ID",
                );
                unresolved.request_id = Some(request.request_id.clone());
                unresolved.job_id = Some(old.job_id);
                unresolved
            })
    }
    /// Local host adapters use normal direct-caller admission before preparing
    /// inputs. This reserves no job and never launches a process.
    pub async fn admit_direct_request(
        &self,
        caller: &str,
        request: &ExecRequestV1,
    ) -> Result<AuthorizedSubmit, ExecErrorV1> {
        request.validate()?;
        ExecCaller::node(caller)?;
        if request.on_behalf_of.is_some() {
            return Err(ExecErrorV1::invalid(
                "workspace preparation requires a direct caller",
            ));
        }
        let grant = self
            .authorize_as(
                &Authority::own(caller),
                &request.target_id,
                ExecOperationV1::Submit,
            )
            .await?;
        self.runtime
            .authorize_submit(&self.ceiling, caller, &grant, request)
            .await
    }

    /// Recover an already reserved direct submission without reserving or
    /// launching anything. An unresolved reservation remains an error.
    pub async fn recover_direct_submission(
        &self,
        caller: &str,
        original: &ExecRequestV1,
    ) -> Result<Option<JobStatusV1>, ExecErrorV1> {
        let authorized = self.admit_direct_request(caller, original).await?;
        let mut request = original.clone();
        request.cwd = authorized.cwd.to_string_lossy().into_owned();
        request.profile = Some(authorized.profile.clone());
        request.execution_timeout_ms = authorized.timeout_ms;
        request.output_limit_bytes = Some(authorized.output_limit_bytes);
        let digest = request.canonical_digest(&authorized.profile)?;
        let key = request_key(caller, &request.target_id, &request.request_id);
        match self.ledger.lookup(&key).map_err(ledger_error)? {
            Some(old) => self
                .existing_submission(&key, old, &request, digest)
                .await
                .map(Some),
            None => Ok(None),
        }
    }

    /// Submit for the node `caller` (see [`submit_as`](Self::submit_as)).
    pub async fn submit(
        &self,
        caller: &str,
        request: ExecRequestV1,
    ) -> Result<JobStatusV1, ExecErrorV1> {
        self.submit_as(&ExecCaller::node(caller)?, request).await
    }

    /// Submit for `caller`: a node under its own grant, a node acting for a
    /// principal under that principal's action chain, or a gateway-forwarded
    /// user under the grant naming it (`iss|sub`).
    pub async fn submit_as(
        &self,
        exec_caller: &ExecCaller,
        mut request: ExecRequestV1,
    ) -> Result<JobStatusV1, ExecErrorV1> {
        request.validate()?;
        let caller = exec_caller.id();
        let authority = match (&exec_caller.forwarded, &request.on_behalf_of) {
            (None, None) => Authority::own(caller),
            (Some(_), None) => exec_caller.authority(),
            // An action chain names its actor's key; a forwarded user has none.
            (Some(_), Some(_)) => {
                return Err(ExecErrorV1::invalid(
                    "a call forwarded by a gateway cannot carry on_behalf_of",
                ));
            }
            (None, Some(on_behalf)) if on_behalf.principal == caller => {
                return Err(ExecErrorV1::invalid(
                    "on_behalf_of names the caller; submit without it",
                ));
            }
            (None, Some(on_behalf)) => Authority {
                actor: caller.into(),
                principal: on_behalf.principal.clone(),
            },
        };
        // Bound to the request exactly as sent, before defaults are resolved.
        let request_digest = request.on_behalf_digest()?;
        // Authenticate the chain before reading the grant of the principal it
        // names, so an actor cannot make this node read arbitrary grants.
        let early = match (&request.on_behalf_of, self.grants.audience()) {
            (Some(on_behalf), Some(audience)) => Some((
                self.verify_on_behalf_chain(
                    caller,
                    &on_behalf.chain,
                    &authority.principal,
                    &audience,
                )
                .await?,
                audience,
            )),
            _ => None,
        };
        let grant = self
            .authorize_as(&authority, &request.target_id, ExecOperationV1::Submit)
            .await?;
        let authorized = self
            .runtime
            .authorize_submit(&self.ceiling, &authority.principal, &grant, &request)
            .await?;
        let delegation = match &request.on_behalf_of {
            // A forwarded token is not bound to this request, so it cannot
            // meet a grant that demands single-use, request-bound authority.
            None if exec_caller.forwarded.is_some() && grant.require_request_digest => {
                return Err(error(
                    ExecErrorCodeV1::PermissionDenied,
                    "the principal's grant requires a chain bound to this request",
                ));
            }
            None => None,
            Some(on_behalf) => {
                let verified = match early {
                    Some((verified, audience)) if audience == grant.audience => verified,
                    Some(_) => {
                        return Err(error(
                            ExecErrorCodeV1::PermissionDenied,
                            "on-behalf-of chain audience differs from the grant",
                        ));
                    }
                    None => {
                        self.verify_on_behalf_chain(
                            caller,
                            &on_behalf.chain,
                            &authority.principal,
                            &grant.audience,
                        )
                        .await?
                    }
                };
                self.check_action(&verified, &grant, &authorized, &request_digest)?;
                Some(verified)
            }
        };
        request.cwd = authorized.cwd.to_string_lossy().into_owned();
        request.profile = Some(authorized.profile.clone());
        request.execution_timeout_ms = authorized.timeout_ms;
        request.output_limit_bytes = Some(authorized.output_limit_bytes);
        let digest = request.canonical_digest(&authorized.profile)?;
        let key = request_key(caller, &request.target_id, &request.request_id);
        if let Some(old) = self.ledger.lookup(&key).map_err(ledger_error)? {
            return self.existing_submission(&key, old, &request, digest).await;
        }
        let job_id = uuid::Uuid::new_v4().to_string();
        let now = now_ms();
        self.inflight
            .lock()
            .map_err(|_| error(ExecErrorCodeV1::Internal, "admission state unavailable"))?
            .insert(job_id.clone());
        let _inflight = InflightAdmission {
            jobs: self.inflight.clone(),
            job_id: job_id.clone(),
        };
        let reservation = self
            .ledger
            .reserve_with_output(&key, digest, &job_id, now, authorized.output_limit_bytes)
            .map_err(|failure| {
                tracing::warn!(target: "aster::exec", request_id = %request.request_id,
                    caller, target_id = %request.target_id, error = %failure,
                    "Exec request admission failed");
                let mut failure = ledger_error(failure);
                failure.request_id = Some(request.request_id.clone());
                failure
            })?;
        if reservation.job_id != job_id {
            return self
                .existing_submission(&key, reservation, &request, digest)
                .await;
        }
        // One shape for every submission: whose grant applies (principal)
        // and who acted (actor; the caller itself unless delegated or
        // forwarded), then the evidence for the delegation, if any.
        let mut payload = serde_json::json!({
            "caller": caller,
            "principal": authority.principal,
            "actor": authority.actor,
            "target": request.target_id,
            "request_id": request.request_id,
            "job_id": job_id,
            "request_digest": hex::encode(digest),
            "grant_revision": grant.revision,
            "authority": if grant.revision == 0 { "credential_scopes" } else { "root_grant" },
            "profile": authorized.profile,
        });
        if let Some(chain) = &delegation {
            payload["on_behalf_of"] = serde_json::json!({
                "chain_digest": hex::encode(chain.digest()),
                "chain_jtis": chain.jtis(),
                "issuers": chain.issuers().iter().map(hex::encode).collect::<Vec<_>>(),
            });
        }
        if let Some(forwarded) = &exec_caller.forwarded {
            payload["forwarded"] = serde_json::json!({
                "issuer": forwarded.issuer,
                "jti": forwarded.jti,
                "auth_methods": forwarded.auth_methods,
            });
        }
        let event = AuditEvent {
            timestamp_ms: now,
            kind: "exec.intent.v1".into(),
            payload,
        };
        if let Err(mut failure) = self.audit.admit(event).await {
            failure.request_id = Some(request.request_id.clone());
            failure.job_id = Some(job_id.clone());
            failure.retryable = false;
            self.ledger
                .fail_preparing(&key, failure.clone(), now_ms())
                .map_err(ledger_error)?;
            return Err(failure);
        }
        self.ledger
            .advance(&key, ReservationPhase::Accepted, now)
            .map_err(ledger_error)?;
        let request_id = request.request_id.clone();
        match self
            .runtime
            .launch(
                request,
                authorized,
                job_id.clone(),
                digest,
                caller.into(),
                now,
            )
            .await
        {
            Ok(status) => Ok(status),
            Err(mut failure) => {
                failure.request_id = Some(request_id);
                failure.job_id = Some(job_id);
                failure.code = ExecErrorCodeV1::SupervisorUnavailable;
                failure.safe_message =
                    "launch outcome is unresolved; retry this request ID or inspect the job ID"
                        .into();
                failure.retryable = true;
                Err(failure)
            }
        }
    }
    /// Verify an on-behalf-of action chain for the authenticated actor: it
    /// must be anchored at exactly the named principal, for this audience.
    async fn verify_on_behalf_chain(
        &self,
        actor: &str,
        chain: &str,
        principal: &str,
        audience: &str,
    ) -> Result<VerifiedAction, ExecErrorV1> {
        let denied = |message: &str| error(ExecErrorCodeV1::PermissionDenied, message);
        let (Some(actor_key), Some(principal_key)) =
            (identity_bytes(actor), identity_bytes(principal))
        else {
            return Err(denied("invalid on-behalf-of identity"));
        };
        let _ = (actor_key, principal_key);
        self.enrollment
            .verify_action(actor, chain, principal, audience)
            .await
    }

    /// The verified leaf must allow `exec.submit`, and every resource
    /// constraint must be one this target understands and satisfies. A leaf
    /// `request` digest must match, and the grant can require one.
    fn check_action(
        &self,
        verified: &VerifiedAction,
        grant: &ExecGrantV1,
        authorized: &AuthorizedSubmit,
        request_digest: &[u8; 32],
    ) -> Result<(), ExecErrorV1> {
        let denied = |message: &str| error(ExecErrorCodeV1::PermissionDenied, message);
        let action = &verified.claims;
        if !action.operations.contains(EXEC_SUBMIT_OPERATION) {
            return Err(denied("on-behalf-of chain does not allow exec.submit"));
        }
        for resource in &action.resources {
            self.check_resource(resource, authorized)?;
        }
        let digest = hex::encode(request_digest);
        match &action.request {
            Some(bound) if *bound != digest => {
                return Err(denied("on-behalf-of chain authorizes a different request"));
            }
            None if grant.require_request_digest => {
                return Err(denied(
                    "the principal's grant requires a chain bound to this request",
                ));
            }
            _ => {}
        }
        Ok(())
    }

    /// One `resources` constraint from an action leaf. Constraints this
    /// target does not understand deny rather than being ignored.
    fn check_resource(
        &self,
        resource: &str,
        authorized: &AuthorizedSubmit,
    ) -> Result<(), ExecErrorV1> {
        let denied = |message: &str| error(ExecErrorCodeV1::PermissionDenied, message);
        let satisfied = match resource.split_once('=') {
            Some(("exec:target", target)) => target == self.ceiling.target_id,
            Some(("exec:profile", profile)) => profile == authorized.profile,
            Some(("exec:cwd_root", "/")) => true,
            Some(("exec:cwd_root", _)) => {
                return Err(denied(
                    "open execution does not support cwd restrictions; use an unrestricted scope or a confined backend",
                ));
            }
            _ => return Err(denied("on-behalf-of chain has an unsupported resource")),
        };
        if !satisfied {
            return Err(denied("request is outside the on-behalf-of resources"));
        }
        Ok(())
    }

    /// Replays supervisor-owned terminal outcomes; acknowledgement follows
    /// durable outbox admission, so a crash causes a safe duplicate audit.
    pub async fn replay_outcomes(
        &self,
        outcomes: Vec<(String, Vec<u8>)>,
    ) -> Result<usize, ExecErrorV1> {
        let mut count = 0;
        let mut first_error = None;
        for (job_id, bytes) in outcomes {
            let event: AuditEvent = match serde_json::from_slice(&bytes) {
                Ok(event) => event,
                Err(_) => {
                    tracing::error!(target: "aster::exec", job_id, "Exec audit outcome is corrupt; preserving it for repair");
                    first_error.get_or_insert_with(|| {
                        error(
                            ExecErrorCodeV1::BackendFailure,
                            "invalid stored audit outcome",
                        )
                    });
                    continue;
                }
            };
            if let Err(failure) = self.audit.admit(event).await {
                first_error.get_or_insert(failure);
                continue;
            }
            if let Err(failure) = self.runtime.ack_outcome(&job_id).await {
                first_error.get_or_insert(failure);
                continue;
            }
            count += 1;
        }
        first_error.map_or(Ok(count), Err)
    }
    /// Call on startup and periodically, independently of incoming RPCs.
    ///
    /// Settles ledger reservations against the lifetime owner, cancels live
    /// jobs whose owner has lost authority, prunes expired tombstones and
    /// replays audit outcomes. Every item is handled independently: a failure
    /// is reported in the result but never stops the remaining work.
    pub async fn reconcile_policy(&self) -> Result<usize, ExecErrorV1> {
        let _reconcile = self.reconcile_lock.lock().await;
        let mut first_error = None;
        // Copy in-flight admissions before reading the ledger, so a submit
        // that completes in between is seen as in flight rather than stale.
        let inflight = crate::unpoisoned(self.inflight.lock()).clone();
        let reservations = self
            .ledger
            .non_terminal_entries()
            .unwrap_or_else(|failure| {
                first_error.get_or_insert(ledger_error(failure));
                Vec::new()
            });
        let (jobs, outcomes) = match self.runtime.survey().await {
            Ok((jobs, outcomes)) => (jobs, outcomes),
            Err(failure) => {
                // One unreadable helper folder must not hide every other job
                // from revocation. Accepted reservations retain the job IDs
                // needed to recover each status independently.
                first_error.get_or_insert(failure);
                (
                    self.recover_jobs(&reservations, &mut first_error).await,
                    Vec::new(),
                )
            }
        };
        for (key, reservation) in &reservations {
            if let Err(failure) = self
                .settle_reservation(key, reservation, &inflight, &jobs)
                .await
            {
                first_error.get_or_insert(failure);
            }
        }
        let live: Vec<&JobStatusV1> = jobs.iter().filter(|job| !job.state.is_terminal()).collect();
        let owners: BTreeSet<String> = live
            .iter()
            .map(|job| Authority::of_job(job).key())
            .collect();
        crate::unpoisoned(self.owners_settled.lock()).retain(|owner, _| owners.contains(owner));
        let standings = self.refresh_many(owners.into_iter().collect()).await;
        let mut cancelled = 0;
        for job in live {
            let owner = Authority::of_job(job).key();
            let Some(standing) = standings.get(&owner) else {
                continue;
            };
            if !self.should_cancel(&owner, standing) {
                continue;
            }
            match self.cancel_for_revocation(job).await {
                Ok(()) => cancelled += 1,
                Err(failure) => {
                    first_error.get_or_insert(failure);
                }
            }
        }
        if let Err(failure) = self.ledger.prune(now_ms()) {
            first_error.get_or_insert(ledger_error(failure));
        }
        if let Err(failure) = self.replay_outcomes(outcomes).await {
            first_error.get_or_insert(failure);
        }
        first_error.map_or(Ok(cancelled), Err)
    }

    async fn recover_jobs(
        &self,
        reservations: &[(String, crate::ledger::Reservation)],
        first_error: &mut Option<ExecErrorV1>,
    ) -> Vec<JobStatusV1> {
        let mut recovered = Vec::new();
        for (_, reservation) in reservations {
            if reservation.phase == ReservationPhase::Terminal {
                continue;
            }
            let job = JobRefV1 {
                job_id: reservation.job_id.clone(),
                target_id: self.ceiling.target_id.clone(),
            };
            match self.runtime.status(&job).await {
                Ok(status) => recovered.push(status),
                Err(failure) => {
                    first_error.get_or_insert(failure);
                }
            }
        }
        recovered
    }

    /// Move one reservation forward when the lifetime owner proves its fate.
    /// A missing Accepted job is not proof of non-execution until no launch
    /// can still be in flight and the owner definitely has no such job.
    async fn settle_reservation(
        &self,
        key: &str,
        reservation: &crate::ledger::Reservation,
        inflight: &BTreeSet<String>,
        live: &[JobStatusV1],
    ) -> Result<(), ExecErrorV1> {
        if inflight.contains(&reservation.job_id) {
            return Ok(());
        }
        let settled = |result: Result<_, LedgerError>| match result {
            // The reservation moved on concurrently; nothing to settle.
            Ok(_) | Err(LedgerError::InvalidTransition) => Ok(()),
            Err(other) => Err(ledger_error(other)),
        };
        match reservation.phase {
            ReservationPhase::Terminal => Ok(()),
            ReservationPhase::Preparing => {
                let mut failure = error(
                    ExecErrorCodeV1::AuditUnavailable,
                    "interrupted before launch; execution will not be retried automatically",
                );
                failure.job_id = Some(reservation.job_id.clone());
                failure.retryable = false;
                settled(self.ledger.fail_preparing(key, failure, now_ms()))
            }
            ReservationPhase::Accepted => {
                // An Accepted job is not proof of running: launch may never
                // have happened. Only a started payload counts, so stuck
                // reservations still get the status probe below.
                let running = live.iter().any(|job| {
                    job.job.job_id == reservation.job_id
                        && matches!(job.state, JobStateV1::Starting | JobStateV1::Running)
                });
                if running {
                    return Ok(());
                }
                let status = self
                    .runtime
                    .status(&JobRefV1 {
                        job_id: reservation.job_id.clone(),
                        target_id: self.ceiling.target_id.clone(),
                    })
                    .await;
                let launch_settled = now_ms().saturating_sub(reservation.accepted_at_ms)
                    >= LAUNCH_SETTLE.as_millis() as u64;
                match status {
                    Ok(status) if status.state.is_terminal() => settled(self.ledger.advance(
                        key,
                        ReservationPhase::Terminal,
                        now_ms(),
                    )),
                    // A job stuck in Accepted has no launch left in flight once
                    // LAUNCH_SETTLE passes. If the lifetime owner no longer
                    // loads the supervisor service for it, the launch can never
                    // start, and the reservation would otherwise pin its slot
                    // forever.
                    Ok(status) if launch_settled && status.state == JobStateV1::Accepted => {
                        let reference = JobRefV1 {
                            job_id: reservation.job_id.clone(),
                            target_id: self.ceiling.target_id.clone(),
                        };
                        if self
                            .runtime
                            .supervisor_loaded(&reference)
                            .await
                            .unwrap_or(true)
                        {
                            return Ok(());
                        }
                        let mut failure = error(
                            ExecErrorCodeV1::SupervisorUnavailable,
                            "launch did not start; use a new request ID",
                        );
                        failure.job_id = Some(reservation.job_id.clone());
                        failure.retryable = false;
                        settled(self.ledger.abandon_accepted(key, failure, now_ms()))
                    }
                    // The job may have run and been removed since; all that
                    // is known is that the lifetime owner has no record of it.
                    Err(failure)
                        if failure.code == ExecErrorCodeV1::JobNotFound && launch_settled =>
                    {
                        let mut failure = error(
                            ExecErrorCodeV1::SupervisorUnavailable,
                            "the supervisor has no record of this job; use a new request ID",
                        );
                        failure.job_id = Some(reservation.job_id.clone());
                        failure.retryable = false;
                        settled(self.ledger.abandon_accepted(key, failure, now_ms()))
                    }
                    _ => Ok(()),
                }
            }
        }
    }

    async fn cancel_for_revocation(&self, job: &JobStatusV1) -> Result<(), ExecErrorV1> {
        let event = AuditEvent {
            timestamp_ms: now_ms(),
            kind: "exec.revocation.cancel.v1".into(),
            payload: serde_json::json!({
                "caller": job.caller_id,
                "principal": job.principal_id,
                "job_id": job.job.job_id,
                "target": job.job.target_id,
            }),
        };
        // The cancellation proceeds even if its intent cannot be audited; the
        // lifetime owner durably records the terminal outcome either way.
        let audited = self.audit.admit(event).await;
        if audited.is_err() {
            tracing::error!(target: "aster::exec", job_id = %job.job.job_id, "Exec revocation intent audit unavailable");
        }
        self.runtime
            .cancel(&CancelRequestV1 {
                job: job.job.clone(),
                grace_ms: Some(DEFAULT_CANCEL_GRACE_MS),
            })
            .await?;
        audited
    }

    /// Authorized in-process discovery of this target.
    pub async fn targets(&self, caller: &ExecCaller) -> Result<Vec<TargetRefV1>, ExecErrorV1> {
        self.authorize_as(
            &caller.authority(),
            &self.ceiling.target_id,
            ExecOperationV1::Discover,
        )
        .await?;
        Ok(vec![TargetRefV1 {
            target_id: self.ceiling.target_id.clone(),
        }])
    }

    /// Authorized in-process capabilities, clamped by the grant and ceiling
    /// exactly as the RPC method is.
    pub async fn capabilities(
        &self,
        caller: &ExecCaller,
        request: &TargetRefV1,
    ) -> Result<TargetCapabilitiesV1, ExecErrorV1> {
        let grant = self
            .authorize_as(
                &caller.authority(),
                &request.target_id,
                ExecOperationV1::Discover,
            )
            .await?;
        let mut caps = self.runtime.capabilities().await?;
        caps.profiles.retain(|p| {
            self.ceiling.enabled_profiles.contains(&p.id) && grant.profiles.contains(&p.id)
        });
        caps.max_execution_timeout_ms = crate::authorization::effective_timeout_limit(
            crate::authorization::effective_timeout_limit(
                caps.max_execution_timeout_ms,
                grant.max_timeout_ms,
            ),
            self.ceiling.max_timeout_ms,
        );
        caps.max_output_bytes = caps
            .max_output_bytes
            .min(grant.max_output_bytes)
            .min(self.ceiling.max_output_bytes);
        Ok(caps)
    }

    /// Authorized in-process job status.
    pub async fn status(
        &self,
        caller: &ExecCaller,
        job: &JobRefV1,
    ) -> Result<JobStatusV1, ExecErrorV1> {
        self.owned(caller, job, ExecOperationV1::Status).await
    }

    /// Authorized in-process retained output.
    pub async fn output(
        &self,
        caller: &ExecCaller,
        request: &OutputRequestV1,
    ) -> Result<OutputPageV1, ExecErrorV1> {
        self.owned(caller, &request.job, ExecOperationV1::Output)
            .await?;
        if !(MIN_PAGE_BYTES..=MAX_PAGE_BYTES).contains(&request.max_bytes) {
            return Err(ExecErrorV1::invalid("invalid output page size"));
        }
        self.runtime.output(request).await
    }

    /// Authorized in-process cancellation. The intent audit is written before
    /// the runtime is asked to cancel, exactly as the RPC method does.
    pub async fn cancel(
        &self,
        caller: &ExecCaller,
        request: &CancelRequestV1,
    ) -> Result<CancelReceiptV1, ExecErrorV1> {
        let job = self
            .owned(caller, &request.job, ExecOperationV1::Cancel)
            .await?;
        if request.grace_ms.is_some_and(|v| v > MAX_CANCEL_GRACE_MS) {
            return Err(ExecErrorV1::invalid("invalid cancellation grace"));
        }
        let intent = AuditEvent {
            timestamp_ms: now_ms(),
            kind: "exec.cancel.intent.v1".into(),
            payload: serde_json::json!({
                "caller": caller.id(),
                "principal": job.principal_id.as_deref().unwrap_or(caller.id()),
                "actor": caller.edge().unwrap_or(caller.id()),
                "job_id": request.job.job_id,
                "target": request.job.target_id,
            }),
        };
        self.audit.admit(intent).await?;
        self.runtime.cancel(request).await
    }

    async fn run(
        &self,
        method: &str,
        caller: &ExecCaller,
        raw: &[u8],
    ) -> Result<serde_json::Value, ExecErrorV1> {
        fn decode<T: serde::de::DeserializeOwned>(raw: &[u8]) -> Result<T, ExecErrorV1> {
            serde_json::from_slice(raw).map_err(|_| ExecErrorV1::invalid("invalid Exec request"))
        }
        fn encode<T: serde::Serialize>(v: T) -> Result<serde_json::Value, ExecErrorV1> {
            serde_json::to_value(v)
                .map_err(|_| error(ExecErrorCodeV1::Internal, "Exec response encoding failed"))
        }
        match method {
            "targets" => encode(self.targets(caller).await?),
            "capabilities" => encode(self.capabilities(caller, &decode(raw)?).await?),
            "submit" => encode(self.submit_as(caller, decode(raw)?).await?.job),
            "status" => encode(self.status(caller, &decode(raw)?).await?),
            "output" => encode(self.output(caller, &decode(raw)?).await?),
            "cancel" => encode(self.cancel(caller, &decode(raw)?).await?),
            _ => Err(error(
                ExecErrorCodeV1::UnsupportedOperation,
                "unknown Exec method",
            )),
        }
    }
}
fn ledger_error(e: LedgerError) -> ExecErrorV1 {
    match e {
        LedgerError::ActiveCapacity { .. } | LedgerError::RequestCapacity { .. } => {
            error(ExecErrorCodeV1::ResourceExhausted, &e.to_string())
        }
        LedgerError::OutputLimit { .. } => error(ExecErrorCodeV1::InvalidArgument, &e.to_string()),
        LedgerError::Conflict => error(
            ExecErrorCodeV1::RequestConflict,
            "request ID content conflict",
        ),
        _ => error(
            ExecErrorCodeV1::BackendFailure,
            "request ledger unavailable",
        ),
    }
}
/// The Exec v1 methods, in the wire contract's (and the library's index)
/// order. `watch` is the one server stream.
const RPC_METHODS: &[&str] = &[
    "targets",
    "capabilities",
    "submit",
    "status",
    "output",
    "cancel",
    "watch",
];
/// The server-side timeout of a unary Exec call that carries no deadline of
/// its own. `watch` has none: it lasts as long as its job and its caller.
const UNARY_DEFAULT_TIMEOUT: Duration = Duration::from_secs(30);

/// The raw-payload registration of Exec v1: the methods, their patterns and
/// limits, and Iroh-only admission. Equivalent to the JSON registration the
/// deployed release builds (`aster.exec.Exec` v1, shared): every method
/// refuses a request frame above [`MAX_REQUEST_FRAME_BYTES`], and every
/// method but `watch` has a 30 s default timeout.
fn raw_descriptor() -> RawDescriptor {
    let frame = u32::try_from(MAX_REQUEST_FRAME_BYTES).expect("the frame bound fits u32");
    RPC_METHODS
        .iter()
        .fold(RawDescriptor::new().iroh_only(true), |descriptor, name| {
            descriptor.method(match *name {
                "watch" => RawMethod::server_stream(*name).max_frame_size(frame),
                _ => RawMethod::unary(*name)
                    .max_frame_size(frame)
                    .default_timeout(UNARY_DEFAULT_TIMEOUT),
            })
        })
}

/// Exec v1 as a raw-payload shared service. Register it behind the server's
/// handler bound: `builder.service(limit.bound(service))`
/// ([`ax_runtime::HandlerLimit`]).
#[async_trait]
impl ServiceDispatch for ExecService {
    fn name(&self) -> &str {
        SERVICE_NAME
    }
    fn version(&self) -> i32 {
        SERVICE_VERSION as i32
    }
    fn methods(&self) -> &[&str] {
        RPC_METHODS
    }
    fn raw_descriptor(&self) -> Option<RawDescriptor> {
        Some(raw_descriptor())
    }
    async fn dispatch(&self, method: &str, mut call: Call) {
        // A unary or server-streaming call carries exactly one request.
        let request = call.recv_request().await.unwrap_or_default();
        let caller = ExecCaller::from_context(call.context());
        if method == "watch" {
            self.watch_rpc(caller, &request, call).await;
            return;
        }
        let labels = caller
            .as_ref()
            .ok()
            .map(|caller| (caller.id(), caller.edge().unwrap_or(caller.id())));
        let result = match &caller {
            Ok(caller) if request.len() <= MAX_REQUEST_FRAME_BYTES => {
                self.run(method, caller, &request).await
            }
            Err(failure) => Err(failure.clone()),
            _ => Err(ExecErrorV1::invalid("invalid Exec frame")),
        };
        if let Err(failure) = &result {
            record_refusal(method, labels, failure);
        }
        match serde_json::to_vec(&result) {
            Ok(bytes) => {
                let _ = call.respond(bytes, &RpcStatus::ok()).await;
            }
            Err(_) => {
                finish_status(call, StatusCode::Internal, "Exec encoding failed").await;
            }
        }
    }
}

async fn finish_status(call: Call, code: StatusCode, message: &str) {
    let _ = call.finish(&RpcStatus::error(code, message)).await;
}

/// The runner's record of an authorization refusal. It carries identities and
/// the safe reason only: no request content, credential or output. Written to
/// stderr because the host log is its captured stderr, under any process log
/// filter. A `from_context` failure is unauthenticated, not a permission
/// denial, so an observed denial always has an authenticated caller.
fn refusal_line(
    method: &str,
    caller: Option<(&str, &str)>,
    failure: &ExecErrorV1,
) -> Option<String> {
    if failure.code != ExecErrorCodeV1::PermissionDenied {
        return None;
    }
    let (caller_id, actor) = caller?;
    Some(format!(
        "Exec request denied: method={method} caller={caller_id} actor={actor} reason={}",
        failure.safe_message
    ))
}

fn record_refusal(method: &str, caller: Option<(&str, &str)>, failure: &ExecErrorV1) {
    if let Some(line) = refusal_line(method, caller, failure) {
        eprintln!("{line}");
    }
}
