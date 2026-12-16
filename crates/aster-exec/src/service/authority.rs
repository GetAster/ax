use super::*;

/// A caller's authority as of its latest refresh.
#[derive(Clone, Debug)]
pub(super) enum Standing {
    /// Enrollment and the grant both allow.
    Allowed(ExecGrantV1),
    /// No enrollment session, for example after an API restart, and nothing
    /// definitely denies the caller. Calls fail until it enrolls again; its
    /// running jobs continue while the grant stays valid.
    NotEnrolled(ExecGrantV1),
    /// A definite enrollment or grant denial. Running jobs are cancelled.
    Denied(ExecErrorV1),
    /// Policy could not be evaluated. Running jobs are cancelled only after
    /// [`UNKNOWN_STANDING_GRACE`] without a settled result.
    Unknown(ExecErrorV1),
}

impl Standing {
    /// The result an RPC receives.
    pub(super) fn call_result(&self) -> Result<ExecGrantV1, ExecErrorV1> {
        match self {
            Self::Allowed(grant) => Ok(grant.clone()),
            Self::NotEnrolled(_) => Err(not_enrolled()),
            Self::Denied(failure) | Self::Unknown(failure) => Err(failure.clone()),
        }
    }

    pub(super) fn is_settled(&self) -> bool {
        !matches!(self, Self::Unknown(_))
    }
}

pub(super) fn not_enrolled() -> ExecErrorV1 {
    let mut failure = error(
        ExecErrorCodeV1::Unauthenticated,
        "enrollment session required; reconnect to enroll and retry",
    );
    failure.retryable = true;
    failure
}

pub(super) struct PeerAuthority {
    pub(super) refreshed_at: Instant,
    pub(super) last_used: Instant,
    pub(super) standing: Standing,
}

#[derive(Default)]
pub(super) struct AuthoritySnapshot {
    pub(super) observed: BTreeSet<String>,
    pub(super) refresh_offset: usize,
    pub(super) peers: BTreeMap<String, PeerAuthority>,
}

impl AuthoritySnapshot {
    /// Make room for `caller` by evicting the least recently used peer.
    pub(super) fn reserve(&mut self, caller: &str) {
        if self.peers.len() >= MAX_AUTHORITY_PEERS
            && !self.peers.contains_key(caller)
            && let Some(victim) = self
                .peers
                .iter()
                .min_by_key(|(_, entry)| entry.last_used)
                .map(|(peer, _)| peer.clone())
        {
            self.peers.remove(&victim);
            self.observed.remove(&victim);
        }
    }
}

pub(super) struct InflightAdmission {
    pub(super) jobs: Arc<StdMutex<BTreeSet<String>>>,
    pub(super) job_id: String,
}

impl Drop for InflightAdmission {
    fn drop(&mut self) {
        // Skipping on poison would leak the admission slot for good.
        let mut jobs = crate::unpoisoned(self.jobs.lock());
        jobs.remove(&self.job_id);
    }
}

/// Who made an Exec call, read from the call context: a node calling as
/// itself, or a user whose identity a gateway edge forwarded in
/// `aster-on-behalf-of`. The core verified the forwarded token and the
/// edge's `aster.gateway` role before dispatch; Exec then authorizes the user
/// (`iss|sub`) under the grant naming it, with the edge as the actor.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ExecCaller {
    pub(super) id: String,
    pub(super) forwarded: Option<Forwarded>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct Forwarded {
    pub(super) actor: String,
    pub(super) issuer: String,
    pub(super) jti: String,
    pub(super) auth_methods: Vec<String>,
    pub(super) expires_at: Option<u64>,
}

pub(super) fn unauthenticated() -> ExecErrorV1 {
    error(
        ExecErrorCodeV1::Unauthenticated,
        "authenticated node identity required",
    )
}

impl ExecCaller {
    /// A node calling as itself; `id` is its 64-hex identity.
    pub fn node(id: impl Into<String>) -> Result<Self, ExecErrorV1> {
        let id = id.into();
        if identity_bytes(&id).is_none() {
            return Err(unauthenticated());
        }
        Ok(Self {
            id,
            forwarded: None,
        })
    }

    /// A user principal (`iss|sub`) forwarded by the gateway edge `actor`,
    /// with the token's issuer, `jti` and `amr` for the audit.
    pub fn forwarded(
        principal: impl Into<String>,
        actor: impl Into<String>,
        issuer: impl Into<String>,
        jti: impl Into<String>,
        auth_methods: Vec<String>,
    ) -> Result<Self, ExecErrorV1> {
        let (id, actor) = (principal.into(), actor.into());
        if !is_user_principal(&id) || identity_bytes(&actor).is_none() {
            return Err(error(
                ExecErrorCodeV1::Unauthenticated,
                "forwarded identity is not usable for Exec",
            ));
        }
        Ok(Self {
            id,
            forwarded: Some(Forwarded {
                actor,
                issuer: issuer.into(),
                jti: jti.into(),
                auth_methods,
                expires_at: None,
            }),
        })
    }

    /// The caller of the call `context` describes. Without a forwarded
    /// identity it must be a node: an authenticator-resolved principal is
    /// never taken for a user.
    ///
    /// The library verified a forwarded token before dispatch and reports it
    /// as [`CallContext::on_behalf_of`]. Its principal is `iss|sub`. The
    /// actor is the transport peer, the gateway whose connection carried the
    /// call: the identity the C ABI's dispatch identity reported, and the one
    /// whose enrollment Exec checks.
    pub fn from_context(context: &CallContext) -> Result<Self, ExecErrorV1> {
        let principal = context.principal();
        let Some(forwarded) = context.on_behalf_of() else {
            return Self::node(principal);
        };
        let mut caller = Self::forwarded(
            principal,
            context.peer(),
            forwarded.issuer(),
            forwarded.jti(),
            forwarded.auth_methods().to_vec(),
        )?;
        caller
            .forwarded
            .as_mut()
            .expect("forwarded caller")
            .expires_at = Some(forwarded.expires_at());
        Ok(caller)
    }

    pub(super) fn check_expiry(&self) -> Result<(), ExecErrorV1> {
        if self
            .forwarded
            .as_ref()
            .and_then(|f| f.expires_at)
            .is_some_and(|exp| now_ms() / 1000 >= exp)
        {
            return Err(error(
                ExecErrorCodeV1::Unauthenticated,
                "forwarded authentication expired",
            ));
        }
        Ok(())
    }

    /// The node id, or the forwarded user principal (`iss|sub`).
    pub fn id(&self) -> &str {
        &self.id
    }

    /// The forwarding edge, when the call was forwarded.
    pub fn edge(&self) -> Option<&str> {
        self.forwarded.as_ref().map(|f| f.actor.as_str())
    }

    /// The call's own authority: the node itself, or the edge acting for
    /// the user, which needs the edge enrolled and the user's grant.
    pub(super) fn authority(&self) -> Authority {
        match &self.forwarded {
            None => Authority::own(&self.id),
            Some(forwarded) => Authority {
                actor: forwarded.actor.clone(),
                principal: self.id.clone(),
            },
        }
    }
}

/// Whose grant an operation runs under. A caller acting for itself is its own
/// principal; an on-behalf-of submission names another principal, whose grant
/// applies while the caller (the actor) stays enrolled. A forwarded call is
/// the edge (actor) acting for the user (principal). Cached standings are
/// keyed by [`Authority::key`]. The actor of a two-party authority is always
/// a node.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct Authority {
    pub(super) actor: String,
    pub(super) principal: String,
}

impl Authority {
    pub(super) fn own(caller: &str) -> Self {
        Self {
            actor: caller.into(),
            principal: caller.into(),
        }
    }

    /// The authority a job's follow-up calls and revocation checks use. A
    /// job submitted through a gateway is its user's own (`caller_id`): the
    /// edge was a conduit, so only the user's grant keeps it running.
    pub(super) fn of_job(job: &JobStatusV1) -> Self {
        Self {
            actor: job.caller_id.clone(),
            principal: job
                .principal_id
                .clone()
                .unwrap_or_else(|| job.caller_id.clone()),
        }
    }

    /// The caller's hex identity alone, or `actor/principal`.
    pub(super) fn key(&self) -> String {
        if self.actor == self.principal {
            self.actor.clone()
        } else {
            format!("{}/{}", self.actor, self.principal)
        }
    }

    /// Inverse of [`key`](Self::key). The actor is a node, so a two-party key
    /// is a node id, `/`, then the principal (which may contain `/`, as an
    /// issuer URL does). A lone user principal never has that shape
    /// ([`is_user_principal`]).
    pub(super) fn parse(key: &str) -> Self {
        if key.len() > 65 && key.as_bytes()[64] == b'/' && identity_bytes(&key[..64]).is_some() {
            return Self {
                actor: key[..64].into(),
                principal: key[65..].into(),
            };
        }
        Self::own(key)
    }
}

pub(super) struct WatchPermit {
    pub(super) watchers: Arc<StdMutex<BTreeMap<String, usize>>>,
    pub(super) caller: String,
}

impl Drop for WatchPermit {
    fn drop(&mut self) {
        // Skipping on poison would leak the watcher slot for good.
        let mut watchers = crate::unpoisoned(self.watchers.lock());
        if let Some(count) = watchers.get_mut(&self.caller) {
            *count -= 1;
            if *count == 0 {
                watchers.remove(&self.caller);
            }
        }
    }
}
