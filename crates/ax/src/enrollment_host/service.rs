use ax_runtime::authority::MAX_CHAIN_BYTES;
use ax_runtime::sdk::enrollment::{
    AdmissionClaims, DelegationRefusal, DelegationRefusalCode, DelegationReplacement, Enrollment,
    Invite, Registration, ReplaceDelegationError,
};
use ax_runtime::sdk::rpc::{
    Call, RawDescriptor, RawMethod, RpcStatus, ServiceDispatch, StatusCode, async_trait,
};
use serde::{Deserialize, Serialize};
use std::{
    path::{Path, PathBuf},
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    time::Duration,
};

use super::wire::{FRAME_LIMIT, InstalledDelegation, InviteReply, InviteRequest, RefusalCode};
use super::{INVITE_PROFILE, SERVICE};

/// How long an owner invite can be redeemed.
pub(crate) const INVITE_TTL_SECS: u64 = 15 * 60;
/// The lifetime of a leaf the runner issues (`issuer_lifetime_secs`).
pub(crate) const ISSUER_LIFETIME_SECS: u64 = 86_400;
/// The promotion and retry window an invitee's renewals must cover after
/// its first leaf (owner decision D2).
pub(crate) const PROMOTION_WINDOW_SECS: u64 = 48 * 3600;
/// The runner's saved replacement delegation, in its state directory.
pub(crate) const SAVED_DELEGATION: &str = "issuer.chain";
/// Where a saved delegation proved invalid or obsolete is moved.
pub(crate) const REJECTED_DELEGATION: &str = "issuer.chain.rejected";

/// The expiry an installed delegation must reach for an invite created at
/// `now`: redeemed at the end of its lifetime, its first leaf, then the
/// promotion window.
pub(crate) fn required_until(now: u64) -> u64 {
    now + INVITE_TTL_SECS + ISSUER_LIFETIME_SECS + PROMOTION_WINDOW_SECS
}

fn unix_now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |elapsed| elapsed.as_secs())
}

fn instant(seconds: u64) -> String {
    crate::messaging::routing::format_time(seconds.saturating_mul(1000))
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub(crate) struct IssuerConfig {
    pub delegation_file: PathBuf,
    pub owner: String,
    pub invite_scopes: std::collections::BTreeSet<String>,
}

/// The owner's invite service on an enrolled host. It holds the host
/// server's own enrollment (a clone taken from the started server), which
/// creates the invite with the host's issuer delegation, and the runner's
/// saved replacement of that delegation.
pub(crate) struct OwnerService {
    pub enrollment: Enrollment,
    pub node: ax_runtime::sdk::Node,
    pub config: IssuerConfig,
    pub delegation: Arc<SavedDelegation>,
}

pub(crate) fn validate_delegation(
    key: &[u8; 32],
    root: [u8; 32],
    audience: &str,
    delegation: &str,
    now: u64,
) -> anyhow::Result<()> {
    use ax_runtime::sdk::enrollment::{
        AdmissionClaims, Audience, EnrollmentIssueRequest, OfflineVerification, Registration,
        issue_delegated_credential, verify_credential_offline,
    };
    // Issue a throwaway persistent leaf under the delegation (the library
    // checks it against the delegation's grant: scope, lifetime, signer,
    // may_register) and verify it offline against the pinned root.
    let subject = ax_runtime::sdk::SecretKey::generate()?
        .public_key()
        .to_bytes();
    let issued = issue_delegated_credential(
        &ax_runtime::sdk::SecretKey::from_bytes(*key),
        delegation,
        &EnrollmentIssueRequest {
            subject,
            audience: Audience::One(audience.to_owned()),
            not_before: None,
            expires_at: now + 60,
            claims: AdmissionClaims {
                scopes: Some(["aster.exec".to_owned()].into()),
                tags: None,
                attributes: None,
            },
            registration: Registration::Persistent,
        },
        now,
    )?;
    verify_credential_offline(&OfflineVerification {
        root,
        audience,
        chain: issued.chain(),
        subject,
        now,
    })?;
    Ok(())
}

/// What became of a saved delegation offered to the running issuer.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Adoption {
    /// No saved delegation.
    Absent,
    /// The saved delegation is the running one.
    Active { expires_at: u64 },
    /// Proved invalid or obsolete; renamed to [`REJECTED_DELEGATION`].
    Rejected { reason: String },
    /// Not checked to the end (policy unreadable, the file unreadable, a
    /// library failure): it stays where it is, inactive, and is offered
    /// again before the next replacement or coverage check.
    Inactive { reason: String },
}

/// The runner's saved replacement of its issuer delegation
/// (`<state_directory>/issuer.chain`). The deployment's delegation file is
/// the configured grant; a replacement is verified by the library, written
/// here durably, and only then made live, all under one lock.
pub(crate) struct SavedDelegation {
    path: PathBuf,
    /// The runner's node key, which signs the trial leaf.
    signer: zeroize::Zeroizing<[u8; 32]>,
    root: [u8; 32],
    audience: String,
    replacing: tokio::sync::Mutex<()>,
    /// The saved file may hold a chain that is not live: boot could not
    /// finish checking it, or a write landed that no activation followed
    /// (its request was cancelled). Every write sets it, before and after;
    /// only a confirmed activation or a settled offer clears it.
    unsettled: Arc<AtomicBool>,
    /// Serializes writes of the saved file, which may outlive the request
    /// that started them.
    writing: Arc<std::sync::Mutex<()>>,
}

/// The library's verdict on an offered chain, as the runner acts on it.
enum Replacement {
    Done {
        installed: bool,
        expires_at: u64,
    },
    Refused(DelegationRefusal),
    /// The commit or the activation failed; `committed` when the commit
    /// hook ran, so the file may hold the chain.
    Failed {
        message: String,
        committed: bool,
    },
}

impl SavedDelegation {
    pub(crate) fn new(
        state_directory: &Path,
        signer: [u8; 32],
        root: [u8; 32],
        audience: String,
    ) -> Self {
        Self {
            path: state_directory.join(SAVED_DELEGATION),
            signer: zeroize::Zeroizing::new(signer),
            root,
            audience,
            replacing: tokio::sync::Mutex::new(()),
            unsettled: Arc::new(AtomicBool::new(false)),
            writing: Arc::new(std::sync::Mutex::new(())),
        }
    }

    /// At start, before the invite service is registered: offer the saved
    /// delegation to the running issuer, which was configured with the
    /// deployment's.
    pub(crate) async fn adopt(&self, enrollment: &Enrollment) -> Adoption {
        let _replacing = self.replacing.lock().await;
        let adoption = self.offer_saved(enrollment).await;
        match &adoption {
            Adoption::Absent => {}
            Adoption::Active { expires_at } => {
                tracing::info!(target: "aster::exec", expires_at, "saved issuer delegation is active")
            }
            Adoption::Rejected { reason } => {
                tracing::warn!(target: "aster::exec", %reason, "saved issuer delegation rejected")
            }
            Adoption::Inactive { reason } => {
                tracing::warn!(target: "aster::exec", %reason, "saved issuer delegation not active yet")
            }
        }
        adoption
    }

    /// Offer the saved file again when it may differ from the live chain.
    /// The caller holds the replacement lock.
    async fn settle_locked(&self, enrollment: &Enrollment) {
        if self.unsettled.load(Ordering::SeqCst) {
            let adoption = self.offer_saved(enrollment).await;
            tracing::info!(target: "aster::exec", ?adoption, "saved issuer delegation offered again");
        }
    }

    /// The saved chain through the same checks as a new one. The caller
    /// holds the replacement lock.
    async fn offer_saved(&self, enrollment: &Enrollment) -> Adoption {
        let path = self.path.clone();
        let read = tokio::task::spawn_blocking(move || read_saved(&path)).await;
        let text = match read {
            Ok(Ok(Some(text))) => text,
            Ok(Ok(None)) => {
                self.unsettled.store(false, Ordering::SeqCst);
                return Adoption::Absent;
            }
            Ok(Err(Saved::Invalid(reason))) => return self.reject(reason),
            Ok(Err(Saved::Unreadable(reason))) => return self.inactive(reason),
            Err(error) => return self.inactive(error.to_string()),
        };
        let now = unix_now();
        if let Err(error) = validate_delegation(&self.signer, self.root, &self.audience, &text, now)
        {
            // Saved by this runner once it was valid here: a chain that
            // starts in the future means this clock went back.
            if not_yet_valid(&text, now) {
                return self.inactive(CLOCK_AHEAD.into());
            }
            return self.reject(format!("the trial leaf does not verify: {error}"));
        }
        match self.replace(enrollment, &text).await {
            Replacement::Done { expires_at, .. } => {
                self.unsettled.store(false, Ordering::SeqCst);
                Adoption::Active { expires_at }
            }
            Replacement::Refused(refusal)
                if matches!(
                    refusal.code,
                    DelegationRefusalCode::PolicyUnavailable
                        | DelegationRefusalCode::ReplacementBusy
                ) =>
            {
                self.inactive(refusal.to_string())
            }
            Replacement::Refused(refusal) => self.reject(refusal.to_string()),
            Replacement::Failed { message, .. } => self.inactive(message),
        }
    }

    fn reject(&self, reason: String) -> Adoption {
        self.unsettled.store(false, Ordering::SeqCst);
        if let Err(error) =
            std::fs::rename(&self.path, self.path.with_file_name(REJECTED_DELEGATION))
        {
            tracing::warn!(target: "aster::exec", %error, "the rejected issuer delegation could not be moved aside");
        }
        Adoption::Rejected { reason }
    }

    fn inactive(&self, reason: String) -> Adoption {
        self.unsettled.store(true, Ordering::SeqCst);
        Adoption::Inactive { reason }
    }

    /// Verify, commit and activate `chain` through the library (the caller
    /// holds the replacement lock).
    async fn replace(&self, enrollment: &Enrollment, chain: &str) -> Replacement {
        let committed = Arc::new(AtomicBool::new(false));
        let path = self.path.clone();
        let hook_committed = committed.clone();
        let (unsettled, writing) = (self.unsettled.clone(), self.writing.clone());
        let outcome = enrollment
            .replace_issuer_delegation(chain, move |verified: String| async move {
                hook_committed.store(true, Ordering::SeqCst);
                // The write runs to its end even if this request is
                // cancelled meanwhile; whatever it leaves on disk is offered
                // again unless the activation below is confirmed.
                unsettled.store(true, Ordering::SeqCst);
                tokio::task::spawn_blocking(move || {
                    let written = write_saved(&path, &verified, &writing);
                    unsettled.store(true, Ordering::SeqCst);
                    written
                })
                .await
                .map_err(|error| error.to_string())?
            })
            .await;
        let committed = committed.load(Ordering::SeqCst);
        match outcome {
            Ok(DelegationReplacement::Replaced { expires_at, .. }) => {
                // The saved file and the live issuer hold this chain.
                self.unsettled.store(false, Ordering::SeqCst);
                tracing::info!(target: "aster::exec", expires_at, "installed a new issuer delegation");
                Replacement::Done {
                    installed: true,
                    expires_at,
                }
            }
            Ok(DelegationReplacement::Unchanged { expires_at }) => Replacement::Done {
                installed: false,
                expires_at,
            },
            Err(ReplaceDelegationError::Refused(refusal)) => {
                tracing::warn!(target: "aster::exec", %refusal, "refused an issuer delegation");
                Replacement::Refused(refusal)
            }
            Err(ReplaceDelegationError::Commit(error)) => Replacement::Failed {
                message: format!("the delegation could not be saved: {error}"),
                committed,
            },
            Err(ReplaceDelegationError::Library(error)) => Replacement::Failed {
                message: format!("the delegation could not be installed: {error}"),
                committed,
            },
        }
    }

    /// A chain the owner sent with an invite request. The caller holds the
    /// replacement lock. `Ok(installed)`, or the refusal to send.
    async fn install(&self, enrollment: &Enrollment, chain: &str) -> Result<bool, InviteReply> {
        let now = unix_now();
        if let Err(error) = validate_delegation(&self.signer, self.root, &self.audience, chain, now)
        {
            tracing::warn!(target: "aster::exec", %error, "refused an issuer delegation");
            let reason = if not_yet_valid(chain, now) {
                CLOCK_AHEAD.to_owned()
            } else {
                format!("the trial leaf does not verify: {error}")
            };
            return Err(InviteReply::refused(
                RefusalCode::DelegationInvalid,
                format!("the runner refused the new delegation: {reason}"),
            ));
        }
        match self.replace(enrollment, chain).await {
            Replacement::Done { installed, .. } => Ok(installed),
            Replacement::Refused(refusal) => Err(refusal_reply(&refusal)),
            Replacement::Failed { message, committed } => {
                if committed {
                    // What reached the disk is checked again before the
                    // next replacement or coverage check.
                    self.unsettled.store(true, Ordering::SeqCst);
                }
                Err(InviteReply::refused(
                    RefusalCode::DelegationCommitFailed,
                    message,
                ))
            }
        }
    }
}

/// Why a chain that starts after the runner's clock is refused.
const CLOCK_AHEAD: &str = "it is not valid yet on the runner: the owner machine's clock is ahead of the runner's; check the clocks";

/// The validity window of a chain's leaf link, as signed (not verified):
/// `(starts, expires_at)`, where `starts` is the later of `iat` and `nbf`.
fn signed_validity(chain: &str) -> Option<(u64, u64)> {
    use base64::Engine;
    let parsed = ax_runtime::sdk::delegation::parse_unverified(chain.trim()).ok()?;
    let payload = parsed.links.first()?.split('.').nth(1)?;
    let claims: serde_json::Value = serde_json::from_slice(
        &base64::engine::general_purpose::URL_SAFE_NO_PAD
            .decode(payload)
            .ok()?,
    )
    .ok()?;
    let starts = claims["iat"]
        .as_u64()?
        .max(claims["nbf"].as_u64().unwrap_or(0));
    Some((starts, claims["exp"].as_u64()?))
}

/// Whether the chain's signed validity starts after `now`: a clock
/// difference, not a defect of the chain.
fn not_yet_valid(chain: &str, now: u64) -> bool {
    signed_validity(chain).is_some_and(|(starts, _)| starts > now)
}

enum Saved {
    /// Proved not to be a usable chain.
    Invalid(String),
    /// Could not be read; nothing is proved about it.
    Unreadable(String),
}

fn read_saved(path: &Path) -> Result<Option<String>, Saved> {
    let meta = match std::fs::symlink_metadata(path) {
        Ok(meta) => meta,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(Saved::Unreadable(error.to_string())),
    };
    if meta.is_file() && meta.len() > MAX_CHAIN_BYTES as u64 {
        return Err(Saved::Invalid(format!(
            "it is larger than {MAX_CHAIN_BYTES} bytes"
        )));
    }
    let bytes = crate::files::read_bounded(path, MAX_CHAIN_BYTES, true)
        .map_err(|error| Saved::Unreadable(error.to_string()))?;
    let text = String::from_utf8(bytes).map_err(|_| Saved::Invalid("it is not text".into()))?;
    Ok(Some(text.trim().to_owned()))
}

/// The commit hook: write the verified chain durably (atomic rename and
/// directory sync, mode 0600), one write at a time. A file that already
/// holds it is left alone, so offering a saved chain again writes nothing,
/// and a chain that expires no later than the saved one never replaces
/// it: a write that outlived its cancelled request cannot undo a newer
/// replacement.
fn write_saved(path: &Path, chain: &str, writing: &std::sync::Mutex<()>) -> Result<(), String> {
    let _writing = writing.lock().unwrap_or_else(|e| e.into_inner());
    let chain = chain.trim();
    if let Ok(Some(saved)) = read_saved(path) {
        if saved == chain {
            return Ok(());
        }
        if let (Some((_, saved_expiry)), Some((_, expiry))) =
            (signed_validity(&saved), signed_validity(chain))
            && saved_expiry >= expiry
        {
            return Err("a delegation that expires no earlier is already saved".into());
        }
    }
    crate::platform::private::save_private(path, chain.as_bytes())
        .map_err(|error| error.to_string())
}

/// The reply for a chain the library refused, each code with its reason.
fn refusal_reply(refusal: &DelegationRefusal) -> InviteReply {
    use DelegationRefusalCode as Code;
    let (code, name, reason) = match refusal.code {
        Code::Malformed => (
            RefusalCode::DelegationInvalid,
            "malformed",
            "it is not a delegation chain",
        ),
        Code::ForeignSubject => (
            RefusalCode::DelegationInvalid,
            "foreign_subject",
            "it delegates to another key than this runner's",
        ),
        Code::ForeignRoot => (
            RefusalCode::DelegationInvalid,
            "foreign_root",
            "it is not signed by this runner's root",
        ),
        Code::ForeignAudience => (
            RefusalCode::DelegationInvalid,
            "foreign_audience",
            "it is for another audience",
        ),
        Code::BadSignature => (
            RefusalCode::DelegationInvalid,
            "bad_signature",
            "a signature does not verify",
        ),
        Code::Expired => (RefusalCode::DelegationInvalid, "expired", "it has expired"),
        Code::NotYetValid => (RefusalCode::DelegationInvalid, "not_yet_valid", CLOCK_AHEAD),
        Code::DelegateRevoked => (
            RefusalCode::DelegationInvalid,
            "delegate_revoked",
            "the root revoked a delegate above this runner",
        ),
        Code::IssuerRevoked => (
            RefusalCode::DelegationInvalid,
            "issuer_revoked",
            "the root revoked this runner as an issuer",
        ),
        Code::PolicyUnavailable => (
            RefusalCode::DelegationInvalid,
            "policy_unavailable",
            "the runner cannot read the root's policy now to check it; retry later",
        ),
        Code::Invalid => (
            RefusalCode::DelegationInvalid,
            "invalid",
            "it fails a chain check",
        ),
        Code::GrantChanged => (
            RefusalCode::DelegationInvalid,
            "grant_changed",
            "grant differs from the installed one; redeploy to change it",
        ),
        Code::NotLater => (
            RefusalCode::DelegationNotLater,
            "not_later",
            "it does not expire later than the installed one",
        ),
        Code::ReplacementBusy => (
            RefusalCode::ReplacementBusy,
            "replacement_busy",
            "another delegation replacement is in progress; retry",
        ),
    };
    InviteReply::refused(
        code,
        format!(
            "the runner refused the new delegation: {reason} ({name}: {})",
            refusal.message
        ),
    )
}

/// Why an owner call is refused before anything else runs.
enum Unauthorized {
    NotOwner,
    NotAdmitted,
}

impl Unauthorized {
    fn reply(&self) -> InviteReply {
        let code = match self {
            Self::NotOwner => RefusalCode::NotOwner,
            Self::NotAdmitted => RefusalCode::OwnerNotAdmitted,
        };
        InviteReply::refused(code, self.message())
    }

    fn message(&self) -> &'static str {
        match self {
            Self::NotOwner => "only the configured owner may create invites",
            Self::NotAdmitted => "owner is not admitted",
        }
    }
}

/// The installed delegation against an invite created now.
enum Coverage {
    Covered {
        expires_at: u64,
    },
    Short {
        issuer: String,
        expires_at: u64,
        required_until: u64,
    },
}

/// `ax.enrollment.OwnerV1` v1: one unary `invite` method, Iroh-only, a
/// 15 s default timeout and a declared frame limit with room for a
/// delegation chain. The deployed release registered the same descriptor as
/// JSON (shared scope). The library holds both the wire frame and the
/// decompressed request to the limit (a payload of at most
/// `FRAME_LIMIT - 1` bytes), also on a surface activated after start, and
/// refuses a larger request with `INVALID_ARGUMENT` before `dispatch` sees
/// it, whether the decoded body or the wire frame is over the limit.
fn raw_descriptor() -> RawDescriptor {
    RawDescriptor::new().iroh_only(true).method(
        RawMethod::unary("invite")
            .default_timeout(Duration::from_secs(15))
            .max_frame_size(FRAME_LIMIT as u32),
    )
}

impl OwnerService {
    /// The service over a started issuer: the saved replacement is offered
    /// to the running issuer first, so the service never answers with a
    /// delegation the runner would not choose at start.
    pub(crate) async fn open(
        enrollment: Enrollment,
        node: ax_runtime::sdk::Node,
        config: IssuerConfig,
        delegation: SavedDelegation,
    ) -> (Self, Adoption) {
        let adoption = delegation.adopt(&enrollment).await;
        (
            Self {
                enrollment,
                node,
                config,
                delegation: Arc::new(delegation),
            },
            adoption,
        )
    }

    async fn authorize(&self, peer: &str, forwarded: bool) -> Result<(), Unauthorized> {
        if forwarded || peer != self.config.owner {
            return Err(Unauthorized::NotOwner);
        }
        let key: [u8; 32] = hex::decode(peer)
            .ok()
            .and_then(|key| key.try_into().ok())
            .ok_or(Unauthorized::NotAdmitted)?;
        self.enrollment
            .check_peer(&key)
            .await
            .map_err(|_| Unauthorized::NotAdmitted)?;
        Ok(())
    }

    /// Offer the saved chain again if it may not be live, unless another
    /// replacement holds the lock (it settles the same file).
    async fn settle(&self) {
        if let Ok(_replacing) = self.delegation.replacing.try_lock() {
            self.delegation.settle_locked(&self.enrollment).await;
        }
    }

    fn coverage(&self, now: u64) -> Result<Coverage, String> {
        let info = self
            .node
            .issuer_info()
            .map_err(|error| format!("the runner's issuer is unavailable: {error}"))?
            .ok_or("the runner has no issuer delegation")?;
        let required_until = required_until(now);
        Ok(if info.delegation_expires_at >= required_until {
            Coverage::Covered {
                expires_at: info.delegation_expires_at,
            }
        } else {
            Coverage::Short {
                issuer: info.public_key,
                expires_at: info.delegation_expires_at,
                required_until,
            }
        })
    }

    async fn create(&self) -> ax_runtime::sdk::Result<ax_runtime::sdk::enrollment::CreatedInvite> {
        let invite = Invite::new(AdmissionClaims {
            scopes: Some(self.config.invite_scopes.clone()),
            tags: Some(Default::default()),
            attributes: Some(Default::default()),
        })
        .registration(Registration::Persistent)
        .profile(INVITE_PROFILE)
        .expires_in(Duration::from_secs(INVITE_TTL_SECS));
        self.enrollment.create_invite(invite).await
    }

    /// The `null` request of a broker from before the `v: 2` request: the
    /// same reply shape as then, and no invite when the delegation does not
    /// cover it.
    async fn create_invite(
        &self,
        peer: &str,
        forwarded: bool,
    ) -> Result<serde_json::Value, String> {
        self.authorize(peer, forwarded)
            .await
            .map_err(|refusal| refusal.message().to_owned())?;
        self.settle().await;
        if let Coverage::Short { expires_at, .. } = self.coverage(unix_now())? {
            return Err(format!(
                "the runner's issuer delegation does not cover a new invite (expires {}); update ax on the owner machine, and if it is already updated, run `ax exec daemon restart` there",
                instant(expires_at)
            ));
        }
        let invite = self.create().await.map_err(|e| e.to_string())?;
        Ok(serde_json::json!({
            "ticket": invite.ticket(), "invite_id": invite.id(),
            "expires_at": invite.expires_at(), "uses": invite.uses(),
            "profile": INVITE_PROFILE, "registration": "persistent"
        }))
    }

    /// A `v: 2` request of the authorized owner.
    async fn authorized_invite(&self, request: InviteRequest) -> InviteReply {
        if request.v != InviteRequest::VERSION {
            return InviteReply::refused(
                RefusalCode::BadRequest,
                format!("unsupported invite request version {}", request.v),
            );
        }
        let supplied = request.delegation.is_some();
        let mut installed = false;
        if let Some(chain) = request.delegation {
            if chain.len() > MAX_CHAIN_BYTES {
                return InviteReply::refused(
                    RefusalCode::ChainTooLarge,
                    format!("the delegation is larger than {MAX_CHAIN_BYTES} bytes"),
                );
            }
            let Ok(_replacing) = self.delegation.replacing.try_lock() else {
                return InviteReply::refused(
                    RefusalCode::ReplacementBusy,
                    "another delegation replacement is in progress; retry",
                );
            };
            self.delegation.settle_locked(&self.enrollment).await;
            installed = match self.delegation.install(&self.enrollment, &chain).await {
                Ok(installed) => installed,
                Err(reply) => return reply,
            };
        } else {
            self.settle().await;
        }
        let expires_at = match self.coverage(unix_now()) {
            Err(message) => return InviteReply::refused(RefusalCode::InviteRefused, message),
            Ok(Coverage::Covered { expires_at }) => expires_at,
            Ok(Coverage::Short {
                issuer,
                expires_at,
                required_until,
            }) => {
                if supplied {
                    return InviteReply::refused(
                        RefusalCode::StillInsufficient,
                        format!(
                            "the runner's issuer delegation expires {}, before {} which a new invite needs",
                            instant(expires_at),
                            instant(required_until)
                        ),
                    );
                }
                return InviteReply::DelegationRequired {
                    issuer,
                    delegation_expires_at: expires_at,
                    required_until,
                };
            }
        };
        match self.create().await {
            Ok(invite) => InviteReply::Created {
                ticket: invite.ticket().to_owned(),
                invite_id: invite.id().to_owned(),
                expires_at: invite.expires_at(),
                uses: invite.uses(),
                profile: INVITE_PROFILE.into(),
                registration: "persistent".into(),
                delegation: Some(InstalledDelegation {
                    installed,
                    expires_at,
                }),
            },
            Err(error) => InviteReply::refused(invite_failure(&error), error.to_string()),
        }
    }
}

/// Invite creation's refusals before the record is written (bad settings,
/// no issuer, claims the issuer cannot sign) against everything else, which
/// may follow the write.
fn invite_failure(error: &ax_runtime::sdk::Error) -> RefusalCode {
    let before_write = matches!(error, ax_runtime::sdk::Error::InvalidArgument(_))
        || error
            .abi_failure()
            .is_some_and(|failure| failure.status == "ASTER_STATUS_PERMISSION_DENIED");
    if before_write {
        RefusalCode::InviteRefused
    } else {
        RefusalCode::InviteStore
    }
}

#[async_trait]
impl ServiceDispatch for OwnerService {
    fn name(&self) -> &str {
        SERVICE
    }
    fn version(&self) -> i32 {
        1
    }
    fn methods(&self) -> &[&str] {
        &["invite"]
    }
    fn raw_descriptor(&self) -> Option<RawDescriptor> {
        Some(raw_descriptor())
    }
    async fn dispatch(&self, method: &str, mut call: Call) {
        let request = call.recv_request().await.unwrap_or_default();
        let context = call.context();
        // A forwarded call is delegated: the SDK reads the library's
        // on-behalf-of flag into the verified identity and gives the call a
        // principal other than its transport peer.
        let forwarded = context.on_behalf_of().is_some() || context.principal() != context.peer();
        let peer = context.peer().to_owned();
        let reply = match (method, request.as_slice()) {
            ("invite", b"null") => serde_json::to_vec(&self.create_invite(&peer, forwarded).await),
            // Nothing but the `null` comparison above runs before the
            // caller is known to be the configured, admitted owner; the body
            // is parsed only after that. Its size is already bounded: the
            // library refuses a request over FRAME_LIMIT - 1 bytes (the
            // descriptor's frame limit) before this handler runs, for any
            // caller, with INVALID_ARGUMENT.
            ("invite", body) => match self.authorize(&peer, forwarded).await {
                Err(refusal) => serde_json::to_vec(&refusal.reply()),
                Ok(()) if is_versioned(body) => {
                    let reply = match serde_json::from_slice::<InviteRequest>(body) {
                        Ok(request) => self.authorized_invite(request).await,
                        Err(error) => InviteReply::refused(
                            RefusalCode::BadRequest,
                            format!("invalid invite request: {error}"),
                        ),
                    };
                    serde_json::to_vec(&reply)
                }
                Ok(()) => {
                    serde_json::to_vec(&Err::<serde_json::Value, _>(super::wire::LEGACY_REJECTION))
                }
            },
            _ => serde_json::to_vec(&Err::<serde_json::Value, _>(super::wire::LEGACY_REJECTION)),
        };
        match reply {
            Ok(bytes) => {
                let _ = call.respond(bytes, &RpcStatus::ok()).await;
            }
            Err(_) => {
                let _ = call
                    .finish(&RpcStatus::error(
                        StatusCode::Internal,
                        "invite encoding failed",
                    ))
                    .await;
            }
        }
    }
}

/// A JSON object with a `v` member: a versioned request, answered in the
/// tagged shape even when it is malformed.
fn is_versioned(body: &[u8]) -> bool {
    serde_json::from_slice::<serde_json::Value>(body).is_ok_and(|value| {
        value
            .as_object()
            .is_some_and(|object| object.contains_key("v"))
    })
}
