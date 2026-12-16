//! Automatic promotion of first registrations on the owner machine.
//!
//! An agent that redeemed a runner invite holds a persistent leaf its runner
//! signed, and the runner wrote an `issued` observation of it. While the owner
//! broker runs, a pass promotes such agents to root registrations: the broker
//! starts the hidden worker `ax enroll maintain` two minutes after it is ready
//! and hourly after that, one at a time, and kills a worker that runs longer
//! than five minutes. The broker never reads the root key; the worker does.
//!
//! The worker takes the profile's `publish.lock` without waiting (a busy lock
//! is a skipped pass), opens a best-effort publication session with the
//! deployed Unix runners, signs as the root from memory, and makes the
//! library's one promotion call (L8): only nodes a deployed runner enrolled
//! are eligible (D3), only a first registration is written, and the library
//! does the review and the checks. The worker delivers to each runner
//! separately, records the outcome durably in the publisher store, and exits.
//! A pass keeps no promotion state of its own: what a killed pass committed
//! stays in the publisher store and the next pass delivers it. The one thing
//! it carries from the last recorded pass is when it first saw each subject
//! deferred for an unresolved observer standing, which the library reports
//! without a time, so that the 24 h rule can move it to the owner.
//!
//! `ax exec daemon status` shows the scheduler and the last recorded pass as
//! `root_maintenance`. A home with no deployed Unix runner, fleet secret or
//! observations namespace has promotion `inactive`: nothing is started and
//! nothing is created.

use std::path::{Path, PathBuf};
use std::time::Duration;

use aster_cli_kit::{Ctx, Error, ErrorKind, Result};
use ax_runtime::authority::{NamespacePurpose, PolicySnapshot};
use ax_runtime::sdk::{
    self,
    enrollment::{
        Decision, DeferralReason, IncompletePolicy, PassAbort, PolicyInspect, PolicyInspectKind,
        PolicyState, PromoteRegistrations, PromotionReport, RefusalReason,
    },
};
use serde::{Deserialize, Serialize};

use crate::enrollment_publish::{Session, Unreached, hex32};

/// The first pass after the broker is ready.
#[cfg(unix)]
pub(crate) const FIRST_PASS: Duration = Duration::from_secs(120);
/// Between passes.
#[cfg(unix)]
pub(crate) const PERIOD: Duration = Duration::from_secs(3600);
/// The broker kills a worker that runs longer.
#[cfg(unix)]
pub(crate) const WORKER_LIMIT: Duration = Duration::from_secs(300);
/// The budget of one library promotion call: queue time, review and reads.
const PROMOTION_BUDGET: Duration = Duration::from_secs(60);
/// The longest a pass holds `publish.lock`, comfortably below the 120 s a
/// command waits for it (D5). Every step's budget comes out of it.
pub(crate) const PASS_BUDGET: Duration = Duration::from_secs(90);
/// The part of [`PASS_BUDGET`] kept for delivery and the content grace.
const DELIVERY_RESERVE: Duration = Duration::from_secs(20);
/// A promotion call is not started with less time than this left.
const MIN_CALL: Duration = Duration::from_secs(2);
/// A subject whose observation or registration content has been pending this
/// long is reported as needing the owner, by the entry's signed write time;
/// so is one whose observer's standing has stayed unresolved this long since
/// ax first saw it so.
pub(crate) const PENDING_NEEDS_OWNER: Duration = Duration::from_secs(24 * 3600);
/// The durable record of the last pass, in the profile's publisher store.
const RECORD: &str = "promotion.json";

/// What promotion works from in a home, or why it is inactive there.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Fleet {
    /// Fleet namespace public ID.
    namespace: String,
    audience: String,
    /// The Unix runners this home deployed, by node id: the only eligible issuers.
    runners: Vec<String>,
    /// `deploy-bootstrap/<profile>`, holding the namespace secrets.
    bootstrap: PathBuf,
}

/// The home's deployed fleet, or the reason promotion is inactive. Reads only
/// the profile and the deployment's files; creates nothing.
pub(crate) fn fleet(home: &Path, profile: &str) -> std::result::Result<Fleet, String> {
    let cfg = aster_config::load(home).map_err(|e| format!("the profile is unreadable: {e}"))?;
    let settings = cfg
        .profiles
        .get(profile)
        .ok_or_else(|| format!("profile `{profile}` does not exist"))?;
    let (Some(_), Some(audience), Some(namespace)) = (
        &settings.root_pubkey,
        &settings.exec_audience,
        &settings.exec_policy_namespace,
    ) else {
        return Err("this profile has no deployed fleet".into());
    };
    let bootstrap = home.join("deploy-bootstrap").join(profile);
    if !bootstrap.join("policy.secret").is_file() {
        return Err(
            "this home does not hold the fleet's write secret (deploy-bootstrap policy.secret)"
                .into(),
        );
    }
    if !bootstrap.join("observations.secret").is_file() {
        return Err("this home has no observations namespace (deploy a runner first)".into());
    }
    // A Unix deployment saves its runner's journal; Windows hosts keep theirs
    // apart and issue no invites.
    let mut runners: Vec<String> = std::fs::read_dir(bootstrap.join("hosts"))
        .into_iter()
        .flatten()
        .filter_map(|entry| {
            let name = entry.ok()?.file_name().into_string().ok()?;
            let node = name.strip_suffix(".json")?;
            (hex32(node, "runner").is_ok() && settings.exec_runner_defaults.contains_key(node))
                .then(|| node.to_owned())
        })
        .collect();
    runners.sort();
    if runners.is_empty() {
        return Err("this home has deployed no Unix runner".into());
    }
    Ok(Fleet {
        namespace: namespace.clone(),
        audience: audience.clone(),
        runners,
        bootstrap,
    })
}

/// One subject the owner should look at, or a pass item, with the reason
/// code. Fields in alphabetical order.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub(crate) struct Item {
    pub(crate) code: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) detail: Option<String>,
    /// For a pending entry: its signed write time; for an unresolved observer
    /// standing: when ax first saw it. Microseconds since the epoch.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) since_us: Option<u64>,
    /// The node, when the item is about one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) subject: Option<String>,
}

/// A registration this pass wrote.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub(crate) struct Promoted {
    pub(crate) subject: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) issuer: Option<String>,
    pub(crate) namespace: String,
    pub(crate) revision: u64,
}

/// Which deployed runners the pass synchronized its records with. A
/// successful round does not read the records back from a runner.
#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
pub(crate) struct Synchronization {
    pub(crate) synchronized: Vec<String>,
    pub(crate) unsynchronized: Vec<Unreached>,
}

/// A subject the library deferred because it could not read the
/// observer's registration standing, the latest observer it named, and when
/// a pass first saw the subject deferred so, by any observer. The
/// library gives this deferral no time of its own, and it can last
/// indefinitely, so ax keeps the first sighting across passes. Fields in
/// alphabetical order.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub(crate) struct Unresolved {
    pub(crate) observer: String,
    /// Microseconds since the epoch.
    pub(crate) since_us: u64,
    pub(crate) subject: String,
}

/// What a pass that reached the library's promotion call found.
#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
pub(crate) struct PassSummary {
    pub(crate) promoted: Vec<Promoted>,
    pub(crate) unchanged: usize,
    /// Active registrations whose claims differ from the newest leaf's; informational.
    pub(crate) unchanged_differs: Vec<String>,
    /// Waiting for the next pass.
    pub(crate) deferred: Vec<Item>,
    /// Left to the owner: promotion will not change these by itself.
    pub(crate) needs_owner: Vec<Item>,
    /// Why the pass wrote nothing: the policy view was incomplete.
    pub(crate) disabled: Vec<String>,
    /// Deployed runners left out as issuers: their registration is not active.
    #[serde(default)]
    pub(crate) excluded_runners: Vec<Item>,
    /// Why the pass stopped early; what it committed before stays.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) aborted: Option<String>,
    pub(crate) ignored: usize,
    pub(crate) synchronization: Synchronization,
    /// Subjects deferred for an unresolved observer standing, by subject,
    /// with when that was first seen. A record from before this field reads
    /// as none.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub(crate) observer_unresolved: Vec<Unresolved>,
}

fn pending_too_long(since_us: u64, now_us: u64) -> bool {
    now_us.saturating_sub(since_us) >= PENDING_NEEDS_OWNER.as_micros() as u64
}

fn refusal(reason: &RefusalReason) -> (&'static str, Option<String>) {
    match reason {
        RefusalReason::Tombstone { namespace } => ("tombstone", Some(hex::encode(namespace))),
        RefusalReason::RegistrationDenied {
            namespace,
            revision,
            status,
        } => (
            "registration_denied",
            Some(format!(
                "revision {revision} is {status} in {}",
                hex::encode(namespace)
            )),
        ),
        RefusalReason::ExistingUnreadable { namespace, detail } => (
            "existing_unreadable",
            Some(format!("{}: {detail}", hex::encode(namespace))),
        ),
        RefusalReason::DeniedByPolicy { reason } => ("denied_by_policy", Some(reason.clone())),
        RefusalReason::ChainInvalid { detail } => ("chain_invalid", Some(detail.clone())),
        RefusalReason::Ephemeral => ("ephemeral", None),
        RefusalReason::ObserverNotQualified => ("observer_not_qualified", None),
        RefusalReason::InvalidRegistration { detail } => {
            ("invalid_registration", Some(detail.clone()))
        }
        RefusalReason::NoObservation => ("no_observation", None),
    }
}

fn abort(abort: &PassAbort) -> String {
    match abort {
        PassAbort::DeadlineBeforeReview => {
            "deadline_before_review: the review did not finish in time; nothing was written".into()
        }
        PassAbort::StorageFailed { detail } => format!("storage_failed: {detail}"),
        PassAbort::WriteFailed { subject, detail } => format!(
            "write_failed: the registration of {} was not written: {detail}",
            hex::encode(subject)
        ),
        PassAbort::PolicyIncomplete => {
            "policy_incomplete: the policy view became incomplete during the pass".into()
        }
        PassAbort::ExpiredBeforeStart => {
            "expired_before_start: the promotion call never started; nothing was written".into()
        }
    }
}

/// Map the library's report to what the owner sees. `now_us` decides which
/// pending entries are old enough to need the owner. `previous` is the last
/// recorded pass: an unresolved observer standing keeps its first sighting
/// from there while the subject stays deferred for it, whichever observer
/// the library names: alternating observers cannot restart the 24 h rule.
pub(crate) fn classify(
    report: &PromotionReport,
    now_us: u64,
    previous: Option<&PassSummary>,
) -> PassSummary {
    let earlier = previous.map_or(&[][..], |pass| pass.observer_unresolved.as_slice());
    let mut summary = PassSummary {
        ignored: report.ignored,
        aborted: report.aborted.as_ref().map(abort),
        ..PassSummary::default()
    };
    if let PolicyState::Incomplete { reasons } = &report.policy {
        for reason in reasons {
            match reason {
                IncompletePolicy::MembershipDocumentMissing { namespace } => {
                    summary.disabled.push(format!(
                        "membership_document_missing: this home does not hold membership namespace {}",
                        hex::encode(namespace)
                    ))
                }
                IncompletePolicy::Uncertain { pending, rejected } => {
                    summary.disabled.push(format!(
                        "uncertain: {} policy entr{} pending, {rejected} rejected",
                        pending.len(),
                        if pending.len() == 1 { "y" } else { "ies" }
                    ));
                    for entry in pending {
                        if pending_too_long(entry.entry_written_at_us, now_us) {
                            summary.needs_owner.push(Item {
                                subject: None,
                                code: "policy_content_pending".into(),
                                detail: Some(format!(
                                    "{} in {}",
                                    entry.key,
                                    hex::encode(entry.namespace)
                                )),
                                since_us: Some(entry.entry_written_at_us),
                            });
                        }
                    }
                }
            }
        }
    }
    for entry in &report.subjects {
        let subject = hex::encode(entry.subject);
        match &entry.decision {
            Decision::Committed {
                namespace,
                revision,
                ..
            } => summary.promoted.push(Promoted {
                subject,
                issuer: entry.issuer.map(hex::encode),
                namespace: hex::encode(namespace),
                revision: *revision,
            }),
            Decision::Unchanged { claims_match, .. } => {
                summary.unchanged += 1;
                if *claims_match == Some(false) {
                    summary.unchanged_differs.push(subject);
                }
            }
            Decision::Deferred { reason } => {
                // The detail an item that needs the owner shows instead.
                let mut owner_detail = None;
                let (code, detail, since) = match reason {
                    DeferralReason::ObservationPending {
                        observation_key,
                        entry_written_at_us,
                    } => (
                        "observation_content_pending",
                        Some(observation_key.clone()),
                        Some(*entry_written_at_us),
                    ),
                    DeferralReason::RegistrationContentPending {
                        namespace,
                        entry_written_at_us,
                    } => (
                        "registration_content_pending",
                        Some(hex::encode(namespace)),
                        Some(*entry_written_at_us),
                    ),
                    // The library cannot read the observer's registration
                    // standing: its policy state is unavailable, or this
                    // machine has not authenticated the observer's
                    // registration again since reopening its policy state.
                    // Either may resolve by the next pass, but either can
                    // also last, and the library gives it no time: the
                    // first sighting a pass recorded ages it into
                    // needs_owner. A standing that resolves as revoked or
                    // denied arrives as a refusal instead.
                    DeferralReason::ObserverStandingUnresolved { observer } => {
                        let observer = hex::encode(observer);
                        let since_us = earlier
                            .iter()
                            .find(|known| known.subject == subject)
                            .map_or(now_us, |known| known.since_us);
                        summary.observer_unresolved.push(Unresolved {
                            observer: observer.clone(),
                            since_us,
                            subject: subject.clone(),
                        });
                        owner_detail = Some(format!(
                            "observer {observer}: for 24 hours or more this machine has not \
                             confirmed the registration of the runner that observed this agent; \
                             check that the runner is reachable and not listed in unsynchronized"
                        ));
                        (
                            "observer_standing_unresolved",
                            Some(observer),
                            Some(since_us),
                        )
                    }
                    DeferralReason::DeadlineReached => ("deadline_reached", None, None),
                    DeferralReason::PassAborted => ("pass_aborted", None, None),
                };
                let mut item = Item {
                    subject: Some(subject),
                    code: code.into(),
                    detail,
                    since_us: since,
                };
                if since.is_some_and(|since| pending_too_long(since, now_us)) {
                    if owner_detail.is_some() {
                        item.detail = owner_detail;
                    }
                    summary.needs_owner.push(item);
                } else {
                    summary.deferred.push(item);
                }
            }
            Decision::Refused { reason } => {
                let (code, detail) = refusal(reason);
                summary.needs_owner.push(Item {
                    subject: Some(subject),
                    code: code.into(),
                    detail,
                    since_us: None,
                });
            }
        }
    }
    carry_unresolved(&mut summary, earlier, report);
    summary
}

/// Keep the first sighting of each earlier unresolved observer standing
/// this report did not decide: a subject it never reached (a deadline or an
/// abort) or, unless the pass reviewed every subject, one it does not list.
/// A subject the report promoted, refused or deferred for another reason
/// loses it; one still unresolved was recorded by [`classify`].
fn carry_unresolved(summary: &mut PassSummary, earlier: &[Unresolved], report: &PromotionReport) {
    let reviewed = report.aborted.is_none() && report.policy == PolicyState::Complete;
    for known in earlier {
        let decision = report
            .subjects
            .iter()
            .find(|entry| hex::encode(entry.subject) == known.subject)
            .map(|entry| &entry.decision);
        let undecided = match decision {
            None => !reviewed,
            Some(Decision::Deferred {
                reason: DeferralReason::DeadlineReached | DeferralReason::PassAborted,
            }) => true,
            Some(_) => false,
        };
        if undecided {
            summary.observer_unresolved.push(known.clone());
        }
    }
    summary
        .observer_unresolved
        .sort_by(|a, b| a.subject.cmp(&b.subject));
}

/// How one attempt ended.
#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub(crate) enum Outcome {
    /// The library reviewed and promoted; see the summary.
    Completed,
    /// The policy view was incomplete: no review, no write.
    Disabled,
    /// The pass stopped early; what it committed stays.
    Aborted,
    /// Another root publication held the lock; nothing was attempted.
    Skipped,
    /// The home has no deployed fleet; nothing was attempted.
    Inactive,
    /// The pass could not run (no root key, no runner answered, a failure).
    Failed,
}

/// The latest attempt.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub(crate) struct Attempt {
    pub(crate) run: String,
    pub(crate) started_at: u64,
    pub(crate) finished_at: u64,
    pub(crate) outcome: Outcome,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) error: Option<String>,
}

/// The durable record: the latest attempt, and the latest pass that reached
/// the library's promotion call (a skipped or failed attempt keeps it).
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub(crate) struct Record {
    pub(crate) version: u32,
    pub(crate) last: Attempt,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) pass: Option<PassSummary>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) pass_at: Option<u64>,
}

fn record_path(home: &Path, profile: &str) -> PathBuf {
    home.join("enroll-publisher").join(profile).join(RECORD)
}

/// The last recorded pass, if any; an unreadable record reads as none.
pub(crate) fn load_record(home: &Path, profile: &str) -> Option<Record> {
    let bytes = crate::files::read_bounded(&record_path(home, profile), 1 << 20, true).ok()?;
    serde_json::from_slice(&bytes).ok()
}

/// Record `last`, keeping the previous pass unless `pass` replaces it.
/// Written to a private temporary file and renamed over the record. Only
/// writes into an existing publisher store.
fn save_record(
    home: &Path,
    profile: &str,
    last: Attempt,
    pass: Option<PassSummary>,
) -> Result<Record> {
    let path = record_path(home, profile);
    let previous = load_record(home, profile);
    let record = match pass {
        Some(pass) => Record {
            version: 1,
            pass_at: Some(last.finished_at),
            pass: Some(pass),
            last,
        },
        None => Record {
            version: 1,
            pass: previous.as_ref().and_then(|r| r.pass.clone()),
            pass_at: previous.and_then(|r| r.pass_at),
            last,
        },
    };
    let dir = path
        .parent()
        .ok_or_else(|| Error::usage("record path has no directory"))?;
    if !dir.is_dir() {
        return Ok(record);
    }
    let temporary = dir.join(format!("{RECORD}.{}.tmp", std::process::id()));
    let mut options = std::fs::OpenOptions::new();
    options.create(true).truncate(true).write(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    {
        use std::io::Write;
        let mut file = options.open(&temporary)?;
        file.write_all(&serde_json::to_vec_pretty(&record)?)?;
        file.sync_all()?;
    }
    std::fs::rename(&temporary, &path)?;
    Ok(record)
}

/// The broker's request to the worker, on stdin.
#[derive(Debug, Default, Serialize, Deserialize)]
struct WorkerRequest {
    #[serde(default)]
    run: Option<String>,
}

/// An attempt's outcome before it is recorded.
#[derive(Debug)]
enum Pass {
    Inactive(String),
    Skipped,
    Failed(String),
    Ran(Outcome, Box<PassSummary>),
}

/// `ax enroll maintain`: one promotion pass for the selected profile, run by
/// the owner broker. Reads `{"run": ID}` from stdin when it is not a
/// terminal, records the outcome and prints the record.
pub(crate) async fn maintain(ctx: &Ctx) -> Result<()> {
    use std::io::{IsTerminal, Read};
    let request: WorkerRequest = if std::io::stdin().is_terminal() {
        WorkerRequest::default()
    } else {
        let mut bytes = Vec::new();
        std::io::stdin().take(4096).read_to_end(&mut bytes)?;
        if bytes.iter().all(u8::is_ascii_whitespace) {
            WorkerRequest::default()
        } else {
            serde_json::from_slice(&bytes)?
        }
    };
    let cfg = aster_config::load(&ctx.home)?;
    let profile = cfg.selected_profile_name(ctx.profile.as_deref());
    aster_config::validate_profile_name(&profile)?;
    let run = request
        .run
        .unwrap_or_else(|| uuid::Uuid::new_v4().simple().to_string());
    let started_at = crate::shared::unix_now()?;
    let pass = run_pass(ctx, &profile).await;
    let finished_at = crate::shared::unix_now()?;
    let (outcome, error, summary) = match pass {
        Pass::Inactive(reason) => (Outcome::Inactive, Some(reason), None),
        Pass::Skipped => (
            Outcome::Skipped,
            Some("another root publication held the profile's publisher store".into()),
            None,
        ),
        Pass::Failed(error) => (Outcome::Failed, Some(error), None),
        Pass::Ran(outcome, summary) => (outcome, summary.aborted.clone(), Some(*summary)),
    };
    let attempt = Attempt {
        run,
        started_at,
        finished_at,
        outcome,
        error,
    };
    log_attempt(&attempt, summary.as_ref());
    let record = save_record(&ctx.home, &profile, attempt, summary)?;
    ctx.emit_value(&serde_json::to_value(&record)?)
}

fn log_attempt(attempt: &Attempt, summary: Option<&PassSummary>) {
    match summary {
        Some(summary) => tracing::info!(
            target: "ax::root_maintenance",
            outcome = ?attempt.outcome,
            promoted = summary.promoted.len(),
            deferred = summary.deferred.len(),
            needs_owner = summary.needs_owner.len(),
            unsynchronized = summary.synchronization.unsynchronized.len(),
            "promotion pass"
        ),
        None => tracing::info!(
            target: "ax::root_maintenance",
            outcome = ?attempt.outcome,
            reason = attempt.error.as_deref().unwrap_or(""),
            "promotion pass"
        ),
    }
}

fn read_secret(path: &Path) -> Result<[u8; 32]> {
    let bytes = zeroize::Zeroizing::new(crate::files::read_bounded(path, 128, true)?);
    let text = std::str::from_utf8(&bytes)
        .map_err(|_| Error::usage("namespace secret must contain hex"))?
        .trim();
    hex32(text, "namespace secret")
}

async fn run_pass(ctx: &Ctx, profile: &str) -> Pass {
    let fleet = match fleet(&ctx.home, profile) {
        Ok(fleet) => fleet,
        Err(reason) => return Pass::Inactive(reason),
    };
    let lock = match Session::owner_dir(ctx, profile)
        .and_then(|owner| crate::enrollment_publish::try_lock_publisher(&owner))
    {
        Ok(Some(lock)) => lock,
        Ok(None) => return Pass::Skipped,
        Err(error) => return Pass::Failed(error.to_string()),
    };
    // From here the pass holds the lock: all of it ends by this deadline.
    let deadline = tokio::time::Instant::now() + PASS_BUDGET;
    let root = match root_secret(ctx, profile) {
        Ok(root) => root,
        Err(error) => return Pass::Failed(format!("root key unavailable: {error}")),
    };
    let previous = load_record(&ctx.home, profile).and_then(|record| record.pass);
    let promotion = promote(ctx, &fleet, lock, root, deadline, previous.as_ref());
    match tokio::time::timeout_at(deadline, promotion).await {
        Ok(Ok((outcome, summary))) => Pass::Ran(outcome, Box::new(summary)),
        Ok(Err(error)) => Pass::Failed(error.to_string()),
        Err(_) => Pass::Ran(
            Outcome::Aborted,
            Box::new(PassSummary {
                aborted: Some(PASS_DEADLINE.to_owned()),
                observer_unresolved: unreviewed(previous.as_ref()),
                ..PassSummary::default()
            }),
        ),
    }
}

/// What a pass that decided no subject keeps of the last recorded pass.
fn unreviewed(previous: Option<&PassSummary>) -> Vec<Unresolved> {
    previous.map_or_else(Vec::new, |pass| pass.observer_unresolved.clone())
}

fn root_secret(ctx: &Ctx, profile: &str) -> Result<zeroize::Zeroizing<[u8; 32]>> {
    let cfg = aster_config::load(&ctx.home)?;
    let pinned = cfg
        .profiles
        .get(profile)
        .and_then(|settings| settings.root_pubkey.clone())
        .ok_or_else(|| Error::new(ErrorKind::Denied, "the profile has no root public key"))?;
    let secret = aster_keystore::KeyStore::open(&ctx.home)?
        .get(profile)?
        .ok_or_else(|| crate::root_key_missing(profile, false))?;
    if secret.public_key_hex() != pinned {
        return Err(Error::new(
            ErrorKind::Denied,
            "the keystore's root private key does not match the profile's root",
        ));
    }
    Ok(zeroize::Zeroizing::new(*secret.as_bytes()))
}

/// How long a pass waits for observation or registration content that its
/// reconcile announced, and how often it looks again.
pub(crate) const CONTENT_WAIT: Duration = Duration::from_secs(20);
pub(crate) const CONTENT_RETRY: Duration = Duration::from_secs(2);

/// The pass could finish only with content still arriving: a complete
/// policy view, no abort, and some subject waiting for content.
fn content_pending(report: &PromotionReport) -> bool {
    report.aborted.is_none()
        && report.policy == PolicyState::Complete
        && report.subjects.iter().any(|entry| {
            matches!(
                entry.decision,
                Decision::Deferred {
                    reason: DeferralReason::ObservationPending { .. }
                        | DeferralReason::RegistrationContentPending { .. }
                }
            )
        })
}

/// The last report of a pass, with the registrations its earlier calls
/// wrote: a later call reports those as unchanged.
pub(crate) fn carry_commits(
    committed: Vec<sdk::enrollment::SubjectDecision>,
    mut report: PromotionReport,
) -> PromotionReport {
    for entry in committed {
        match report
            .subjects
            .iter_mut()
            .find(|known| known.subject == entry.subject)
        {
            Some(known) => *known = entry,
            None => report.subjects.push(entry),
        }
    }
    report.subjects.sort_by_key(|entry| entry.subject);
    report
}

/// No peer of the session reconciled the document: every one failed.
pub(crate) fn unconfirmed(peers: usize, missed: &[Unreached]) -> bool {
    missed.len() >= peers
}

/// Which peers the pass synchronized with, and each other peer with its
/// first failure.
fn synchronization(
    peers: Vec<String>,
    unsynchronized: Vec<Unreached>,
    mut unreached: Vec<Unreached>,
) -> Synchronization {
    let synchronized = peers
        .into_iter()
        .filter(|peer| !unsynchronized.iter().any(|u| &u.peer == peer))
        .collect();
    merge(&mut unreached, unsynchronized);
    Synchronization {
        synchronized,
        unsynchronized: unreached,
    }
}

/// Add each peer's first failure.
fn merge(into: &mut Vec<Unreached>, more: Vec<Unreached>) {
    for unreached in more {
        if !into.iter().any(|known| known.peer == unreached.peer) {
            into.push(unreached);
        }
    }
}

/// Why a pass stopped at its deadline.
const PASS_DEADLINE: &str = "pass_deadline: the pass reached its 90 s limit and stopped; what it committed stays and the next pass delivers it";

/// Whether a deployed runner may issue for promotion: its registration in
/// the policy view, from `selection` of a snapshot that evaluated it.
pub(crate) fn runner_standing(selection: &serde_json::Value) -> std::result::Result<(), Item> {
    if selection["state"] == "accepted" && selection["evidence"]["source"] == "registration" {
        return Ok(());
    }
    let (code, detail) = match selection["state"].as_str() {
        Some("denied") => (
            "runner_registration_denied",
            selection["reason"]["code"].as_str().map(str::to_owned),
        ),
        Some("accepted") => (
            "runner_not_registered",
            selection["evidence"]["source"].as_str().map(str::to_owned),
        ),
        other => ("runner_not_registered", other.map(str::to_owned)),
    };
    Err(Item {
        code: code.into(),
        detail,
        since_us: None,
        subject: None,
    })
}

/// Run the library's promotion until no content is pending, within
/// `until`: each call's budget is what is left before `until`, at most
/// [`PROMOTION_BUDGET`]; a retry waits [`CONTENT_RETRY`] and is made only
/// within [`CONTENT_WAIT`] of the first call and with at least
/// [`MIN_CALL`] left. `None`: not even the first call had time.
pub(crate) async fn promote_within<F, Fut, E>(
    until: tokio::time::Instant,
    mut call: F,
) -> Result<Option<PromotionReport>>
where
    F: FnMut(Duration) -> Fut,
    Fut: std::future::Future<Output = std::result::Result<PromotionReport, E>>,
    Error: From<E>,
{
    let left = |at: tokio::time::Instant| until.saturating_duration_since(at);
    let started = tokio::time::Instant::now();
    if left(started) < MIN_CALL {
        return Ok(None);
    }
    let content_deadline = started + CONTENT_WAIT;
    let mut committed = Vec::new();
    let mut report = call(left(started).min(PROMOTION_BUDGET)).await?;
    while content_pending(&report) {
        let resume = tokio::time::Instant::now() + CONTENT_RETRY;
        if resume >= content_deadline || left(resume) < MIN_CALL {
            break;
        }
        committed.extend(
            report
                .subjects
                .iter()
                .filter(|entry| matches!(entry.decision, Decision::Committed { .. }))
                .cloned(),
        );
        tokio::time::sleep_until(resume).await;
        report = call(left(tokio::time::Instant::now()).min(PROMOTION_BUDGET)).await?;
    }
    Ok(Some(carry_commits(committed, report)))
}

async fn promote(
    ctx: &Ctx,
    fleet: &Fleet,
    lock: crate::enrollment_publish::PublishLock,
    root: zeroize::Zeroizing<[u8; 32]>,
    deadline: tokio::time::Instant,
    previous: Option<&PassSummary>,
) -> Result<(Outcome, PassSummary)> {
    let (session, unreached) = Session::start_best_effort(
        ctx,
        &fleet.namespace,
        &fleet.audience,
        &fleet.runners,
        lock,
        root,
        deadline,
    )
    .await?;
    let mut unreached = unreached;
    // The runners replicate the fleet document. One no runner confirmed may
    // lack a revocation one of them holds: such a view disables the pass.
    let mut disabled = Vec::new();
    let (fleet_doc, missed) = session
        .writable_each(
            session.fleet_namespace(),
            &fleet.bootstrap.join("policy.secret"),
        )
        .await?;
    if unconfirmed(session.peers().len(), &missed) {
        disabled.push("unreconciled: no deployed runner reconciled the fleet document".to_owned());
    }
    merge(&mut unreached, missed);
    let observations_file = fleet.bootstrap.join("observations.secret");
    let observations_namespace = sdk::NamespaceSecret::from_bytes(read_secret(&observations_file)?)
        .id()
        .to_bytes();
    let (observations, missed) = session
        .writable_each(&observations_namespace, &observations_file)
        .await?;
    merge(&mut unreached, missed);
    // Every active membership binding's document, from the publisher store:
    // the one authoritative copy (D6), which runners do not replicate. One
    // this home does not hold is left out, and the library disables the pass.
    let snapshot: PolicySnapshot = serde_json::from_value(
        session
            .node()
            .inspect_policy(PolicyInspect::new(
                PolicyInspectKind::Snapshot,
                fleet_doc.clone(),
            ))
            .await?,
    )?;
    let mut membership = Vec::new();
    for binding in &snapshot.active_bindings {
        if binding.purpose != NamespacePurpose::Membership {
            continue;
        }
        let namespace = sdk::NamespaceId::from_hex(&binding.namespace)?;
        if let Some(doc) = session.node().docs().open(namespace).await? {
            membership.push(doc);
        }
    }
    // Only runners the policy still registers may issue: a revoked runner's
    // observations are never promoted.
    let mut issuers = Vec::new();
    let mut excluded_runners = Vec::new();
    for runner in &fleet.runners {
        let key = sdk::PublicKey::from_bytes(hex32(runner, "runner")?);
        let view = session
            .node()
            .inspect_policy(
                PolicyInspect::new(PolicyInspectKind::Snapshot, fleet_doc.clone())
                    .membership(membership.clone())
                    .evaluate_subject(key)
                    .now(crate::shared::unix_now()?),
            )
            .await?;
        match runner_standing(&view["selection"]) {
            Ok(()) => issuers.push(key),
            Err(mut item) => {
                item.subject = Some(runner.clone());
                excluded_runners.push(item);
            }
        }
    }
    if disabled.is_empty() && issuers.is_empty() {
        disabled.push(
            "no_registered_runner: no deployed runner holds an active registration".to_owned(),
        );
    }
    let author =
        session.writer().root_author().cloned().ok_or_else(|| {
            Error::new(ErrorKind::Failure, "the session does not sign as the root")
        })?;
    let now = crate::shared::unix_now()?;
    // Content the reconcile just announced is usually still arriving: wait
    // for it briefly within the pass, leaving time for delivery.
    let report = if disabled.is_empty() {
        promote_within(deadline - DELIVERY_RESERVE, |budget| {
            session.node().promote_first_registrations(
                PromoteRegistrations::new(
                    author.clone(),
                    fleet_doc.clone(),
                    observations.clone(),
                    issuers.clone(),
                    now,
                    budget,
                )
                .membership(membership.clone())
                .holding(session.lock()),
            )
        })
        .await
    } else {
        Ok(None)
    };
    for doc in std::iter::once(observations).chain(membership) {
        doc.leave().await?;
    }
    let peers: Vec<String> = session
        .peers()
        .iter()
        .map(|peer| peer.as_str().to_owned())
        .collect();
    // Deliver the fleet document whatever the report: a registration an
    // earlier, interrupted pass committed reaches the runners here too.
    let unsynchronized = session.finish_each(vec![fleet_doc]).await?;
    let report = report?;
    let Some(report) = report else {
        let (outcome, aborted) = if disabled.is_empty() {
            (Outcome::Aborted, Some(PASS_DEADLINE.to_owned()))
        } else {
            (Outcome::Disabled, None)
        };
        let summary = PassSummary {
            disabled,
            excluded_runners,
            aborted,
            synchronization: synchronization(peers, unsynchronized, unreached),
            observer_unresolved: unreviewed(previous),
            ..PassSummary::default()
        };
        return Ok((outcome, summary));
    };
    let mut summary = classify(&report, now.saturating_mul(1_000_000), previous);
    summary.excluded_runners = excluded_runners;
    summary.synchronization = synchronization(peers, unsynchronized, unreached);
    let outcome = if report.aborted.is_some() {
        Outcome::Aborted
    } else if matches!(report.policy, PolicyState::Incomplete { .. }) {
        Outcome::Disabled
    } else {
        Outcome::Completed
    };
    Ok((outcome, summary))
}

/// The `root_maintenance` field of `ax exec daemon status`. Fields are in
/// alphabetical order, as every other field of the status reply.
#[cfg(unix)]
#[derive(Clone, Debug, Serialize, PartialEq, Eq)]
pub(crate) struct Status {
    pub(crate) deferred: usize,
    /// Why the last pass wrote nothing, when its policy view was incomplete.
    pub(crate) disabled: Option<String>,
    /// Deployed runners the last pass did not accept as issuers, and why.
    pub(crate) excluded_runners: Vec<Item>,
    pub(crate) last_error: Option<String>,
    pub(crate) last_outcome: Option<Outcome>,
    pub(crate) last_pass_at: Option<u64>,
    pub(crate) needs_owner: Vec<Item>,
    pub(crate) next_pass_at: Option<u64>,
    /// Registrations the last pass wrote.
    pub(crate) promoted: usize,
    /// Why promotion is inactive.
    pub(crate) reason: Option<String>,
    /// `active`, `running` (a pass is in progress) or `inactive`.
    pub(crate) state: &'static str,
    /// One line for a reader.
    pub(crate) summary: String,
    /// Deployed runners the last pass did not synchronize with.
    pub(crate) unsynchronized: Vec<String>,
}

#[cfg(unix)]
fn relative(at: u64, now: u64) -> String {
    let (delta, past) = if at <= now {
        (now - at, true)
    } else {
        (at - now, false)
    };
    let text = if delta < 90 {
        format!("{delta} s")
    } else if delta < 90 * 60 {
        format!("{} min", delta / 60)
    } else {
        format!("{} h", delta / 3600)
    };
    if past {
        format!("{text} ago")
    } else {
        format!("in {text}")
    }
}

/// The status from the scheduler's state and the durable record.
#[cfg(unix)]
pub(crate) fn status(
    inactive: Option<&str>,
    running: bool,
    next_pass_at: Option<u64>,
    record: Option<&Record>,
    now: u64,
) -> Status {
    let pass = record.and_then(|r| r.pass.as_ref());
    let last = record.map(|r| &r.last);
    let last_error = last.and_then(|last| match last.outcome {
        Outcome::Failed | Outcome::Aborted => last.error.clone(),
        _ => None,
    });
    let disabled = pass
        .filter(|pass| !pass.disabled.is_empty())
        .map(|pass| pass.disabled.join("; "));
    let mut status = Status {
        state: match (inactive, running) {
            (Some(_), _) => "inactive",
            (None, true) => "running",
            (None, false) => "active",
        },
        reason: inactive.map(str::to_owned),
        last_pass_at: last.map(|last| last.finished_at),
        last_outcome: last.map(|last| last.outcome),
        next_pass_at: if inactive.is_some() {
            None
        } else {
            next_pass_at
        },
        last_error,
        promoted: pass.map_or(0, |pass| pass.promoted.len()),
        deferred: pass.map_or(0, |pass| pass.deferred.len()),
        needs_owner: pass
            .map(|pass| pass.needs_owner.clone())
            .unwrap_or_default(),
        disabled,
        excluded_runners: pass
            .map(|pass| pass.excluded_runners.clone())
            .unwrap_or_default(),
        unsynchronized: pass
            .map(|pass| {
                pass.synchronization
                    .unsynchronized
                    .iter()
                    .map(|u| u.peer.clone())
                    .collect()
            })
            .unwrap_or_default(),
        summary: String::new(),
    };
    let mut line = match (&status.reason, last) {
        (Some(reason), _) => format!("Promotion is inactive: {reason}."),
        (None, None) => "Promotion is active; no pass has run yet.".to_owned(),
        (None, Some(last)) => {
            let when = relative(last.finished_at, now);
            match last.outcome {
                Outcome::Completed => format!(
                    "Last pass {when}: promoted {}, deferred {}, needs owner {}.",
                    status.promoted,
                    status.deferred,
                    status.needs_owner.len()
                ),
                Outcome::Disabled => format!(
                    "Last pass {when} promoted nothing: {}.",
                    status
                        .disabled
                        .as_deref()
                        .unwrap_or("the policy view was incomplete")
                ),
                Outcome::Aborted => format!(
                    "Last pass {when} stopped early ({}); promoted {}.",
                    last.error.as_deref().unwrap_or("aborted"),
                    status.promoted
                ),
                Outcome::Skipped => {
                    format!("Last pass {when} was skipped: another root publication was running.")
                }
                Outcome::Inactive => format!(
                    "Last pass {when} found no fleet: {}.",
                    last.error.as_deref().unwrap_or("inactive")
                ),
                Outcome::Failed => format!(
                    "Last pass {when} failed: {}.",
                    last.error.as_deref().unwrap_or("unknown error")
                ),
            }
        }
    };
    if !status.needs_owner.is_empty() && status.reason.is_none() {
        line.push_str(&format!(
            " {} node(s) need the owner: {}.",
            status.needs_owner.len(),
            status
                .needs_owner
                .iter()
                .map(|item| match &item.subject {
                    Some(subject) =>
                        format!("{} ({})", &subject[..subject.len().min(12)], item.code),
                    None => item.code.clone(),
                })
                .collect::<Vec<_>>()
                .join(", ")
        ));
    }
    if !status.excluded_runners.is_empty() && status.reason.is_none() {
        line.push_str(&format!(
            " {} runner(s) are not issuers for promotion: {}.",
            status.excluded_runners.len(),
            status
                .excluded_runners
                .iter()
                .map(|item| {
                    let runner = item.subject.as_deref().unwrap_or("-");
                    format!("{} ({})", &runner[..runner.len().min(12)], item.code)
                })
                .collect::<Vec<_>>()
                .join(", ")
        ));
    }
    if !status.unsynchronized.is_empty() && status.reason.is_none() {
        line.push_str(&format!(
            " Not synchronized with {} runner(s).",
            status.unsynchronized.len()
        ));
    }
    if running {
        line.push_str(" A pass is running.");
    } else if let Some(next) = status.next_pass_at {
        line.push_str(&format!(" Next pass {}.", relative(next, now)));
    }
    status.summary = line;
    status
}

#[cfg(unix)]
pub(crate) use scheduler::Scheduler;

#[cfg(unix)]
pub(crate) mod scheduler {
    use crate::root_maintenance::{
        Attempt, FIRST_PASS, Outcome, PERIOD, Status, WORKER_LIMIT, fleet, load_record,
        save_record, status,
    };
    use aster_cli_kit::Result;
    use std::path::{Path, PathBuf};
    use std::sync::Mutex;
    use std::time::Duration;

    /// How the broker starts a worker: the program and its leading arguments.
    #[derive(Clone, Debug)]
    pub(crate) struct WorkerCommand {
        pub(crate) program: PathBuf,
        pub(crate) args: Vec<String>,
    }

    #[derive(Default)]
    struct State {
        inactive: Option<String>,
        running: bool,
        next_pass_at: Option<u64>,
    }

    /// The broker's promotion schedule: one worker at a time, the first two
    /// minutes after the broker is ready, then hourly.
    pub(crate) struct Scheduler {
        home: PathBuf,
        profile: String,
        command: WorkerCommand,
        first: Duration,
        period: Duration,
        limit: Duration,
        state: Mutex<State>,
    }

    impl Scheduler {
        /// The production schedule, starting the current executable.
        pub(crate) fn new(home: &Path, profile: &str) -> Result<Self> {
            Ok(Self::with(
                home,
                profile,
                WorkerCommand {
                    program: std::env::current_exe()?,
                    args: Vec::new(),
                },
                FIRST_PASS,
                PERIOD,
                WORKER_LIMIT,
            ))
        }

        pub(crate) fn with(
            home: &Path,
            profile: &str,
            command: WorkerCommand,
            first: Duration,
            period: Duration,
            limit: Duration,
        ) -> Self {
            let inactive = fleet(home, profile).err();
            Self {
                home: home.to_owned(),
                profile: profile.to_owned(),
                command,
                first,
                period,
                limit,
                state: Mutex::new(State {
                    inactive,
                    ..State::default()
                }),
            }
        }

        fn state(&self) -> std::sync::MutexGuard<'_, State> {
            self.state.lock().unwrap_or_else(|e| e.into_inner())
        }

        /// Promotion is active here: the broker must stay up (D4).
        pub(crate) fn active(&self) -> bool {
            self.state().inactive.is_none()
        }

        pub(crate) fn status(&self) -> Status {
            let record = load_record(&self.home, &self.profile);
            let now = crate::shared::unix_now().unwrap_or(0);
            let state = self.state();
            status(
                state.inactive.as_deref(),
                state.running,
                state.next_pass_at,
                record.as_ref(),
                now,
            )
        }

        /// Run passes until `stop` turns true. A pass in progress when the
        /// broker stops is killed; the next broker's pass completes its work.
        pub(crate) async fn run(&self, mut stop: tokio::sync::watch::Receiver<bool>) {
            let mut wait = self.first;
            loop {
                self.state().next_pass_at = crate::shared::unix_now()
                    .ok()
                    .map(|now| now + wait.as_secs());
                tokio::select! {
                    () = tokio::time::sleep(wait) => {}
                    _ = stop.changed() => return,
                }
                if *stop.borrow() {
                    return;
                }
                let inactive = fleet(&self.home, &self.profile).err();
                let active = inactive.is_none();
                self.state().inactive = inactive;
                if !active {
                    // Look again later: a deployment can make it active.
                    wait = self.first;
                    continue;
                }
                {
                    let mut state = self.state();
                    state.running = true;
                    state.next_pass_at = None;
                }
                let stopped = self.pass(&mut stop).await;
                self.state().running = false;
                if stopped {
                    return;
                }
                wait = self.period;
            }
        }

        /// Start one worker and wait for it within the limit. Records a
        /// failure the worker could not record itself. Returns whether the
        /// broker is stopping.
        async fn pass(&self, stop: &mut tokio::sync::watch::Receiver<bool>) -> bool {
            let run = uuid::Uuid::new_v4().simple().to_string();
            let started_at = crate::shared::unix_now().unwrap_or(0);
            let mut command = std::process::Command::new(&self.command.program);
            crate::library_logs::without_library_log_defaults(&mut command);
            command
                .args(&self.command.args)
                .arg("--home")
                .arg(&self.home)
                .arg("--profile")
                .arg(&self.profile)
                .args(["--json", "enroll", "maintain"])
                .stdin(std::process::Stdio::piped())
                .stdout(std::process::Stdio::null());
            let mut command = tokio::process::Command::from(command);
            command.kill_on_drop(true);
            let failure = match command.spawn() {
                Err(error) => Some(format!("cannot start the promotion worker: {error}")),
                Ok(mut child) => {
                    if let Some(mut stdin) = child.stdin.take() {
                        use tokio::io::AsyncWriteExt;
                        let request = serde_json::json!({ "run": run }).to_string();
                        let _ = stdin.write_all(request.as_bytes()).await;
                    }
                    tokio::select! {
                        waited = tokio::time::timeout(self.limit, child.wait()) => match waited {
                            Ok(Ok(status)) if status.success() => None,
                            Ok(Ok(status)) => Some(format!("the promotion worker exited with {status}")),
                            Ok(Err(error)) => Some(format!("waiting for the promotion worker failed: {error}")),
                            Err(_) => {
                                let _ = child.kill().await;
                                Some(format!("the promotion worker ran longer than its {:?} limit and was stopped", self.limit))
                            }
                        },
                        _ = stop.changed() => {
                            let _ = child.kill().await;
                            return true;
                        }
                    }
                }
            };
            let recorded =
                load_record(&self.home, &self.profile).is_some_and(|record| record.last.run == run);
            if !recorded {
                let error = failure
                    .unwrap_or_else(|| "the promotion worker recorded no outcome".to_owned());
                tracing::warn!(target: "ax::root_maintenance", %error, "promotion pass failed");
                let attempt = Attempt {
                    run,
                    started_at,
                    finished_at: crate::shared::unix_now().unwrap_or(started_at),
                    outcome: Outcome::Failed,
                    error: Some(error),
                };
                if let Err(error) = save_record(&self.home, &self.profile, attempt, None) {
                    tracing::warn!(target: "ax::root_maintenance", %error, "cannot record the promotion pass");
                }
            }
            false
        }
    }
}
