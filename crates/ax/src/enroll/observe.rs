//! Enrollment observations and promotion. The root reviews what
//! observers wrote and promotes persistent nodes to root-authored
//! registrations; an issuer writes an `issued` observation when it enrolls a
//! persistent node. Review and promotion semantics live in Aster core.

use std::collections::BTreeSet;
use std::path::PathBuf;

use aster_cli_kit::out::{Report, Styler};
use aster_cli_kit::{Ctx, Error, ErrorKind, Result};
use ax_runtime::authority::{
    AdmissionClaims, NamespacePurpose, NodeRegistrationV1, ObservationKind, PolicySnapshot,
    node_registration_key, observation_key,
};
use ax_runtime::sdk::Doc;
use ax_runtime::sdk::enrollment::{PolicyInspect, PolicyInspectKind};
use clap::{Args, ValueEnum};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use super::publish::{FleetArgs, start_session};
use crate::enrollment_publish::{Session, check_revision, hex32};

#[derive(Debug, Clone)]
struct ObservationSummary {
    subject: [u8; 32],
    observer: [u8; 32],
    kind: ObservationKind,
    first_seen: u64,
    last_seen: u64,
}
#[derive(Debug, Clone)]
struct ReviewedObservation {
    observation: ObservationSummary,
    claims: AdmissionClaims,
    chain_issuer: Option<[u8; 32]>,
    promotion: Option<NodeRegistrationV1>,
}
impl ReviewedObservation {
    fn chain_issuer(&self) -> Option<[u8; 32]> {
        self.chain_issuer
    }
}
struct ObservationReview {
    accepted: Vec<ReviewedObservation>,
    ignored: Vec<IgnoredEntry>,
}
fn reviewed_values(values: &Value) -> Result<Vec<ReviewedObservation>> {
    values
        .as_array()
        .ok_or_else(|| Error::usage("native observation review missing"))?
        .iter()
        .map(|value| {
            let key = |name: &str| {
                hex32(
                    value[name]
                        .as_str()
                        .ok_or_else(|| Error::usage("native observation identity missing"))?,
                    name,
                )
            };
            Ok(ReviewedObservation {
                observation: ObservationSummary {
                    subject: key("subject")?,
                    observer: key("observer")?,
                    kind: serde_json::from_value(value["kind"].clone())?,
                    first_seen: value["first_seen"]
                        .as_u64()
                        .ok_or_else(|| Error::usage("first_seen missing"))?,
                    last_seen: value["last_seen"]
                        .as_u64()
                        .ok_or_else(|| Error::usage("last_seen missing"))?,
                },
                claims: serde_json::from_value(value["claims"].clone())?,
                chain_issuer: value["chain_issuer"]
                    .as_str()
                    .map(|s| hex32(s, "chain issuer"))
                    .transpose()?,
                promotion: if value["promotion"].is_null() {
                    None
                } else {
                    Some(serde_json::from_value(value["promotion"].clone())?)
                },
            })
        })
        .collect()
}
fn issue_observation(
    secret: &[u8; 32],
    subject: &[u8; 32],
    chain: &str,
    kind: ObservationKind,
    first: u64,
    last: u64,
    issued: u64,
) -> Result<String> {
    // Signed with the observer seed (aster_observation_issue); the record's
    // key is derived separately by observation_key.
    Ok(ax_runtime::sdk::enrollment::observation_issue(
        &ax_runtime::sdk::SecretKey::from_bytes(*secret),
        &json!({"subject":hex::encode(subject),"chain":chain,"kind":kind,
            "first_seen":first,"last_seen":last,"issued_at":issued}),
    )?
    .token)
}

#[derive(Debug, Args)]
pub(crate) struct ObservationsArgs {
    /// Observations namespace public ID (64 lowercase hex characters)
    #[arg(long)]
    observations_namespace: String,
    /// Owner-only file containing the observations namespace write secret
    #[arg(long, value_name = "FILE")]
    observations_secret_file: PathBuf,
}

#[derive(Debug, Args)]
pub(crate) struct ReviewArgs {
    #[command(flatten)]
    observations: ObservationsArgs,
    #[command(flatten)]
    fleet: FleetArgs,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub(crate) enum ClaimsSource {
    /// The verified claims of the observed chain's leaf
    Observed,
    /// Only the --scope/--tag values given here
    Explicit,
}

#[derive(Debug, Args)]
pub(crate) struct PromoteArgs {
    /// Node to promote; repeatable
    #[arg(long)]
    subject: Vec<String>,
    /// Also promote every accepted node whose chain this issuer signed; repeatable
    #[arg(long, value_name = "KEY")]
    auto_issuers: Vec<String>,
    /// Registration revision for each promoted node
    #[arg(long)]
    revision: u64,
    /// Claims to register: the observed chain's leaf, or only --scope/--tag
    #[arg(long, value_enum, default_value_t = ClaimsSource::Observed)]
    claims: ClaimsSource,
    /// Scope for --claims explicit; repeatable
    #[arg(long)]
    scope: Vec<String>,
    /// Tag for --claims explicit; repeatable
    #[arg(long)]
    tag: Vec<String>,
    /// Membership namespace to register into (default: the fleet namespace)
    #[arg(long, requires = "namespace_secret_file")]
    namespace: Option<String>,
    /// Owner-only file with the membership namespace write secret
    #[arg(long, value_name = "FILE")]
    namespace_secret_file: Option<PathBuf>,
    #[command(flatten)]
    observations: ObservationsArgs,
    #[command(flatten)]
    fleet: FleetArgs,
}

/// For an issuer: publish an `issued` observation of a persistent node.
#[derive(Debug, Args)]
pub(crate) struct IssuerObservationArgs {
    /// Observations namespace public ID; write an `issued` observation there
    #[arg(long, requires_all = ["observations_secret_file", "fleet_namespace", "peer"])]
    pub(super) observations_namespace: Option<String>,
    /// Owner-only file with the observations write secret (from the issuer's sealed grant)
    #[arg(long, value_name = "FILE")]
    observations_secret_file: Option<PathBuf>,
    /// Fleet namespace public ID the policy replicas enroll this session under
    #[arg(long)]
    fleet_namespace: Option<String>,
    /// Replica to deliver the observation to (an `aster1…` address,
    /// `<node id>@<ip:port>`, or a node id); repeatable
    #[arg(long)]
    peer: Vec<String>,
}

#[derive(Serialize)]
struct ReviewedEntry {
    subject: String,
    observer: String,
    kind: ObservationKind,
    chain_issuer: Option<String>,
    claims: AdmissionClaims,
    first_seen: u64,
    last_seen: u64,
}

impl From<&ReviewedObservation> for ReviewedEntry {
    fn from(reviewed: &ReviewedObservation) -> Self {
        Self {
            subject: hex::encode(reviewed.observation.subject),
            observer: hex::encode(reviewed.observation.observer),
            kind: reviewed.observation.kind,
            chain_issuer: reviewed.chain_issuer().map(hex::encode),
            claims: reviewed.claims.clone(),
            first_seen: reviewed.observation.first_seen,
            last_seen: reviewed.observation.last_seen,
        }
    }
}

#[derive(Serialize, Deserialize)]
struct IgnoredEntry {
    key: String,
    author: String,
    reason: String,
}

#[derive(Serialize)]
struct ReviewReport {
    accepted: Vec<ReviewedEntry>,
    ignored: Vec<IgnoredEntry>,
}

impl Report for ReviewReport {
    fn human(&self, _: Styler) -> String {
        let mut text = format!(
            "{} promotable node(s), {} ignored observation(s)",
            self.accepted.len(),
            self.ignored.len()
        );
        for entry in &self.accepted {
            text.push_str(&format!(
                "\n  {} observed {:?} by {} (chain issuer {}), last seen {}",
                entry.subject,
                entry.kind,
                entry.observer,
                entry.chain_issuer.as_deref().unwrap_or("-"),
                entry.last_seen
            ));
        }
        for entry in &self.ignored {
            text.push_str(&format!("\n  ignored {}: {}", entry.key, entry.reason));
        }
        text
    }
}

#[derive(Serialize)]
struct PromotedReport {
    namespace: String,
    promoted: Vec<String>,
    unchanged: Vec<String>,
    revision: u64,
}

impl Report for PromotedReport {
    fn human(&self, _: Styler) -> String {
        format!(
            "Promoted {} node(s) into {} at revision {}{}\nSynchronized with every policy replica.",
            self.promoted.len(),
            self.namespace,
            self.revision,
            if self.unchanged.is_empty() {
                String::new()
            } else {
                format!(" ({} already published)", self.unchanged.len())
            }
        )
    }
}

/// The library's ignored-entry reason for an observation whose entry has
/// arrived and whose content has not.
const CONTENT_PENDING: &str = "content not yet synced";

/// Whether an inspection ignored some observation only for content still
/// arriving.
fn content_pending(inspection: &Value) -> bool {
    inspection["ignored"].as_array().is_some_and(|ignored| {
        ignored
            .iter()
            .any(|entry| entry["reason"] == CONTENT_PENDING)
    })
}

async fn review(
    _ctx: &Ctx,
    session: &Session,
    fleet_secret: &std::path::Path,
    observations: &ObservationsArgs,
    promote: Option<Value>,
) -> Result<(Doc, Doc, ObservationReview, PolicySnapshot)> {
    let fleet = session
        .writable(session.fleet_namespace(), fleet_secret)
        .await?;
    let namespace = hex32(
        &observations.observations_namespace,
        "observations namespace",
    )?;
    let observations = session
        .writable(&namespace, &observations.observations_secret_file)
        .await?;
    let mut request = PolicyInspect::new(PolicyInspectKind::Review, fleet.clone())
        .observations(observations.clone())
        .now(super::unix_now()?);
    if let Some(promote) = promote {
        request = request.promote(promote);
    }
    // The reconcile above returns once entries have arrived; content may
    // still be downloading. Inspecting at once lists such an observation as
    // ignored, and closing the session then cuts its download off, leaving
    // the publisher store with the entry but no content, which a later
    // reconcile does not fetch again. Wait for the content within this
    // session, as a promotion pass does.
    let deadline = tokio::time::Instant::now() + crate::root_maintenance::CONTENT_WAIT;
    let value = loop {
        let value = session.node().inspect_policy(request.clone()).await?;
        let retry = tokio::time::Instant::now() + crate::root_maintenance::CONTENT_RETRY;
        if !content_pending(&value) || retry >= deadline {
            break value;
        }
        tokio::time::sleep_until(retry).await;
    };
    let review = ObservationReview {
        accepted: reviewed_values(&value["accepted"])?,
        ignored: serde_json::from_value(value["ignored"].clone())?,
    };
    let snapshot = serde_json::from_value(value)?;
    Ok((fleet, observations, review, snapshot))
}

pub(crate) async fn run_review(ctx: &Ctx, args: ReviewArgs) -> Result<()> {
    let session = start_session(ctx, &args.fleet).await?;
    let (fleet, observations, review, _) = review(
        ctx,
        &session,
        &args.fleet.fleet_secret_file,
        &args.observations,
        None,
    )
    .await?;
    session.close(vec![fleet, observations]).await?;
    ctx.emit(&ReviewReport {
        accepted: review.accepted.iter().map(ReviewedEntry::from).collect(),
        ignored: review.ignored,
    })
}

/// Which accepted observations to promote: the named subjects (each must be
/// accepted) plus, with `--auto-issuers`, every node one of those issuers
/// enrolled.
fn select<'a>(
    accepted: &'a [ReviewedObservation],
    subjects: &BTreeSet<[u8; 32]>,
    auto_issuers: &BTreeSet<[u8; 32]>,
) -> Result<Vec<&'a ReviewedObservation>> {
    for subject in subjects {
        if !accepted
            .iter()
            .any(|reviewed| reviewed.observation.subject == *subject)
        {
            return Err(Error::new(
                ErrorKind::NotFound,
                format!(
                    "no accepted observation for {}; run `ax enroll review`",
                    hex::encode(subject)
                ),
            ));
        }
    }
    Ok(accepted
        .iter()
        .filter(|reviewed| {
            subjects.contains(&reviewed.observation.subject)
                || reviewed
                    .chain_issuer()
                    .is_some_and(|issuer| auto_issuers.contains(&issuer))
        })
        .collect())
}

pub(crate) async fn run_promote(ctx: &Ctx, args: PromoteArgs) -> Result<()> {
    if args.subject.is_empty() && args.auto_issuers.is_empty() {
        return Err(Error::usage("name a --subject or --auto-issuers"));
    }
    if args.revision == 0 {
        return Err(Error::usage("revision must be positive"));
    }
    let explicit = match args.claims {
        ClaimsSource::Observed if !args.scope.is_empty() || !args.tag.is_empty() => {
            return Err(Error::usage("--scope and --tag need --claims explicit"));
        }
        ClaimsSource::Observed => None,
        ClaimsSource::Explicit => Some(AdmissionClaims {
            scopes: Some(args.scope.iter().cloned().collect()),
            tags: Some(args.tag.iter().cloned().collect()),
            attributes: Some(Default::default()),
        }),
    };
    let subjects = args
        .subject
        .iter()
        .map(|value| hex32(value, "subject"))
        .collect::<Result<BTreeSet<_>>>()?;
    let auto_issuers = args
        .auto_issuers
        .iter()
        .map(|value| hex32(value, "issuer"))
        .collect::<Result<BTreeSet<_>>>()?;
    let session = start_session(ctx, &args.fleet).await?;
    let (fleet, observations, review, stores) = review(
        ctx,
        &session,
        &args.fleet.fleet_secret_file,
        &args.observations,
        Some(
            json!({"subjects":subjects.iter().map(hex::encode).collect::<Vec<_>>(),
            "auto_issuers":auto_issuers.iter().map(hex::encode).collect::<Vec<_>>(),
            "revision":args.revision,"claims":explicit}),
        ),
    )
    .await?;
    let chosen = select(&review.accepted, &subjects, &auto_issuers)?;
    let (target, namespace) = match (&args.namespace, &args.namespace_secret_file) {
        (Some(namespace), Some(secret)) => {
            let namespace = hex32(namespace, "membership namespace")?;
            if !stores.active_bindings.iter().any(|binding| {
                binding.purpose == NamespacePurpose::Membership
                    && binding.namespace == hex::encode(namespace)
            }) {
                return Err(Error::usage(
                    "the fleet does not bind this namespace as a membership namespace",
                ));
            }
            (session.writable(&namespace, secret).await?, namespace)
        }
        _ => (fleet.clone(), *session.fleet_namespace()),
    };
    let mut promoted = Vec::new();
    let mut unchanged = Vec::new();
    for reviewed in chosen {
        let record = reviewed
            .promotion
            .as_ref()
            .ok_or_else(|| Error::usage("native reviewed promotion missing"))?;
        let key = node_registration_key(&reviewed.observation.subject)?;
        let previous = session
            .read_root(&target, &key)
            .await?
            .map(|bytes| {
                serde_json::from_slice::<NodeRegistrationV1>(&bytes)
                    .map(|old| (old.revision, bytes))
                    .map_err(|_| Error::usage("the published registration is unreadable"))
            })
            .transpose()?;
        let bytes = serde_json::to_vec(&record)?;
        if check_revision(previous, record.revision, &bytes)? {
            session.put_root(&target, &key, bytes).await?;
            promoted.push(record.subject.clone());
        } else {
            unchanged.push(record.subject.clone());
        }
    }
    observations.leave().await?;
    let mut written = vec![target.clone()];
    if namespace != *session.fleet_namespace() {
        written.push(fleet);
    }
    session.finish(written).await?;
    ctx.emit(&PromotedReport {
        namespace: hex::encode(namespace),
        promoted,
        unchanged,
        revision: args.revision,
    })
}

/// After issuing a persistent credential as an issuer, write the `issued`
/// observation the root reviews. Writes as the issuer's own key.
pub(super) async fn publish_issued(
    ctx: &Ctx,
    args: &IssuerObservationArgs,
    audience: &str,
    issuer_secret: &zeroize::Zeroizing<[u8; 32]>,
    subject: &[u8; 32],
    chain: &str,
    now: u64,
) -> Result<Option<String>> {
    let (Some(namespace), Some(secret_file), Some(fleet)) = (
        &args.observations_namespace,
        &args.observations_secret_file,
        &args.fleet_namespace,
    ) else {
        return Ok(None);
    };
    let namespace = hex32(namespace, "observations namespace")?;
    let token = issue_observation(
        issuer_secret,
        subject,
        chain,
        ObservationKind::Issued,
        now,
        now,
        now,
    )
    .map_err(|e| Error::usage(format!("cannot sign the observation: {e}")))?;
    let observer = ax_runtime::sdk::SecretKey::from_bytes(**issuer_secret)
        .public_key()
        .to_bytes();
    let session = Session::start_as(
        ctx,
        fleet,
        audience,
        &args.peer,
        Some(zeroize::Zeroizing::new(**issuer_secret)),
    )
    .await?;
    let doc = session.writable(&namespace, secret_file).await?;
    let key = observation_key(&observer, subject)?;
    session.put_root(&doc, &key, token.into_bytes()).await?;
    session.finish(vec![doc]).await?;
    Ok(Some(String::from_utf8_lossy(&key).into_owned()))
}
