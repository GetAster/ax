//! Revoke and reauthorize registered nodes as the root (enrollment §5).
//!
//! A revocation is written into the subject's membership namespace and
//! mirrored into the fleet namespace, so verifiers that never received the
//! membership namespace still enforce it. A reauthorization publishes the
//! active record, naming the revoked revision, in both places: the fleet
//! copy must outrank the mirrored denial, which can never be deleted.
//!
//! The fleet copy is what reaches verifiers: the command synchronizes the
//! fleet document with every replica. The membership copy is written to the
//! publisher store only, which holds the one authoritative copy of a
//! membership document (D6): runners neither replicate it nor let a session
//! reconcile it, and promotion reads it from the store.

use std::path::PathBuf;

use aster_cli_kit::out::{Report, Styler};
use aster_cli_kit::{Ctx, Error, ErrorKind, Result};
use ax_runtime::authority::{
    AdmissionClaims, Audience, MAX_REGISTRATION_REASON_BYTES, NamespacePurpose,
    NodeRegistrationStatus, NodeRegistrationV1, node_registration_key,
};
use clap::Args;
use serde::Serialize;

use super::publish::{FleetArgs, start_session};
use crate::enrollment_publish::{Session, Unreached, check_revision, hex32};

#[derive(Debug, Args)]
pub(crate) struct MembershipArgs {
    /// The subject's membership namespace, when its registration lives there
    #[arg(
        long,
        requires = "namespace_secret_file",
        conflicts_with = "fleet_only"
    )]
    namespace: Option<String>,
    /// Owner-only file with the membership namespace write secret
    #[arg(long, value_name = "FILE", requires = "namespace")]
    namespace_secret_file: Option<PathBuf>,
    /// The subject has no record in any membership namespace; write the fleet only
    #[arg(long)]
    fleet_only: bool,
}

#[derive(Debug, Args)]
pub(crate) struct RevokeArgs {
    /// The node to revoke (64 lowercase hex characters)
    #[arg(long)]
    subject: String,
    /// Operator note recorded with the revocation
    #[arg(long)]
    reason: Option<String>,
    /// Revision to publish; default: one above the highest published
    #[arg(long)]
    revision: Option<u64>,
    /// Also revoke the subject as an issuer. Nodes that hold the revocation
    /// refuse every credential it has signed with a delegation, so agents a
    /// runner invited that are not yet promoted lose access: promote them
    /// first, or invite them again through another runner. Registrations
    /// already granted stay valid. Use it to retire a runner or after a
    /// compromise. Restore with `ax enroll issuer --delegate KEY --reactivate
    /// --reauthorizes N --revision N+1`, N being the revoked issuer revision
    #[arg(long)]
    issuer: bool,
    #[command(flatten)]
    membership: MembershipArgs,
    #[command(flatten)]
    fleet: FleetArgs,
}

#[derive(Debug, Args)]
pub(crate) struct ReauthorizeArgs {
    /// The revoked node to re-admit (64 lowercase hex characters)
    #[arg(long)]
    subject: String,
    /// Revision to publish; default: one above the revoked one
    #[arg(long)]
    revision: Option<u64>,
    /// Replace the revoked record's scopes; repeatable (with --tag, explicit claims)
    #[arg(long)]
    scope: Vec<String>,
    /// Replace the revoked record's tags; repeatable
    #[arg(long)]
    tag: Vec<String>,
    #[command(flatten)]
    membership: MembershipArgs,
    #[command(flatten)]
    fleet: FleetArgs,
}

/// A namespace's current root record for the subject, as published.
#[derive(Clone)]
pub(super) struct Published {
    record: NodeRegistrationV1,
    bytes: Vec<u8>,
}

impl Published {
    pub(super) fn parse(bytes: Vec<u8>) -> Result<Self> {
        let record = serde_json::from_slice(&bytes).map_err(|_| {
            Error::usage("the published registration is unreadable; inspect it first")
        })?;
        Ok(Self { record, bytes })
    }
}

/// What to write: one record, and for each target namespace whether it
/// needs writing (an identical record there is a replay).
#[derive(Debug)]
pub(super) struct Plan {
    pub record: NodeRegistrationV1,
    pub bytes: Vec<u8>,
    pub writes: Vec<bool>,
}

pub(super) enum Change {
    Revoke { reason: Option<String> },
    Reauthorize { claims: Option<AdmissionClaims> },
}

/// Plan a revocation or reauthorization of `subject` across `targets` (the
/// membership namespace first if any, then the fleet), given what each one
/// holds now. Rerunning a completed change replays it unchanged, so a
/// failed delivery can be retried.
pub(super) fn plan(
    root: &[u8; 32],
    audience: &str,
    subject: &[u8; 32],
    targets: &[Option<Published>],
    revision: Option<u64>,
    change: Change,
    now: u64,
) -> Result<Plan> {
    let latest = targets
        .iter()
        .flatten()
        .max_by_key(|published| {
            (
                published.record.revision,
                published.record.status != NodeRegistrationStatus::Active,
            )
        })
        .cloned();
    let highest = latest.as_ref().map_or(0, |latest| latest.record.revision);
    let denied = latest
        .as_ref()
        .filter(|latest| latest.record.status != NodeRegistrationStatus::Active);
    let record = match change {
        Change::Revoke { reason } => {
            if reason.as_ref().is_some_and(|reason| {
                reason.len() > MAX_REGISTRATION_REASON_BYTES || reason.chars().any(char::is_control)
            }) {
                return Err(Error::usage(format!(
                    "reason must be at most {MAX_REGISTRATION_REASON_BYTES} bytes without control characters"
                )));
            }
            // A completed revocation is replayed, not re-revisioned.
            if let (Some(denied), None) = (denied, revision)
                && denied.record.status == NodeRegistrationStatus::Revoked
            {
                return finish(denied.record.clone(), targets);
            }
            let template = latest.as_ref().map(|latest| &latest.record);
            NodeRegistrationV1 {
                version: 1,
                issuer: hex::encode(root),
                subject: hex::encode(subject),
                audience: template.map_or_else(
                    || Audience::One(audience.to_owned()),
                    |old| old.audience.clone(),
                ),
                revision: revision.unwrap_or(highest + 1),
                issued_at: now,
                not_before: None,
                expires_at: None,
                status: NodeRegistrationStatus::Revoked,
                claims: template.map(|old| old.claims.clone()).unwrap_or_default(),
                mandatory: vec![],
                reauthorizes_revision: None,
                reason,
            }
        }
        Change::Reauthorize { claims } => {
            // A completed reauthorization is replayed, not re-revisioned.
            if let (Some(active), None) = (
                latest
                    .as_ref()
                    .filter(|latest| latest.record.status == NodeRegistrationStatus::Active),
                revision,
            ) && active.record.reauthorizes_revision.is_some()
            {
                return finish(active.record.clone(), targets);
            }
            let Some(denied) = denied else {
                return Err(Error::new(
                    ErrorKind::NotFound,
                    format!(
                        "{} has no published revocation to reauthorize",
                        hex::encode(subject)
                    ),
                ));
            };
            NodeRegistrationV1 {
                version: 1,
                issuer: hex::encode(root),
                subject: hex::encode(subject),
                audience: denied.record.audience.clone(),
                revision: revision.unwrap_or(denied.record.revision + 1),
                issued_at: now,
                not_before: None,
                expires_at: None,
                status: NodeRegistrationStatus::Active,
                claims: claims.unwrap_or_else(|| denied.record.claims.clone()),
                mandatory: vec![],
                reauthorizes_revision: Some(denied.record.revision),
                reason: None,
            }
        }
    };
    if record.revision <= highest {
        return Err(Error::usage(format!(
            "revision must exceed the highest published revision {highest}"
        )));
    }
    finish(record, targets)
}

fn finish(record: NodeRegistrationV1, targets: &[Option<Published>]) -> Result<Plan> {
    let bytes = serde_json::to_vec(&record)?;
    let writes = targets
        .iter()
        .map(|current| {
            check_revision(
                current
                    .as_ref()
                    .map(|current| (current.record.revision, current.bytes.clone())),
                record.revision,
                &bytes,
            )
        })
        .collect::<Result<_>>()?;
    Ok(Plan {
        record,
        bytes,
        writes,
    })
}

#[derive(Serialize)]
pub(super) struct ChangedReport {
    action: &'static str,
    subject: String,
    revision: u64,
    status: NodeRegistrationStatus,
    namespaces: Vec<String>,
    written: Vec<String>,
    /// Why the revoked node, named as a peer, did not take its revocation.
    #[serde(skip_serializing_if = "Option::is_none")]
    subject_not_synchronized: Option<String>,
    /// A revocation's issuer status, requested with `--issuer` or not, so a
    /// script can tell whether the subject keeps issuing; absent from a
    /// reauthorization, which never changes it.
    #[serde(skip_serializing_if = "Option::is_none")]
    issuer: Option<super::policy::IssuerReport>,
    /// No replica other than the revoked node was named: the records are
    /// stored on this machine only, and nothing was delivered.
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    propagation_pending: bool,
}

/// What the human report says when only the revoked node was named.
const PROPAGATION_PENDING: &str = "Published on this machine only; propagation is pending. The only replica named is the revoked node itself, so ax did not synchronize with it and no other replica holds the revocation yet. The revoked node's agents learn policy only from it. To propagate the revocation, rerun this command with --peer naming a reachable replica other than the revoked node; to cut the node off now, stop ax on its host or undeploy it.";

impl Report for ChangedReport {
    fn human(&self, _: Styler) -> String {
        let delivery = match &self.subject_not_synchronized {
            _ if self.propagation_pending => PROPAGATION_PENDING.to_owned(),
            None => "Synchronized with every policy replica.".to_owned(),
            Some(error) => format!(
                "Synchronized with every policy replica except the revoked node itself, which did not synchronize: {error}"
            ),
        };
        use super::policy::{IssuerReport, IssuerStanding};
        let issuer = match &self.issuer {
            Some(IssuerReport {
                requested: true,
                revision,
                written,
                ..
            }) => format!(
                "\nRevoked issuer status of {} at revision {}{}",
                self.subject,
                revision.unwrap_or_default(),
                if *written == Some(true) {
                    ""
                } else {
                    " (already published)"
                }
            ),
            Some(IssuerReport {
                status: IssuerStanding::Revoked,
                revision,
                ..
            }) => format!(
                "\nIssuer status unchanged: already revoked at revision {}.",
                revision.unwrap_or_default()
            ),
            Some(_) => {
                "\nIssuer status unchanged; pass --issuer to revoke it as an issuer too.".to_owned()
            }
            None => String::new(),
        };
        format!(
            "{} {} at revision {} in {}{}{issuer}\n{delivery}",
            self.action,
            self.subject,
            self.revision,
            self.namespaces.join(", "),
            if self.written.is_empty() {
                " (already published)".to_owned()
            } else {
                String::new()
            }
        )
    }
}

/// The replicas a change is delivered to: the session's peers, less a
/// revocation's subject when no other replica was named. Such a revocation
/// is stored on this machine only; delivering it to the revoked node alone
/// would reach no verifier besides that node.
fn recipients(peers: &[String], revoked: Option<&str>) -> Option<Vec<String>> {
    match revoked {
        Some(revoked) if peers.iter().all(|peer| peer == revoked) => None,
        _ => Some(peers.to_vec()),
    }
}

/// The outcome of delivering a change to `peers` (the session's replicas),
/// given those that did not take it. A revocation's subject may be one of
/// them: once the session holds the revocation, its admission refuses that
/// node, so it can miss its own revocation. That alone is reported, not
/// failed, since another replica took the records. Any other replica that
/// missed them fails the command.
fn delivery(
    peers: &[String],
    revoked: Option<&str>,
    undelivered: Vec<Unreached>,
) -> Result<Option<String>> {
    let (subject, others): (Vec<_>, Vec<_>) = undelivered
        .into_iter()
        .partition(|missed| Some(missed.peer.as_str()) == revoked);
    // This machine now holds the revocation, so a later session refuses the
    // revoked node as a replica from the start.
    let named = revoked.filter(|revoked| peers.iter().any(|peer| peer == revoked));
    if !others.is_empty() {
        let error = Error::new(
            ErrorKind::Unavailable,
            format!(
                "records were not synchronized with every policy replica ({})",
                others
                    .iter()
                    .map(|missed| format!("{}: {}", missed.peer, missed.error))
                    .collect::<Vec<_>>()
                    .join("; ")
            ),
        );
        return Err(match named {
            None => error.with_hint("rerun the same command to retry"),
            Some(revoked) => error.with_hint(format!(
                "rerun the same command without --peer {revoked}: this machine now refuses the revoked node"
            )),
        });
    }
    Ok(subject.into_iter().next().map(|missed| missed.error))
}

/// A session start that failed on the revoked node as a replica: once this
/// machine holds a node's revocation, as after an earlier run of the same
/// revocation, it refuses that node, so the hint says to leave it out. The
/// session names the replica that failed in the error's details
/// ([`crate::enrollment_publish::failed_replica`]).
fn refused_subject(error: Error, revoked: Option<&str>) -> Error {
    let Some(revoked) = revoked else {
        return error;
    };
    if crate::enrollment_publish::failed_replica(&error) != Some(revoked) {
        return error;
    }
    let hint = format!(
        "if this machine already holds the revocation of {revoked}, it refuses that node as a replica: leave it out of --peer"
    );
    let hint = match error.hint() {
        Some(earlier) => format!("{hint}; otherwise: {earlier}"),
        None => hint,
    };
    error.with_hint(hint)
}

pub(crate) async fn revoke(ctx: &Ctx, args: RevokeArgs) -> Result<()> {
    ctx.emit(&revoke_report(ctx, args).await?)
}

/// `ax enroll revoke`'s publication and the report it prints.
pub(super) async fn revoke_report(ctx: &Ctx, args: RevokeArgs) -> Result<ChangedReport> {
    let subject = hex32(&args.subject, "subject")?;
    publish(
        ctx,
        &args.fleet,
        &args.membership,
        &subject,
        args.revision,
        Change::Revoke {
            reason: args.reason,
        },
        args.issuer,
    )
    .await
}

/// A retired runner's revocation: the `ax enroll revoke` report, and the
/// runners that took it or did not answer.
#[derive(Debug, Serialize)]
pub(crate) struct Retired {
    pub(crate) revocation: serde_json::Value,
    pub(crate) delivered_to: Vec<String>,
    pub(crate) unreachable: Vec<Unreached>,
}

/// The revocation `ax admin nodes remove` publishes for a runner this profile
/// deployed: `ax enroll revoke --subject SUBJECT --issuer --fleet-only`, with
/// the fleet namespace, its write secret and the audience the profile's
/// deployments use. A deployment writes the runner's registration into the
/// fleet document only, so it has no membership record.
///
/// `peers` are the profile's other runners. A publication session fails when
/// one of its replicas does not answer, naming that replica; the runner is
/// left out and the same revocation is published again to the rest, as
/// rerunning `ax enroll revoke` without it would. It fails when none answers.
pub(crate) async fn retire(ctx: &Ctx, subject: &str, mut peers: Vec<String>) -> Result<Retired> {
    let cfg = aster_config::load(&ctx.home)?;
    let profile = cfg.selected_profile_name(ctx.profile.as_deref());
    aster_config::validate_profile_name(&profile)?;
    let settings = cfg.profiles.get(&profile);
    let (Some(fleet_namespace), Some(audience)) = (
        settings.and_then(|settings| settings.exec_policy_namespace.clone()),
        settings.and_then(|settings| settings.exec_audience.clone()),
    ) else {
        return Err(Error::usage(format!(
            "profile `{profile}` has no deployed fleet"
        )));
    };
    let fleet_secret_file = ctx
        .home
        .join("deploy-bootstrap")
        .join(&profile)
        .join("policy.secret");
    let mut unreachable = Vec::new();
    loop {
        if peers.is_empty() {
            return Err(Error::new(
                ErrorKind::Unavailable,
                format!(
                    "no other runner of profile `{profile}` answered, so the revocation of {subject} was not delivered{}",
                    unreachable
                        .iter()
                        .map(|missed: &Unreached| format!("; {}: {}", missed.peer, missed.error))
                        .collect::<String>()
                ),
            )
            .with_hint("rerun the same command once another runner is reachable"));
        }
        let args = RevokeArgs {
            subject: subject.to_owned(),
            reason: None,
            revision: None,
            issuer: true,
            membership: MembershipArgs {
                namespace: None,
                namespace_secret_file: None,
                fleet_only: true,
            },
            fleet: FleetArgs {
                fleet_namespace: fleet_namespace.clone(),
                fleet_secret_file: fleet_secret_file.clone(),
                audience: audience.clone(),
                peer: peers.clone(),
            },
        };
        match revoke_report(ctx, args).await {
            Ok(report) => {
                return Ok(Retired {
                    revocation: serde_json::to_value(report)?,
                    delivered_to: peers,
                    unreachable,
                });
            }
            Err(error) => {
                let Some(missed) = crate::enrollment_publish::failed_replica(&error)
                    .filter(|missed| peers.iter().any(|peer| peer == missed))
                    .map(str::to_owned)
                else {
                    return Err(error);
                };
                peers.retain(|peer| *peer != missed);
                unreachable.push(Unreached {
                    peer: missed,
                    error: error.message().to_owned(),
                });
            }
        }
    }
}

pub(crate) async fn reauthorize(ctx: &Ctx, args: ReauthorizeArgs) -> Result<()> {
    let subject = hex32(&args.subject, "subject")?;
    let claims = (!args.scope.is_empty() || !args.tag.is_empty()).then(|| AdmissionClaims {
        scopes: Some(args.scope.into_iter().collect()),
        tags: Some(args.tag.into_iter().collect()),
        attributes: Some(Default::default()),
    });
    let report = publish(
        ctx,
        &args.fleet,
        &args.membership,
        &subject,
        args.revision,
        Change::Reauthorize { claims },
        false,
    )
    .await?;
    ctx.emit(&report)
}

async fn publish(
    ctx: &Ctx,
    fleet_args: &FleetArgs,
    membership: &MembershipArgs,
    subject: &[u8; 32],
    revision: Option<u64>,
    change: Change,
    revoke_issuer: bool,
) -> Result<ChangedReport> {
    let (action, revoked) = match change {
        Change::Revoke { .. } => ("Revoked", Some(hex::encode(subject))),
        Change::Reauthorize { .. } => ("Reauthorized", None),
    };
    let session = start_session(ctx, fleet_args)
        .await
        .map_err(|error| refused_subject(error, revoked.as_deref()))?;
    let fleet = session
        .writable(session.fleet_namespace(), &fleet_args.fleet_secret_file)
        .await?;
    let bound = membership_bindings(ctx, &session, &fleet).await?;
    let mut docs = Vec::new();
    let mut namespaces = Vec::new();
    match (&membership.namespace, &membership.namespace_secret_file) {
        (Some(namespace), Some(secret)) => {
            let namespace = hex32(namespace, "membership namespace")?;
            if !bound.contains(&hex::encode(namespace)) {
                return Err(Error::usage(
                    "the fleet does not bind this namespace as a membership namespace",
                ));
            }
            // From the publisher store only (D6): no replica holds it.
            docs.push(session.writable_local(&namespace, secret).await?);
            namespaces.push(hex::encode(namespace));
        }
        _ if !bound.is_empty() && !membership.fleet_only => {
            // A denial below a membership record's revision would lose to it.
            return Err(Error::usage(
                "the fleet binds membership namespaces: name the subject's with --namespace and --namespace-secret-file, or pass --fleet-only if it has none",
            ));
        }
        _ => {}
    }
    // The issuer status lives in the fleet document. It is read, checked
    // and planned before anything is written, so a status that cannot be
    // revoked leaves the registration as it was.
    let deployed_runner = deployed_runner(ctx, session.fleet_namespace(), subject);
    let issuer = match (&revoked, revoke_issuer) {
        (_, true) => Some(Issuer::Revoke(
            super::policy::plan_issuer_revocation(&session, &fleet, subject, super::unix_now()?)
                .await?,
        )),
        (Some(_), false) => Some(Issuer::Unchanged(
            super::policy::issuer_standing(&session, &fleet, subject, deployed_runner).await?,
        )),
        (None, false) => None,
    };
    let fleet_doc = fleet.clone();
    docs.push(fleet);
    namespaces.push(hex::encode(session.fleet_namespace()));
    let key = node_registration_key(subject)?;
    let mut targets = Vec::new();
    for doc in &docs {
        targets.push(
            session
                .read_root(doc, &key)
                .await?
                .map(Published::parse)
                .transpose()?,
        );
    }
    let plan = plan(
        session.root(),
        session.audience(),
        subject,
        &targets,
        revision,
        change,
        super::unix_now()?,
    )?;
    // Every key to write is checked before the first write, so a key the
    // root deleted refuses the command with nothing written.
    for (doc, write) in docs.iter().zip(&plan.writes) {
        if *write {
            session.refuse_tombstone(doc, &key).await?;
        }
    }
    let mut written = Vec::new();
    for ((doc, write), namespace) in docs.iter().zip(&plan.writes).zip(&namespaces) {
        if *write {
            session
                .put_root(doc, &key, plan.bytes.clone())
                .await
                .map_err(|error| {
                    if written.is_empty() {
                        error
                    } else {
                        rerun_to_finish(
                            error,
                            "the registration is written in some namespaces only",
                        )
                    }
                })?;
            written.push(namespace.clone());
        }
    }
    // The same session delivers the issuer status with the registration.
    let issuer = match issuer {
        Some(Issuer::Revoke(issuer)) => Some(
            issuer
                .write(&session, &fleet_doc, deployed_runner)
                .await
                .map_err(|error| {
                    rerun_to_finish(
                        error,
                        "the registration is revoked but the issuer status is not",
                    )
                })?,
        ),
        Some(Issuer::Unchanged(standing)) => Some(standing),
        None => None,
    };
    let peers: Vec<String> = session
        .peers()
        .iter()
        .map(|peer| peer.as_str().to_owned())
        .collect();
    // The records are durable in the publisher store once written; leaving
    // without delivery keeps them there for a later run to deliver.
    let (subject_not_synchronized, propagation_pending) =
        match recipients(&peers, revoked.as_deref()) {
            None => {
                session
                    .close(docs)
                    .await
                    .map_err(|error| rerun_to_finish(error, UNSYNCHRONIZED))?;
                (None, true)
            }
            Some(_) => {
                // Only the fleet document, the last one, goes to the
                // replicas; a membership document stays in the publisher
                // store (D6).
                let membership = docs.len().saturating_sub(1);
                for doc in docs.into_iter().take(membership) {
                    doc.leave()
                        .await
                        .map_err(|error| rerun_to_finish(error.into(), UNSYNCHRONIZED))?;
                }
                let undelivered = session
                    .finish_each(vec![fleet_doc])
                    .await
                    .map_err(|error| rerun_to_finish(error, UNSYNCHRONIZED))?;
                (delivery(&peers, revoked.as_deref(), undelivered)?, false)
            }
        };
    Ok(ChangedReport {
        action,
        subject: hex::encode(subject),
        revision: plan.record.revision,
        status: plan.record.status,
        namespaces,
        written,
        subject_not_synchronized,
        issuer,
        propagation_pending,
    })
}

/// The issuer side of a change: a planned issuer revocation, or for a
/// plain revocation the issuer status it leaves.
enum Issuer {
    Revoke(super::policy::IssuerRevocation),
    Unchanged(super::policy::IssuerReport),
}

/// What a failure after the writes leaves: the records are in the
/// publisher store, and not yet synchronized with the replicas.
const UNSYNCHRONIZED: &str =
    "the records are written on this machine but not synchronized with the replicas";

/// An error from a write after an earlier one of the same command succeeded:
/// `state` says what is left half done. Every write replays, so rerunning
/// the same command finishes it.
fn rerun_to_finish(error: Error, state: &str) -> Error {
    let hint = format!("{state}; rerun the same command to finish: it replays what was written");
    let hint = match error.hint() {
        Some(earlier) => format!("{hint} ({earlier})"),
        None => hint,
    };
    error.with_hint(hint)
}

/// Whether the selected profile deployed `node` as a runner of the fleet
/// `namespace`: deploy saves each runner's journal, after granting it the
/// issuer delegation, under `deploy-bootstrap/<profile>/hosts`.
fn deployed_runner(ctx: &Ctx, namespace: &[u8; 32], node: &[u8; 32]) -> bool {
    let Ok(cfg) = aster_config::load(&ctx.home) else {
        return false;
    };
    let profile = cfg.selected_profile_name(ctx.profile.as_deref());
    if aster_config::validate_profile_name(&profile).is_err() {
        return false;
    }
    cfg.profiles.get(&profile).is_some_and(|settings| {
        settings.exec_policy_namespace.as_deref() == Some(hex::encode(namespace).as_str())
    }) && ctx
        .home
        .join("deploy-bootstrap")
        .join(&profile)
        .join("hosts")
        .join(format!("{}.json", hex::encode(node)))
        .is_file()
}

/// The membership namespaces the fleet currently binds.
async fn membership_bindings(
    _ctx: &Ctx,
    session: &Session,
    fleet: &ax_runtime::sdk::Doc,
) -> Result<Vec<String>> {
    use ax_runtime::authority::PolicySnapshot;
    use ax_runtime::sdk::enrollment::{PolicyInspect, PolicyInspectKind};
    let request = PolicyInspect::new(PolicyInspectKind::Snapshot, fleet.clone());
    let snapshot: PolicySnapshot =
        serde_json::from_value(session.node().inspect_policy(request).await?)?;
    Ok(snapshot
        .active_bindings
        .into_iter()
        .filter(|binding| binding.purpose == NamespacePurpose::Membership)
        .map(|binding| binding.namespace)
        .collect())
}
