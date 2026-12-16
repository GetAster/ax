//! `ax enroll invite --node RUNNER`: an owner-only agent invite created on a
//! runner, refreshing the runner's issuer delegation when it does not cover
//! the invite.
//!
//! The runner answers the first request with `delegation_required` when its
//! delegation expires too soon, before it creates anything. Only then does
//! this command check the runner's standing in the owner machine's
//! publisher store, read the root key, sign the deployed grant again for
//! seven days and send it with a second request. A runner whose
//! registration or issuer status the root revoked gets no new delegation. Every refusal is final. A lost or
//! unreadable reply, and a refusal that says a ticket may exist, are never
//! retried: the runner may hold a ticket nobody saw.
use super::*;
use crate::enrollment_host::wire::{InviteReply, InviteRequest, RefusalCode};
use serde_json::Value;

/// What the operator is told whenever the outcome is unknown.
fn ambiguous(delegation_sent: bool) -> String {
    let delegation = if delegation_sent {
        " The runner may also have installed a new delegation."
    } else {
        ""
    };
    format!(
        "A ticket may exist on the runner that was not shown.{delegation} ax did not retry; run `ax enroll invite` to create a new one."
    )
}

pub(super) async fn run(ctx: &Ctx, node: &str) -> Result<()> {
    let created = create(ctx, node).await?;
    ctx.emit(&Created(serde_json::to_value(&created)?))
}

/// The created invite, or the error to report. Exactly one request, or
/// two when the runner asks for a delegation; never a retry.
pub(crate) async fn create(ctx: &Ctx, node: &str) -> Result<InviteReply> {
    let runner = crate::exec::resolve_node(ctx, node)?;
    crate::exec::require_owner_invite_v2(ctx).await?;
    // A runner the root revoked is never asked for a ticket, even while it
    // holds a delegation that would cover one.
    refuse_revoked_runner(ctx, &runner).await?;
    let mut delegation_sent = false;
    let mut reply = send(ctx, &runner, None).await?;
    if let InviteReply::DelegationRequired {
        issuer,
        delegation_expires_at,
        required_until,
    } = &reply
    {
        if issuer != &runner {
            return Err(Error::new(
                ErrorKind::Denied,
                format!(
                    "the runner reported issuer {issuer}, not {runner}; no delegation was signed and no ticket was issued"
                ),
            ));
        }
        tracing::debug!(
            target: "ax::enroll",
            delegation_expires_at,
            required_until,
            "the runner's issuer delegation does not cover a new invite"
        );
        // Checked again with the store as it is now, right before signing.
        refuse_revoked_runner(ctx, &runner).await?;
        let chain = refreshed_delegation(ctx, &runner)?;
        delegation_sent = true;
        reply = send(ctx, &runner, Some(chain)).await?;
    }
    match reply {
        InviteReply::Created { .. } => Ok(reply),
        InviteReply::DelegationRequired { .. } => Err(Error::new(
            ErrorKind::Failure,
            "the runner still asks for a delegation after receiving one; no ticket was issued",
        )),
        InviteReply::Refused {
            code,
            message,
            ticket_possible: false,
        } => {
            let refusal = format!("{message} ({}); no ticket was issued", code.as_str());
            // Two refusals leave a delegation behind; say what state.
            let text = match code {
                RefusalCode::StillInsufficient => format!(
                    "the runner installed the new delegation, but it still does not cover a new invite: {refusal}"
                ),
                RefusalCode::DelegationCommitFailed => format!(
                    "{refusal}. The new delegation is not active; the runner may apply a saved copy of it at its next check"
                ),
                _ => refusal,
            };
            Err(Error::new(ErrorKind::Denied, text))
        }
        InviteReply::Refused { code, message, .. } => Err(Error::new(
            ErrorKind::Failure,
            format!(
                "the runner could not create the invite ({}): {message}",
                code.as_str()
            ),
        )
        .with_hint(ambiguous(delegation_sent))),
    }
}

/// One `owner_invite_v2` call. Any failure of the call or an unreadable
/// reply is ambiguous: it keeps its message and gains the hint.
async fn send(ctx: &Ctx, runner: &str, delegation: Option<String>) -> Result<InviteReply> {
    let delegation_sent = delegation.is_some();
    let value = crate::exec::owner_invite(ctx, runner, &InviteRequest::new(delegation))
        .await
        .map_err(|error| error.with_hint(ambiguous(delegation_sent)))?;
    serde_json::from_value(value).map_err(|error| {
        Error::new(
            ErrorKind::Failure,
            format!("the runner's invite reply is unreadable: {error}"),
        )
        .with_hint(ambiguous(delegation_sent))
    })
}

/// The deployed grant to `runner`, signed now by the profile's root for
/// seven days. The key is read from the profile keystore and dropped here.
fn refreshed_delegation(ctx: &Ctx, runner: &str) -> Result<String> {
    let trust = profile_trust(ctx)?;
    let audience = aster_config::load(&ctx.home)?
        .profiles
        .get(&trust.name)
        .and_then(|profile| profile.exec_audience.clone())
        .ok_or_else(|| {
            Error::usage("selected profile has no Exec audience")
                .with_hint("deploy the runner from this profile first")
        })?;
    let root = profile_root(ctx, &trust, false)?;
    crate::enrollment_host::runner_delegation(
        &root,
        &audience,
        parse_key(runner, "runner node")?,
        unix_now()?,
    )
    .map_err(|error| Error::usage(format!("delegation issuance failed: {error}")))
}

/// Refuse a delegation for `runner` when the root revoked its registration
/// or its issuer status, as the selected profile's publisher store holds
/// them. That store is where `ax enroll revoke` and `ax enroll issuer` write
/// first, and it holds a revocation whose propagation is pending, which no
/// runner holds yet. A home that never published holds no revocation.
async fn refuse_revoked_runner(ctx: &Ctx, runner: &str) -> Result<()> {
    use ax_runtime::authority::{
        IssuerStatus, IssuerStatusV1, NodeRegistrationStatus, NodeRegistrationV1,
        issuer_status_key, node_registration_key,
    };
    use ax_runtime::sdk;
    let cfg = aster_config::load(&ctx.home)?;
    let profile = cfg.selected_profile_name(ctx.profile.as_deref());
    aster_config::validate_profile_name(&profile)?;
    let Some(settings) = cfg.profiles.get(&profile) else {
        return Ok(());
    };
    let (Some(root), Some(namespace)) = (&settings.root_pubkey, &settings.exec_policy_namespace)
    else {
        return Ok(());
    };
    let owner = ctx.home.join("enroll-publisher").join(&profile);
    if !owner.join("node").exists() {
        return Ok(());
    }
    let subject = crate::exec_protocol::identity(runner)?;
    let namespace = sdk::NamespaceId::from_hex(namespace)?;
    let root = sdk::AuthorId::from_hex(root.clone());
    let unreadable = |what: &str, error: String| {
        Error::new(
            ErrorKind::Failure,
            format!(
                "cannot read the runner's {what} in this machine's publisher store: {error}; no delegation was signed and no ticket was issued"
            ),
        )
    };
    // The lock keeps a publication from writing the store while it is
    // read, and only then. It is not held across the requests to the
    // runner: they are bounded only by the method's 15 s timeout and the
    // dial, and while the lock is held `ax deploy` and the publishing `ax
    // enroll` commands wait (up to 120 s) and the promotion worker skips
    // its pass. Holding it would not narrow what a revocation can reach:
    // this command writes nothing to the store, so the lock would only
    // order a revocation after the invite, and a revocation written just
    // after the check has the same effect as one written just after the
    // send. Either way the runner already holds the ticket or delegation;
    // `ax enroll revoke --issuer` refuses every chain it signed, and the
    // delegation's seven days bound the rest.
    let _lock = crate::enrollment_publish::lock_publisher(
        &owner,
        crate::enrollment_publish::INTERACTIVE_LOCK_WAIT,
    )
    .await?;
    let mut config = crate::node_config()?;
    config.storage_path = Some(owner.join("node"));
    let node = sdk::Node::start(config).await?;
    let read = async |key: Vec<u8>| -> std::result::Result<Option<Vec<u8>>, String> {
        let Some(doc) = node
            .docs()
            .open(namespace)
            .await
            .map_err(|e| e.to_string())?
        else {
            return Ok(None);
        };
        let value = doc.get_exact(&root, key).await.map_err(|e| e.to_string());
        doc.leave().await.map_err(|e| e.to_string())?;
        value
    };
    let registration = read(node_registration_key(&subject)?).await;
    let issuer = read(issuer_status_key(&subject)?).await;
    node.shutdown().await;
    let registration = registration
        .map_err(|error| unreadable("registration", error))?
        .map(|bytes| serde_json::from_slice::<NodeRegistrationV1>(&bytes))
        .transpose()
        .map_err(|error| unreadable("registration", error.to_string()))?;
    let issuer = issuer
        .map_err(|error| unreadable("issuer status", error))?
        .map(|bytes| serde_json::from_slice::<IssuerStatusV1>(&bytes))
        .transpose()
        .map_err(|error| unreadable("issuer status", error.to_string()))?;
    let mut reasons = Vec::new();
    let mut hints = Vec::new();
    if let Some(record) = registration.filter(|r| r.status != NodeRegistrationStatus::Active) {
        reasons.push(format!(
            "its registration is {} (revision {})",
            serde_json::to_value(record.status)?
                .as_str()
                .unwrap_or("not active"),
            record.revision
        ));
        hints.push(format!(
            "to readmit it, run `ax enroll reauthorize --subject {runner}` with the fleet arguments you revoked it with"
        ));
    }
    if let Some(record) = issuer.filter(|r| r.status == IssuerStatus::Revoked) {
        reasons.push(format!(
            "it is revoked as an issuer (issuer status revision {})",
            record.revision
        ));
        hints.push(format!(
            "to restore it as an issuer, run `ax enroll issuer --delegate {runner} --reactivate --reauthorizes {} --revision {}` with the fleet arguments",
            record.revision,
            record.revision + 1
        ));
    }
    if reasons.is_empty() {
        return Ok(());
    }
    Err(Error::new(
        ErrorKind::Denied,
        format!(
            "the root revoked runner {runner}: {}. Its issuer delegation does not cover a new invite, and ax does not sign a new one for it; no delegation was signed and no ticket was issued",
            reasons.join(", and ")
        ),
    )
    .with_hint(format!("{}, then invite again", hints.join("; "))))
}

/// A created invite: the runner's reply, and a line when this command
/// refreshed the runner's delegation.
#[derive(Serialize)]
#[serde(transparent)]
struct Created(Value);

impl Report for Created {
    fn human(&self, _: Styler) -> String {
        let text = serde_json::to_string_pretty(&self.0).unwrap_or_default();
        match &self.0["delegation"] {
            delegation if delegation["installed"] == true => format!(
                "{text}\nRefreshed the runner's issuer delegation; it now expires at {}.",
                crate::messaging::routing::format_time(
                    delegation["expires_at"]
                        .as_u64()
                        .unwrap_or_default()
                        .saturating_mul(1000)
                )
            ),
            _ => text,
        }
    }
}
