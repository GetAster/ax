//! Root-authored fleet records: issuer status and the issuer-key
//! publishers' sealed fleet write grants (gateway identity). Semantics live in
//! Aster core; this adapter builds the records and publishes them as the root.

use ax_runtime::authority::{Audience, IssuerStatus, IssuerStatusV1, issuer_status_key};

use aster_cli_kit::out::{Report, Styler};
use aster_cli_kit::{Ctx, Error, Result};
use clap::Args;
use serde::Serialize;

use super::publish::{FleetArgs, start_session};
use crate::enrollment_publish::{Session, check_revision, hex32, namespace_secret};
use ax_runtime::sdk::Doc;

#[derive(Debug, Args)]
pub(crate) struct IssuerArgs {
    /// The delegate (online issuer) public key
    #[arg(long)]
    delegate: String,
    /// Status revision; must exceed the published one
    #[arg(long)]
    revision: u64,
    /// Reactivate a revoked issuer instead of revoking it; needs --reauthorizes
    #[arg(long, requires = "reauthorizes")]
    reactivate: bool,
    /// The exact revoked revision a reactivation names
    #[arg(long)]
    reauthorizes: Option<u64>,
    #[command(flatten)]
    fleet: FleetArgs,
}

#[derive(Debug, Args)]
pub(crate) struct PublisherArgs {
    /// Seal the fleet namespace's write capability to this publisher's node key; repeatable.
    /// Its credential must also grant `aster.identity-publisher`
    #[arg(long, value_name = "KEY", required_unless_present = "unseal")]
    seal_to: Vec<String>,
    /// Withdraw a publisher's grant; repeatable
    #[arg(long, value_name = "KEY")]
    unseal: Vec<String>,
    #[command(flatten)]
    fleet: FleetArgs,
}

#[derive(Serialize)]
struct PublisherGrantReport {
    sealed_to: Vec<String>,
    unsealed: Vec<String>,
    synchronized: bool,
}

impl Report for PublisherGrantReport {
    fn human(&self, _: Styler) -> String {
        let mut text = String::from("Synchronized with every policy replica.");
        if !self.sealed_to.is_empty() {
            text.push_str(&format!(
                "\nSealed identity-publisher grants: {}",
                self.sealed_to.join(", ")
            ));
        }
        if !self.unsealed.is_empty() {
            text.push_str(&format!(
                "\nWithdrew identity-publisher grants: {}",
                self.unsealed.join(", ")
            ));
        }
        text
    }
}

#[derive(Serialize)]
struct PublishedReport {
    record: &'static str,
    key: String,
    revision: u64,
    written: bool,
    sealed_to: Vec<String>,
    unsealed: Vec<String>,
    synchronized: bool,
}

impl Report for PublishedReport {
    fn human(&self, _: Styler) -> String {
        let action = if self.written {
            "Published"
        } else {
            "Already published"
        };
        let mut text = format!(
            "{action} {} revision {} at {}\nSynchronized with every policy replica.",
            self.record, self.revision, self.key
        );
        if !self.sealed_to.is_empty() {
            text.push_str(&format!(
                "\nSealed observer grants: {}",
                self.sealed_to.join(", ")
            ));
        }
        if !self.unsealed.is_empty() {
            text.push_str(&format!(
                "\nWithdrew observer grants: {}",
                self.unsealed.join(", ")
            ));
        }
        text
    }
}

fn previous_revision<T: serde::de::DeserializeOwned>(
    bytes: Option<Vec<u8>>,
    revision: impl Fn(&T) -> u64,
) -> Result<Option<(u64, Vec<u8>)>> {
    bytes
        .map(|bytes| {
            let record: T = serde_json::from_slice(&bytes).map_err(|_| {
                Error::usage("the published record is unreadable; inspect it first")
            })?;
            Ok((revision(&record), bytes))
        })
        .transpose()
}

pub(super) fn issuer_record(
    root: &[u8; 32],
    delegate: &[u8; 32],
    audience: &str,
    revision: u64,
    issued_at: u64,
    reactivate: bool,
    reauthorizes: Option<u64>,
) -> Result<IssuerStatusV1> {
    if delegate == root {
        return Err(Error::usage("the root is not a delegate"));
    }
    if revision == 0 {
        return Err(Error::usage("revision must be positive"));
    }
    if reactivate && reauthorizes.is_none_or(|denied| denied >= revision) {
        return Err(Error::usage(
            "--reactivate must name the revoked revision with --reauthorizes, below --revision",
        ));
    }
    Ok(IssuerStatusV1 {
        version: 1,
        issuer: hex::encode(root),
        subject: hex::encode(delegate),
        audience: Audience::One(audience.to_owned()),
        revision,
        issued_at,
        status: if reactivate {
            IssuerStatus::Active
        } else {
            IssuerStatus::Revoked
        },
        reauthorizes_revision: if reactivate { reauthorizes } else { None },
    })
}

/// A subject's issuer status as `ax enroll revoke` reports it.
#[derive(Clone, Copy, Debug, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub(super) enum IssuerStanding {
    /// The root's published issuer status revokes it.
    Revoked,
    /// The root's published issuer status is active, or the root published
    /// none for a runner this home deployed, which deploy granted an issuer
    /// delegation: credentials it signs are admitted while it lasts.
    Active,
    /// The root published no issuer status, and this home holds no deploy
    /// journal for the subject. It does not mean the subject cannot issue: a
    /// runner deployed from another machine or profile, or whose journal was
    /// lost, still holds the delegation the root signed for it.
    NoStatusRecord,
    /// The published issuer status cannot be read.
    Unreadable,
}

/// The subject's issuer status in `ax enroll revoke`'s report: always
/// present, so a script can tell whether the subject keeps its issuing
/// authority. Fields in alphabetical order.
#[derive(Debug, Serialize, PartialEq, Eq)]
pub(super) struct IssuerReport {
    /// Whether this home deployed the subject as a runner, which holds the
    /// issuer delegation deploy granted (or held it, until it expired).
    pub(super) deployed_runner: bool,
    /// Whether `--issuer` asked to revoke it as an issuer.
    pub(super) requested: bool,
    /// The published issuer status record's revision; absent when the root
    /// published none.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(super) revision: Option<u64>,
    /// The issuer status after the command.
    pub(super) status: IssuerStanding,
    /// With `--issuer`, whether this run wrote the revocation; false when
    /// the root had already revoked the issuer, which is replayed.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(super) written: Option<bool>,
}

/// The subject's published issuer status in `fleet`, unchanged: the
/// standing and the record's revision, if the root published one.
/// `deployed_runner` says whether this home deployed the subject, so holds
/// an issuer delegation when no status record exists.
pub(super) async fn issuer_standing(
    session: &Session,
    fleet: &Doc,
    delegate: &[u8; 32],
    deployed_runner: bool,
) -> Result<IssuerReport> {
    // The status is only reported here: a record that cannot be read,
    // because it fails to parse or the read itself fails, is reported as
    // unreadable and the revocation goes ahead. Only `--issuer`, which
    // writes a status, fails closed on it.
    let published = session
        .read_root(fleet, &issuer_status_key(delegate)?)
        .await;
    let (status, revision) = match published.as_ref().map(|bytes| {
        bytes
            .as_deref()
            .map(serde_json::from_slice::<IssuerStatusV1>)
    }) {
        Err(error) => {
            tracing::warn!(subject = %hex::encode(delegate), %error, "issuer status could not be read; reporting it as unreadable");
            (IssuerStanding::Unreadable, None)
        }
        Ok(Some(Err(error))) => {
            tracing::warn!(subject = %hex::encode(delegate), %error, "issuer status record does not parse; reporting it as unreadable");
            (IssuerStanding::Unreadable, None)
        }
        Ok(None) if deployed_runner => (IssuerStanding::Active, None),
        Ok(None) => (IssuerStanding::NoStatusRecord, None),
        Ok(Some(Ok(record))) => (
            match record.status {
                IssuerStatus::Revoked => IssuerStanding::Revoked,
                _ => IssuerStanding::Active,
            },
            Some(record.revision),
        ),
    };
    Ok(IssuerReport {
        deployed_runner,
        requested: false,
        revision,
        status,
        written: None,
    })
}

/// An issuer revocation planned before anything is written: the record to
/// write, or none when the root already revoked the issuer.
pub(super) struct IssuerRevocation {
    key: Vec<u8>,
    bytes: Option<Vec<u8>>,
    revision: u64,
}

impl IssuerRevocation {
    /// Write the planned record, if any, as the root in `fleet`.
    pub(super) async fn write(
        self,
        session: &Session,
        fleet: &Doc,
        deployed_runner: bool,
    ) -> Result<IssuerReport> {
        let written = self.bytes.is_some();
        if let Some(bytes) = self.bytes {
            session.put_root(fleet, &self.key, bytes).await?;
        }
        Ok(IssuerReport {
            deployed_runner,
            requested: true,
            revision: Some(self.revision),
            status: IssuerStanding::Revoked,
            written: Some(written),
        })
    }
}

/// Plan revoking `delegate` as an issuer in `fleet`, the fleet document, as
/// `ax enroll issuer` does: one revision above the published status, or the
/// published revocation unchanged when the issuer is already revoked. It
/// reads and checks the published status and builds the record without
/// writing, so a caller can refuse before writing anything. The record is
/// planned whether or not this fleet knows a delegation for the key: a
/// status for a key that signs nothing admits and denies nothing.
pub(super) async fn plan_issuer_revocation(
    session: &Session,
    fleet: &Doc,
    delegate: &[u8; 32],
    now: u64,
) -> Result<IssuerRevocation> {
    let key = issuer_status_key(delegate)?;
    let previous = session.read_root(fleet, &key).await?;
    let published = previous
        .as_deref()
        .map(serde_json::from_slice::<IssuerStatusV1>)
        .transpose()
        .map_err(|_| Error::usage("the published issuer status is unreadable; inspect it first"))?;
    if let Some(published) = &published
        && published.status == IssuerStatus::Revoked
    {
        return Ok(IssuerRevocation {
            key,
            bytes: None,
            revision: published.revision,
        });
    }
    // A key the root deleted would refuse the write after the registration
    // was written: refuse it here, before anything is written.
    session.refuse_tombstone(fleet, &key).await?;
    let revision = published.as_ref().map_or(0, |old| old.revision) + 1;
    let record = issuer_record(
        session.root(),
        delegate,
        session.audience(),
        revision,
        now,
        false,
        None,
    )?;
    let bytes = serde_json::to_vec(&record)?;
    let previous = previous_revision(previous, |old: &IssuerStatusV1| old.revision)?;
    check_revision(previous, revision, &bytes)?;
    Ok(IssuerRevocation {
        key,
        bytes: Some(bytes),
        revision,
    })
}

pub(crate) async fn issuer(ctx: &Ctx, args: IssuerArgs, now: u64) -> Result<()> {
    let delegate = hex32(&args.delegate, "delegate")?;
    let session = start_session(ctx, &args.fleet).await?;
    let record = issuer_record(
        session.root(),
        &delegate,
        session.audience(),
        args.revision,
        now,
        args.reactivate,
        args.reauthorizes,
    )?;
    let fleet = session
        .writable(session.fleet_namespace(), &args.fleet.fleet_secret_file)
        .await?;
    let key = issuer_status_key(&delegate)?;
    let previous = session.read_root(&fleet, &key).await?;
    // Replaying the same revision keeps the published issuance time.
    let previous = previous_revision(previous, |old: &IssuerStatusV1| old.revision)?;
    let bytes = match &previous {
        Some((old, old_bytes)) if *old == record.revision => {
            let published: IssuerStatusV1 = serde_json::from_slice(old_bytes)?;
            let replay = IssuerStatusV1 {
                issued_at: published.issued_at,
                ..record.clone()
            };
            if replay != published {
                return Err(Error::usage(
                    "revision must increase; an existing revision may only be replayed with identical content",
                ));
            }
            old_bytes.clone()
        }
        _ => serde_json::to_vec(&record)?,
    };
    let written = check_revision(previous, record.revision, &bytes)?;
    if written {
        session.put_root(&fleet, &key, bytes).await?;
    }
    session.finish(vec![fleet]).await?;
    ctx.emit(&PublishedReport {
        record: "issuer status",
        key: String::from_utf8_lossy(&key).into_owned(),
        revision: record.revision,
        written,
        sealed_to: vec![],
        unsealed: vec![],
        synchronized: true,
    })
}

/// Seal the fleet namespace's write grant to issuer-key publishers, or
/// withdraw it, as the root.
pub(crate) async fn identity_publisher(ctx: &Ctx, args: PublisherArgs) -> Result<()> {
    let seal_to = args
        .seal_to
        .iter()
        .map(|key| hex32(key, "publisher key"))
        .collect::<Result<Vec<_>>>()?;
    let unseal = args
        .unseal
        .iter()
        .map(|key| hex32(key, "publisher key"))
        .collect::<Result<Vec<_>>>()?;
    if seal_to.iter().any(|key| unseal.contains(key)) {
        return Err(Error::usage("a key cannot be both sealed to and unsealed"));
    }
    let session = start_session(ctx, &args.fleet).await?;
    let secret = namespace_secret(&args.fleet.fleet_secret_file, session.fleet_namespace())?;
    let fleet = session
        .writable(session.fleet_namespace(), &args.fleet.fleet_secret_file)
        .await?;
    for (publisher, withdraw) in seal_to
        .iter()
        .map(|p| (p, false))
        .chain(unseal.iter().map(|p| (p, true)))
    {
        // The record is sealed with the fleet namespace secret (the library's
        // publisher_grant_record), addressed by the root's public key.
        let response = if withdraw {
            ax_runtime::sdk::authority::publisher_grant_withdrawal(
                publisher,
                "identity publisher withdrawn",
            )
        } else {
            ax_runtime::sdk::enrollment::publisher_grant_issue(
                &ax_runtime::sdk::SecretKey::from_bytes(secret),
                *session.root(),
                *publisher,
            )
        }?;
        let key = response.key;
        let record = hex::decode(response.record_hex)?;
        session.put_root(&fleet, key.as_bytes(), record).await?;
    }
    session.finish(vec![fleet]).await?;
    ctx.emit(&PublisherGrantReport {
        sealed_to: seal_to.iter().map(hex::encode).collect(),
        unsealed: unseal.iter().map(hex::encode).collect(),
        synchronized: true,
    })
}
