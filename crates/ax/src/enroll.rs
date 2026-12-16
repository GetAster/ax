//! Enrollment issuance adapter; credential semantics live in Aster core.
//!
//! Credentials are delegation chains. The root signs one-link credentials and
//! delegations to online issuers; an issuer signs credentials under its own
//! delegation chain. Every link expires, and lifetimes are sized to the
//! profile's root cadence (enrollment design §4).

pub(crate) mod invite;
mod observe;
mod policy;
pub(crate) mod publish;
mod recovery;
mod registration;
pub(crate) use registration::{Retired, retire};

use crate::enrollment_publish::unix_now;
use crate::files::read_bounded;
use crate::shared::{parse_duration, parse_key, write_new};
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

use aster_cli_kit::out::{Report, Styler};
use aster_cli_kit::{Ctx, Error, ErrorKind, Result};
use ax_runtime::authority::{
    AdmissionClaims, Audience, MAX_CHAIN_BYTES, MAX_LINK_LIFETIME, Registration, TypedAttribute,
};
use ax_runtime::sdk::delegation::{DelegationRequest, LinkKind};
use ax_runtime::sdk::enrollment::{self, EnrollmentIssueRequest};
use clap::{Args, Subcommand};
use serde::Serialize;
use serde_json::json;

const DAY: u64 = 86_400;
/// Default lifetime of an ephemeral credential, and of a delegated persistent
/// one (renewed through its issuer).
const DEFAULT_LEAF_LIFETIME: u64 = DAY;
/// Floor for root-renewed links when the profile declares no root cadence.
const UNSET_CADENCE_MINIMUM: u64 = 7 * DAY;

#[derive(Debug, Subcommand)]
pub(crate) enum EnrollCommand {
    /// Create a persistent, single-use agent invite on an owned runner
    Invite {
        /// Runner node to issue the invite on
        #[arg(long)]
        node: String,
    },
    /// Issue a credential for an existing node public key; does not register it in Docs
    Node(NodeArgs),
    /// Delegate bounded issuing authority to an online issuer, such as an orchestrator
    Delegate(DelegateArgs),
    /// Revoke or reactivate an online issuer as the root
    Issuer(policy::IssuerArgs),
    /// Seal (or withdraw) the fleet namespace write grant an issuer-key publisher needs
    IdentityPublisher(policy::PublisherArgs),
    /// List the observations the root can promote, and those it ignores
    Review(observe::ReviewArgs),
    /// Promote observed persistent nodes to root-authored registrations
    Promote(Box<observe::PromoteArgs>),
    /// Revoke a node as the root, mirroring the denial into the fleet namespace
    Revoke(Box<registration::RevokeArgs>),
    /// Re-admit a revoked node as the root, naming the revoked revision
    Reauthorize(Box<registration::ReauthorizeArgs>),
    /// Export the root's records for review before a root rotation
    Export(Box<recovery::ExportArgs>),
    /// Republish reviewed records under the new root after a rotation
    Republish(Box<recovery::RepublishArgs>),
    /// One automatic promotion pass; the owner broker runs it hourly
    #[command(hide = true)]
    Maintain,
}

#[derive(Debug, Args)]
pub(crate) struct SignerArgs {
    /// Explicit root secret-key file; otherwise use the selected profile's keystore
    #[arg(long, value_name = "FILE", conflicts_with = "signer")]
    root_key: Option<PathBuf>,
    /// Sign as a delegated issuer with this secret-key file (needs --parent)
    #[arg(long, value_name = "FILE", requires = "parent")]
    signer: Option<PathBuf>,
    /// The delegated issuer's own chain from the root (needs --signer)
    #[arg(long, value_name = "FILE", requires = "signer")]
    parent: Option<PathBuf>,
}

#[derive(Debug, Args)]
pub(crate) struct LifetimeArgs {
    /// Expiry as Unix seconds (exclusive)
    #[arg(long, conflicts_with = "expires_in")]
    expires_at: Option<u64>,
    /// Lifetime from now, such as "24h" or "7d"; the default follows the
    /// profile's root cadence
    #[arg(long, value_name = "DURATION")]
    expires_in: Option<String>,
    /// Allow a lifetime shorter than the profile's root cadence requires
    #[arg(long)]
    allow_short_lifetime: bool,
}

#[derive(Debug, Args)]
pub(crate) struct NodeArgs {
    /// Existing node public key (64 hex characters); no node private key is needed
    #[arg(long)]
    subject: String,
    /// Intended application/fleet audience
    #[arg(long)]
    audience: String,
    #[command(flatten)]
    signer: SignerArgs,
    /// New credential file to create; an existing file is never overwritten
    #[arg(long, value_name = "FILE")]
    out: PathBuf,
    #[command(flatten)]
    lifetime: LifetimeArgs,
    /// The node expects lasting membership: the root promotes it to a
    /// registration record. Otherwise the credential is ephemeral.
    #[arg(long)]
    persistent: bool,
    /// Earliest use as Unix seconds
    #[arg(long)]
    not_before: Option<u64>,
    /// Granted scope; repeat for multiple scopes
    #[arg(long)]
    scope: Vec<String>,
    /// Root-asserted classification tag; repeat for multiple tags
    #[arg(long)]
    tag: Vec<String>,
    /// JSON object of typed attributes, e.g. {"region":{"type":"string","value":"eu"}}
    #[arg(long, value_name = "FILE")]
    attributes: Option<PathBuf>,
    #[command(flatten)]
    observe: observe::IssuerObservationArgs,
}

#[derive(Debug, Args)]
pub(crate) struct DelegateArgs {
    /// The issuer's public key (64 hex characters)
    #[arg(long)]
    subject: String,
    /// Fleet audience; the delegate's credentials carry it
    #[arg(long)]
    audience: String,
    /// A further audience the delegate's credentials may carry; repeatable
    #[arg(long)]
    child_audience: Vec<String>,
    #[command(flatten)]
    signer: SignerArgs,
    /// New delegation chain file to create; an existing file is never overwritten
    #[arg(long, value_name = "FILE")]
    out: PathBuf,
    #[command(flatten)]
    lifetime: LifetimeArgs,
    /// Longest lifetime of a credential the delegate signs, such as "24h"
    #[arg(long, value_name = "DURATION")]
    max_child_lifetime: String,
    /// Scope the delegate may grant; repeatable
    #[arg(long)]
    scope: Vec<String>,
    /// Tag the delegate may assert; repeatable
    #[arg(long)]
    tag: Vec<String>,
    /// Attribute key the delegate may assert; repeatable
    #[arg(long)]
    attribute_key: Vec<String>,
    /// Let the delegate enroll persistent nodes
    #[arg(long)]
    may_register: bool,
    /// Further delegation levels allowed below the delegate (0: leaves only)
    #[arg(long, default_value_t = 0)]
    max_depth: u32,
}

#[derive(Serialize)]
struct IssuedReport {
    kind: &'static str,
    root: String,
    subject: String,
    audience: String,
    credential_id: Option<String>,
    issuers: Vec<String>,
    registration: Option<Registration>,
    expires_at: u64,
    credential_file: PathBuf,
    registered: bool,
    /// The `issued` observation key, when the issuer published one.
    #[serde(skip_serializing_if = "Option::is_none")]
    observation: Option<String>,
}

impl Report for IssuedReport {
    fn human(&self, _: Styler) -> String {
        let what = match self.kind {
            "delegation" => "delegation chain",
            _ => "enrollment credential",
        };
        let registration = match self.registration {
            Some(Registration::Persistent) => {
                "\nRegistration: persistent (the root promotes it to a record)"
            }
            Some(Registration::Ephemeral) => "\nRegistration: ephemeral (never promoted)",
            None => "",
        };
        format!(
            "Issued {what} for {}\nFile: {}\nRoot: {}\nAudience: {}\nExpiry: {}{registration}\nThis issues a credential; it does not publish a Docs registration.",
            self.subject,
            self.credential_file.display(),
            self.root,
            self.audience,
            self.expires_at,
        )
    }
}

pub(crate) async fn run(ctx: &Ctx, command: EnrollCommand) -> Result<()> {
    let now = unix_now()?;
    match command {
        EnrollCommand::Invite { node } => invite::run(ctx, &node).await,
        EnrollCommand::Node(args) => ctx.emit(&issue_node(ctx, args, now).await?),
        EnrollCommand::Delegate(args) => ctx.emit(&issue_delegate(ctx, args, now)?),
        EnrollCommand::Issuer(args) => policy::issuer(ctx, args, now).await,
        EnrollCommand::IdentityPublisher(args) => policy::identity_publisher(ctx, args).await,
        EnrollCommand::Review(args) => observe::run_review(ctx, args).await,
        EnrollCommand::Promote(args) => observe::run_promote(ctx, *args).await,
        EnrollCommand::Revoke(args) => registration::revoke(ctx, *args).await,
        EnrollCommand::Reauthorize(args) => registration::reauthorize(ctx, *args).await,
        EnrollCommand::Export(args) => recovery::export(ctx, *args).await,
        EnrollCommand::Republish(args) => recovery::republish(ctx, *args).await,
        EnrollCommand::Maintain => crate::root_maintenance::maintain(ctx).await,
    }
}

/// The profile's pinned root and declared cadence.
struct ProfileTrust {
    name: String,
    root: [u8; 32],
    cadence: Option<u64>,
    replication: u64,
}

fn profile_trust(ctx: &Ctx) -> Result<ProfileTrust> {
    let config = aster_config::load(&ctx.home)?;
    let name = config.selected_profile_name(ctx.profile.as_deref());
    let profile = config.profiles.get(&name);
    let root = profile
        .and_then(|p| p.root_pubkey.as_ref())
        .ok_or_else(|| {
            Error::new(
                ErrorKind::Denied,
                "selected profile has no configured root public key",
            )
            .with_hint("configure the profile root before issuing enrollment credentials")
        })?;
    let root = parse_key(root, "profile root public key")?;
    let cadence = profile
        .and_then(|p| p.root_cadence.as_deref())
        .map(parse_duration)
        .transpose()?;
    let replication = profile
        .and_then(|p| p.replication_allowance.as_deref())
        .map(parse_duration)
        .transpose()?
        .unwrap_or(0);
    Ok(ProfileTrust {
        name,
        root,
        cadence,
        replication,
    })
}

/// The secret that signs, and the chain it signs under (none for the root).
struct Signer {
    secret: zeroize::Zeroizing<[u8; 32]>,
    parent: Option<String>,
}

fn signer(ctx: &Ctx, trust: &ProfileTrust, args: &SignerArgs) -> Result<Signer> {
    if let (Some(key), Some(parent)) = (&args.signer, &args.parent) {
        let secret = read_secret(key)?;
        let text = String::from_utf8(read_bounded(parent, MAX_CHAIN_BYTES + 1, false)?)
            .map_err(|_| Error::usage("parent chain file must be text"))?;
        ax_runtime::sdk::delegation::parse_unverified(text.trim())
            .map_err(|e| Error::usage(format!("parent chain file is not a chain: {e}")))?;
        let parent = text.trim().to_owned();
        return Ok(Signer {
            secret,
            parent: Some(parent),
        });
    }
    // Never accept the secret itself as a command argument or print its input.
    let secret = match &args.root_key {
        Some(path) => matching_root(read_secret(path)?, trust)?,
        None => profile_root(ctx, trust, true)?,
    };
    Ok(Signer {
        secret,
        parent: None,
    })
}

/// The selected profile's root private key from the profile keystore,
/// checked against the profile's pinned root. `root_key_option` says
/// whether the command also accepts `--root-key`, for the hint.
fn profile_root(
    ctx: &Ctx,
    trust: &ProfileTrust,
    root_key_option: bool,
) -> Result<zeroize::Zeroizing<[u8; 32]>> {
    let stored = aster_keystore::KeyStore::open(&ctx.home)?
        .get(&trust.name)?
        .ok_or_else(|| crate::root_key_missing(&trust.name, root_key_option))?;
    matching_root(zeroize::Zeroizing::new(*stored.as_bytes()), trust)
}

fn matching_root(
    secret: zeroize::Zeroizing<[u8; 32]>,
    trust: &ProfileTrust,
) -> Result<zeroize::Zeroizing<[u8; 32]>> {
    if ax_runtime::sdk::SecretKey::from_bytes(*secret)
        .public_key()
        .to_bytes()
        != trust.root
    {
        return Err(Error::new(
            ErrorKind::Denied,
            "root key does not match the selected profile",
        ));
    }
    Ok(secret)
}

fn read_secret(path: &Path) -> Result<zeroize::Zeroizing<[u8; 32]>> {
    let text = zeroize::Zeroizing::new(read_bounded(path, 128, true)?);
    let secret = aster_keystore::RootSecret::from_hex(
        std::str::from_utf8(&text).map_err(|_| Error::usage("key file must contain a hex seed"))?,
    )
    .map_err(|_| Error::usage("key file must contain exactly 64 hex characters"))?;
    Ok(zeroize::Zeroizing::new(*secret.as_bytes()))
}

/// Pick the expiry and enforce the sizing rule for links the root renews:
/// `lifetime >= 2C + R` (margin M = C), or 7 days when C is unset.
fn expiry(args: &LifetimeArgs, now: u64, root_renewed: bool, trust: &ProfileTrust) -> Result<u64> {
    let minimum = root_renewed.then(|| match trust.cadence {
        Some(cadence) => cadence.saturating_mul(2).saturating_add(trust.replication),
        None => UNSET_CADENCE_MINIMUM,
    });
    let lifetime = match (args.expires_at, &args.expires_in) {
        (Some(at), _) => at.saturating_sub(now),
        (None, Some(duration)) => parse_duration(duration)?,
        (None, None) => minimum.unwrap_or(DEFAULT_LEAF_LIFETIME),
    };
    if lifetime == 0 {
        return Err(Error::usage("the credential would already be expired"));
    }
    if lifetime > MAX_LINK_LIFETIME {
        return Err(Error::usage(format!(
            "lifetime exceeds the {} day maximum for any link",
            MAX_LINK_LIFETIME / DAY
        )));
    }
    if let Some(minimum) =
        minimum.filter(|minimum| lifetime < *minimum && !args.allow_short_lifetime)
    {
        let basis = match trust.cadence {
            Some(_) => "twice the profile's root_cadence plus replication_allowance",
            None => "7 days, because the profile declares no root_cadence",
        };
        return Err(Error::usage(format!(
            "lifetime {lifetime}s is shorter than {minimum}s ({basis}); the root may not renew it in time"
        ))
        .with_hint("lengthen the lifetime, set root_cadence, or pass --allow-short-lifetime"));
    }
    Ok(now + lifetime)
}

async fn issue_node(ctx: &Ctx, args: NodeArgs, now: u64) -> Result<IssuedReport> {
    let trust = profile_trust(ctx)?;
    let signer = signer(ctx, &trust, &args.signer)?;
    let subject = parse_key(&args.subject, "subject")?;
    let registration = if args.persistent {
        Registration::Persistent
    } else {
        Registration::Ephemeral
    };
    // Only a persistent, root-issued credential waits for the root to
    // promote it; an issuer renews its own leaves.
    let root_renewed = args.persistent && signer.parent.is_none();
    if args.observe.observations_namespace.is_some()
        && (!args.persistent || signer.parent.is_none())
    {
        return Err(Error::usage(
            "only an issuer (--signer/--parent) publishes an observation, and only of a --persistent credential",
        ));
    }
    let expires_at = expiry(&args.lifetime, now, root_renewed, &trust)?;
    let attributes: BTreeMap<String, TypedAttribute> = match args.attributes {
        Some(path) => {
            AdmissionClaims::parse_attributes_json(&read_bounded(&path, 16 * 1024, false)?)
                .map_err(|_| Error::usage("attributes must be a JSON object of typed values"))?
        }
        None => BTreeMap::new(),
    };
    let claims = AdmissionClaims {
        scopes: Some(args.scope.into_iter().collect()),
        tags: Some(args.tag.into_iter().collect()),
        attributes: Some(attributes),
    };
    let request = EnrollmentIssueRequest {
        subject,
        audience: Audience::One(args.audience.clone()),
        not_before: args.not_before,
        expires_at,
        claims,
        registration,
    };
    let signing_key = ax_runtime::sdk::SecretKey::from_bytes(*signer.secret);
    // A delegated issuer signs under its delegation chain; the library checks
    // the request against that delegation's grant (GAP-5).
    let issued = match &signer.parent {
        Some(parent) => enrollment::issue_delegated_credential(&signing_key, parent, &request, now),
        None => enrollment::issue_credential(&signing_key, &request, now),
    }
    .map_err(|e| Error::usage(format!("cannot issue enrollment credential: {e}")))?;
    let (chain, credential_id) = (issued.chain(), issued.credential_id());
    let verified = enrollment::verify_credential_offline(&enrollment::OfflineVerification {
        root: trust.root,
        audience: &args.audience,
        chain,
        subject,
        now: now.max(args.not_before.unwrap_or(now)),
    })
    .map_err(|e| {
        Error::new(
            ErrorKind::Denied,
            format!("issued credential does not verify against the profile root: {e}"),
        )
    })?;
    let issuers: Vec<String> = verified
        .evidence()
        .issuers
        .iter()
        .map(hex::encode)
        .collect();
    write_new(&args.out, credential_id, chain)?;
    let observation = observe::publish_issued(
        ctx,
        &args.observe,
        &args.audience,
        &signer.secret,
        &subject,
        chain,
        now,
    )
    .await?;
    Ok(IssuedReport {
        observation,
        kind: "enrollment",
        root: hex::encode(trust.root),
        subject: hex::encode(subject),
        audience: args.audience,
        credential_id: Some(credential_id.into()),
        issuers,
        registration: Some(registration),
        expires_at,
        credential_file: args.out,
        registered: false,
    })
}

fn issue_delegate(ctx: &Ctx, args: DelegateArgs, now: u64) -> Result<IssuedReport> {
    let trust = profile_trust(ctx)?;
    let signer = signer(ctx, &trust, &args.signer)?;
    let subject = parse_key(&args.subject, "subject")?;
    // Only the root renews a delegation, so it must outlive missed windows.
    let expires_at = expiry(&args.lifetime, now, true, &trust)?;
    let mut audiences: BTreeSet<String> = args.child_audience.into_iter().collect();
    audiences.insert(args.audience.clone());
    let grant = json!({"may_issue":if args.max_depth>0 {vec!["delegation","enrollment"]} else {vec!["enrollment"]},
        "audiences":audiences,"scopes":args.scope,"tags":args.tag,"attribute_keys":args.attribute_key,
        "max_child_lifetime":parse_duration(&args.max_child_lifetime)?,"max_depth":args.max_depth,
        "subjects":null,"operations":[],"mandatory":[],"may_register":args.may_register});
    let issued = ax_runtime::sdk::delegation::issue_delegation(&DelegationRequest {
        kind: LinkKind::Delegation,
        signer: ax_runtime::sdk::SecretKey::from_bytes(*signer.secret),
        parent: signer.parent,
        subject,
        audience: ax_runtime::sdk::enrollment::Audience::One(args.audience.clone()),
        grant,
        issued_at: now,
        not_before: None,
        expires_at,
    })
    .map_err(|e| Error::usage(format!("cannot issue delegation: {e}")))?;
    let issuers = vec![hex::encode(
        ax_runtime::sdk::SecretKey::from_bytes(*signer.secret)
            .public_key()
            .to_bytes(),
    )];
    let (digest, chain) = (&issued.digest, &issued.chain);
    write_new(&args.out, digest, chain)?;
    Ok(IssuedReport {
        kind: "delegation",
        root: hex::encode(trust.root),
        subject: hex::encode(subject),
        audience: args.audience,
        credential_id: None,
        issuers,
        registration: None,
        expires_at,
        credential_file: args.out,
        registered: false,
        observation: None,
    })
}
