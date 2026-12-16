//! Explicit root-author publication; never substitute newest-writer Docs queries.
use crate::enrollment_publish::Writer;
use crate::exec_protocol::identity;
use aster_cli_kit::{Ctx, Error, ErrorKind, Result};
use aster_exec::policy::{ExecGrantV1, GrantStatusV1, MAX_GRANT_BYTES, grant_key};
use ax_runtime::sdk::{Doc, NodeId, ShareMode};
use clap::Args;
use serde_json::json;
use std::{
    path::{Path, PathBuf},
    time::{Duration, SystemTime, UNIX_EPOCH},
};

#[derive(Debug, Args)]
pub(crate) struct PublishArgs {
    /// Complete ExecGrantV1 JSON; grant requires active, revoke requires revoked
    #[arg(long)]
    pub file: PathBuf,
    /// Pinned policy namespace public ID (64 lowercase hex characters)
    #[arg(long)]
    pub namespace: String,
    /// Owner-only file containing the namespace write secret as 64 hex characters
    #[arg(long)]
    pub namespace_secret_file: PathBuf,
    /// Expected audience; must equal the record and target service configuration
    #[arg(long)]
    pub audience: String,
    /// Policy replicas to reconcile before publication (required; every replica must sync)
    #[arg(long, required = true)]
    pub peer: Vec<String>,
}
pub(crate) use crate::files::read_bounded as bounded;
fn validate(grant: &ExecGrantV1, root: &str, audience: &str, revoked: bool) -> Result<Vec<u8>> {
    // A node identity, or a user principal (`iss|sub`) forwarded by a gateway.
    let caller = aster_exec::policy::grant_subject(&grant.caller).ok_or_else(|| {
        Error::usage("caller must be a node identity or a user principal (iss|sub)")
    })?;
    let target = identity(&grant.target)?;
    identity(&grant.issuer)?;
    let expected = if revoked {
        GrantStatusV1::Revoked
    } else {
        GrantStatusV1::Active
    };
    if grant.version != 1
        || grant.issuer != root
        || grant.audience != audience
        || audience.is_empty()
        || grant.revision == 0
        || grant.status != expected
        || !grant.cancel_on_revocation
        || grant.account_alias.is_empty()
        || grant.account_alias.len() > 64
        || !grant
            .account_alias
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
        || grant.profiles.is_empty()
        || grant.profiles.len() > 32
        || grant.operations.is_empty()
        || grant.operations.len() > 6
        || grant.cwd_roots.is_empty()
        || grant.cwd_roots.len() > 32
        || grant.cwd_roots.iter().any(|p| !Path::new(p).is_absolute())
        || grant.max_output_bytes == 0
        || grant.issued_at > grant.expires_at.unwrap_or(u64::MAX)
        || grant
            .not_before
            .is_some_and(|nbf| grant.expires_at.is_some_and(|exp| nbf >= exp))
    {
        return Err(Error::usage(
            "grant context, status, scope or limits are invalid; supply an explicit v1 record matching the selected root, audience and operation",
        ));
    }
    Ok(grant_key(&caller, &target))
}
fn check_revision(old: Option<&ExecGrantV1>, new: &ExecGrantV1) -> Result<bool> {
    let Some(old) = old else { return Ok(true) };
    if old == new {
        return Ok(false);
    };
    if new.revision <= old.revision {
        return Err(Error::usage(
            "revision must increase; an existing revision may only be replayed with identical content",
        ));
    }
    if new.status == GrantStatusV1::Active
        && (old.status == GrantStatusV1::Revoked
            || old.expires_at.is_some_and(|exp| new.issued_at >= exp))
        && new.reauthorizes_revision != Some(old.revision)
    {
        return Err(Error::usage(
            "reactivation requires reauthorizes_revision equal to the previous denied revision",
        ));
    }
    Ok(true)
}

async fn write_grant(doc: &Doc, writer: &Writer, key: &[u8], grant: &ExecGrantV1) -> Result<bool> {
    let author = writer.id();
    let previous = doc
        .get_exact(author, key)
        .await?
        .map(|bytes| serde_json::from_slice::<ExecGrantV1>(&bytes))
        .transpose()?;
    if previous.is_none() && doc.entry_exists(author, key).await? {
        return Err(Error::new(
            ErrorKind::Denied,
            "root grant key has a deletion tombstone; restore an explicit revisioned denial before publishing",
        ));
    }
    let changed = check_revision(previous.as_ref(), grant)?;
    if changed {
        writer.put(doc, key, serde_json::to_vec(grant)?).await?;
    }
    Ok(changed)
}

/// Synchronize with every policy replica, wait for the exact root record's
/// content to be readable, then write. Never reads the predecessor from a
/// possibly stale local replica.
async fn reconcile_and_write(
    doc: &Doc,
    peers: &[NodeId],
    writer: &Writer,
    key: &[u8],
    grant: &ExecGrantV1,
    budget: Duration,
) -> Result<bool> {
    let author = writer.id();
    let deadline = tokio::time::Instant::now() + budget;
    doc.sync_with_timeout(peers, budget).await?;
    // Metadata sync can finish before the record's content arrives.
    while let Err(error) = doc.get_exact(author, key).await {
        if tokio::time::Instant::now() >= deadline {
            return Err(Error::new(
                ErrorKind::Unavailable,
                format!("current root grant record is not yet readable: {error}"),
            ));
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    write_grant(doc, writer, key, grant).await
}

pub(crate) async fn publish(ctx: &Ctx, args: PublishArgs, revoked: bool) -> Result<()> {
    let cfg = aster_config::load(&ctx.home)?;
    let profile = cfg.selected_profile_name(ctx.profile.as_deref());
    aster_config::validate_profile_name(&profile)?;
    let root = cfg
        .profiles
        .get(&profile)
        .and_then(|p| p.root_pubkey.as_ref())
        .ok_or_else(|| Error::new(ErrorKind::Denied, "selected profile has no root public key"))?;
    identity(root)?;
    let secret = aster_keystore::KeyStore::open(&ctx.home)?
        .get(&profile)?
        .ok_or_else(|| crate::root_key_missing(&profile, false))?;
    if secret.public_key_hex() != *root {
        return Err(Error::new(
            ErrorKind::Denied,
            "root private key does not match the selected profile",
        ));
    }
    let bytes = bounded(&args.file, MAX_GRANT_BYTES, false)?;
    let grant: ExecGrantV1 = serde_json::from_slice(&bytes)?;
    let key = validate(&grant, root, &args.audience, revoked)?;
    let namespace = identity(&args.namespace)?;
    let namespace_bytes = zeroize::Zeroizing::new(bounded(&args.namespace_secret_file, 128, true)?);
    let namespace_text = std::str::from_utf8(&namespace_bytes)
        .map_err(|_| Error::usage("namespace secret must contain hex"))?
        .trim();
    let namespace_secret = identity(namespace_text)?;
    if ax_runtime::sdk::NamespaceSecret::from_bytes(namespace_secret)
        .id()
        .to_bytes()
        != namespace
    {
        return Err(Error::new(
            ErrorKind::Denied,
            "namespace write secret does not match the pinned namespace",
        ));
    }
    let session = crate::enrollment_publish::Session::start_as(
        ctx,
        &args.namespace,
        &args.audience,
        &args.peer,
        None,
    )
    .await?;
    let doc = session
        .writable(&namespace, &args.namespace_secret_file)
        .await?;
    // The replicas by the node ids the session resolved: `--peer` may also be
    // an `aster1…` address or `<id>@<ip:port>`, which a sync does not take.
    let changed = reconcile_and_write(
        &doc,
        session.peers(),
        session.writer(),
        &key,
        &grant,
        Duration::from_secs(15),
    )
    .await?;
    let read_ticket = doc.share_with_addr(ShareMode::Read).await?;
    let publisher_node_id = session.node().id().into_string();
    // The existing publication session synchronizes every replica, serves the
    // content grace period and shuts its ephemeral node down on all paths.
    let synchronized = session.finish(vec![doc]).await.is_ok();
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|_| Error::usage("system clock precedes Unix epoch"))?
        .as_secs();
    let report = json!({
        "written": changed,
        "synchronized": synchronized,
        "namespace": args.namespace,
        "author": root,
        "key": String::from_utf8(key)?,
        "revision": grant.revision,
        "status": grant.status,
        "read_ticket": read_ticket,
        "replicas": args.peer,
        "publisher_node_id":publisher_node_id,
        "observed_at": now,
        "note": "Synchronization with replicas does not prove target authorization or cancellation; run exec check/status separately.",
    });
    ctx.emit_value(&serde_json::to_value(&report)?)?;
    if !synchronized {
        return Err(Error::new(
            ErrorKind::Unavailable,
            "grant was not synchronized with every policy replica; rerun the same command to retry",
        ));
    }
    Ok(())
}
