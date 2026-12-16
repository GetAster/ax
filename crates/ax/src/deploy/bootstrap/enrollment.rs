use super::*;
use crate::enrollment_publish::Writer;
use ax_runtime::authority::{
    AdmissionClaims, Audience, BindingStatus, NamespaceBindingV1, NamespacePurpose,
    NodeRegistrationStatus, NodeRegistrationV1, OBSERVER_GRANT_APP, OBSERVER_GRANT_PREFIX,
    OBSERVER_SCOPE, node_registration_key,
};
use ax_runtime::sdk::grants;
use ax_runtime::sdk::{AuthorId, Doc};

pub(super) fn observations(local: &Local) -> Result<zeroize::Zeroizing<[u8; 32]>> {
    let path = local.dir.join("observations.secret");
    if !path.exists() {
        if std::fs::read_dir(&local.dir)?.any(|entry| {
            entry.is_ok_and(|e| e.file_name().to_string_lossy().starts_with("observer-"))
        }) {
            return Err(Error::new(
                ErrorKind::Denied,
                "observations namespace secret is missing; restore it before redeploying",
            ));
        }
        aster_keystore::write_secret_file(
            &path,
            &zeroize::Zeroizing::new(hex::encode(
                aster_keystore::RootSecret::generate()?.as_bytes(),
            )),
        )?;
    }
    let bytes = zeroize::Zeroizing::new(crate::files::read_bounded(&path, 128, true)?);
    Ok(zeroize::Zeroizing::new(identity(
        std::str::from_utf8(&bytes)?.trim(),
    )?))
}

/// The root's current record at `key`. A record's content can arrive after
/// its entry, so an unreadable entry is retried within a deadline.
async fn published(doc: &Doc, author: &AuthorId, key: &[u8]) -> Result<Option<Vec<u8>>> {
    let deadline = tokio::time::Instant::now() + Duration::from_secs(15);
    loop {
        match doc.get_exact(author, key).await {
            Ok(value) => return Ok(value),
            Err(e) if tokio::time::Instant::now() >= deadline => return Err(e.into()),
            Err(_) => tokio::time::sleep(Duration::from_millis(50)).await,
        }
    }
}

async fn ensure_record(doc: &Doc, writer: &Writer, key: Vec<u8>, expected: Vec<u8>) -> Result<()> {
    let author = writer.id();
    let previous = published(doc, author, &key).await?;
    if let Some(previous) = previous {
        if previous != expected {
            return Err(Error::new(
                ErrorKind::Denied,
                "observation policy differs from bootstrap; refusing to overwrite an owner change or revocation",
            ));
        }
    } else {
        if doc.entry_exists(author, key.clone()).await? {
            return Err(Error::new(
                ErrorKind::Denied,
                "observation policy was deleted; explicit reauthorization is required",
            ));
        }
        writer.put(doc, key, expected).await?;
    }
    Ok(())
}

/// Root registrations for the deployed runner and the owner's caller node.
///
/// The credentials a deployment issues last seven days and are never renewed.
/// A root registration has no expiry and is evaluated before any credential,
/// so the runner and the owner's broker keep admitting each other after the
/// credentials lapse, until the owner revokes the registration. The claims
/// equal the credentials': the observer scope for a runner, none for the
/// caller, so neither gains authority from being registered.
///
/// `fleet` is the owner's publication store reconciled with the runner, so it
/// holds the newest record either of them knows. A record found there is left
/// as published and synchronization delivers it; only a subject with no
/// record at all gets revision 1. A revoked node is never readmitted here.
pub(super) async fn register(
    local: &Local,
    fleet: &Doc,
    writer: &Writer,
    host: &str,
) -> Result<()> {
    let author = writer.id();
    let caller = local.caller.public_key_hex();
    for (subject, runner) in [(host, true), (caller.as_str(), false)] {
        let key = node_registration_key(&identity(subject)?)?;
        if let Some(bytes) = published(fleet, author, &key).await? {
            let record: NodeRegistrationV1 = serde_json::from_slice(&bytes).map_err(|_| {
                Error::new(
                    ErrorKind::Denied,
                    format!("the published registration of {subject} is unreadable; refusing to replace it"),
                )
            })?;
            if record.status != NodeRegistrationStatus::Active {
                return Err(Error::new(
                    ErrorKind::Denied,
                    format!(
                        "the registration of {subject} is revoked; deployment does not restore it"
                    ),
                )
                .with_hint("readmit the node explicitly with `ax enroll reauthorize`"));
            }
            // An owner's record stays as published, but only a record for
            // this node and audience with no time limit keeps it admitted.
            if record.subject != subject
                || record.issuer != local.root.public_key_hex()
                || !match &record.audience {
                    Audience::One(value) => *value == local.audience,
                    Audience::Many(values) => values.contains(&local.audience),
                }
            {
                return Err(Error::new(
                    ErrorKind::Denied,
                    format!(
                        "the published registration of {subject} names another node, root or audience; refusing to replace it"
                    ),
                ));
            }
            if record
                .not_before
                .is_some_and(|start| start > now().unwrap_or(0))
                || record.expires_at.is_some()
            {
                return Err(Error::new(
                    ErrorKind::Denied,
                    format!("the registration of {subject} is limited in time by its owner; deployment does not replace it"),
                )
                .with_hint("revoke it and readmit the node with `ax enroll reauthorize` to publish one without a time limit"));
            }
            continue;
        }
        if fleet.entry_exists(author, key.clone()).await? {
            return Err(Error::new(
                ErrorKind::Denied,
                format!(
                    "the registration of {subject} was deleted; explicit reauthorization is required"
                ),
            ));
        }
        let record = serde_json::to_vec(&NodeRegistrationV1 {
            version: 1,
            issuer: local.root.public_key_hex(),
            subject: subject.to_owned(),
            audience: Audience::One(local.audience.clone()),
            revision: 1,
            // Two records at one revision must be identical, or native
            // rejects the registration outright. A fixed issue time makes
            // every deployment's revision 1 for a subject the same bytes,
            // even one that could not see an earlier copy.
            issued_at: 0,
            not_before: None,
            expires_at: None,
            status: NodeRegistrationStatus::Active,
            claims: AdmissionClaims {
                scopes: runner.then(|| [OBSERVER_SCOPE.to_owned()].into()),
                ..Default::default()
            },
            mandatory: vec![],
            reauthorizes_revision: None,
            reason: None,
        })?;
        writer.put(fleet, key, record).await?;
    }
    Ok(())
}

pub(super) async fn publish(
    local: &Local,
    node: &ax_runtime::sdk::Node,
    fleet: &Doc,
    writer: &Writer,
    host: &str,
) -> Result<String> {
    let secret = observations(local)?;
    let namespace = ax_runtime::sdk::NamespaceSecret::from_bytes(*secret)
        .id()
        .to_bytes();
    let record = NamespaceBindingV1 {
        version: 1,
        issuer: local.root.public_key_hex(),
        namespace: hex::encode(namespace),
        purpose: NamespacePurpose::Observations,
        read_scopes: Default::default(),
        write_scopes: [OBSERVER_SCOPE.to_owned()].into(),
        revision: 1,
        status: BindingStatus::Active,
    };
    // The library derives the key and checks the record it would store
    // (aster_root_record via NamespaceBindingV1::to_root_record).
    let binding = record.to_root_record()?;
    ensure_record(fleet, writer, binding.key, binding.bytes).await?;
    let recipient = ax_runtime::sdk::NodeId::from_hex(host);
    let key = grants::grant_key(OBSERVER_GRANT_PREFIX, &recipient)?;
    let path = local.dir.join(format!("observer-{host}.grant"));
    let record = if path.exists() {
        crate::files::read_bounded(&path, 65536, true)?
    } else {
        let granter = ax_runtime::sdk::NodeId::from_hex(local.root.public_key_hex());
        let envelope = grants::seal_namespace_grant(
            &grants::GrantContext {
                app: OBSERVER_GRANT_APP,
                granter: &granter,
                recipient: &recipient,
                resource: &namespace,
                path: &key,
                role: "write",
            },
            &grants::NamespaceCapability::Write(ax_runtime::sdk::NamespaceSecret::from_bytes(
                *secret,
            )),
        )?;
        let bytes = grants::GrantRecord::active("write", 1, envelope).encode()?;
        save(&path, &bytes)?;
        bytes
    };
    ensure_record(fleet, writer, key.into_bytes(), record).await?;
    let observations = node
        .docs()
        .open_or_import_write_namespace(ax_runtime::sdk::NamespaceSecret::from_bytes(*secret))
        .await?;
    observations.start_sync(&[]).await?;
    Ok(hex::encode(namespace))
}
