//! Live source publication. Push publishes from the client daemon; pull
//! publishes from the runner's TransferService with the receiver role flipped.
use crate::workspace_host::{
    PortalHost, PublishRequest, read_json, save_json, source_scope as scope,
};
use anyhow::{Context, Result, ensure};
use ax_workspace::{live::LiveReference, transfer};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::sync::Arc;

#[derive(Serialize, Deserialize)]
struct PublicationRecord {
    request: PublishRequest,
    receiver: String,
    identity: Option<LiveReference>,
}
pub(crate) fn validate(host: &PortalHost, receiver: &str, request: PublishRequest) -> Result<()> {
    let id = uuid::Uuid::parse_str(&request.id)?;
    let record: PublicationRecord = read_json(
        &host
            .state
            .join("live-publications")
            .join(format!("{id}.json")),
    )?;
    ensure!(
        record.request == request && record.receiver == receiver,
        "transfer ID conflicts with existing publication"
    );
    Ok(())
}
pub(crate) async fn publish(
    host: Arc<PortalHost>,
    receiver: String,
    request: PublishRequest,
    write: bool,
) -> Result<Value> {
    let lock = host.publication.clone().lock_owned().await;
    // The task retains reservation and publication ownership after a local disconnect.
    tokio::spawn(publish_owned(host, receiver, request, write, lock)).await?
}
async fn publish_owned(
    host: Arc<PortalHost>,
    receiver: String,
    request: PublishRequest,
    write: bool,
    _publication: tokio::sync::OwnedMutexGuard<()>,
) -> Result<Value> {
    let published = publish_locked(&host, receiver, request, write).await;
    // A failed attempt records no publication on the engine it may have opened.
    host.release_unused_sources().await;
    published
}
async fn publish_locked(
    host: &PortalHost,
    receiver: String,
    request: PublishRequest,
    write: bool,
) -> Result<Value> {
    host.reader(&request.tree, &receiver).await?;
    if write {
        host.writer(&request.tree, &host.node_id).await?;
    }
    let id = uuid::Uuid::parse_str(&request.id)?;
    // Resolve the source spelling to its true location: macOS `/tmp` is a
    // symlink to `/private/tmp`, and a request may arrive with any spelling.
    // The overlap check and engine open use the resolved form; the request
    // itself keeps the caller's spelling for scope hashing and record
    // equality across publish/retire calls.
    let canonical = request.source.canonicalize()?;
    ensure!(
        !canonical.starts_with(&host.state) && !host.state.starts_with(&canonical),
        "source overlaps private broker state"
    );
    let path = host
        .state
        .join("live-publications")
        .join(format!("{id}.json"));
    if let Some((old, reference, _, _)) = host.live_publications.lock().await.get(&request.id) {
        ensure!(
            old == &request && reference.receiver == ax_workspace::live::node_bytes(&receiver)?,
            "transfer ID conflicts with existing publication"
        );
        return Ok(
            json!({"adapter":"portal-transfer","source_capture_api":"live","live":reference}),
        );
    }
    if path.try_exists()? {
        let old: PublicationRecord = read_json(&path)?;
        ensure!(
            old.request == request && old.receiver == receiver,
            "transfer ID conflicts with existing publication"
        );
        anyhow::bail!(
            "live source session ended; inspect the retained transfer/job before starting a new transfer ID"
        );
    }
    // An old immutable-capture operation must never become a live request.
    ensure!(
        !host
            .state
            .join("published")
            .join(format!("{id}.json"))
            .try_exists()?,
        "transfer ID belongs to an earlier capture; recover its original outcome"
    );
    let scope = scope(&request, ax_workspace::live::node_bytes(&receiver)?);
    let mut engines = host.sources.lock().await;
    let engine = if let Some(engine) = engines.get(&scope) {
        engine.clone()
    } else {
        let state = host.state.join("source-engines").join(&scope);
        let engine = ax_workspace::wait(host.context.source(
            state.to_str().context("source state path is not UTF-8")?,
            canonical.to_str().context("source path is not UTF-8")?,
            &receiver,
        )?)
        .await?;
        engines.insert(scope, engine.clone());
        engine
    };
    drop(engines);
    let durable = request.durability == crate::workspace_host::TransferDurability::Durable;
    let destination_root = request
        .destination_root
        .context("receiver preparation missing")?;
    let digest: [u8; 32] = Sha256::digest(serde_json::to_vec(&(&receiver, &request))?).into();
    let record = PublicationRecord {
        request: request.clone(),
        receiver: receiver.to_owned(),
        identity: None,
    };
    // The host reservation survives even if the SDK or host binding fails.
    save_json(&path, &record)?;
    let bind_path = path.with_extension("identity.json");
    let operation =
        engine.publish_live(json!({"operation":request.id,"host_request_digest":digest,
        "selection":request.selection(),"durable":durable,"strict":false,"source_node":host.node_id,
        "caller":host.node_id,"destination_root":destination_root,"audit":durable}))?;
    let publication = tokio::task::spawn_blocking(move || -> Result<_> {
        Ok(operation.wait_with(|notice| {
            Ok(match notice {
                transfer::Notice::Progress(_) => transfer::Reply::Continue,
                transfer::Notice::Bind { binding, .. } => match save_json(&bind_path, binding) {
                    Ok(()) => transfer::Reply::Approve,
                    Err(error) => transfer::Reply::Reject(error.to_string()),
                },
                transfer::Notice::Capacity { .. } => transfer::Reply::Reject(
                    "source publication unexpectedly requested capacity".into(),
                ),
            })
        })?)
    })
    .await??;
    let mut raw = publication.reference()?.clone();
    raw.as_object_mut()
        .context("native live reference must be an object")?
        .remove("kind");
    let reference: LiveReference = serde_json::from_value(raw)?;
    save_json(
        &path,
        &PublicationRecord {
            identity: Some(reference.clone()),
            ..record
        },
    )?;
    ax_workspace::wait(publication.register(&host.catalog)?).await?;
    let timings = publication.details()["stats"].clone();
    host.live_publications.lock().await.insert(
        request.id.clone(),
        (request, reference.clone(), publication, write),
    );
    Ok(
        json!({"adapter":"portal-transfer","source_capture_api":"live","live":reference,"source_timings_us":timings}),
    )
}
pub(crate) async fn retire(host: &PortalHost, receiver: &str, id: &str) -> Result<()> {
    let _publication = host.publication.lock().await;
    let entry = host.live_publications.lock().await.get(id).cloned();
    if let Some((request, reference, publication, _)) = entry {
        ensure!(
            reference.receiver == ax_workspace::live::node_bytes(receiver)?,
            "source publication belongs to another receiver"
        );
        ax_workspace::wait(publication.close()?).await?;
        let scope = scope(&request, reference.receiver);
        if let Some(engine) = host.sources.lock().await.get(&scope).cloned() {
            ax_workspace::wait(engine.retire(id)?).await?;
        }
        host.live_publications.lock().await.remove(id);
        // The publication owner pins its engine's native state; drop it first.
        drop(publication);
        host.release_unused_sources().await;
    }
    Ok(())
}
