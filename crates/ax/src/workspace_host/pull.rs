//! Client-side pull reception: the runner publishes the live source and this
//! host receives it, then records the outcome locally. Mirrors the runner's
//! TransferService roles with the machines swapped; no execution binding runs
//! on the client.
use super::completion::{ActiveTransfer, MAX_WAIT, WaitOutcome, finish_transfer, wait_terminal};
use super::receivers::ReceiverCache;
use super::*;
use crate::workspace_host::PullRequest;
use ax_workspace::live::{DestinationRoot, LiveReference};
use base64::{Engine, engine::general_purpose::STANDARD};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::collections::BTreeMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

#[derive(Clone)]
pub(crate) struct PullService {
    portal: Arc<PortalHost>,
    active: Arc<Mutex<BTreeMap<String, ActiveTransfer>>>,
    prepared: Arc<Mutex<BTreeMap<String, PreparedRoot>>>,
    engines: ReceiverCache,
}
#[derive(Clone, Serialize, Deserialize)]
struct Record {
    caller: String,
    request: PullRequest,
    status: Value,
}
struct PreparedRoot {
    caller: String,
    request: PullRequest,
    root: Arc<DestinationRoot>,
    created: std::time::Instant,
}
fn intent(request: &PullRequest) -> PullRequest {
    let mut request = request.clone();
    request.manifest.clear();
    request.live = None;
    request
}
fn check_pull_destination(destination: &std::path::Path, state: &std::path::Path) -> Result<()> {
    let relation = if destination == state {
        "is"
    } else if destination.starts_with(state) {
        "is inside"
    } else if state.starts_with(destination) {
        "contains"
    } else {
        return Ok(());
    };
    anyhow::bail!(
        "pull destination {destination:?} {relation} broker private state {state:?}; use a separate local project directory"
    )
}
impl PullService {
    pub(crate) fn new(portal: Arc<PortalHost>) -> Self {
        Self {
            portal,
            active: Arc::new(Mutex::new(BTreeMap::new())),
            prepared: Arc::new(Mutex::new(BTreeMap::new())),
            engines: ReceiverCache::default(),
        }
    }
    fn caller(&self) -> String {
        self.portal.node_id.clone()
    }
    /// Authorizes the live reference for reception. The publication's source
    /// and caller are the publishing runner (`request.source_node`); this
    /// host's identity is only ever checked as the receiver.
    fn binding(
        &self,
        reference: &LiveReference,
        request: &PullRequest,
        root: (u64, u64),
    ) -> Result<()> {
        reference
            .authorize(
                uuid::Uuid::parse_str(&request.id)?,
                &request.source_node,
                self.portal.node_id.as_str(),
                root,
                request.durability == TransferDurability::Durable,
            )
            .map_err(Into::into)
    }
    fn path(&self, id: &str) -> Result<std::path::PathBuf> {
        ensure!(
            uuid::Uuid::parse_str(id)?.to_string() == id,
            "transfer ID must be a canonical UUID"
        );
        Ok(self
            .portal
            .state
            .join("pull-transfers")
            .join(format!("{id}.json")))
    }
    /// Whether a retained or active pull record exists for this ID.
    pub(crate) async fn has(&self, id: &str) -> bool {
        self.active.lock().await.contains_key(id)
            || self
                .path(id)
                .is_ok_and(|path| path.try_exists().unwrap_or(false))
    }
    /// Dispatch one local pull operation from the daemon.
    pub(crate) async fn call(&self, method: &str, request: Value) -> Result<Value> {
        match method {
            "prepare" => self.prepare(serde_json::from_value(request)?).await,
            "plan" | "receive" => {
                self.start(serde_json::from_value(request)?, method == "plan")
                    .await
            }
            "status" => {
                self.status(
                    request["id"]
                        .as_str()
                        .ok_or_else(|| anyhow::anyhow!("transfer ID missing"))?,
                )
                .await
            }
            "wait" => {
                self.wait(
                    request["id"]
                        .as_str()
                        .ok_or_else(|| anyhow::anyhow!("transfer ID missing"))?,
                    request["timeout_ms"]
                        .as_u64()
                        .unwrap_or(MAX_WAIT.as_millis() as u64),
                )
                .await
            }
            _ => anyhow::bail!("unknown pull operation"),
        }
    }
    async fn prepare(&self, request: PullRequest) -> Result<Value> {
        ensure!(
            request.live.is_none() && request.manifest.is_empty(),
            "preparation accepts destination intent only"
        );
        let path = self.path(&request.id)?;
        if path.try_exists()? {
            let record: Record = read_json(&path)?;
            ensure!(
                record.caller == self.caller() && intent(&record.request) == request,
                "pull ID conflicts with retained request"
            );
            return Ok(
                json!({"status":self.status(&request.id).await?,"destination_root":record.request.live.as_ref().map(|r|r.destination_root)}),
            );
        }
        let mut prepared = self.prepared.lock().await;
        prepared.retain(|_, r| r.created.elapsed() < std::time::Duration::from_secs(300));
        if let Some(old) = prepared.get(&request.id) {
            ensure!(
                old.caller == self.caller() && old.request == request,
                "pull ID conflicts with destination preparation"
            );
            old.root.validate()?;
            return Ok(json!({"destination_root":old.root.identity}));
        }
        ensure!(
            prepared.len() < 64,
            "too many pending pull destination preparations"
        );
        let destination = std::path::PathBuf::from(&request.destination);
        check_pull_destination(&destination, &self.portal.state)?;
        let root = Arc::new(
            tokio::task::spawn_blocking(move || DestinationRoot::open(&destination)).await??,
        );
        let identity = root.identity;
        prepared.insert(
            request.id.clone(),
            PreparedRoot {
                caller: self.caller(),
                request,
                root,
                created: std::time::Instant::now(),
            },
        );
        Ok(json!({"destination_root":identity}))
    }
    async fn authorize(&self, request: &PullRequest) -> Result<()> {
        self.path(&request.id)?;
        self.portal
            .reader(&request.tree, &request.source_node)
            .await
    }
    async fn start(&self, request: PullRequest, dry_run: bool) -> Result<Value> {
        self.authorize(&request).await?;
        let manifest = if request.live.is_none() {
            let bytes = STANDARD.decode(&request.manifest)?;
            ensure!(
                bytes.len() <= CONTROL_LIMIT / 2,
                "manifest exceeds control limit"
            );
            Some(request.manifest.clone())
        } else {
            None
        };
        if dry_run {
            let manifest =
                manifest.ok_or_else(|| anyhow::anyhow!("pull dry run requires a manifest"))?;
            let planned =
                ax_workspace::wait(self.portal.context.plan(&manifest, &request.destination)?)
                    .await?;
            let destination = PathBuf::from(&request.destination);
            let free_bytes = tokio::task::spawn_blocking(move || {
                ax_workspace::HostCapacity.available(&destination)
            })
            .await??
            .available_bytes;
            return Ok(
                json!({"id":request.id,"state":"planned","destination":request.destination,"free_bytes":free_bytes,"changes":planned["changes"]}),
            );
        }
        let path = self.path(&request.id)?;
        let caller = self.caller();
        let mut active = self.active.lock().await;
        if let Some(old) = active.get(&request.id) {
            let previous: Record = read_json(&path)?;
            ensure!(
                previous.caller == caller && previous.request == request,
                "pull ID conflicts with existing request"
            );
            return Ok(old.status.clone());
        }
        if path.try_exists()? {
            let previous: Record = read_json(&path)?;
            ensure!(
                previous.caller == caller && previous.request == request,
                "pull ID conflicts with existing request"
            );
            let mut status = previous.status;
            if status["state"] == "receiving" {
                status["state"] = json!("interrupted");
            }
            return Ok(status);
        }
        let status = json!({"id": request.id, "state": "receiving", "destination": request.destination, "started_at_ms": now_ms(), "fetched_payload_bytes": 0});
        save_json(
            &path,
            &Record {
                caller: caller.clone(),
                request: request.clone(),
                status: status.clone(),
            },
        )?;
        active.insert(request.id.clone(), ActiveTransfer::new(status.clone()));
        let service = self.clone();
        tokio::spawn(async move {
            let outcome = service.receive(&caller, &request).await;
            let status = match outcome {
                Ok(value) => value,
                Err(failure) => {
                    let mut status = service
                        .active
                        .lock()
                        .await
                        .get(&request.id)
                        .map(|active| active.status.clone())
                        .unwrap_or_else(|| json!({"id":request.id}));
                    status["state"] = json!("failed");
                    status["error"] = json!(failure.to_string());
                    status
                }
            };
            let retained = save_json(
                &path,
                &Record {
                    caller,
                    request: request.clone(),
                    status: status.clone(),
                },
            );
            finish_transfer(&service.active, &request.id, status, retained).await;
        });
        Ok(status)
    }
    async fn receive(&self, caller: &str, request: &PullRequest) -> Result<Value> {
        let started = std::time::Instant::now();
        let reference = request
            .live
            .as_ref()
            .ok_or_else(|| anyhow::anyhow!("live reference missing"))?;
        let root = {
            let mut prepared = self.prepared.lock().await;
            let old = prepared
                .get(&request.id)
                .ok_or_else(|| anyhow::anyhow!("prepare pull destination before publication"))?;
            ensure!(
                old.caller == caller && old.request == intent(request),
                "pull request differs from destination preparation"
            );
            old.root.validate()?;
            self.binding(reference, request, old.root.identity)?;
            prepared
                .remove(&request.id)
                .expect("checked preparation")
                .root
        };
        let journal = execution_journal(&self.portal.context, &self.portal.state)?;
        let engine = self.engines.acquire(&journal, &root.path).await?;
        let connection = self.portal.connection(&request.source_node).await?;
        let bytes = Arc::new(AtomicU64::new(0));
        let observed = bytes.clone();
        let prepared = ax_workspace::direct::prepare(
            ax_workspace::PublishedInput::from_authorized_reference(
                uuid::Uuid::parse_str(&request.id)?,
                reference.native_reference()?,
            ),
            ax_workspace::direct::ReceivePaths {
                destination: root.path.clone(),
                journal,
                inventory: inventory_path(&self.portal.state, &root.path, "pull-receiver")?,
                receiver: engine.receiver(),
            },
            request.source_node.clone(),
            self.portal.node_id.clone(),
            request.durability.sdk(),
            move |event| {
                let _keep_alive = &engine;
                if let Some(payload) = event["payload_bytes"].as_u64() {
                    observed.store(payload, Ordering::Release);
                }
            },
        )
        .await?;
        // The worker owns the dialed connection until the receive ends.
        let operation =
            prepared.start(ax_workspace::direct::ReceiveTransport::Forward(connection))?;
        let cancellation = operation.cancellation_flag();
        let (_access, operation) = self
            .portal
            .track_receive(&request.tree, &request.source_node, false, operation)
            .await?;
        let wait = operation.finish();
        tokio::pin!(wait);
        let outcome = loop {
            tokio::select! {
                outcome=&mut wait=>break outcome?,
                _=tokio::time::sleep(std::time::Duration::from_millis(200))=>{
                    if let Err(error)=self.authorize(request).await {
                        cancellation.store(true,Ordering::Release);let _=wait.await;return Err(error);
                    }
                    if let Some(active)=self.active.lock().await.get_mut(&request.id){active.status["fetched_payload_bytes"]=json!(bytes.load(Ordering::Acquire));}
                }
            }
        };
        root.validate()?;
        self.authorize(request).await?;
        let stats = outcome.stats();
        Ok(
            json!({"id":request.id,"state":"complete","destination":request.destination,"adapter":"portal-transfer","engine":"live",
            "durability":request.durability,"audited":reference.audit,"fetched_payload_bytes":stats["payload_bytes"],
            "reused_bytes":stats["delta_copied_bytes"],"delivered_paths":stats["delivered_paths"],"metadata_reused_paths":stats["metadata_reused_paths"],
            "delta_paths":stats["delta_paths"],"delta_copied_bytes":stats["delta_copied_bytes"],"delta_basis_bytes":stats["delta_basis_bytes"],
            "delta_cached_bases":stats["delta_cached_bases"],"delta_skipped_fast_link":stats["delta_skipped_fast_link"],
            "elapsed_ms":started.elapsed().as_millis() as u64,
            "payload_bytes_per_second":stats["payload_bytes"].as_u64().unwrap_or(0) as f64/started.elapsed().as_secs_f64().max(0.001)}),
        )
    }
    async fn status_value(&self, id: &str) -> Result<Value> {
        let active = self.active.lock().await;
        let record: Record = read_json(&self.path(id)?)?;
        ensure!(
            record.caller == self.caller(),
            "pull transfer belongs to another caller"
        );
        if let Some(value) = active.get(id) {
            return Ok(value.status.clone());
        }
        let mut status = record.status;
        if status["state"] == "receiving" {
            status["state"] = json!("interrupted");
        }
        Ok(status)
    }
    async fn status(&self, id: &str) -> Result<Value> {
        self.status_value(id).await
    }
    async fn wait(&self, id: &str, timeout_ms: u64) -> Result<Value> {
        ensure!(
            timeout_ms > 0 && timeout_ms <= MAX_WAIT.as_millis() as u64,
            "wait timeout must be between 1 and 20000 milliseconds"
        );
        let subscription = {
            // Registration and removal share this lock. Completion either
            // leaves a live watch subscription or an already-retained outcome.
            let active = self.active.lock().await;
            let record: Record = read_json(&self.path(id)?)?;
            ensure!(
                record.caller == self.caller(),
                "pull transfer belongs to another caller"
            );
            active.get(id).map(ActiveTransfer::subscribe)
        };
        let started = std::time::Instant::now();
        let (mut status, reason) = match subscription {
            Some(subscription) => {
                match wait_terminal(subscription, std::time::Duration::from_millis(timeout_ms))
                    .await
                {
                    WaitOutcome::Terminal(status) => (status, "terminal"),
                    WaitOutcome::TimedOut => (self.status_value(id).await?, "timeout"),
                    WaitOutcome::Closed => (self.status_value(id).await?, "closed"),
                }
            }
            None => (self.status_value(id).await?, "retained"),
        };
        tracing::debug!(target: "ax::workspace_profile", transfer_id=id, wait_reason=reason,
            elapsed_us=started.elapsed().as_micros() as u64, "workspace completion wait");
        status["wait_reason"] = json!(reason);
        Ok(status)
    }
}
