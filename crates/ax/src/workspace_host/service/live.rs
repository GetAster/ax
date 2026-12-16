use super::*;
use ax_workspace::live::{DestinationRoot, LiveReady};
use std::sync::atomic::{AtomicU64, Ordering};

pub(super) struct PreparedRoot {
    caller: String,
    request: TransferRequest,
    root: Arc<DestinationRoot>,
    created: std::time::Instant,
}
fn intent(request: &TransferRequest) -> TransferRequest {
    let mut request = request.clone();
    request.manifest.clear();
    request.live = None;
    request
}
impl TransferService {
    pub(super) async fn prepare_root(
        &self,
        caller: &str,
        request: TransferRequest,
    ) -> Result<Value> {
        ensure!(
            request.live.is_none() && request.manifest.is_empty(),
            "preparation accepts destination intent only"
        );
        self.authorize_destination(caller, &request).await?;
        // Never start another transfer to recover an uncertain launch or completed copy.
        let path = self.path(&request.id)?;
        if path.try_exists()? {
            let record: Record = read_json(&path)?;
            ensure!(
                record.caller == caller && intent(&record.request) == request,
                "transfer ID conflicts with retained request"
            );
            return Ok(
                json!({"status":self.status(caller,&request.id).await?,"destination_root":record.request.live.as_ref().map(|r|r.destination_root)}),
            );
        }
        let mut prepared = self.prepared.lock().await;
        prepared.retain(|_, r| r.created.elapsed() < Duration::from_secs(300));
        if let Some(old) = prepared.get(&request.id) {
            ensure!(
                old.caller == caller && old.request == request,
                "transfer ID conflicts with destination preparation"
            );
            old.root.validate()?;
            return Ok(json!({"destination_root":old.root.identity}));
        }
        ensure!(
            prepared.len() < 64,
            "too many pending destination preparations"
        );
        let path = PathBuf::from(&request.destination);
        let root =
            Arc::new(tokio::task::spawn_blocking(move || DestinationRoot::open(&path)).await??);
        let identity = root.identity;
        prepared.insert(
            request.id.clone(),
            PreparedRoot {
                caller: caller.into(),
                request,
                root,
                created: std::time::Instant::now(),
            },
        );
        Ok(json!({"destination_root":identity}))
    }
    pub(super) async fn receive_live(
        &self,
        caller: &str,
        request: &TransferRequest,
        call_start: CallStart,
    ) -> Result<Value> {
        let started = std::time::Instant::now();
        let reference = request
            .live
            .as_ref()
            .ok_or_else(|| anyhow::anyhow!("live reference missing"))?;
        let root = {
            let mut prepared = self.prepared.lock().await;
            let old = prepared
                .get(&request.id)
                .ok_or_else(|| anyhow::anyhow!("prepare destination before live publication"))?;
            ensure!(
                old.caller == caller && old.request == intent(request),
                "live request differs from destination preparation"
            );
            old.root.validate()?;
            reference.authorize(
                uuid::Uuid::parse_str(&request.id)?,
                caller,
                self.portal.node_id.as_str(),
                old.root.identity,
                request.durability == TransferDurability::Durable,
            )?;
            prepared
                .remove(&request.id)
                .expect("checked preparation")
                .root
        };
        reference.authorize(
            uuid::Uuid::parse_str(&request.id)?,
            caller,
            self.portal.node_id.as_str(),
            root.identity,
            request.durability == TransferDurability::Durable,
        )?;
        // A retained Exec submission is recovered before any destination mutation.
        if let Some(command) = &request.execute
            && let Some(status) = self
                .exec
                .recover_direct_submission(caller, command)
                .await
                .map_err(|e| anyhow::anyhow!("{}; job {:?}", e.safe_message, e.job_id))?
        {
            return Ok(
                json!({"id":request.id,"state":"complete","job":status.job,"recovered":true}),
            );
        }
        let journal = self.runtime.execution_journal();
        let engine = self.engines.acquire(&journal, &root.path).await?;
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
                inventory: inventory_path(&self.portal.state, &root.path, "receiver")?,
                receiver: engine.receiver(),
            },
            caller.to_owned(),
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
        let operation = call_start.start(prepared).await?;
        let cancellation = operation.cancellation_flag();
        let (_access, operation) = self
            .portal
            .track_receive(&request.tree, caller, true, operation)
            .await?;
        let wait = operation.finish();
        tokio::pin!(wait);
        let outcome = loop {
            tokio::select! {
                outcome=&mut wait=>break outcome?,
                _=tokio::time::sleep(Duration::from_millis(200))=>{
                    if let Err(error)=self.authorize_destination(caller,request).await {
                        cancellation.store(true,Ordering::Release);let _=wait.await;return Err(error);
                    }
                    if let Some(active)=self.active.lock().await.get_mut(&request.id){active.status["fetched_payload_bytes"]=json!(bytes.load(Ordering::Acquire));}
                }
            }
        };
        root.validate()?;
        self.authorize_destination(caller, request).await?;
        let stats = outcome.stats();
        let mut result = json!({"id":request.id,"state":"complete","destination":request.destination,"adapter":"portal-transfer","engine":"live",
            "durability":request.durability,"audited":reference.audit,"fetched_payload_bytes":stats["payload_bytes"],
            "reused_bytes":stats["delta_copied_bytes"],"delivered_paths":stats["delivered_paths"],"metadata_reused_paths":stats["metadata_reused_paths"],
            "delta_paths":stats["delta_paths"],"delta_copied_bytes":stats["delta_copied_bytes"],"delta_basis_bytes":stats["delta_basis_bytes"],
            "delta_cached_bases":stats["delta_cached_bases"],"delta_skipped_fast_link":stats["delta_skipped_fast_link"],
            "elapsed_ms":started.elapsed().as_millis() as u64,
            "payload_bytes_per_second":stats["payload_bytes"].as_u64().unwrap_or(0) as f64/started.elapsed().as_secs_f64().max(0.001)});
        if let Some(command) = &request.execute {
            let ready = LiveReady {
                outcome,
                reference: reference.clone(),
                destination: request.destination.clone(),
                receiver: self.portal.node_id.clone(),
                journal: self.runtime.execution_journal(),
                root,
            };
            self.runtime
                .prepare(caller.into(), command.clone(), ready)
                .await
                .map_err(|e| anyhow::anyhow!("{}", e.safe_message))?;
            let status = self
                .exec
                .submit(caller, command.clone())
                .await
                .map_err(|e| anyhow::anyhow!("{}; job {:?}", e.safe_message, e.job_id))?;
            result["job"] = serde_json::to_value(status.job)?;
        }
        Ok(result)
    }
}
