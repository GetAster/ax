mod live;

use super::completion::{ActiveTransfer, MAX_WAIT, WaitOutcome, finish_transfer, wait_terminal};
use super::receivers::ReceiverCache;
use super::*;
use anyhow::Context;
use aster_exec::{contract::*, service::ExecService};
use async_trait::async_trait;
use ax_runtime::sdk::{
    composition::with_caller_channel,
    rpc::{Call, CallContext, RawDescriptor, RawMethod, RpcStatus, ServiceDispatch},
};
use ax_workspace::{
    PublishedInput,
    direct::{PreparedReceive, ReceiveAttempt, ReceivePaths, ReceiveTransport},
    runtime::WorkspaceRuntime,
};
use base64::{Engine, engine::general_purpose::STANDARD};
use serde_json::{Value, json};
use std::collections::BTreeMap;

#[derive(Clone)]
pub(crate) struct TransferService {
    pub portal: Arc<PortalHost>,
    pub owner: Option<String>,
    pub exec: ExecService,
    pub runtime: Arc<WorkspaceRuntime>,
    active: Arc<Mutex<BTreeMap<String, ActiveTransfer>>>,
    prepared: Arc<Mutex<BTreeMap<String, live::PreparedRoot>>>,
    engines: ReceiverCache,
}
/// Hands a prepared push receive back to the RPC handler, which starts Portal
/// on the incoming call's caller channel while that call is still live.
struct CallStart(
    tokio::sync::oneshot::Sender<(
        PreparedReceive,
        tokio::sync::oneshot::Sender<ax_workspace::Result<ReceiveAttempt>>,
    )>,
);
impl CallStart {
    async fn start(self, prepared: PreparedReceive) -> Result<ReceiveAttempt> {
        const ENDED: &str = "workspace push request ended before the receive started";
        let (reply, started) = tokio::sync::oneshot::channel();
        self.0
            .send((prepared, reply))
            .map_err(|_| anyhow::anyhow!(ENDED))?;
        Ok(started.await.map_err(|_| anyhow::anyhow!(ENDED))??)
    }
}
#[derive(Clone, Serialize, Deserialize)]
struct Record {
    caller: String,
    request: TransferRequest,
    status: Value,
}
impl TransferService {
    pub(crate) fn new(
        portal: Arc<PortalHost>,
        owner: Option<String>,
        exec: ExecService,
        runtime: Arc<WorkspaceRuntime>,
    ) -> Self {
        Self {
            portal,
            owner,
            exec,
            runtime,
            active: Arc::new(Mutex::new(BTreeMap::new())),
            prepared: Arc::new(Mutex::new(BTreeMap::new())),
            engines: ReceiverCache::default(),
        }
    }
    fn path(&self, id: &str) -> Result<PathBuf> {
        ensure!(
            uuid::Uuid::parse_str(id)?.to_string() == id,
            "transfer ID must be a canonical UUID"
        );
        Ok(self
            .portal
            .state
            .join("transfers")
            .join(format!("{id}.json")))
    }
    async fn admitted(&self, caller: &str) -> Result<()> {
        self.portal.check_peer(caller).await
    }
    async fn authorize_destination(&self, caller: &str, request: &TransferRequest) -> Result<()> {
        self.admitted(caller).await?;
        self.path(&request.id)?;
        self.portal.writer(&request.tree, caller).await?;
        let probe = request.execute.clone().unwrap_or_else(|| ExecRequestV1 {
            request_id: request.id.clone(),
            target_id: self.portal.node_id.clone(),
            cwd: request.destination.clone(),
            executable: "/bin/true".into(),
            argv: vec![],
            profile: None,
            environment_overrides: Default::default(),
            stdin_bytes: None,
            execution_timeout_ms: None,
            output_limit_bytes: None,
            on_behalf_of: None,
        });
        request.validate_execution_id()?;
        ensure!(
            probe.cwd == request.destination && probe.target_id == self.portal.node_id.clone(),
            "workspace destination or target differs from command"
        );
        let admitted = self.admit_path(caller, &probe).await?;
        ensure!(
            destination_matches(&request.destination, &admitted)?,
            "use the canonical destination path"
        );
        check_destination_overlap(&admitted, &self.portal.state)?;
        Ok(())
    }
    /// Exec admission for a caller that names one runner path. Push admits
    /// its destination before writing it; pull admits the source it would
    /// serve. The grant, local ceiling and denied-caller rules are identical.
    async fn admit_path(&self, caller: &str, probe: &ExecRequestV1) -> Result<PathBuf> {
        self.exec
            .admit_direct_request(caller, probe)
            .await
            .map(|admission| admission.cwd)
            .map_err(|e| anyhow::anyhow!("{}", e.safe_message))
    }
    /// A pull probe names this runner as the target and the path Exec
    /// authorizes as the working directory; no command is launched.
    fn pull_probe(&self, request_id: &str, cwd: &str) -> ExecRequestV1 {
        ExecRequestV1 {
            request_id: request_id.to_owned(),
            target_id: self.portal.node_id.clone(),
            cwd: cwd.to_owned(),
            executable: "/bin/true".into(),
            argv: vec![],
            profile: None,
            environment_overrides: Default::default(),
            stdin_bytes: None,
            execution_timeout_ms: None,
            output_limit_bytes: None,
            on_behalf_of: None,
        }
    }
    /// Pull admission: the caller needs the tree read role and the same Exec
    /// admission a push destination receives. Without it a peer holding only
    /// a workspace grant could publish any path the runner account can read.
    /// This runs on the raw path *before* canonicalization or any `.git`
    /// probe, so a non-admitted peer never gets a filesystem existence oracle.
    async fn authorize_pull(&self, caller: &str, request: &PublishRequest) -> Result<()> {
        self.portal.reader(&request.tree, caller).await?;
        let source = request
            .source
            .to_str()
            .ok_or_else(|| anyhow::anyhow!("remote source path must be UTF-8"))?;
        let admitted = self
            .admit_path(caller, &self.pull_probe(&request.id, source))
            .await?;
        ensure!(
            admitted.to_str() == Some(source),
            "use the canonical source path"
        );
        Ok(())
    }
    /// A pull method that serves no file (retire, validate) still runs the
    /// caller's Exec admission before acting on runner state. `source` is the
    /// path the pull would serve or retire, when the request names one: the
    /// Exec decision is then made against that path instead of a synthetic
    /// working directory. Only an unknown retire ID has no path at all, and
    /// its `"/"` probe depends on the open profile's unrestricted cwd policy
    /// (`authorize_submit` refuses every other profile); it exists solely to
    /// prove the caller's Exec admission, because nothing is retired.
    async fn admit_pull_caller(
        &self,
        caller: &str,
        request_id: &str,
        source: Option<&Path>,
    ) -> Result<()> {
        uuid::Uuid::parse_str(request_id)?;
        self.admit_path(
            caller,
            &self.pull_probe(request_id, pull_admission_cwd(source)),
        )
        .await?;
        Ok(())
    }
    /// Decode a pull's source publication request without touching the
    /// filesystem. Admission runs on this raw form.
    fn pull_request(value: &Value) -> Result<PublishRequest> {
        let request: PublishRequest = serde_json::from_value(value.clone())?;
        ensure!(
            uuid::Uuid::parse_str(&request.id)?.to_string() == request.id,
            "transfer ID must be a canonical UUID"
        );
        Ok(request)
    }
    async fn status(&self, caller: &str, id: &str) -> Result<Value> {
        self.admitted(caller).await?;
        let active = self.active.lock().await;
        let record: Record = read_json(&self.path(id)?)?;
        ensure!(
            record.caller == caller,
            "transfer belongs to another caller"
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
    async fn wait(&self, caller: &str, id: &str, timeout_ms: u64) -> Result<Value> {
        ensure!(
            timeout_ms > 0 && timeout_ms <= MAX_WAIT.as_millis() as u64,
            "wait timeout must be between 1 and 20000 milliseconds"
        );
        self.admitted(caller).await?;
        let subscription = {
            // Registration and removal share this lock. Completion either
            // leaves a live watch subscription or an already-retained outcome.
            let active = self.active.lock().await;
            let record: Record = read_json(&self.path(id)?)?;
            ensure!(
                record.caller == caller,
                "transfer belongs to another caller"
            );
            active.get(id).map(ActiveTransfer::subscribe)
        };
        let started = std::time::Instant::now();
        let (mut status, reason) = match subscription {
            Some(subscription) => {
                match wait_terminal(subscription, Duration::from_millis(timeout_ms)).await {
                    WaitOutcome::Terminal(status) => {
                        self.admitted(caller).await?;
                        (status, "terminal")
                    }
                    WaitOutcome::TimedOut => (self.status(caller, id).await?, "timeout"),
                    WaitOutcome::Closed => (self.status(caller, id).await?, "closed"),
                }
            }
            None => (self.status(caller, id).await?, "retained"),
        };
        tracing::debug!(target: "ax::workspace_profile", transfer_id=id, wait_reason=reason,
            elapsed_us=started.elapsed().as_micros() as u64, "workspace completion wait");
        status["wait_reason"] = json!(reason);
        Ok(status)
    }

    async fn start(
        &self,
        caller: String,
        request: TransferRequest,
        dry_run: bool,
        call: &CallContext,
    ) -> Result<Value> {
        self.authorize_destination(&caller, &request).await?;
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
                manifest.ok_or_else(|| anyhow::anyhow!("dry run requires a manifest"))?;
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
        let mut active = self.active.lock().await;
        if let Some(old) = active.get(&request.id) {
            let previous: Record = read_json(&self.path(&request.id)?)?;
            ensure!(
                previous.caller == caller && previous.request == request,
                "transfer ID conflicts with existing request"
            );
            return Ok(old.status.clone());
        }
        let path = self.path(&request.id)?;
        if path.try_exists()? {
            let previous: Record = read_json(&path)?;
            ensure!(
                previous.caller == caller && previous.request == request,
                "transfer ID conflicts with existing request"
            );
            let mut status = previous.status;
            if status["state"] == "receiving" {
                status["state"] = json!("interrupted");
            }
            return Ok(status);
        }
        // A replay needs no live transport. Only a newly authorized transfer
        // receives over the exact connection that brought this request.
        with_caller_channel(call, |_| ())?.ok_or_else(|| anyhow::anyhow!(
            "workspace push requires an Aster caller connection with reverse calls enabled; update and restart ax on both machines"
        ))?;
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
        // Preparation awaits I/O; status and retry lookups must not wait on it.
        drop(active);
        let service = self.clone();
        let (call_start, prepared) = tokio::sync::oneshot::channel();
        let call_start = CallStart(call_start);
        tokio::spawn(async move {
            let outcome = if request.live.is_some() {
                service.receive_live(&caller, &request, call_start).await
            } else {
                service
                    .receive(
                        &caller,
                        &request,
                        manifest.expect("legacy manifest decoded"),
                        call_start,
                    )
                    .await
            };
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
                    status["error"] = json!(push_failure_message(&failure));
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
        // Portal starts here, on the caller channel of this still-live call.
        // The worker reports a recovery or a preparation failure by dropping
        // its sender, and records that outcome itself.
        // This reply waits for preparation, which must stay well inside the
        // method's 30 s deadline (measured cold: ~14 ms; 20k-file start ~70 ms).
        if let Ok((prepared, reply)) = prepared.await {
            let started = prepared.start(ReceiveTransport::Reverse(call));
            if let Err(Ok(attempt)) = reply.send(started) {
                // The worker is gone; do not leave this receive running unowned.
                attempt
                    .cancellation_flag()
                    .store(true, std::sync::atomic::Ordering::Release);
            }
        }
        Ok(status)
    }
    async fn receive(
        &self,
        caller: &str,
        request: &TransferRequest,
        manifest: String,
        call_start: CallStart,
    ) -> Result<Value> {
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
        let started = std::time::Instant::now();
        let inventory = inventory_path(
            &self.portal.state,
            Path::new(&request.destination),
            "receiver",
        )?;
        let engine = self
            .engines
            .acquire(
                &self.runtime.execution_journal(),
                Path::new(&request.destination),
            )
            .await?;
        let prepared = ax_workspace::direct::prepare(
            PublishedInput::from_authorized_manifest(uuid::Uuid::parse_str(&request.id)?, manifest),
            ReceivePaths {
                destination: request.destination.clone().into(),
                journal: self.runtime.execution_journal(),
                inventory,
                receiver: engine.receiver(),
            },
            caller.to_owned(),
            self.portal.node_id.clone(),
            request.durability.sdk(),
            |_| {},
        )
        .await?;
        let attempt = call_start.start(prepared).await?;
        let metrics = attempt.metrics();
        let cancellation = attempt.cancellation_flag();
        let (_access, attempt) = self
            .portal
            .track_receive(&request.tree, caller, true, attempt)
            .await?;
        let wait = attempt.finish();
        tokio::pin!(wait);
        let ready = loop {
            tokio::select! {
                result = &mut wait => break result?,
                _ = tokio::time::sleep(Duration::from_millis(200)) => {
                    let authority = async {
                        self.admitted(caller).await?;
                        self.portal.writer(&request.tree, caller).await?;
                        if let Some(command) = &request.execute {
                            self.exec.admit_direct_request(caller, command).await.map_err(|e| anyhow::anyhow!("{}", e.safe_message))?;
                        }
                        anyhow::Ok(())
                    }.await;
                    if let Err(error) = authority {
                        cancellation.store(true, std::sync::atomic::Ordering::Release);
                        let _ = wait.await;
                        return Err(error);
                    }
                    let mut active = self.active.lock().await;
                    if let Some(status) = active.get_mut(&request.id) {
                        status.status["fetched_payload_bytes"] = json!(metrics.payload_bytes());
                        status.status["reused_bytes"] = json!(metrics.reused_bytes());
                        let progress = metrics.progress();
                        status.status["phase"] = json!(progress.as_ref().map(|p| &p.0));
                        status.status["bytes_done"] = json!(progress.as_ref().map_or(0, |p| p.1));
                        status.status["bytes_total"] = json!(progress.as_ref().map_or(0, |p| p.2));
                    }
                }
            }
        };
        let receipt = ready.receipt();
        let mut result = json!({"id":request.id, "state":"complete", "destination":request.destination,
            "paths_verified":receipt.paths_verified, "bytes_verified":receipt.bytes_verified,
            "adapter":"portal-transfer", "durability":request.durability,
            "fetched_payload_bytes":metrics.payload_bytes(), "reused_bytes":metrics.reused_bytes(),
            "phase":"complete", "bytes_done":receipt.bytes_verified, "bytes_total":receipt.bytes_verified});
        if let Some(stats) = ready.inventory_stats() {
            result["receiver_inventory"] =
                json!({"hashed":stats.content_files_hashed,"reused":stats.content_digests_reused});
        }
        result["receiver_planning_us"] = json!(ready.planning_us());
        result["elapsed_ms"] = json!(started.elapsed().as_millis() as u64);
        result["payload_bytes_per_second"] =
            json!(metrics.payload_bytes() as f64 / started.elapsed().as_secs_f64().max(0.001));
        if let Some(command) = &request.execute {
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
const METHODS: &[&str] = &[
    "configure",
    "prepare",
    "plan",
    "receive",
    "status",
    "wait",
    "pull_source_plan",
    "pull_publish",
    "pull_validate",
    "pull_retire",
];
/// The workspace service's raw registration: unary methods with a 30 s
/// default timeout and the control frame limit, admitted over Iroh only.
fn raw_descriptor() -> RawDescriptor {
    let frame = u32::try_from(CONTROL_LIMIT).expect("the control limit fits u32");
    METHODS
        .iter()
        .fold(RawDescriptor::new().iroh_only(true), |descriptor, name| {
            descriptor.method(
                RawMethod::unary(*name)
                    .max_frame_size(frame)
                    .default_timeout(Duration::from_secs(30)),
            )
        })
}
/// `ax.workspace` v1 as a raw-payload shared service. Register it behind the
/// server's handler bound ([`ax_runtime::HandlerLimit`]).
#[async_trait]
impl ServiceDispatch for TransferService {
    fn name(&self) -> &str {
        SERVICE
    }
    fn version(&self) -> i32 {
        1
    }
    fn methods(&self) -> &[&str] {
        METHODS
    }
    fn raw_descriptor(&self) -> Option<RawDescriptor> {
        Some(raw_descriptor())
    }
    async fn dispatch(&self, method: &str, mut call: Call) {
        // A unary call carries exactly one request.
        let request = call.recv_request().await.unwrap_or_default();
        let context = call.context();
        let caller = context.peer().to_owned();
        let result: std::result::Result<Value, String> = async {
            // A forwarded call is delegated: the SDK reads the library's
            // on-behalf-of flag into the verified identity and gives the call
            // a principal other than its transport peer.
            ensure!(
                context.provenance().is_authenticated()
                    && context.on_behalf_of().is_none()
                    && context.principal() == context.peer(),
                "workspace calls require a direct enrolled caller"
            );
            self.admitted(&caller).await?;
            let value: Value = serde_json::from_slice(&request)?;
            match method {
                "configure" => {
                    ensure!(
                        self.owner.as_ref() == Some(&caller),
                        "only the configured runner owner may configure workspace access"
                    );
                    let config: Configuration = serde_json::from_value(value)?;
                    self.portal.configure(&config).await?;
                    Ok(json!({"configured":true,"access_version":ACCESS_VERSION,"workspace_id":config.tree,"revision":config.revision}))
                }
                "prepare" => {
                    self.prepare_root(&caller, serde_json::from_value(value)?)
                        .await
                }
                "plan" | "receive" => {
                    self.start(
                        caller.clone(),
                        serde_json::from_value(value)?,
                        method == "plan",
                        context,
                    )
                    .await
                }
                "status" => {
                    self.status(
                        &caller,
                        value["id"]
                            .as_str()
                            .ok_or_else(|| anyhow::anyhow!("transfer ID missing"))?,
                    )
                    .await
                }
                "wait" => {
                    self.wait(
                        &caller,
                        value["id"]
                            .as_str()
                            .ok_or_else(|| anyhow::anyhow!("transfer ID missing"))?,
                        value["timeout_ms"]
                            .as_u64()
                            .unwrap_or(MAX_WAIT.as_millis() as u64),
                    )
                    .await
                }
                // Pulls: this runner serves the source and the calling client
                // receives. The remote path resolves against this host, so it
                // is canonicalized here, not by the client.
                "pull_source_plan" => {
                    let mut request = Self::pull_request(&value)?;
                    self.authorize_pull(&caller, &request).await?;
                    resolve_pull_source(&mut request, &self.portal.state)?;
                    let mut result = ax_workspace::wait(self.portal.context.source_plan(json!({"source":request.source,"selection":request.selection(),"operation":request.id}))?).await?;
                    result["adapter"] = json!("portal-transfer");
                    result["selection"] = result["decisions"].clone();
                    Ok(result)
                }
                "pull_publish" => {
                    let mut request = Self::pull_request(&value)?;
                    self.authorize_pull(&caller, &request).await?;
                    resolve_pull_source(&mut request, &self.portal.state)?;
                    super::live::publish(self.portal.clone(), caller.clone(), request, false).await
                }
                "pull_validate" => {
                    // Decode the raw request first (no filesystem access) so
                    // admission runs against the source this pull would serve,
                    // before normalization or any `.git` probe.
                    let request = Self::pull_request(&value)?;
                    self.admit_pull_caller(&caller, &request.id, Some(&request.source))
                        .await?;
                    let request = validate_request(&self.portal.state, value)?;
                    super::live::validate(&self.portal, &caller.clone(), request)?;
                    Ok(json!({"matched":true}))
                }
                "pull_retire" => {
                    let id = value["id"]
                        .as_str()
                        .ok_or_else(|| anyhow::anyhow!("transfer ID missing"))?;
                    // Retire serves no file, but it does act on a publication
                    // this runner recorded. Admit against the recorded source;
                    // an unknown ID retires nothing and has no source to name.
                    let source = self
                        .portal
                        .live_publications
                        .lock()
                        .await
                        .get(id)
                        .map(|(request, _, _, _)| request.source.clone());
                    self.admit_pull_caller(&caller, id, source.as_deref()).await?;
                    super::live::retire(&self.portal, &caller, id).await?;
                    Ok(json!({"retired":true}))
                }
                _ => anyhow::bail!("unknown workspace method"),
            }
        }
        .await
        .map_err(|e: anyhow::Error| e.to_string());
        let bytes = serde_json::to_vec(&result)
            .unwrap_or_else(|_| br#"{"Err":"workspace response encoding failed"}"#.to_vec());
        let _ = call.respond(bytes, &RpcStatus::ok()).await;
    }
}

/// The Exec probe working directory for a pull method that serves no file.
/// A stored source is admitted exactly as recorded; only a request with no
/// path (an unknown retire ID) falls back to the fixed `/`, which merely
/// proves the caller's Exec admission under the open profile.
fn pull_admission_cwd(source: Option<&Path>) -> &str {
    source
        .and_then(Path::to_str)
        .filter(|cwd| !cwd.is_empty())
        .unwrap_or("/")
}

/// Canonicalize and Git-detect an admitted pull source. The client cannot
/// inspect the runner's source, so the remote path is canonicalized here and
/// Git selection is re-detected: an explicit `--git` or `--directory` wins,
/// otherwise a `.git` directory at the source root selects tracked files.
/// Only an admitted caller reaches this filesystem work.
fn normalize_pull_source(request: &mut PublishRequest) -> Result<()> {
    request.source = request.source.canonicalize().map_err(|e| {
        // Keep the io error typed in the chain (same message text) so
        // callers can tell an unresolvable source from other failures.
        let message = format!("cannot resolve remote source path: {e}");
        anyhow::Error::new(e).context(message)
    })?;
    if !request.git && !request.directory && request.source.join(".git").exists() {
        request.git = true;
    }
    Ok(())
}

/// Resolve an admitted pull source: normalize it, then refuse sources inside
/// the runner's private state.
fn resolve_pull_source(request: &mut PublishRequest, state: &Path) -> Result<()> {
    normalize_pull_source(request)?;
    pull_source_overlap(&request.source, state)
}

/// Normalize a client's `pull_validate` request exactly as `pull_publish`
/// normalizes the request it stores. A documented same-`--id` retry sends the
/// raw client request; comparing it unnormalized would conflict with the
/// stored publication for a default Git source or a non-canonical path. Runs
/// after admission, so it adds no pre-admission filesystem access.
///
/// When the source can no longer be resolved (deleted since publication, or
/// unreadable), the request is compared as sent — the pre-normalization
/// behavior — so a canonical retry of a completed pull still matches its
/// stored publication after the source is gone. Only a canonicalize failure
/// falls back; every other normalization failure still errors.
fn validate_request(state: &Path, value: Value) -> Result<PublishRequest> {
    let mut request = TransferService::pull_request(&value)?;
    match normalize_pull_source(&mut request) {
        Ok(()) => pull_source_overlap(&request.source, state)?,
        Err(error) if canonicalize_failed(&error) => {
            // The publication passed its own overlap check, and the
            // comparison in `live::validate` still rejects any different
            // request, so an unresolved source cannot widen acceptance.
            return Ok(request);
        }
        Err(error) => return Err(error),
    }
    Ok(request)
}

/// Whether a normalization failure came from resolving the source path.
/// Canonicalize is the only io-fallible step in [`normalize_pull_source`],
/// so an io error in the chain identifies it.
fn canonicalize_failed(error: &anyhow::Error) -> bool {
    error
        .chain()
        .any(|cause| cause.downcast_ref::<std::io::Error>().is_some())
}

/// Refuse a pull source inside the runner's private state. Kept separate from
/// the push destination check so the diagnostic names the caller's `--from`
/// path as a source, never as a destination.
fn pull_source_overlap(source: &Path, state: &Path) -> Result<()> {
    let Some(relation) = super::destination_overlap(source, state) else {
        return Ok(());
    };
    anyhow::bail!(
        "remote pull source {source:?} {relation} runner private state {state:?}; choose a source outside the runner's private state"
    )
}

/// Decide whether the admitted destination path matches the request's
/// spelling. Exec admission returns the canonical path; the request may spell
/// the same directory through an alias (`/tmp` is `/private/tmp` on macOS), so
/// compare the canonicalized request against the admitted path and fall back
/// to the raw spelling for platforms whose admission returns it. A destination
/// that does not exist is named here, instead of failing later with a bare
/// "os error 2".
fn destination_matches(requested: &str, admitted: &Path) -> Result<bool> {
    let canonical = std::fs::canonicalize(requested)
        .with_context(|| format!("workspace destination does not exist: {requested}"))?;
    Ok(canonical == admitted || admitted.to_str() == Some(requested))
}

/// Reverse calls reuse the submitting connection. A refused or stalled peer
/// needs reverse-call support; another dial would defeat that connection choice.
fn push_failure_message(failure: &anyhow::Error) -> String {
    let message = failure.to_string();
    let normalized = message.to_ascii_lowercase();
    if normalized.contains("inactivity") || normalized.contains("unavailable") {
        format!(
            "{message}. Workspace push reads from the client over the submitting connection. The client must have its source service ready, reverse answering enabled, and admit this runner as a caller. Check client admission and compare `ax --version` on both machines; update and restart their ax services when needed. Connection loss or refusal does not trigger another dial"
        )
    } else {
        message
    }
}
