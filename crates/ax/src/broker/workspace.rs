use super::*;
use crate::workspace_host::{Configuration, PublishRequest, SERVICE, WorkspacePhase, live};

impl Remotes {
    pub(crate) async fn workspace_invoke(&self, invocation: Invocation) -> Result<Value> {
        if invocation.method.workspace_name() == Some("identity") {
            return Ok(json!({"node_id":self.workspace.node_id.clone(),
                "access_version":crate::workspace_host::ACCESS_VERSION}));
        }
        let phase = WorkspacePhase::new("request.connect");
        let client = self.client(&invocation.node).await?;
        phase.finish();
        let outcome = self.workspace_call(invocation, &client).await;
        if outcome
            .as_ref()
            .is_err_and(|error| error.kind() == ErrorKind::Unavailable)
        {
            self.evict(&client).await;
        }
        outcome
    }

    async fn workspace_call(&self, invocation: Invocation, client: &pool::Pooled) -> Result<Value> {
        let method = invocation.method.workspace_name().unwrap_or_default();
        // Pull reception runs on this daemon: the runner publishes and this
        // client receives. The four runner-side pull methods are forwarded to
        // the runner's TransferService; every other pull_* name is a local
        // reception method. The connection above keeps the runner's address
        // book entry warm for both paths.
        match pull_route(method) {
            Some(PullRoute::Runner) => {
                return remote_call(client.connection(), method, &invocation.request).await;
            }
            Some(PullRoute::Local) => {
                let pull_method = method.strip_prefix("pull_").unwrap_or(method);
                return self
                    .pull
                    .call(pull_method, invocation.request)
                    .await
                    .map_err(crate::workspace_host::transfer_error);
            }
            None => {}
        }
        // Pull transfers record their outcome locally, so status and wait
        // answer here for pull IDs instead of asking the runner.
        if matches!(method, "status" | "wait")
            && let Some(id) = invocation.request.get("id").and_then(|id| id.as_str())
            && self.pull.has(id).await
        {
            return self
                .pull
                .call(method, invocation.request)
                .await
                .map_err(crate::workspace_host::transfer_error);
        }
        if method == "configure" {
            let config: Configuration = serde_json::from_value(invocation.request)?;
            for peer in &config.peers {
                let address = peer
                    .address()
                    .map_err(crate::workspace_host::transfer_error)?;
                self.node.add_node_addr(address.clone())?;
                self.node
                    .rpc_connect(&address.node_id)
                    .await
                    .map_err(|error| Error::new(ErrorKind::Unavailable, error.to_string()))?;
            }
            self.workspace
                .configure_client(&config)
                .await
                .map_err(crate::workspace_host::transfer_error)?;
            let remote = config;
            return remote_call(
                client.connection(),
                "configure",
                &serde_json::to_value(remote)?,
            )
            .await;
        }
        if method == "publish" || method == "source_plan" {
            let phase = WorkspacePhase::new("request.restore");
            let request: PublishRequest = serde_json::from_value(invocation.request)?;
            self.workspace
                .restore_client_workspace(&request.tree)
                .await
                .map_err(crate::workspace_host::transfer_error)?;
            phase.finish();
            if uuid::Uuid::parse_str(&request.id)?.to_string() != request.id {
                return Err(Error::usage("transfer ID must be a canonical UUID"));
            }
            let phase = WorkspacePhase::new("request.writer_and_tree");
            self.workspace
                .writer(&request.tree, self.workspace.node_id.as_str())
                .await
                .map_err(crate::workspace_host::transfer_error)?;
            phase.finish();
            if method == "source_plan" {
                let plan = self
                    .workspace
                    .context
                    .source_plan(json!({
                        "source": request.source,
                        "selection": request.selection(),
                        "operation": request.id,
                    }))
                    .map_err(|error| crate::workspace_host::transfer_error(error.into()))?;
                let mut result = ax_workspace::wait(plan)
                    .await
                    .map_err(|error| crate::workspace_host::transfer_error(error.into()))?;
                result["adapter"] = json!("portal-transfer");
                result["selection"] = result["decisions"].clone();
                return Ok(result);
            }
            return live::publish(
                self.workspace.clone(),
                invocation.node.clone(),
                request,
                true,
            )
            .await
            .map_err(crate::workspace_host::transfer_error);
        }
        if method == "validate_publication" {
            live::validate(
                &self.workspace,
                &invocation.node,
                serde_json::from_value(invocation.request)?,
            )
            .map_err(crate::workspace_host::transfer_error)?;
            return Ok(json!({"matched":true}));
        }
        if method == "retire" {
            live::retire(
                &self.workspace,
                &invocation.node,
                invocation.request["id"]
                    .as_str()
                    .ok_or_else(|| Error::usage("transfer ID missing"))?,
            )
            .await
            .map_err(crate::workspace_host::transfer_error)?;
            return Ok(json!({"retired":true}));
        }
        if matches!(
            method,
            "layout" | "prepare" | "plan" | "receive" | "status" | "wait"
        ) {
            return remote_call(client.connection(), method, &invocation.request).await;
        }
        Err(Error::usage("unknown workspace operation"))
    }
}
async fn remote_call(
    connection: &sdk::rpc::RpcConnection,
    method: &str,
    request: &Value,
) -> Result<Value> {
    let header = sdk::rpc::StreamHeader {
        service: SERVICE.into(),
        method: method.into(),
        version: 1,
        call_id: 0,
        deadline: 0,
        serialization_mode: 0,
        metadata_keys: Vec::new(),
        metadata_values: Vec::new(),
        session_id: 0,
    };
    let options = sdk::rpc::CallOptions::new().deadline(Duration::from_secs(30));
    let reply = connection
        .unary_with(&header, serde_json::to_vec(request)?, &options)
        .await
        .map_err(|error| Error::new(ErrorKind::Unavailable, error.to_string()))?;
    let result: std::result::Result<Value, String> = serde_json::from_slice(&reply)?;
    result.map_err(|message| Error::new(ErrorKind::Failure, message))
}

/// Where a workspace RPC method is served. Pull reception (`pull_prepare`,
/// `pull_plan`, `pull_receive`, `pull_status`, `pull_wait`) belongs to this
/// daemon's `PullService`; the four source-publication methods name the runner
/// and must reach its `TransferService`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum PullRoute {
    Runner,
    Local,
}

fn pull_route(method: &str) -> Option<PullRoute> {
    if matches!(
        method,
        "pull_source_plan" | "pull_publish" | "pull_validate" | "pull_retire"
    ) {
        return Some(PullRoute::Runner);
    }
    method.strip_prefix("pull_").map(|_| PullRoute::Local)
}
