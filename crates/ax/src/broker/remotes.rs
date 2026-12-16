use super::*;

#[cfg(unix)]
pub(super) struct Remotes {
    /// Messaging configuration is present. The v1 host lives in the serve
    /// scope; there is no experimental runtime to hold here.
    pub(super) messaging: bool,
    /// The composed owner-side local target, when local execution is enabled
    /// and every authority component is available.
    pub(super) local_exec: Option<crate::messaging::execution::target::LocalTarget>,
    /// Why local execution is unavailable, when it was requested. Messaging
    /// and remote Exec stay usable; only automatic startup is blocked.
    pub(super) local_exec_diagnostic: Option<String>,
    pub(super) journal: OnceCell<Arc<crate::journal::jobs::Journal>>,
    pub(super) journal_ctx: Ctx,
    #[cfg(feature = "workspace-transfer")]
    pub(super) workspace: Arc<crate::workspace_host::PortalHost>,
    #[cfg(feature = "workspace-transfer")]
    pub(super) pull: crate::workspace_host::PullService,
    pub(super) node: sdk::Node,
    /// The broker server's enrollment, which replaces the policy replicas
    /// while the broker runs.
    pub(super) enrollment: sdk::enrollment::Enrollment,
    /// Automatic promotion of first registrations on this owner machine.
    pub(super) promotion: Arc<crate::root_maintenance::Scheduler>,
    pub(super) home: std::path::PathBuf,
    pub(super) profile: String,
    pub(super) pool: Mutex<HashMap<String, pool::Cell>>,
    /// Enrollment refuses rather than queues past its handshake limit, so
    /// cold connections to many nodes wait here instead of failing.
    pub(super) handshakes: Semaphore,
}

/// One call of the runner's shared invite service: session 0, as Exec, on
/// the pooled connection.
#[cfg(unix)]
pub(super) async fn owner_invite_call(
    connection: &sdk::rpc::RpcConnection,
    body: Vec<u8>,
) -> sdk::Result<Vec<u8>> {
    let header = sdk::rpc::StreamHeader {
        service: crate::enrollment_host::SERVICE.into(),
        method: "invite".into(),
        version: 1,
        call_id: 0,
        deadline: 0,
        serialization_mode: 0,
        metadata_keys: Vec::new(),
        metadata_values: Vec::new(),
        session_id: 0,
    };
    connection
        .unary_with(
            &header,
            body,
            &sdk::rpc::CallOptions::new().deadline(Duration::from_secs(20)),
        )
        .await
}

#[cfg(unix)]
pub(super) type Remote<T> = std::result::Result<T, aster_exec_client::Error>;

#[cfg(unix)]
impl Remotes {
    /// `ax enroll invite`: forward the CLI's `v: 2` request to the runner's
    /// owner-only `invite` method and return the runner's tagged reply.
    ///
    /// A runner from before the `v: 2` request rejects any body but `null`
    /// in its dispatcher, before it creates anything, with exactly
    /// `{"Err":"invalid invite request"}`. Only that reply, to a request
    /// without a delegation, falls back to the `null` request; any other
    /// error of an older runner is reported as it is. Nothing is retried
    /// otherwise: a lost or unreadable reply may follow a created ticket.
    pub(super) async fn owner_invite(&self, runner: &str, request: &Value) -> Result<Value> {
        use crate::enrollment_host::wire::{InviteReply, InviteRequest, LEGACY_REJECTION};
        let parsed: InviteRequest = serde_json::from_value(request.clone())
            .map_err(|error| Error::usage(format!("invalid invite request: {error}")))?;
        let unreadable = || {
            Error::new(
                ErrorKind::Unavailable,
                "the runner's invite reply is unreadable",
            )
        };
        let client = self.client(runner).await?;
        let reply = owner_invite_call(client.connection(), serde_json::to_vec(request)?).await?;
        let reply: Value = serde_json::from_slice(&reply).map_err(|_| unreadable())?;
        if reply.get("outcome").is_some() {
            serde_json::from_value::<InviteReply>(reply.clone()).map_err(|_| unreadable())?;
            return Ok(reply);
        }
        if parsed.delegation.is_none() && reply == json!({ "Err": LEGACY_REJECTION }) {
            let reply = owner_invite_call(client.connection(), b"null".to_vec()).await?;
            let legacy: std::result::Result<Value, String> =
                serde_json::from_slice(&reply).map_err(|_| unreadable())?;
            let mut created = legacy.map_err(|message| Error::new(ErrorKind::Denied, message))?;
            created["outcome"] = json!("created");
            created["delegation"] = Value::Null;
            serde_json::from_value::<InviteReply>(created.clone()).map_err(|_| unreadable())?;
            return Ok(created);
        }
        match serde_json::from_value::<std::result::Result<Value, String>>(reply) {
            Ok(Err(message)) => Err(Error::new(ErrorKind::Denied, message)),
            _ => Err(unreadable()),
        }
    }

    /// Make a runner deployed while this broker runs its leading policy
    /// replica, keeping the other deployed runners behind it.
    ///
    /// Only the runner holds the registration its deployment wrote, so the
    /// call succeeds only when the fleet document was read from that runner.
    /// A return from another replica or a local copy leaves the new list in
    /// place for the broker's next reconciliation with the runner.
    async fn adopt_runner(&self, runner: &str) -> Result<Value> {
        let config = aster_config::load(&self.home)?;
        let settings = config.profiles.get(&self.profile).ok_or_else(|| {
            Error::not_found(format!("profile `{}` is not configured", self.profile))
        })?;
        let replicas = policy_replicas(
            &self.home,
            &self.profile,
            settings,
            self.node.id().as_str(),
            Some(runner),
        )?;
        // The reply is the library's attachment JSON, as the cabi broker
        // returned it.
        match self.enrollment.replace_policy_replicas(&replicas).await? {
            sdk::enrollment::ReplicaAttachment::Synchronized(replica)
                if hex::encode(replica) == runner =>
            {
                Ok(json!({"attachment": "synchronized", "replica": runner}))
            }
            sdk::enrollment::ReplicaAttachment::Synchronized(other) => Err(Error::new(
                ErrorKind::Unavailable,
                format!(
                    "the broker read the fleet document from `{}`, not from the new runner",
                    hex::encode(other)
                ),
            )),
            sdk::enrollment::ReplicaAttachment::LocalCopy { error } => Err(Error::new(
                ErrorKind::Unavailable,
                format!(
                    "the broker could not read the fleet document from the new runner: {}",
                    if error.is_empty() {
                        "no policy replica answered"
                    } else {
                        &error
                    }
                ),
            )),
        }
    }

    /// Run one Exec call. A broken connection is dropped from the pool. A
    /// lost enrollment session is retried once on a fresh connection, which
    /// enrolls again; nothing was admitted, so a submit is safe to repeat.
    pub(super) async fn invoke(&self, invocation: Invocation) -> Result<Response> {
        #[cfg(feature = "workspace-transfer")]
        if invocation.method.workspace_name().is_some() {
            let outcome = self.workspace_invoke(invocation.clone()).await;
            if outcome
                .as_ref()
                .is_err_and(|error| error.kind() == ErrorKind::Unavailable)
                && invocation.method.retryable_workspace()
            {
                return self
                    .workspace_invoke(invocation)
                    .await
                    .map(Response::Workspace);
            }
            return outcome.map(Response::Workspace);
        }
        match &invocation.method {
            // The operation of an ax command from before `owner_invite_v2`,
            // sent to this newer broker: never forwarded.
            Method::Other(name) if name == "owner_invite" => {
                return Err(Error::usage(
                    "this ax command is older than the running ax broker; run `ax enroll invite` with the ax binary the broker runs (the newer one)",
                ));
            }
            Method::Connection => {
                let client = self.client(&invocation.node).await?;
                return Ok(Response::Connection(
                    crate::exec_protocol::connection::ConnectionInfo::snapshot(client.connection()),
                ));
            }
            Method::AdoptRunner => {
                return self
                    .adopt_runner(&invocation.node)
                    .await
                    .map(Response::AdoptRunner);
            }
            Method::OwnerInviteV2 => {
                return self
                    .owner_invite(&invocation.node, &invocation.request)
                    .await
                    .map(Response::OwnerInvite);
            }
            _ => {}
        }
        let mut reenrolled = false;
        let mut reconnected = false;
        loop {
            let client = self.client(&invocation.node).await?;
            let outcome = dispatch(&client, &invocation.method, invocation.request.clone()).await?;
            let error = match outcome {
                Ok(value) => return Ok(Response::Exec(Box::new(value))),
                Err(error) => error,
            };
            let not_enrolled = matches!(
                &error,
                aster_exec_client::Error::Exec(failure)
                    if failure.code == aster_exec_client::ExecErrorCodeV1::Unauthenticated
            );
            // Authentication trailers invalidate a pooled client, but remain
            // denials: only transport, deadline, or UNAVAILABLE can retry a read below.
            if pool::invalidates_connection(&error) {
                self.evict(&client).await;
            }
            // Reads can safely retry after a pooled connection breaks. A submit
            // must return its ambiguous outcome to the durable request journal.
            if error.is_unavailable() && !reconnected && invocation.method.retryable_read() {
                reconnected = true;
                continue;
            }
            if not_enrolled && !reenrolled {
                reenrolled = true;
                continue;
            }
            return Err(client_error(error));
        }
    }

    pub(super) async fn connect(&self, node_id: &str) -> Result<aster_exec_client::Client> {
        let routes = aster_config::load(&self.home)?;
        let profile = routes
            .profiles
            .get(&self.profile)
            .ok_or_else(|| Error::usage("daemon profile no longer exists; restart the broker"))?;
        let address = sdk::NodeAddr {
            node_id: sdk::NodeId::from_hex(node_id.to_string()),
            relay_url: None,
            direct_addresses: profile
                .exec_direct_addresses
                .get(node_id)
                .cloned()
                .unwrap_or_default(),
        };
        self.node.add_node_addr(address.clone())?;
        {
            let _handshake = self
                .handshakes
                .acquire()
                .await
                .map_err(|_| Error::new(ErrorKind::Unavailable, "Exec daemon stopping"))?;
            self.node.enroll(&address).await?;
        }
        Ok(aster_exec_client::Client::new(
            self.node.rpc_connect(&address.node_id).await?,
        ))
    }
}

/// Make one remote call. The outer result carries local failures such as
/// malformed parameters; the inner one is the remote outcome.
#[cfg(unix)]
pub(super) async fn dispatch(
    client: &aster_exec_client::Client,
    method: &Method,
    params: Value,
) -> Result<Remote<ExecResponse>> {
    match method {
        Method::Targets => Ok(client.targets().await.map(ExecResponse::Targets)),
        Method::Capabilities => Ok(client
            .capabilities(&serde_json::from_value(params)?)
            .await
            .map(ExecResponse::Capabilities)),
        Method::Submit => Ok(client
            .submit(&serde_json::from_value(params)?)
            .await
            .map(ExecResponse::Submit)),
        Method::Status => Ok(client
            .status(&serde_json::from_value(params)?)
            .await
            .map(ExecResponse::Status)),
        Method::Output => Ok(client
            .output(&serde_json::from_value(params)?)
            .await
            .map(ExecResponse::Output)),
        Method::Cancel => Ok(client
            .cancel(&serde_json::from_value(params)?)
            .await
            .map(ExecResponse::Cancel)),
        Method::Watch => {
            let request: aster_exec_client::WatchRequestV1 = serde_json::from_value(params)?;
            let page = client
                .output(&aster_exec_client::OutputRequestV1 {
                    job: request.job.clone(),
                    cursor: request.cursor,
                    max_bytes: aster_exec_client::MAX_PAGE_BYTES,
                })
                .await;
            let page = match page {
                Ok(page) => page,
                Err(error) => return Ok(Err(error)),
            };
            let status = match client.status(&request.job).await {
                Ok(status) => status,
                Err(error) => return Ok(Err(error)),
            };
            Ok(Ok(ExecResponse::Watch {
                output: page,
                status,
            }))
        }
        // Connection, adopt_runner, owner_invite_v2 and workspace methods are
        // routed before dispatch; any other method name is rejected here,
        // exactly as before the method was typed.
        Method::Other(_)
        | Method::Workspace(_)
        | Method::Connection
        | Method::AdoptRunner
        | Method::OwnerInviteV2 => Err(Error::usage("unknown Exec operation")),
    }
}
