use super::*;

/// A local broker request: a tagged [`Operation`] or the operation-less
/// invoke form. The parse is two-phase: an unknown operation string fails
/// the tag parse and falls through to the invoke parse, whose error is
/// reported unchanged, exactly as before the operation was typed.
#[cfg(unix)]
#[derive(Debug)]
pub(crate) enum BrokerRequest {
    Operation(Operation),
    Invocation(Invocation),
}

/// Parse one local request. Only an object carrying an `operation` key may
/// be a tagged operation: the tagged parse would otherwise accept serde's
/// sequence form (`["stop"]`), which the original string comparison never
/// routed. Every other request is the invoke form, parsed from a single
/// clone.
#[cfg(unix)]
pub(super) fn parse_request(request: Value) -> Result<BrokerRequest> {
    if request.get("operation").is_some()
        && let Ok(operation) = serde_json::from_value::<Operation>(request.clone())
    {
        return Ok(BrokerRequest::Operation(operation));
    }
    Ok(BrokerRequest::Invocation(serde_json::from_value(request)?))
}

/// One broker success response. There is no tag on the wire: each variant
/// serializes to exactly the JSON its arm produced before the response was
/// typed, and the envelope conversion happens once at the socket write.
/// Responses owned by other services retain those services’ JSON payloads.
#[cfg(unix)]
#[derive(Debug, serde::Serialize)]
#[serde(untagged)]
pub(crate) enum Response {
    Ping {
        // The pre-change ping was a `json!` literal, which serializes its
        // keys in BTreeMap (alphabetical) order; the fields keep that order
        // so the wire bytes are unchanged.
        follow_stream: i64,
        /// None when idle shutdown cannot stop this broker.
        idle_timeout_seconds: Option<u64>,
        job_journal: i64,
        local_exec: LocalExec,
        messaging: bool,
        /// `ax enroll invite` may send `owner_invite_v2`.
        owner_invite_v2: i64,
        pid: u32,
        protocol: i64,
        ready: bool,
        /// Automatic promotion: the schedule and the last recorded pass.
        root_maintenance: Box<crate::root_maintenance::Status>,
    },
    /// The follow stream's terminal acknowledgement. The subscribed ack and
    /// the streamed events are written by `forward_watch` as they arrive.
    Follow {
        finished: bool,
    },
    /// A job journal response; the journal commands' payloads stay untyped.
    Journal(Value),
    Stopping {
        stopping: bool,
    },
    Connections(
        std::collections::BTreeMap<String, crate::exec_protocol::connection::ConnectionInfo>,
    ),
    Connection(crate::exec_protocol::connection::ConnectionInfo),
    /// One remote Exec call.
    Exec(Box<ExecResponse>),
    /// A remote-owned enrollment outcome; its payload stays untyped.
    AdoptRunner(Value),
    /// A runner's tagged invite reply (`enrollment_host::wire::InviteReply`).
    OwnerInvite(Value),
    /// A workspace surface response; its payload stays untyped.
    #[cfg(feature = "workspace-transfer")]
    Workspace(Value),
}

/// The local execution target fields of the ping response, keyed in the
/// pre-change literal's alphabetical wire order.
#[cfg(unix)]
#[derive(Debug, serde::Serialize)]
pub(crate) struct LocalExec {
    pub(super) diagnostic: Option<String>,
    pub(super) ready: bool,
    pub(super) target: Option<String>,
}

/// One remote Exec call's typed response payload.
#[cfg(unix)]
#[derive(Debug)]
pub(crate) enum ExecResponse {
    Targets(Vec<aster_exec_client::TargetRefV1>),
    Capabilities(aster_exec_client::TargetCapabilitiesV1),
    Submit(aster_exec_client::JobRefV1),
    Status(aster_exec_client::JobStatusV1),
    Output(aster_exec_client::OutputPageV1),
    Cancel(aster_exec_client::CancelReceiptV1),
    Watch {
        output: aster_exec_client::OutputPageV1,
        status: aster_exec_client::JobStatusV1,
    },
}

#[cfg(unix)]
impl ExecResponse {
    /// The pre-change dispatch serialized every payload through `encoded()` =
    /// `serde_json::to_value`, and the envelope wrote that Value, so the old
    /// wire bytes are the payloads in Value (BTreeMap, alphabetical) key
    /// order. Every variant takes the same Value route; the explicit
    /// conversions avoid the `json!` unwrap the envelope helper removed, so a
    /// failing payload still reaches the error reply.
    fn wire_value(&self) -> Result<Value, serde_json::Error> {
        match self {
            ExecResponse::Targets(targets) => serde_json::to_value(targets),
            ExecResponse::Capabilities(capabilities) => serde_json::to_value(capabilities),
            ExecResponse::Submit(job) => serde_json::to_value(job),
            ExecResponse::Status(status) => serde_json::to_value(status),
            ExecResponse::Output(page) => serde_json::to_value(page),
            ExecResponse::Cancel(receipt) => serde_json::to_value(receipt),
            ExecResponse::Watch { output, status } => {
                let mut value = serde_json::Map::new();
                value.insert("output".into(), serde_json::to_value(output)?);
                value.insert("status".into(), serde_json::to_value(status)?);
                Ok(serde_json::Value::Object(value))
            }
        }
    }
}

#[cfg(unix)]
impl serde::Serialize for ExecResponse {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        self.wire_value()
            .map_err(serde::ser::Error::custom)?
            .serialize(serializer)
    }
}

/// Answer one local request: a ping, a stop, or an Exec call run within the
/// caller's budget.
#[cfg(unix)]
pub(super) async fn handle(
    stream: &mut UnixStream,
    remotes: &Remotes,
    shutdown: &tokio::sync::watch::Sender<bool>,
    requested_stop: &tokio::sync::watch::Sender<bool>,
) -> Result<Response> {
    let envelope = tokio::time::timeout(Duration::from_secs(10), read(stream))
        .await
        .map_err(|_| Error::usage("local request deadline exceeded"))??;
    if envelope["protocol"] != 1 {
        return Err(Error::usage("incompatible local Exec protocol"));
    }
    match parse_request(envelope["request"].clone())? {
        BrokerRequest::Operation(Operation::Ping) => Ok(Response::Ping {
            ready: true,
            protocol: 1,
            job_journal: 1,
            follow_stream: 1,
            owner_invite_v2: 1,
            messaging: remotes.messaging,
            local_exec: LocalExec {
                ready: remotes.local_exec.is_some(),
                target: remotes
                    .local_exec
                    .as_ref()
                    .map(|target| target.target.clone()),
                diagnostic: remotes.local_exec_diagnostic.clone(),
            },
            pid: std::process::id(),
            idle_timeout_seconds: if idle_shutdown_allowed(remotes) {
                Some(IDLE_TIMEOUT.as_secs())
            } else {
                None
            },
            root_maintenance: Box::new(remotes.promotion.status()),
        }),
        BrokerRequest::Operation(Operation::Follow) => {
            let request = &envelope["request"];
            let node = request["node"]
                .as_str()
                .ok_or_else(|| Error::usage("watch requires a node"))?;
            let watch: aster_exec_client::WatchRequestV1 =
                serde_json::from_value(request["request"].clone())?;
            let mut stopping = shutdown.subscribe();
            if *stopping.borrow() {
                return Err(Error::new(
                    ErrorKind::Unavailable,
                    "broker restarting; resume the existing job",
                ));
            }
            tokio::select! {
                result = forward_watch(stream, remotes, node, watch) => result,
                _ = stopping.changed() => Err(Error::new(ErrorKind::Unavailable, "broker restarting; resume the existing job")),
            }
        }
        BrokerRequest::Operation(Operation::JobJournal) => {
            let command: crate::journal::jobs::Command =
                serde_json::from_value(envelope["request"]["command"].clone())?;
            let journal = remotes
                .journal
                .get_or_try_init(|| async {
                    let ctx = remotes.journal_ctx.clone();
                    tokio::task::spawn_blocking(move || {
                        crate::journal::jobs::Journal::open(&ctx).map(Arc::new)
                    })
                    .await
                    .map_err(|_| Error::new(ErrorKind::Unavailable, "journal startup failed"))?
                })
                .await?
                .clone();
            tokio::task::spawn_blocking(move || journal.execute(command))
                .await
                .map_err(|_| Error::new(ErrorKind::Unavailable, "journal worker stopped"))?
                .map(Response::Journal)
        }
        BrokerRequest::Operation(Operation::Stop) => {
            requested_stop.send_replace(true);
            shutdown.send_replace(true);
            Ok(Response::Stopping { stopping: true })
        }
        BrokerRequest::Operation(Operation::Connections) => {
            let pool = remotes.pool.lock().await;
            let rows: std::collections::BTreeMap<_, _> = pool
                .iter()
                .filter_map(|(node, cell)| {
                    cell.get().map(|client| {
                        (
                            node.clone(),
                            crate::exec_protocol::connection::ConnectionInfo::snapshot(
                                client.connection(),
                            ),
                        )
                    })
                })
                .collect();
            Ok(Response::Connections(rows))
        }
        BrokerRequest::Invocation(invocation) => {
            let budget = Duration::from_millis(
                envelope["budget_ms"]
                    .as_u64()
                    .unwrap_or(40_000)
                    .clamp(1, 45_000),
            );
            tokio::time::timeout(budget, remotes.invoke(invocation))
                .await
                .unwrap_or_else(|_| {
                    Err(Error::new(
                        ErrorKind::Unavailable,
                        "Exec operation deadline exceeded; reconcile any submission with the same request ID",
                    ))
                })
        }
    }
}
