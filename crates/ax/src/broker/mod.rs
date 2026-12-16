//! The owner-side broker: the long-lived process through which one owner
//! profile reaches its nodes and serves local execution.
//!
//! `ax exec daemon foreground` runs it; the `ax exec daemon …` command family
//! is its lifecycle surface. One broker serves one profile over a private
//! per-profile Unix socket — no TCP fallback and no privilege changes. It
//! sits between the one-shot `ax` CLI and the machines it reaches: Exec job
//! submission, status and output follow the broker's node connections, and
//! the broker additionally carries message forwarding, the workspace-transfer
//! portal, local job launch and enrollment issuance. This is a distinct
//! process role from the deployed host service (`runner_service`), which runs
//! on the hosts being managed; the broker never runs there.
#[cfg(unix)]
mod pool;
#[cfg(unix)]
mod remotes;
#[cfg(unix)]
mod request;
#[cfg(unix)]
mod services;
#[cfg(unix)]
mod watch;
#[cfg(unix)]
use {
    remotes::Remotes,
    request::{ExecResponse, Response, handle},
    services::{BrokerServices, start_broker_peer},
    watch::forward_watch,
};
#[cfg(all(unix, feature = "workspace-transfer"))]
mod workspace;
#[cfg(unix)]
use crate::broker_client::{Operation, directory, ensure, exchange, read, write};
#[cfg(unix)]
use crate::broker_client::{load_node_key, node_key_path};
#[cfg(unix)]
use crate::exec_protocol::Invocation;
#[cfg(unix)]
use crate::exec_protocol::Method;
#[cfg(unix)]
use crate::exec_protocol::client_error;
#[cfg(unix)]
use crate::service_startup::{
    EnrolledPeer, ManagedFailure, MessagingEndpoint, MessagingProcessing, MessagingServices,
    MessagingStartup, MessagingTasks, RpcStartup, enrollment_start_failure, initialize_runtime,
};
use aster_cli_kit::{Ctx, Error, ErrorKind, Result};
#[cfg(unix)]
use ax_runtime::sdk::{self, rpc::AsterServer};
#[cfg(unix)]
use serde_json::{Value, json};
#[cfg(unix)]
use {
    fs2::FileExt,
    std::{collections::HashMap, os::unix::fs::PermissionsExt, sync::Arc, time::Duration},
    tokio::{
        io::AsyncReadExt,
        net::{UnixListener, UnixStream},
        sync::{Mutex, OnceCell, Semaphore},
    },
};

pub(crate) enum Lifecycle {
    Foreground,
    Status,
    Stop,
    Restart,
}

#[cfg(unix)]
pub(crate) async fn lifecycle(ctx: &Ctx, command: Lifecycle) -> Result<()> {
    let dir = directory(ctx)?;
    let socket = dir.join("client.sock");
    match command {
        Lifecycle::Foreground => serve(ctx, &dir, crate::node_config).await,
        Lifecycle::Status => {
            ctx.emit_value(&exchange(&socket, Operation::Ping).await?)?;
            Ok(())
        }
        Lifecycle::Stop => {
            exchange(&socket, Operation::Stop).await?;
            Ok(())
        }
        Lifecycle::Restart => restart(ctx).await,
    }
}
/// Stop the running broker, if there is one, and start its replacement.
#[cfg(unix)]
async fn restart(ctx: &Ctx) -> Result<()> {
    let dir = directory(ctx)?;
    let socket = dir.join("client.sock");
    if socket.exists() {
        // Best effort: the stop acknowledgement is sent before the
        // broker's teardown runs (messaging close and node
        // shutdown), and a broker already mid-drain or gone refuses
        // the exchange. The wait below converges on either outcome.
        let _ = exchange(&socket, Operation::Stop).await;
    }
    wait_for_owner_exit(&dir).await?;
    ensure(ctx).await?;
    Ok(())
}
/// Wait for a stopped broker to release its owner lock.
///
/// The lock is held for the daemon's whole lifetime and released only when
/// the process exits, after its teardown completes (the socket file is
/// unlinked last). Spawning the replacement before that point makes it lose
/// the owner lock and exit, leaving no broker at all, so restart waits for
/// the actual exit instead of a fixed interval that teardown can overrun.
#[cfg(unix)]
async fn wait_for_owner_exit(dir: &std::path::Path) -> Result<()> {
    wait_for_owner_exit_within(dir, Duration::from_secs(60)).await
}
#[cfg(unix)]
async fn wait_for_owner_exit_within(dir: &std::path::Path, bound: Duration) -> Result<()> {
    let lock = std::fs::OpenOptions::new()
        .create(true)
        .truncate(false)
        .read(true)
        .write(true)
        .open(dir.join("owner.lock"))?;
    let deadline = tokio::time::Instant::now() + bound;
    loop {
        if lock.try_lock_exclusive().is_ok() {
            return Ok(());
        }
        if tokio::time::Instant::now() >= deadline {
            return Err(Error::new(
                ErrorKind::Unavailable,
                "broker did not stop in time; it may be finishing an in-flight job — retry `ax exec daemon restart`",
            ));
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}
#[cfg(unix)]
enum ServeExit {
    Stop(Result<()>),
    Recover(String),
}

#[cfg(unix)]
struct BrokerAcceptance {
    ready: tokio::sync::watch::Sender<bool>,
    observed: tokio::sync::Notify,
}

/// Keep the owner lock and control endpoint through recovery. A successful
/// stop ends this owner; an interrupted authority observer requires a fresh
/// node and services before ordinary requests are accepted again.
#[cfg(unix)]
async fn serve(
    ctx: &Ctx,
    dir: &std::path::Path,
    network: impl FnMut() -> Result<sdk::AsterConfig> + Send,
) -> Result<()> {
    serve_inner(ctx, dir, network).await
}

#[cfg(unix)]
async fn serve_inner(
    ctx: &Ctx,
    dir: &std::path::Path,
    mut network: impl FnMut() -> Result<sdk::AsterConfig> + Send,
) -> Result<()> {
    let lock = std::fs::OpenOptions::new()
        .create(true)
        .truncate(false)
        .read(true)
        .write(true)
        .open(dir.join("owner.lock"))?;
    lock.try_lock_exclusive().map_err(|_| {
        Error::new(
            ErrorKind::Unavailable,
            "Exec daemon already owns this context",
        )
    })?;
    let profile = dir
        .file_name()
        .and_then(|name| name.to_str())
        .ok_or_else(|| Error::usage("broker directory has no profile name"))?
        .to_owned();
    aster_config::validate_profile_name(&profile)?;
    let mut owned_ctx = ctx.clone();
    owned_ctx.profile = Some(profile);
    let socket = dir.join("client.sock");
    if socket.exists() {
        std::fs::remove_file(&socket)?;
    }
    let listener = UnixListener::bind(&socket)?;
    std::fs::set_permissions(&socket, std::fs::Permissions::from_mode(0o600))?;
    let (requested_stop, mut stop_requested) = tokio::sync::watch::channel(false);
    let mut controls = tokio::task::JoinSet::new();
    let mut failures = 0u32;
    let result = loop {
        if *stop_requested.borrow() {
            break Ok(());
        }
        let started = std::time::Instant::now();
        let (ready, mut accepts) = tokio::sync::watch::channel(false);
        let accepting = BrokerAcceptance {
            ready,
            observed: tokio::sync::Notify::new(),
        };
        let attempt = async {
            let settings = network().map_err(broker_configuration)?;
            serve_once(
                &owned_ctx,
                dir,
                settings,
                &listener,
                &requested_stop,
                &accepting,
            )
            .await
        };
        tokio::pin!(attempt);
        let outcome = loop {
            tokio::select! {
                result = &mut attempt => break result,
                _ = accepts.changed() => { accepting.observed.notify_one(); },
                connection = listener.accept(), if !*accepts.borrow() => {
                    queue_recovery_connection(connection.map(|(stream, _)| stream), requested_stop.clone(), &mut controls).await;
                }
                Some(_) = controls.join_next(), if !controls.is_empty() => {},
            }
        };
        let reason = match outcome {
            Ok(ServeExit::Stop(result)) => break result,
            Ok(ServeExit::Recover(reason)) => reason,
            Err(ManagedFailure::Stop(message)) => {
                break Err(Error::new(ErrorKind::Failure, message));
            }
            Err(error) => error.to_string(),
        };
        if *stop_requested.borrow() {
            break Ok(());
        }
        failures = if started.elapsed() >= Duration::from_secs(30) {
            1
        } else {
            failures.saturating_add(1)
        };
        let delay = crate::backoff::backoff_delay(failures);
        tracing::error!(target:"aster::exec", %reason, retry_delay_secs=delay.as_secs_f64(), "broker stopped; rebuilding after backoff");
        let wait = async {
            tokio::time::sleep(delay).await;
        };
        tokio::pin!(wait);
        loop {
            tokio::select! {
                _ = &mut wait => break,
                _ = stop_requested.changed() => {},
                connection = listener.accept() => {
                    queue_recovery_connection(connection.map(|(stream, _)| stream), requested_stop.clone(), &mut controls).await;
                }
                Some(_) = controls.join_next(), if !controls.is_empty() => {},
            }
            if *stop_requested.borrow() {
                break;
            }
        }
    };
    while controls.join_next().await.is_some() {}
    drop(listener);
    let removed = std::fs::remove_file(socket)
        .or_else(|error| {
            if error.kind() == std::io::ErrorKind::NotFound {
                Ok(())
            } else {
                Err(error)
            }
        })
        .map_err(Error::from);
    result.and(removed)
}

#[cfg(unix)]
async fn queue_recovery_connection(
    connection: std::io::Result<UnixStream>,
    stop: tokio::sync::watch::Sender<bool>,
    controls: &mut tokio::task::JoinSet<()>,
) {
    match connection {
        Ok(stream) => {
            controls.spawn(recovery_control(stream, stop));
        }
        Err(error) => {
            tracing::error!(target:"aster::exec", %error, "broker recovery accept failed");
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
    }
}

/// The one success-envelope conversion. `json!` unwraps its internal
/// `to_value`, so a payload whose Serialize impl fails would panic the broker;
/// the error reply keeps the failure on the wire exactly as the error arms do.
#[cfg(unix)]
fn result_envelope(value: &impl serde::Serialize) -> Value {
    match serde_json::to_value(value).map_err(Error::from) {
        Ok(result) => json!({"protocol": 1, "result": result}),
        Err(error) => {
            let mut value = error.to_json();
            value["protocol"] = json!(1);
            value
        }
    }
}

/// The existing endpoint remains stoppable while its application services
/// are unavailable. Recovery never claims that a ping or invocation is ready.
#[cfg(unix)]
async fn recovery_control(mut stream: UnixStream, stop: tokio::sync::watch::Sender<bool>) {
    if !stream
        .peer_cred()
        .is_ok_and(|cred| cred.uid() == crate::platform::euid())
    {
        return;
    }
    let result: Result<Response> = async {
        let envelope = tokio::time::timeout(Duration::from_secs(10), read(&mut stream))
            .await
            .map_err(|_| Error::usage("local request deadline exceeded"))??;
        if envelope["protocol"] != 1 {
            return Err(Error::usage("incompatible local Exec protocol"));
        }
        if matches!(
            envelope["request"].get("operation"),
            Some(serde_json::Value::String(operation)) if operation == "stop"
        ) {
            stop.send_replace(true);
            Ok(Response::Stopping { stopping: true })
        } else {
            Err(Error::new(
                ErrorKind::Unavailable,
                "broker recovering; retry the existing operation",
            ))
        }
    }
    .await;
    let reply = match result {
        Ok(result) => result_envelope(&result),
        Err(error) => {
            let mut value = error.to_json();
            value["protocol"] = json!(1);
            value
        }
    };
    let _ = write(&mut stream, &reply).await;
}

#[cfg(unix)]
fn broker_configuration(error: impl std::fmt::Display) -> ManagedFailure {
    ManagedFailure::Stop(error.to_string())
}

/// The broker's policy replicas: the profile's deployed runners, `lead` first
/// when one is named, then most recently deployed first.
///
/// Each runner holds the fleet document its deployment wrote. Reconciling
/// with them gives the broker every runner's root registration, which is what
/// admits a runner once its seven-day credential has lapsed, and carries
/// registrations and revocations from one runner to the others. Native tries
/// the list in order, so the runner that must answer now leads it: a starting
/// broker has none, and a deployment names the runner it has just written.
#[cfg(unix)]
pub(crate) fn policy_replicas(
    home: &std::path::Path,
    profile: &str,
    settings: &aster_config::Profile,
    own: &str,
    lead: Option<&str>,
) -> Result<Vec<String>> {
    if let Some(lead) = lead
        && (lead == own || !settings.exec_runner_defaults.contains_key(lead))
    {
        return Err(Error::not_found(format!(
            "`{lead}` is not a runner deployed in profile `{profile}`"
        )));
    }
    // A deployment saves its runner's journal, so the newest journal names
    // the most recent deployment. Unix and Windows runners keep theirs apart.
    let bootstrap = home.join("deploy-bootstrap").join(profile);
    let mut runners: Vec<_> = settings
        .exec_runner_defaults
        .keys()
        .filter(|node| node.as_str() != own)
        .map(|node| {
            let deployed = ["hosts", "windows-hosts"]
                .into_iter()
                .filter_map(|journals| {
                    std::fs::metadata(bootstrap.join(journals).join(format!("{node}.json")))
                        .and_then(|journal| journal.modified())
                        .ok()
                })
                .max();
            (
                Some(node.as_str()) != lead,
                std::cmp::Reverse(deployed),
                node,
            )
        })
        .collect();
    runners.sort();
    runners
        .into_iter()
        .map(|(_, _, node)| {
            crate::exec_protocol::identity(node)?;
            let direct = settings
                .exec_direct_addresses
                .get(node)
                .cloned()
                .unwrap_or_default();
            Ok(sdk::Ticket::from_node_addr(
                &sdk::NodeAddr {
                    node_id: sdk::NodeId::from_hex(node.to_owned()),
                    relay_url: None,
                    direct_addresses: direct,
                },
                sdk::Credential::Open,
            )?
            .to_base58()?)
        })
        .collect()
}

#[cfg(unix)]
async fn serve_once(
    ctx: &Ctx,
    dir: &std::path::Path,
    network: sdk::AsterConfig,
    listener: &UnixListener,
    requested_stop: &tokio::sync::watch::Sender<bool>,
    accepting: &BrokerAcceptance,
) -> std::result::Result<ServeExit, ManagedFailure> {
    let startup_started = std::time::Instant::now();
    let broker = start_broker_peer(ctx, dir, network).await?;
    if *requested_stop.borrow() {
        let EnrolledPeer { runtime, server } = broker.peer;
        server.shutdown().await;
        runtime.close().await;
        return Ok(ServeExit::Stop(Ok(())));
    }
    let credential_path = broker.credential_path.clone();
    let promotion = crate::root_maintenance::Scheduler::new(&ctx.home, &broker.profile)
        .map_err(|error| ManagedFailure::Stop(error.to_string()))?;
    let services = BrokerServices::start(ctx, broker, Arc::new(promotion)).await?;
    tracing::debug!(target: "ax::workspace_profile", phase = "daemon.ready", elapsed_us = startup_started.elapsed().as_micros() as u64, "workspace phase");
    serve_broker(
        services,
        &credential_path,
        listener,
        requested_stop,
        accepting,
    )
    .await
}

#[cfg(unix)]
async fn serve_broker(
    services: BrokerServices,
    credential_path: &std::path::Path,
    listener: &UnixListener,
    requested_stop: &tokio::sync::watch::Sender<bool>,
    accepting: &BrokerAcceptance,
) -> std::result::Result<ServeExit, ManagedFailure> {
    let BrokerServices {
        runtime,
        remotes,
        enrollment_server,
        messaging: v1_messaging,
        mut messaging_tasks,
        local_exec_maintenance,
        #[cfg(feature = "workspace-transfer")]
        workspace_revocations,
    } = services;
    #[cfg(feature = "workspace-transfer")]
    let mut local_exec_maintenance = local_exec_maintenance;
    let watch_enrollment = remotes.node.clone();
    tracing::info!(target: "aster::exec", node_id = %remotes.node.id(), "local Exec broker started");
    // Serving ends on its own only when the node is shut down or the
    // server's poller exits.
    let serving_ended = enrollment_server.finished();
    tokio::pin!(serving_ended);
    let credential_refresh =
        crate::credential_reload::watch(watch_enrollment, credential_path, false, || Ok(()));
    tokio::pin!(credential_refresh);
    let mut tasks = tokio::task::JoinSet::new();
    #[cfg(feature = "workspace-transfer")]
    {
        let workspace = remotes.workspace.clone();
        tasks.spawn(async move {
            if let Err(failure) = workspace.restore_client().await {
                tracing::warn!(target:"ax::workspace", %failure, "workspace provider restore unavailable");
            }
            // First retention pass runs after restore so an in-flight
            // recovery cannot race it.
            retention_pass(&workspace.state).await;
        });
    }

    let (shutdown, mut stopped) = tokio::sync::watch::channel(false);
    // Promotion passes run beside the broker's own work and never count as
    // activity: they neither postpone nor permit idle shutdown, which an
    // active schedule disables outright (`idle_shutdown_allowed`).
    let promotion = {
        let scheduler = remotes.promotion.clone();
        let stop = stopped.clone();
        tokio::spawn(async move { scheduler.run(stop).await })
    };
    #[cfg(feature = "workspace-transfer")]
    let workspace_enrollment_task = {
        let workspace = remotes.workspace.clone();
        let shutdown = shutdown.clone();
        tokio::spawn(async move {
            if let Err(error) = workspace.watch_enrollment(workspace_revocations).await {
                tracing::error!(target:"ax::workspace", %error, "workspace enrollment monitor stopped");
                workspace.shutdown().await;
                shutdown.send_replace(true);
            }
        })
    };
    #[cfg(feature = "workspace-transfer")]
    {
        // A long-running daemon also needs the retention pass; without it a
        // home directory would only shrink on restarts.
        let workspace = remotes.workspace.clone();
        let mut stopped = stopped.clone();
        tasks.spawn(async move {
            loop {
                tokio::select! {
                    _ = tokio::time::sleep(crate::workspace_host::retention::PRUNE_PERIOD) => {}
                    _ = stopped.changed() => break,
                }
                retention_pass(&workspace.state).await;
            }
        });
    }
    let mut idle_deadline = tokio::time::Instant::now() + IDLE_TIMEOUT;
    let updates = crate::release_feed::watch();
    tokio::pin!(updates);
    let mut explicit_stop = requested_stop.subscribe();
    if !*requested_stop.borrow() {
        accepting.ready.send_replace(true);
        // The foreground must drop its recovery accept before ready requests
        // are handed to this composition's normal dispatcher.
        accepting.observed.notified().await;
    }
    let mut outcome = loop {
        if *explicit_stop.borrow() {
            break ServeExit::Stop(Ok(()));
        }
        tokio::select! {
            () = async {
                #[cfg(feature = "workspace-transfer")]
                maintenance_stopped(&mut local_exec_maintenance).await;
                #[cfg(not(feature = "workspace-transfer"))]
                std::future::pending::<()>().await;
            } => {
                break ServeExit::Recover("local Exec maintenance stopped; restore workspace enrollment observation".into());
            },
            stopped = messaging_tasks.stopped() => {
                break ServeExit::Recover(format!("{stopped} stopped; rebuilding the broker"));
            },
            () = &mut serving_ended => {
                break ServeExit::Recover("broker RPC server stopped serving".into());
            },
            () = &mut updates => {},
            result = &mut credential_refresh => {
                if let Err(error)=result {tracing::error!(target:"aster::exec",kind=?error.kind(),"client credential refresh stopped");}
                break ServeExit::Recover("client credential refresh stopped".into());
            }
            _ = tokio::time::sleep_until(idle_deadline),
                if tasks.is_empty() && idle_shutdown_allowed(&remotes) =>
            {
                break ServeExit::Stop(Ok(()));
            }
            _ = explicit_stop.changed() => break ServeExit::Stop(Ok(())),
            _ = stopped.changed() => {
                break if *explicit_stop.borrow() {
                    ServeExit::Stop(Ok(()))
                } else {
                    ServeExit::Recover("workspace enrollment observer stopped".into())
                };
            },
            connection = listener.accept() => {
                idle_deadline = tokio::time::Instant::now() + IDLE_TIMEOUT;
                let mut stream = match connection {
                    Ok((stream, _)) => stream,
                    Err(error) => {
                        // Running out of descriptors must not become a busy loop.
                        tracing::error!(target: "aster::exec", %error, "Exec daemon accept failed");
                        tokio::time::sleep(Duration::from_millis(100)).await;
                        continue;
                    }
                };
                let same_user = stream
                    .peer_cred()
                    .is_ok_and(|cred| cred.uid() == crate::platform::euid());
                if !same_user {
                    continue;
                }
                let remotes = remotes.clone();
                let shutdown = shutdown.clone();
                let requested_stop = requested_stop.clone();
                tasks.spawn(async move {
                    let reply = match handle(&mut stream, &remotes, &shutdown, &requested_stop).await {
                        Ok(value) => result_envelope(&value),
                        Err(error) => {
                            let mut value = error.to_json();
                            value["protocol"] = json!(1);
                            value
                        }
                    };
                    let _ = write(&mut stream, &reply).await;
                });
            }
            Some(_) = tasks.join_next(), if !tasks.is_empty() => {
                idle_deadline = tokio::time::Instant::now() + IDLE_TIMEOUT;
            }
        }
    };
    accepting.ready.send_replace(false);
    shutdown.send_replace(true);
    // The scheduler stops a running worker on shutdown.
    let _ = promotion.await;
    #[cfg(feature = "workspace-transfer")]
    {
        workspace_enrollment_task.abort();
        let _ = workspace_enrollment_task.await;
    }
    while tasks.join_next().await.is_some() {}
    let cleanup_error = close_broker_services(
        remotes,
        enrollment_server,
        runtime,
        v1_messaging,
        messaging_tasks,
        local_exec_maintenance,
    )
    .await;
    if let Some(error) = cleanup_error {
        outcome = match outcome {
            ServeExit::Stop(_) => ServeExit::Stop(Err(error)),
            ServeExit::Recover(reason) => {
                ServeExit::Recover(format!("{reason}; cleanup failed: {error}"))
            }
        };
    }
    Ok(outcome)
}
/// Stop the broker's owners, keeping the first failure: background tasks
/// (the forwarder holds the server as its peer-event source), the messaging
/// store, then the server with a zero grace (calls in flight end
/// UNAVAILABLE `aster.draining`, as the cabi broker's drain did), and the
/// shared runtime last.
#[cfg(unix)]
async fn close_broker_services(
    remotes: Arc<Remotes>,
    enrollment_server: Arc<AsterServer>,
    runtime: sdk::composition::SharedRuntime,
    v1_messaging: Option<crate::messaging::v1::host::V1MessagingHost>,
    messaging_tasks: MessagingTasks,
    local_exec_maintenance: Option<tokio::task::JoinHandle<()>>,
) -> Option<Error> {
    if let Some(maintenance) = local_exec_maintenance {
        maintenance.abort();
        let _ = maintenance.await;
    }
    #[cfg(feature = "workspace-transfer")]
    remotes.workspace.shutdown().await;
    messaging_tasks.shutdown().await;
    let mut cleanup_error: Option<Error> = None;
    if let Some(v1) = &v1_messaging
        && let Err(error) = v1.close().await
    {
        cleanup_error = Some(Error::from(error));
    }
    // The pooled Exec connections and the launch target hold clones of the
    // node, not of the server.
    drop(remotes);
    if let Err(error) = crate::service_startup::drain_server(enrollment_server).await {
        cleanup_error.get_or_insert_with(|| Error::new(ErrorKind::Failure, error));
    }
    runtime.close().await;
    cleanup_error
}

#[cfg(all(unix, feature = "workspace-transfer"))]
async fn maintenance_stopped(maintenance: &mut Option<tokio::task::JoinHandle<()>>) {
    if let Some(task) = maintenance.as_mut() {
        let _ = task.await;
        // A completed JoinHandle must not be awaited again during shutdown.
        maintenance.take();
        return;
    }
    std::future::pending::<()>().await;
}

#[cfg(unix)]
const IDLE_TIMEOUT: Duration = Duration::from_secs(600);

#[cfg(all(unix, feature = "workspace-transfer"))]
async fn retention_pass(state: &std::path::Path) {
    match crate::workspace_host::retention::prune(state).await {
        Ok(summary) if !summary.is_empty() => tracing::info!(target: "ax::workspace",
            entries = summary.removed_entries, bytes = summary.removed_bytes,
            "retired workspace transfers pruned"),
        Ok(_) => {}
        Err(failure) => {
            tracing::warn!(target: "ax::workspace", %failure, "workspace transfer retention pass failed")
        }
    }
}

#[cfg(unix)]
fn idle_shutdown_allowed(remotes: &Remotes) -> bool {
    // D4: an owner machine with deployed runners keeps promoting.
    if remotes.messaging || remotes.promotion.active() {
        return false;
    }
    #[cfg(feature = "workspace-transfer")]
    {
        !remotes.workspace.state.join("configuration.json").exists()
    }
    #[cfg(not(feature = "workspace-transfer"))]
    {
        let _ = remotes;
        true
    }
}

#[cfg(not(unix))]
pub(crate) async fn lifecycle(_: &Ctx, _: Lifecycle) -> Result<()> {
    Err(Error::new(
        ErrorKind::Unavailable,
        "local Exec broker requires a supported Unix socket platform",
    ))
}
