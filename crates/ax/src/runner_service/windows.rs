//! Native Windows messaging host daemon.
//!
//! `ax serve --config FILE` runs this composition on Windows. It owns the v1
//! inbox store, serves the account-authenticated local named pipe and keeps
//! both available across process restarts. It is deliberately a *user-session*
//! process, not a session-0 service: it needs the interactive user's profile,
//! keystore and future harness processes. Windows startup integration registers
//! it as a Task Scheduler logon task for the current user
//! (`deploy/services/windows.rs`), which runs only while that user is logged on.
//!
//! What this backend does not have (reported, never faked):
//!
//! * Grant admission for the local scheduler: automatic processing executes
//!   under the daemon's own account and only for the node identity named by
//!   the root-signed registration grant. That credential is not an
//!   `ExecGrantV1`. Enrolled-caller Exec v1 grant admission is composed
//!   separately on the peer surface (`compose_exec_runner`) when a peer
//!   transport is configured.
//! * Built-in Claude Code/Codex live session endpoints (see
//!   [`crate::messaging::harness::windows`]).
//!
//! Peer transport: when the configuration carries the transport facts with
//! `peer_transport: true` the host boots the same enrolled Aster node and
//! deferred RPC surface the deployed Unix host uses, serves the v1 messaging
//! service to enrolled peers, starts the forwarder with a real link and the
//! server's peer events, and publishes a private routing address for the
//! owner-side publisher. The facts and their names are the Unix ones
//! (`crate::runner_config::transport`). Deployment (`ax deploy ssh`) writes them;
//! `ax admin setup` configs write `peer_transport: false` and keep the
//! fail-closed behavior: the forwarder starts blocked with "no outbound
//! messaging peer transport is available". `ax admin setup` also refuses a
//! deploy-managed host (a configuration whose parsed transport mode is `true`)
//! instead of generating a second root for it.
//!
//! Security: the configuration, node key and store are opened with the private
//! NTFS policy; the pipe is created with the SID-scoped DACL and
//! `PIPE_REJECT_REMOTE_CLIENTS`; every request is admitted by client-token SID.
//! A missing or untrusted object stops the host instead of degrading access.

use std::future::Future;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use aster_cli_kit::{Ctx, Error, ErrorKind, Result};
use aster_exec::authorization::LocalCeilingV1;
use aster_exec::contract::MAX_OUTPUT_BYTES;
use aster_exec::policy::ExecOperationV1;
use aster_exec::service::{ExecRuntime, ExecService};
use ax_runtime::sdk::{self, rpc::AsterServer};

use crate::messaging::keys::PublicKey;

use crate::messaging::v1::forward;
use crate::messaging::v1::host::V1MessagingHost;
use crate::messaging::v1::local::LocalRuntime;
use crate::platform::principal::PlatformPrincipal;
use crate::service_startup::{EnrolledPeer, MessagingEndpoint, MessagingProcessing, RpcStartup};

// The configuration type and its merge rules are platform-neutral so the
// owner-side deployment and tests exercise them without a Windows host.
use crate::runner_config::transport::{self, TransportFacts};
use crate::runner_config::windows_config::{
    HostConfig as Config, default_config_path, parse_public_key,
};

/// Start the owner's host on demand, the Windows counterpart of the Unix
/// broker's `ensure_messaging`. The child runs in this user's session (it
/// inherits the profile, keystore and named-pipe namespace), detached from the
/// caller's console. The caller waits until the pipe answers with the
/// configured identity.
pub(crate) async fn ensure(ctx: &Ctx) -> Result<()> {
    let cfg = aster_config::load(&ctx.home)?;
    let profile = cfg.selected_profile_name(ctx.profile.as_deref());
    let path = default_config_path().ok_or_else(|| {
        Error::usage("local messaging host is not configured (LOCALAPPDATA is unset)")
    })?;
    if std::fs::symlink_metadata(&path).is_err() {
        return Err(Error::usage(
            "local messaging host is not configured; run `ax admin setup` on an owner-managed machine, or redeploy this host (deploy-managed hosts refuse local setup)",
        ));
    }
    let config = Config::load(&path)?;
    let expected = ctx.home.join("messaging").join(&profile);
    if config.state_directory != expected {
        return Err(Error::usage(
            "the Windows host configuration belongs to another home or profile; run `ax admin setup` with this --home on an owner-managed machine, or redeploy this host with the intended home (deploy-managed hosts refuse local setup)",
        ));
    }
    // The readiness probe addresses the same derived pipe the server serves:
    // both read the private discovery record's per-install secret.
    let endpoint = crate::messaging::local::endpoint_from_config(&config.messaging)?;
    if probe(&endpoint).await.is_ok() {
        return Ok(());
    }
    let log_path = config.state_directory.join("host.log");
    let log = open_log(&log_path)?;
    let mut command = std::process::Command::new(std::env::current_exe()?);
    crate::library_logs::without_library_log_defaults(&mut command)
        .arg("serve")
        .arg("--config")
        .arg(&path)
        .arg("--home")
        .arg(&ctx.home);
    if let Some(profile) = &ctx.profile {
        command.arg("--profile").arg(profile);
    }
    command
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(log);
    // Detach from the caller's console. The process still runs in the
    // interactive user's session, which is what the store, keystore and future
    // harness processes require.
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        command.creation_flags(CREATE_NO_WINDOW);
    }
    crate::platform::windows::spawn_detached(&mut command)?;
    let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(15);
    loop {
        if probe(&endpoint).await.is_ok() {
            return Ok(());
        }
        if tokio::time::Instant::now() >= deadline {
            return Err(Error::new(
                ErrorKind::Unavailable,
                format!(
                    "Windows messaging host did not become ready; see {}",
                    log_path.display()
                ),
            ));
        }
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    }
}

async fn probe(endpoint: &crate::messaging::local::Endpoint) -> Result<()> {
    crate::messaging::local::call_raw(
        endpoint,
        &serde_json::to_value(crate::messaging::v1::local::LocalRequest::Identity)?,
    )
    .await
    .map(|_| ())
}

fn open_log(path: &Path) -> Result<std::fs::File> {
    use std::io::{Seek, SeekFrom};
    if std::fs::metadata(path).is_ok_and(|meta| meta.len() > 1024 * 1024) {
        // Keep the log that explains why the previous host attempt ended.
        // Rotate it aside to the same host.log.1 name the deploy task uses
        // instead of deleting the evidence.
        let mut rotated = path.as_os_str().to_owned();
        rotated.push(".1");
        std::fs::rename(path, PathBuf::from(rotated))?;
    }
    let mut file = if std::fs::symlink_metadata(path).is_ok() {
        crate::platform::windows::open_private_file(path)?
    } else {
        crate::platform::windows::create_private_file_new(path)?
    };
    file.seek(SeekFrom::End(0))?;
    Ok(file)
}

/// `ax serve --config FILE` on Windows.
pub(crate) async fn run(path: PathBuf) -> Result<()> {
    let config = Config::load(&path)?;
    serve(config, std::future::pending::<()>()).await
}

/// A composed Windows peer transport: the running enrolled Aster server and
/// the shared link the local runtime and forwarder use.
struct PeerTransport {
    runtime: sdk::composition::SharedRuntime,
    /// The enrolled server, started on a deferred surface and activated once
    /// the host's services are composed. The forwarder shares it as its
    /// peer-event source until it stops.
    server: Arc<AsterServer>,
    link: Arc<forward::AsterPeerLink>,
    /// The enrolled fleet namespace and audience, kept for the Exec grant
    /// source and grant store so both services read the same policy binding.
    namespace: [u8; 32],
    audience: String,
}

// These public native calls replace the old builder.start boundary, whose
// errors were returned as peer transport unavailable. Configuration reads and
// identity/admission checks outside that boundary retain their own error kinds.
fn peer_start_failure(error: sdk::Error) -> Error {
    Error::new(
        ErrorKind::Unavailable,
        format!("Windows peer transport unavailable: {error}"),
    )
}

/// Boot the enrolled Aster node and compose the peer link. Proposed
/// composition; it mirrors the deployed Unix host's enrollment inputs. A
/// configured transport that cannot start fails the host instead of silently
/// running without one.
async fn compose_peer_transport(
    config: &Config,
    facts: &TransportFacts,
    node: PublicKey,
    node_secret: &aster_keystore::RootSecret,
    root: PublicKey,
) -> Result<PeerTransport> {
    let credential = zeroize::Zeroizing::new(
        String::from_utf8(crate::files::read_bounded(
            &facts.credential_file,
            65536,
            true,
        )?)
        .map_err(|_| Error::usage("Windows peer credential file must contain a text chain"))?,
    );
    if let Some(path) = &facts.policy_read_ticket_file {
        // Enforce the private-state policy before the Aster server reads it.
        crate::files::read_bounded(path, 65536, true)?;
    }
    let replicas = facts
        .policy_replicas
        .iter()
        .map(|replica| {
            parse_public_key(&replica.node_id, "Windows peer replica node id")?;
            Ok(sdk::Ticket::from_node_addr(
                &sdk::NodeAddr {
                    node_id: sdk::NodeId::from_hex(replica.node_id.clone()),
                    relay_url: replica.relay_url.clone(),
                    direct_addresses: replica.direct_addresses.clone(),
                },
                sdk::Credential::Open,
            )?
            .to_base58()?)
        })
        .collect::<Result<Vec<String>>>()?;
    let namespace = parse_public_key(&facts.policy_namespace, "fleet namespace")?;
    let mut network = crate::node_config()?;
    if facts.disable_relays {
        network.relay_mode = sdk::RelayMode::Disabled;
    }
    if facts.disable_discovery {
        network.discovery = sdk::DiscoveryMode::None;
    }
    network.hlc_enabled = true;
    // The cabi node took the storage path as UTF-8 text; keep refusing one
    // that is not.
    let storage = config.state_directory.join("node");
    if storage.to_str().is_none() {
        return Err(Error::usage("node path must be UTF-8"));
    }
    network.storage_path = Some(storage);
    network.secret_key = Some(sdk::SecretKey::from_bytes(*node_secret.as_bytes()));
    network.bind_addr = Some(facts.bind_address.clone());
    network.gc_interval = Some(Duration::from_millis(300_000));
    network.root_pubkey = Some(sdk::PublicKey::from_bytes(root.0));
    network.enrollment_credential_chain = Some(credential.trim().to_owned());
    network.enrollment.audience = Some(facts.audience.clone());
    network.enrollment.fleet_namespace = Some(hex::encode(namespace.0));
    network.enrollment.state_path = Some(config.state_directory.join("enrollment.json"));
    network.enrollment.replicas = replicas;
    network.enrollment.policy_ticket_file = if facts.standalone_policy {
        None
    } else {
        facts.policy_read_ticket_file.clone()
    };
    network.enrollment.require_synchronized_clock = true;
    network.enrollment.limits.sync_timeout_ms = Some(15_000);
    // Renewal is left to the library default: for this root-signed
    // credential, with no `renew_from`, a server starts no renewal.
    let runtime = sdk::composition::SharedRuntime::start().map_err(peer_start_failure)?;
    let peer = match RpcStartup::new(&runtime)
        .deferred()
        .start(network, peer_start_failure)
        .await
    {
        Ok(peer) => peer,
        Err(error) => {
            runtime.close().await;
            return Err(error);
        }
    };
    let EnrolledPeer { runtime, server } = peer;
    let server = Arc::new(server);
    let checked = async {
        let actual = parse_public_key(server.id().as_str(), "peer transport node identity")?;
        if actual != node {
            return Err(Error::new(
                ErrorKind::Denied,
                "the peer transport node identity differs from the configured messaging node key",
            ));
        }
        if facts.standalone_policy {
            transport::assert_standalone_read_only(server.node()).await?;
        }
        Ok(())
    }
    .await;
    if let Err(error) = checked {
        let _ = crate::service_startup::drain_server(server).await;
        runtime.close().await;
        return Err(error);
    }
    let routes = forward::static_peer_routes(
        facts
            .policy_replicas
            .iter()
            .filter_map(|replica| {
                parse_public_key(&replica.node_id, "replica node id").ok()?;
                Some((
                    replica.node_id.clone(),
                    sdk::NodeAddr {
                        node_id: sdk::NodeId::from_hex(replica.node_id.clone()),
                        relay_url: replica.relay_url.clone(),
                        direct_addresses: replica.direct_addresses.clone(),
                    },
                ))
            })
            .collect(),
    );
    let link: Arc<forward::AsterPeerLink> =
        Arc::new(forward::AsterPeerLink::new(server.node().clone(), routes));
    Ok(PeerTransport {
        runtime,
        server,
        link,
        namespace: namespace.0,
        audience: facts.audience.clone(),
    })
}

/// Serve the v1 messaging service and, when composed, the Exec v1 service to
/// enrolled peers on the deferred surface. Proposed composition: the server
/// already admits only enrolled same-root peers; each service re-checks the
/// session evidence per call.
async fn activate_peer_surface(
    peer: &PeerTransport,
    host: &V1MessagingHost,
    exec: Option<ExecService>,
) -> Result<()> {
    let enrollment = peer
        .server
        .enrollment()
        .ok_or_else(|| Error::new(ErrorKind::Unavailable, "the peer node is not enrolled"))?
        .clone();
    let limit = ax_runtime::HandlerLimit::new();
    let mut surface = sdk::rpc::RpcSurface::builder().register_session(
        crate::messaging::v1::service::V1MessagingService::sessions(
            host.clone(),
            enrollment,
            limit.clone(),
        ),
    );
    if let Some(exec) = exec {
        surface = surface.service(limit.bound(exec));
    }
    peer.server.activate(surface.build()).await?;
    Ok(())
}

/// Compose the messaging scheduler's authorized local Exec target.
///
/// The messaging supervision class has no Exec v1 service, so nothing else
/// ever drains its terminal outcomes. This composition creates the same
/// durable local audit the owner-side Unix target composes
/// (`<state>/local-exec/audit`) and hands it to the backend, which admits each
/// terminal outcome at its observation chokepoint. The audit module stays an
/// owner of this edge: messaging itself never names it. A composition failure
/// blocks automatic processing with a diagnostic while ordinary messaging
/// keeps running.
///
/// Observation alone is demand-driven: an attempt whose record write failed is
/// held and stops observing, and a terminal attempt recovered from an older
/// daemon is settled without observing. The sweep below observes the whole job
/// root once at startup and then on the Exec service's interval, so those
/// orphaned terminal outcomes are still published, admitted and acknowledged.
async fn compose_messaging_local_target(
    config: &Config,
    root: PublicKey,
    node: PublicKey,
    grant: &crate::messaging::provisioning::SignedGrant,
    principal: &PlatformPrincipal,
) -> std::result::Result<crate::messaging::execution::LocalTargetHandle, String> {
    let audit_directory = config.state_directory.join("local-exec").join("audit");
    crate::platform::windows::create_private_directory(&audit_directory)
        .map_err(|error| format!("local execution audit directory unavailable: {error}"))?;
    let audit = Arc::new(
        crate::local_audit::LocalAudit::open(&audit_directory)
            .map_err(|error| format!("local execution audit unavailable: {error}"))?,
    );
    let target = crate::messaging::execution::WindowsExecutionTarget::open(
        &config.state_directory,
        root,
        node,
        grant,
        principal,
        audit,
    )?;
    Ok(target.start_audit_sweep().await)
}

/// A composed native Windows Exec runner: the shared Exec v1 service and the
/// runtime the readiness record probes.
struct ExecRunner {
    service: ExecService,
    runtime: Arc<crate::messaging::execution::windows::exec_runtime::WindowsExecRuntime>,
}

/// Compose the Exec v1 service over the native Windows supervisor. Proposed
/// composition: it reuses the peer transport's enrollment and root policy
/// binding, so the caller's root-signed grant is the same authority messaging
/// already trusts. The local ceiling is fixed to the "open" profile and all
/// six operations without a timeout cap; a grant still bounds every request.
/// Windows supervision publishes the same `exec.outcome.v1` record for both
/// classes of supervised runs (this service's `exec/jobs` and the messaging
/// scheduler's `local-exec/jobs`). This service's maintain loop admits its
/// submission intents and its terminal outcomes to the durable local audit
/// below; the messaging class has no Exec service, so its backend admits its
/// terminal outcomes to the equivalent `local-exec/audit` sink itself.
async fn compose_exec_runner(
    config: &Config,
    peer: &PeerTransport,
    node: PublicKey,
    root: PublicKey,
    principal: &PlatformPrincipal,
) -> Result<ExecRunner> {
    let account_alias = principal
        .windows_sid()
        .ok_or_else(|| {
            Error::new(
                ErrorKind::Denied,
                "Windows Exec requires a Windows account principal",
            )
        })?
        .to_owned();
    let admission = aster_exec::native_authority::NativeAdmission::new(&peer.server)
        .ok_or_else(|| Error::new(ErrorKind::Unavailable, "the peer node is not enrolled"))?;
    let enrollment = admission.node().clone();
    let document = enrollment.policy_document().await?.ok_or_else(|| {
        Error::new(
            ErrorKind::Unavailable,
            "Windows Exec requires an enrolled policy document",
        )
    })?;
    let namespace = enrollment.enrollment_status()?.fleet_namespace;
    let grants = aster_exec::compose::GrantSource::for_host(
        &enrollment,
        namespace,
        peer.namespace,
        document,
    )
    .await
    .map_err(|error| {
        Error::new(
            ErrorKind::Denied,
            format!("Windows Exec grant source unavailable: {error}"),
        )
    })?;
    let directory = config.state_directory.join("exec");
    // A durable local audit, the Windows counterpart of the owner-side Unix
    // composition: the Exec service must never admit a submission whose audit
    // is silently discarded. The directory is private state and verified by
    // the sink itself.
    crate::platform::windows::create_private_directory(&directory.join("audit"))?;
    let audit = Arc::new(
        crate::local_audit::LocalAudit::open(&directory.join("audit")).map_err(|error| {
            Error::new(
                ErrorKind::Unavailable,
                format!("Windows Exec audit unavailable: {error}"),
            )
        })?,
    );
    // `open` appends `exec/jobs` to the directory it receives. Passing the
    // state directory keeps production at the documented `<state>/exec/jobs`
    // instead of nesting a second `exec`.
    let runtime = Arc::new(
        crate::messaging::execution::windows::exec_runtime::WindowsExecRuntime::open(
            &config.state_directory,
            hex::encode(node.0),
            account_alias.clone(),
        )
        .map_err(|diagnostic| Error::new(ErrorKind::Unavailable, diagnostic))?,
    );
    let capabilities = runtime.capabilities().await.map_err(|failure| {
        Error::new(
            ErrorKind::Unavailable,
            format!("Windows Exec runtime not ready: {}", failure.safe_message),
        )
    })?;
    if !capabilities.backend_ready {
        return Err(Error::new(
            ErrorKind::Unavailable,
            capabilities
                .unavailable_reason
                .unwrap_or_else(|| "Windows Exec runtime is not ready".into()),
        ));
    }
    let ceiling = LocalCeilingV1 {
        version: 1,
        target_id: hex::encode(node.0),
        account_alias,
        default_profile: "open".into(),
        enabled_profiles: ["open".to_string()].into(),
        enabled_operations: ExecOperationV1::ALL.into(),
        // The open profile's unrestricted marker. Requests carry Windows
        // paths; this value only proves the profile is unrestricted, and the
        // grant must carry the same marker.
        cwd_roots: vec!["/".into()],
        max_timeout_ms: 0,
        max_output_bytes: MAX_OUTPUT_BYTES,
        denied_callers: Default::default(),
        credential_scopes: false,
    };
    // This service's own receiver of the node's revocations.
    let revocations = admission.enrollment().revocations();
    let grant_store_path = aster_exec::compose::grant_store_path(&directory, &grants);
    let service = aster_exec::compose::compose(aster_exec::compose::ServiceSpec {
        ceiling,
        enrollment: Arc::new(admission),
        grants,
        grant_store_path,
        root: root.0,
        audience: peer.audience.clone(),
        audit,
        runtime: runtime.clone(),
        ledger_path: directory.join("requests.redb"),
    })
    .map_err(|error| {
        Error::new(
            ErrorKind::Unavailable,
            format!("Windows Exec service unavailable: {error}"),
        )
    })?;
    if let Err(failure) = service.reconcile_policy().await {
        eprintln!(
            "ax Windows host: Exec startup reconciliation failed: {}",
            failure.safe_message
        );
    }
    let maintenance = service.clone();
    tokio::spawn(async move {
        let failure = maintenance
            .maintain(Duration::from_secs(10), revocations)
            .await;
        eprintln!(
            "ax Windows host: Exec maintenance stopped: {}",
            failure.safe_message
        );
    });
    Ok(ExecRunner { service, runtime })
}

/// The private machine-readable readiness record deploy reads over SSH.
/// Proposed internal record: it reports what the running host composed, and
/// the deploy checks the recorded PID and creation time so a stale file from a
/// crashed host never answers for it.
const EXEC_READINESS_FILE: &str = "readiness.json";

fn exec_readiness_path(config: &Config) -> PathBuf {
    config
        .state_directory
        .join("exec")
        .join(EXEC_READINESS_FILE)
}

/// The private routing record the owner-side publisher dials. It belongs to
/// one host process, so a fresh process removes any predecessor's record
/// before composing; deploy must never enroll against a stale address.
const ADDRESS_FILE: &str = "address.json";

fn address_path(config: &Config) -> PathBuf {
    config.state_directory.join(ADDRESS_FILE)
}

fn clear_routing_address(config: &Config) {
    match std::fs::remove_file(address_path(config)) {
        Ok(()) => {}
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        Err(error) => eprintln!(
            "ax Windows host: stale routing address {}: {error}",
            address_path(config).display()
        ),
    }
}

/// Publish this process's routing record ([`super::routing_record`]), the
/// same record the Unix host writes. The owner's deployment publisher reads
/// it over SSH and requires the expiry to match the credential it just
/// issued, which proves the running process applied it.
fn write_routing_address(config: &Config, peer: &PeerTransport) -> Result<()> {
    let record = super::routing_record(peer.server.node())?;
    crate::platform::private::save_private(&address_path(config), &serde_json::to_vec(&record)?)
        .map_err(Into::into)
}

/// Remove a record written by an earlier host process. A failure to remove is
/// reported; it can only make deploy more conservative.
fn clear_exec_readiness(config: &Config) {
    let path = exec_readiness_path(config);
    match std::fs::remove_file(&path) {
        Ok(()) => {}
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        Err(error) => {
            eprintln!(
                "ax Windows host: stale Exec readiness record {}: {error}",
                path.display()
            );
        }
    }
}

async fn write_exec_readiness(
    config: &Config,
    node: PublicKey,
    runtime: &crate::messaging::execution::windows::exec_runtime::WindowsExecRuntime,
) -> Result<()> {
    let Some(probe) =
        crate::messaging::execution::windows::exec_runtime::readiness_probe(runtime).await
    else {
        clear_exec_readiness(config);
        return Err(Error::new(
            ErrorKind::Unavailable,
            "the Windows Exec runtime did not pass its readiness probe",
        ));
    };
    let record = serde_json::json!({
        "version": 1,
        "ready": true,
        "os": "windows",
        "ax_version": crate::VERSION,
        "node_id": hex::encode(node.0),
        "target_id": probe["target_id"],
        "account_alias": probe["account_alias"],
        "provider": probe["provider"],
        "profiles": probe["profiles"],
        "descendant_scope": probe["descendant_scope"],
        // The account's home is the runner's default cwd; deploy saves it
        // with the runner defaults so `ax exec run --node <name>` works
        // without explicit --target/--cwd.
        "default_cwd": std::env::var("USERPROFILE")
            .ok()
            .filter(|value| !value.is_empty())
            .unwrap_or_else(|| config.state_directory.to_string_lossy().into_owned()),
        "server_pid": std::process::id(),
        "server_started_at_ms": crate::platform::windows::current_process_creation_time_ms()
            .unwrap_or(0),
        "updated_at_ms": aster_exec::unix_millis(),
    });
    crate::platform::private::save_private(
        &exec_readiness_path(config),
        &serde_json::to_vec(&record)?,
    )
    .map_err(Into::into)
}

/// Stack budget for the thread that polls the host composition.
///
/// A Windows process main thread has 1 MiB by default, and the composed
/// startup futures — Aster's RPC runtime start behind `compose_peer_transport`
/// and the executable-hook adapter load (`HookAdapter::probe` → `invoke`) —
/// exceed it in this build. Both are ordinary async startup work, not a
/// property of the caller, so the host runs the composition on a dedicated
/// thread with a larger stack instead of requiring every caller to have one.
const HOST_THREAD_STACK_SIZE: usize = 8 * 1024 * 1024;

/// Serve the Windows host. The whole composition runs on a dedicated thread:
/// polling these startup futures on the process main thread (or any caller's
/// thread) overflows a 1 MiB stack. The caller's runtime stays responsive
/// while it waits, the host thread's exit status is returned unchanged, and a
/// panic on the host thread is re-raised on the caller's thread.
async fn serve(config: Config, stop: impl Future<Output = ()> + Send + 'static) -> Result<()> {
    let (sender, receiver) = tokio::sync::oneshot::channel();
    let thread = std::thread::Builder::new()
        .name("ax-windows-host".into())
        .stack_size(HOST_THREAD_STACK_SIZE)
        .spawn(move || {
            let outcome = match tokio::runtime::Builder::new_multi_thread()
                .enable_all()
                .build()
            {
                Ok(runtime) => runtime.block_on(serve_on_host_thread(config, stop)),
                Err(error) => Err(Error::from(error)),
            };
            let _ = sender.send(outcome);
        })
        .map_err(|error| {
            Error::new(
                ErrorKind::Failure,
                format!("cannot start the Windows host thread: {error}"),
            )
        })?;
    join_host_thread(receiver, thread).await
}

async fn join_host_thread(
    receiver: tokio::sync::oneshot::Receiver<Result<()>>,
    thread: std::thread::JoinHandle<()>,
) -> Result<()> {
    let outcome = receiver.await;
    // A result on the channel does not establish that the worker exited cleanly.
    if let Err(panic) = thread.join() {
        std::panic::resume_unwind(panic);
    }
    outcome.map_err(|_| {
        Error::new(
            ErrorKind::Failure,
            "the Windows host thread ended without a result",
        )
    })?
}

/// Publish readiness and routing only after the enrolled peer accepts RPCs.
async fn activate_windows_routing(
    config: &Config,
    peer: &PeerTransport,
    host: &V1MessagingHost,
    node: PublicKey,
    root: PublicKey,
    principal: &PlatformPrincipal,
) -> Result<Arc<dyn forward::PeerEventSource>> {
    // The native Exec runner rides on the same enrolled peer surface.
    // A composition failure is reported and leaves messaging running;
    // the readiness record stays absent, so deploy never claims it.
    let exec = match compose_exec_runner(config, peer, node, root, principal).await {
        Ok(exec) => Some(exec),
        Err(error) => {
            eprintln!(
                "ax Windows host: native Exec runner unavailable: {}",
                error.message()
            );
            None
        }
    };
    activate_peer_surface(peer, host, exec.as_ref().map(|exec| exec.service.clone())).await?;
    if let Some(exec) = &exec
        && let Err(error) = write_exec_readiness(config, node, &exec.runtime).await
    {
        eprintln!(
            "ax Windows host: Exec readiness record unavailable: {}",
            error.message()
        );
    }
    // The peer surface is active; publish the routing material the
    // owner's publisher dials. A failure is reported because deploy's
    // authenticated verification cannot proceed without it.
    if let Err(error) = write_routing_address(config, peer) {
        eprintln!(
            "ax Windows host: routing address unavailable: {}",
            error.message()
        );
    }
    Ok(crate::service_startup::peer_events(&peer.server))
}

struct WindowsHost {
    principal: PlatformPrincipal,
    root: PublicKey,
    node: PublicKey,
    node_secret: aster_keystore::RootSecret,
    grant: crate::messaging::provisioning::SignedGrant,
    messaging: V1MessagingHost,
}

impl WindowsHost {
    async fn open(config: &Config) -> Result<Self> {
        let principal = PlatformPrincipal::current()?;
        if !config.messaging.registration_principal.admits(&principal) {
            return Err(Error::new(
                ErrorKind::Denied,
                "the Windows host configuration authorizes another account",
            ));
        }
        let root = parse_public_key(&config.root_public_key, "root public key")?;
        let secret = zeroize::Zeroizing::new(crate::files::read_bounded(
            &config.node_key_file,
            128,
            true,
        )?);
        let seed: [u8; 32] = hex::decode(std::str::from_utf8(&secret)?.trim())
            .map_err(|_| Error::usage("Windows host node key must contain hex"))?
            .try_into()
            .map_err(|_| Error::usage("Windows host node key must be 32 bytes"))?;
        let node_secret = aster_keystore::RootSecret::from_bytes(seed);
        let node = parse_public_key(&node_secret.public_key_hex(), "node identity")?;
        let grant = crate::messaging::provisioning::verify_local_grant(
            &config.messaging.grant_file,
            root,
            node,
        )
        .map_err(|error| {
            Error::new(
                ErrorKind::Denied,
                format!("registration grant unavailable: {error}"),
            )
        })?;

        crate::platform::windows::create_private_directory(&config.state_directory)?;
        crate::platform::windows::verify_private_directory(&config.state_directory).map_err(
            |error| {
                Error::new(
                    ErrorKind::Denied,
                    format!("Windows host state directory must be private: {error}"),
                )
            },
        )?;

        let host = crate::service_startup::open_messaging_host(
            &config.state_directory,
            &config.state_directory,
            root,
            node,
            ed25519_dalek::SigningKey::from_bytes(node_secret.as_bytes()),
        )
        .await
        .map_err(|error| Error::new(ErrorKind::Unavailable, error.to_string()))?;
        Ok(Self {
            principal,
            root,
            node,
            node_secret,
            grant,
            messaging: host,
        })
    }

    async fn start_peer(&self, config: &Config) -> Result<Option<PeerTransport>> {
        match config.transport()? {
            Some(facts) => {
                compose_peer_transport(config, &facts, self.node, &self.node_secret, self.root)
                    .await
                    .map(Some)
            }
            None => Ok(None),
        }
    }

    async fn serve(
        &self,
        config: &Config,
        peer: Option<&PeerTransport>,
        stop: impl Future<Output = ()> + Send,
    ) -> Result<()> {
        let Self {
            principal,
            root,
            node,
            grant,
            messaging: host,
            ..
        } = self;
        let runtime = LocalRuntime::open(
            &config.state_directory,
            host.clone(),
            principal.clone(),
            grant.clone(),
            peer.as_ref().map(|peer| peer.link.clone()),
            // The node key file lives at `<home>/keys/<profile>.node.key`, the
            // same home whose agent-keys directory holds the local mailboxes'
            // signing keys for the owner clear sweep.
            config
                .node_key_file
                .parent()
                .and_then(std::path::Path::parent)
                .unwrap_or(&config.state_directory)
                .join("agent-keys"),
        )?;
        let endpoint = MessagingEndpoint::bind(&config.messaging, Arc::new(runtime))?;
        // Automatic processing needs an authorized local Exec target. The target
        // is composed only from the root-verified registration grant; when it is
        // unavailable the scheduler reports blocked and starts no unsupervised
        // work while ordinary messaging keeps running.
        let local_target =
            match compose_messaging_local_target(config, *root, *node, grant, principal).await {
                Ok(target) => Some(target),
                Err(diagnostic) => {
                    eprintln!("ax Windows host: local execution target unavailable: {diagnostic}");
                    None
                }
            };
        let processing =
            MessagingProcessing::start(Some(host.clone()), local_target.as_ref(), Some(endpoint));
        let (link, events, rpc) = match peer {
            Some(peer) => {
                let events =
                    match activate_windows_routing(config, peer, host, *node, *root, principal)
                        .await
                    {
                        Ok(events) => events,
                        Err(error) => {
                            clear_exec_readiness(config);
                            processing.shutdown().await;
                            return Err(error);
                        }
                    };
                (Some(peer.link.clone()), Some(events), Some(&peer.server))
            }
            None => (None, None, None),
        };
        let mut messaging_tasks = processing.start_forwarding(link, events);
        if let Some(diagnostic) = &messaging_tasks.processing.handle.blocked {
            eprintln!("ax Windows host: automatic messaging processing blocked: {diagnostic}");
        }
        if let Some(diagnostic) = &messaging_tasks.forwarding.blocked {
            eprintln!("ax Windows host: messaging forwarding blocked: {diagnostic}");
        } else if rpc.is_some() {
            eprintln!(
                "ax Windows host: messaging peer transport ready as {}",
                hex::encode(node.0)
            );
        }
        eprintln!(
            "ax Windows host: messaging store and local endpoint ready for {}",
            principal.display()
        );

        let stopped = tokio::select! {
            stopped = wait_for_shutdown(rpc, stop) => stopped,
            task = messaging_tasks.stopped() => {
                Err(Error::new(
                    ErrorKind::Unavailable,
                    format!("{task} stopped; restarting the host"),
                ))
            }
        };
        // Withdraw the readiness claim before the RPC surface is deactivated: a
        // deploy probing during a clean shutdown must not read ready: true while
        // the Exec surface is already gone.
        clear_exec_readiness(config);
        messaging_tasks.shutdown().await;
        stopped
    }
}

async fn serve_on_host_thread(config: Config, stop: impl Future<Output = ()> + Send) -> Result<()> {
    let host = WindowsHost::open(&config).await?;
    // A readiness record and a routing address belong to one host process.
    // Drop any record an earlier or crashed process left before this
    // composition proves its own runtime; deploy must never read a stale
    // answer (in particular a previous process's credential expiry).
    clear_exec_readiness(&config);
    clear_routing_address(&config);
    let (peer, stopped) = match host.start_peer(&config).await {
        Ok(peer) => {
            let stopped = host.serve(&config, peer.as_ref(), stop).await;
            (peer, stopped)
        }
        Err(error) => (None, Err(error)),
    };
    if let Err(error) = &stopped {
        eprintln!("ax Windows host stopped: {error}");
    }
    let cleanup = close_peer_and_store(peer, &host.messaging).await;
    if let Err(error) = &cleanup {
        eprintln!("ax Windows host cleanup failed: {error}");
    }
    stopped.and(cleanup)
}

/// Withdraw the peer surface, stop serving with a zero grace (calls in
/// flight end UNAVAILABLE `aster.draining`, as the cabi host's drain did),
/// close the shared runtime, then the messaging store; the first failure is
/// kept and the rest still run.
async fn close_peer_and_store(peer: Option<PeerTransport>, host: &V1MessagingHost) -> Result<()> {
    let mut failure: Option<Error> = None;
    if let Some(PeerTransport {
        runtime,
        server,
        link,
        ..
    }) = peer
    {
        if let Err(error) = server.deactivate().await {
            eprintln!("ax Windows host: messaging RPC surface withdrawal failed: {error}");
        }
        drop(link);
        if let Err(error) = crate::service_startup::drain_server(server).await {
            failure.get_or_insert_with(|| Error::new(ErrorKind::Failure, error));
        }
        runtime.close().await;
    }
    if let Err(error) = host.close().await {
        failure.get_or_insert_with(|| error.into());
    }
    failure.map_or(Ok(()), Err)
}

/// Serving ends on its own only when the node is shut down or the server's
/// poller exits; either is a host failure.
async fn wait_for_shutdown(
    server: Option<&Arc<AsterServer>>,
    stop: impl std::future::Future<Output = ()>,
) -> Result<()> {
    let serving_ended = server.map(|server| server.finished());
    tokio::select! {
        () = async {
            match serving_ended {
                Some(ended) => ended.await,
                None => std::future::pending().await,
            }
        } => Err(Error::new(ErrorKind::Unavailable, "RPC server stopped serving")),
        _ = stop => Ok(()),
        result = tokio::signal::ctrl_c() => {
            if let Err(error) = result {
                eprintln!("ax Windows host: console shutdown handler unavailable: {error}");
            }
            Ok(())
        }
    }
}
