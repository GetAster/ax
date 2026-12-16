//! Common startup stages for the broker and runner services.

use std::{path::Path, sync::Arc};

use ax_runtime::sdk::{
    self,
    composition::SharedRuntime,
    rpc::{AsterServer, AsterServerBuilder},
};

use crate::messaging::{
    execution::LocalTargetHandle,
    keys::PublicKey,
    local::Server as LocalServer,
    provisioning::MessagingConfig,
    v1::{
        adapters::AdapterRegistry,
        forward::{self, AsterPeerLink, PeerEventSource},
        host::V1MessagingHost,
        local::LocalRuntime,
        scheduler, store,
    },
};

#[cfg(unix)]
use crate::messaging::provisioning::SignedGrant;

/// The enrolled server and the library runtime it, its audit outbox and any
/// same-process library attached to it share. Roles prepare their own
/// network and trust settings, then use the same service startup stages.
///
/// The host owns the stop order: stop serving (`drain(Duration::ZERO)`,
/// [`drain_server`]), then close what shares the runtime (the audit outbox),
/// then [`SharedRuntime::close`] last. Neither the server's stop nor its
/// node's shutdown closes the runtime.
pub(crate) struct EnrolledPeer {
    pub runtime: SharedRuntime,
    pub server: AsterServer,
}

/// The server's builder, prepared before the node starts: the shared
/// runtime, no handler time cap, and the attachments (audit outbox, a
/// same-process library's catalog) the server must hold from its start.
pub(crate) struct RpcStartup {
    runtime: SharedRuntime,
    builder: AsterServerBuilder,
}

impl RpcStartup {
    pub(crate) fn new(runtime: &SharedRuntime) -> Self {
        Self {
            runtime: runtime.clone(),
            builder: AsterServer::builder()
                .on_runtime(runtime)
                .handler_timeout(None),
        }
    }

    /// Attach a same-process library's catalog to the server's builder
    /// before it starts (workspace transfer, G4).
    #[cfg(all(unix, feature = "workspace-transfer"))]
    pub(crate) fn register_workspace(self, workspace: &crate::workspace_host::PortalHost) -> Self {
        let catalog = &workspace.catalog;
        Self {
            builder: self.builder.attach_to_builder(catalog.attachment()),
            ..self
        }
    }

    /// The outbox must have been opened on this startup's runtime.
    #[cfg(unix)]
    pub(crate) fn attach_audit(self, audit: &sdk::audit_outbox::AuditOutbox) -> Self {
        Self {
            builder: self.builder.audit_outbox(audit.clone()),
            ..self
        }
    }

    /// Start with no application services: the host activates them in one
    /// step once its pre-activation checks pass, because the services need
    /// the started server's own enrollment.
    pub(crate) fn deferred(self) -> Self {
        Self {
            builder: self.builder.deferred_surface(),
            ..self
        }
    }

    /// Start the node and the server on this startup's runtime.
    pub(crate) async fn start<E>(
        self,
        config: sdk::AsterConfig,
        classify: impl FnOnce(sdk::Error) -> E,
    ) -> Result<EnrolledPeer, E> {
        let server = self
            .builder
            .config(config)
            .start()
            .await
            .map_err(classify)?;
        Ok(EnrolledPeer {
            runtime: self.runtime,
            server,
        })
    }
}

/// The transport settings workspace transfer needs on the daemon's node:
/// calls answered on connections it dials (Portal's reverse receive) and the
/// larger receive windows (16 MiB per stream, 128 MiB per connection and
/// for sending).
#[cfg(all(unix, feature = "workspace-transfer"))]
pub(crate) fn enable_workspace_transport(network: &mut sdk::AsterConfig) {
    network.answer_calls_on_dialed_connections = true;
    network.transport_stream_receive_window = Some(16 * 1024 * 1024);
    network.transport_receive_window = Some(128 * 1024 * 1024);
    network.transport_send_window = Some(128 * 1024 * 1024);
}

/// Stop serving a host's server with a zero grace: calls in flight end with
/// UNAVAILABLE and the `aster.draining` detail, which Exec and messaging
/// clients retry, as the C ABI host's drain-then-shutdown did (U1). The
/// server is shared with the messaging forwarder's peer-event source, which
/// must have stopped first; a server still shared is not stopped here and is
/// reported.
pub(crate) async fn drain_server(server: Arc<AsterServer>) -> Result<(), String> {
    match Arc::try_unwrap(server) {
        Ok(server) => {
            server.drain(std::time::Duration::ZERO).await;
            Ok(())
        }
        Err(server) => {
            // Stop serving anyway through the node: every clone's serving
            // ends when its node shuts down.
            server.node().clone().shutdown().await;
            Err("the RPC server was still shared when the host stopped".into())
        }
    }
}

/// The server as the forwarder's peer-event source.
pub(crate) fn peer_events(server: &Arc<AsterServer>) -> Arc<dyn PeerEventSource> {
    Arc::new(server.clone())
}

/// Open the signed messaging store after loading the local adapter registry.
pub(crate) async fn open_messaging_host(
    adapter_directory: &Path,
    state_directory: &Path,
    root: PublicKey,
    node: PublicKey,
    signer: ed25519_dalek::SigningKey,
) -> Result<V1MessagingHost, MessagingStartupError> {
    let adapters = AdapterRegistry::load(&AdapterRegistry::default_path(adapter_directory))
        .await
        .map_err(MessagingStartupError::Adapters)?;
    V1MessagingHost::open_signed_with_adapters(
        store::store_path(state_directory),
        root,
        node,
        signer,
        Arc::new(adapters),
    )
    .await
    .map_err(MessagingStartupError::Store)
}

#[derive(Debug)]
pub(crate) enum MessagingStartupError {
    Adapters(anyhow::Error),
    Store(anyhow::Error),
}

impl std::fmt::Display for MessagingStartupError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Adapters(error) => write!(f, "adapter configuration unavailable: {error}"),
            Self::Store(error) => write!(f, "messaging v1 store unavailable: {error}"),
        }
    }
}

/// The Unix messaging services assembled before the RPC and local listeners
/// accept requests. The peer link is shared by local directory lookups and
/// background forwarding.
#[cfg(unix)]
pub(crate) struct MessagingServices {
    pub host: V1MessagingHost,
    pub config: MessagingConfig,
    local: Arc<LocalRuntime>,
    pub peer_link: Arc<AsterPeerLink>,
    pub grant: SignedGrant,
}

#[cfg(unix)]
impl MessagingServices {
    pub(crate) fn bind(&self) -> aster_cli_kit::Result<MessagingEndpoint> {
        MessagingEndpoint::bind(&self.config, self.local.clone())
    }
}

pub(crate) struct MessagingEndpoint {
    server: LocalServer,
    local: Arc<LocalRuntime>,
}

impl MessagingEndpoint {
    pub(crate) fn bind(
        config: &MessagingConfig,
        local: Arc<LocalRuntime>,
    ) -> aster_cli_kit::Result<Self> {
        let server = LocalServer::start(config, local.clone())?;
        Ok(Self { server, local })
    }

    async fn close(self) {
        self.server.close().await;
    }
}

/// Own the bound endpoint while the local scheduler runs. Forwarding begins
/// once the role has an active peer surface, or reports a local-only host.
pub(crate) struct MessagingProcessing {
    pub handle: scheduler::ProcessingHandle,
    endpoint: Option<MessagingEndpoint>,
    host: Option<V1MessagingHost>,
}

impl MessagingProcessing {
    /// A live session can receive notices even when launching is unavailable.
    pub(crate) fn start(
        host: Option<V1MessagingHost>,
        target: Option<&LocalTargetHandle>,
        endpoint: Option<MessagingEndpoint>,
    ) -> Self {
        let handle = scheduler::start(
            host.clone(),
            target,
            endpoint
                .as_ref()
                .map(|endpoint| endpoint.local.session_channel()),
            scheduler::ProcessingConfig::from_env(),
        );
        Self {
            handle,
            endpoint,
            host,
        }
    }

    pub(crate) fn start_forwarding(
        self,
        link: Option<Arc<AsterPeerLink>>,
        events: Option<Arc<dyn PeerEventSource>>,
    ) -> MessagingTasks {
        let forwarding = forward::start(
            self.host.clone(),
            link,
            events,
            forward::ForwardingConfig::from_env(),
        );
        MessagingTasks {
            processing: self,
            forwarding,
        }
    }

    pub(crate) async fn shutdown(self) {
        if let Some(endpoint) = self.endpoint {
            endpoint.close().await;
        }
        self.handle.shutdown().await;
    }
}

/// The messaging tasks supervised by the service that opened the store.
pub(crate) struct MessagingTasks {
    pub processing: MessagingProcessing,
    pub forwarding: forward::ForwardingHandle,
}

impl MessagingTasks {
    /// Blocked handles and an absent store owner never finish.
    pub(crate) async fn stopped(&mut self) -> &'static str {
        tokio::select! {
            task = self.forwarding.stopped() => task,
            task = self.processing.handle.stopped() => task,
            () = async {
                match &self.processing.host {
                    Some(host) => host.store().owner_stopped().await,
                    None => std::future::pending().await,
                }
            } => "messaging store owner",
        }
    }

    pub(crate) async fn shutdown(self) {
        self.processing.shutdown().await;
        self.forwarding.shutdown().await;
    }
}

/// The local directory and forwarder use the same link and route policy.
#[cfg(unix)]
pub(crate) struct MessagingStartup<'a> {
    pub config: MessagingConfig,
    pub adapter_directory: &'a Path,
    pub store_directory: &'a Path,
    pub agent_keys: std::path::PathBuf,
    pub root: PublicKey,
    pub node_key: PublicKey,
    /// The node's secret key, as given to the node's configuration; the
    /// messaging signing key is the same Ed25519 key.
    pub node_secret: &'a [u8; 32],
    pub node: &'a sdk::Node,
    pub routes: forward::PeerRoutes,
}

#[cfg(unix)]
impl MessagingStartup<'_> {
    pub(crate) async fn open(
        self,
        grant_failure: impl FnOnce(aster_cli_kit::Error) -> ManagedFailure,
    ) -> Result<MessagingServices, ManagedFailure> {
        let grant = crate::messaging::provisioning::verify_local_grant(
            &self.config.grant_file,
            self.root,
            self.node_key,
        )
        .map_err(grant_failure)?;
        let host = open_messaging_host(
            self.adapter_directory,
            self.store_directory,
            self.root,
            self.node_key,
            ed25519_dalek::SigningKey::from_bytes(self.node_secret),
        )
        .await
        .map_err(|error| ManagedFailure::Stop(error.to_string()))?;
        let peer_link: Arc<AsterPeerLink> =
            Arc::new(AsterPeerLink::new(self.node.clone(), self.routes));
        let local = LocalRuntime::open(
            self.adapter_directory,
            host.clone(),
            self.config.registration_principal.clone(),
            grant.clone(),
            Some(peer_link.clone()),
            self.agent_keys,
        )
        .map_err(|error| ManagedFailure::Stop(error.to_string()))?;
        Ok(MessagingServices {
            host,
            config: self.config,
            local: Arc::new(local),
            peer_link,
            grant,
        })
    }
}

#[cfg(unix)]
/// Failures classified for the Unix service supervisors.
#[derive(Debug)]
pub(crate) enum ManagedFailure {
    /// Permanent configuration problem; the service stops without retrying.
    Stop(String),
    /// A root rotation requires a fresh process under the new root; the
    /// supervisor lets launchd restart the service with the new root.
    Restart(String),
    /// A direct-only run ended; retry a full start with relay transports.
    RetryWithRelays,
    /// Transient failure; retry with exponential backoff.
    Retry(String),
}

#[cfg(unix)]
impl std::fmt::Display for ManagedFailure {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            ManagedFailure::Stop(message) => write!(f, "managed host stopped: {message}"),
            ManagedFailure::Restart(message) => write!(f, "managed host restarting: {message}"),
            ManagedFailure::RetryWithRelays => {
                write!(f, "direct-only run ended; retrying with relays")
            }
            ManagedFailure::Retry(message) => write!(f, "{message}"),
        }
    }
}

#[cfg(unix)]
impl std::error::Error for ManagedFailure {}

#[cfg(unix)]
impl From<std::io::Error> for ManagedFailure {
    fn from(error: std::io::Error) -> Self {
        ManagedFailure::Retry(error.to_string())
    }
}

#[cfg(unix)]
impl From<aster_cli_kit::Error> for ManagedFailure {
    fn from(error: aster_cli_kit::Error) -> Self {
        ManagedFailure::Retry(error.to_string())
    }
}

#[cfg(unix)]
impl From<sdk::Error> for ManagedFailure {
    fn from(error: sdk::Error) -> Self {
        ManagedFailure::Retry(error.to_string())
    }
}

#[cfg(unix)]
impl From<sdk::audit_outbox::AuditError> for ManagedFailure {
    fn from(error: sdk::audit_outbox::AuditError) -> Self {
        ManagedFailure::Retry(error.to_string())
    }
}
#[cfg(unix)]
impl From<serde_json::Error> for ManagedFailure {
    fn from(error: serde_json::Error) -> Self {
        Self::Retry(error.to_string())
    }
}

#[cfg(unix)]
impl From<aster_exec::policy::GrantError> for ManagedFailure {
    fn from(error: aster_exec::policy::GrantError) -> Self {
        ManagedFailure::Retry(error.to_string())
    }
}

#[cfg(unix)]
impl From<aster_exec::ledger::LedgerError> for ManagedFailure {
    fn from(error: aster_exec::ledger::LedgerError) -> Self {
        ManagedFailure::Retry(error.to_string())
    }
}

#[cfg(unix)]
impl From<anyhow::Error> for ManagedFailure {
    fn from(error: anyhow::Error) -> Self {
        ManagedFailure::Retry(error.to_string())
    }
}

#[cfg(unix)]
impl From<&str> for ManagedFailure {
    fn from(message: &str) -> Self {
        ManagedFailure::Retry(message.to_string())
    }
}

#[cfg(unix)]
impl From<String> for ManagedFailure {
    fn from(message: String) -> Self {
        ManagedFailure::Retry(message)
    }
}

#[cfg(unix)]
impl From<Box<dyn std::error::Error>> for ManagedFailure {
    fn from(error: Box<dyn std::error::Error>) -> Self {
        ManagedFailure::Retry(error.to_string())
    }
}

#[cfg(unix)]
impl From<Box<dyn std::error::Error + Send + Sync>> for ManagedFailure {
    fn from(error: Box<dyn std::error::Error + Send + Sync>) -> Self {
        ManagedFailure::Retry(error.to_string())
    }
}

/// The library runtime a host's server, audit outbox and attached libraries
/// share. A refusal no reconstruction can fix stops the host: an invalid
/// constant setting, an unsupported runtime or a library whose ABI this
/// build cannot use (the C ABI's INVALID_ARGUMENT, UNSUPPORTED and
/// ABI_MISMATCH, as the cabi runtime's constructor classified them).
#[cfg(unix)]
pub(crate) fn initialize_runtime() -> std::result::Result<SharedRuntime, ManagedFailure> {
    SharedRuntime::start().map_err(runtime_start_failure)
}

#[cfg(unix)]
pub(crate) fn runtime_start_failure(error: sdk::Error) -> ManagedFailure {
    let permanent = matches!(error, sdk::Error::InvalidArgument(_))
        || error
            .abi_failure()
            .is_some_and(|failure| matches!(failure.raw, 6 | 12));
    if permanent {
        ManagedFailure::Stop(error.to_string())
    } else {
        ManagedFailure::Retry(error.to_string())
    }
}

/// An enrolled server's start failure. The C ABI's enrollment refusals
/// (INVALID_ARGUMENT, VERIFICATION_FAILED, UNAUTHENTICATED,
/// PERMISSION_DENIED, CREDENTIAL_EXPIRED) cannot be fixed by rebuilding with
/// the same configuration or credential; the SDK's own refusal of an invalid
/// configuration is INVALID_ARGUMENT too. Anything else is retried.
#[cfg(unix)]
pub(crate) fn enrollment_start_failure(error: sdk::Error) -> ManagedFailure {
    let permanent = matches!(error, sdk::Error::InvalidArgument(_))
        || error
            .abi_failure()
            .is_some_and(|failure| matches!(failure.raw, 1 | 13 | 14 | 15 | 16));
    if permanent {
        ManagedFailure::Stop(error.to_string())
    } else {
        ManagedFailure::Retry(error.to_string())
    }
}

/// The command that restarts the local client broker.
pub(crate) const BROKER_RESTART: &str = "ax exec daemon restart";

/// The command that restarts an SSH-deployed host service: `ax.service` under
/// systemd, `dev.getaster.ax.host` under launchd. `--system` deployments are
/// Linux-only.
/// Deployment loads the launchd service into the `user/<uid>` domain, which
/// exists without a graphical login, so the restart names that domain.
pub(crate) fn host_service_restart(system: bool) -> &'static str {
    if system {
        return "sudo systemctl restart ax.service";
    }
    if cfg!(target_os = "macos") {
        "launchctl kickstart -k user/$(id -u)/dev.getaster.ax.host"
    } else {
        "systemctl --user restart ax.service"
    }
}
