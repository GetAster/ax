use super::*;

#[cfg(unix)]
pub(super) struct BrokerPeer {
    pub(super) peer: EnrolledPeer,
    /// The node key loaded from the profile's key file and given to the node.
    pub(super) node_secret: zeroize::Zeroizing<[u8; 32]>,
    pub(super) profile: String,
    pub(super) root: [u8; 32],
    pub(super) audience: String,
    pub(super) credential_path: std::path::PathBuf,
    #[cfg(feature = "workspace-transfer")]
    pub(super) workspace: Arc<crate::workspace_host::PortalHost>,
}

/// The profile's messaging configuration file; the broker serves messaging
/// v1 only when it exists.
#[cfg(unix)]
pub(super) fn messaging_config_path(ctx: &Ctx, profile: &str) -> std::path::PathBuf {
    ctx.home.join("messaging").join(profile).join("config.json")
}

#[cfg(unix)]
pub(super) async fn start_broker_peer(
    ctx: &Ctx,
    dir: &std::path::Path,
    mut network: sdk::AsterConfig,
) -> std::result::Result<BrokerPeer, ManagedFailure> {
    let cfg = aster_config::load(&ctx.home).map_err(broker_configuration)?;
    let profile = cfg.selected_profile_name(ctx.profile.as_deref());
    // Loading the existing seed explicitly prevents Node::start from silently
    // generating a new caller when a provisioned key disappears.
    let key = load_node_key(&node_key_path(ctx, &profile)).map_err(broker_configuration)?;
    let settings = cfg
        .profiles
        .get(&profile)
        .ok_or_else(|| ManagedFailure::Stop("selected Exec profile does not exist".into()))?;
    let root = crate::exec_protocol::identity(
        settings
            .root_pubkey
            .as_deref()
            .ok_or_else(|| ManagedFailure::Stop("Exec profile requires root_pubkey".into()))?,
    )
    .map_err(broker_configuration)?;
    let namespace =
        crate::exec_protocol::identity(settings.exec_policy_namespace.as_deref().ok_or_else(
            || ManagedFailure::Stop("Exec profile requires exec_policy_namespace".into()),
        )?)
        .map_err(broker_configuration)?;
    let audience = settings
        .exec_audience
        .as_deref()
        .filter(|v| !v.is_empty())
        .ok_or_else(|| ManagedFailure::Stop("Exec profile requires exec_audience".into()))?;
    let credential_path = settings.exec_credential_file.as_ref().ok_or_else(|| {
        ManagedFailure::Stop(
            "Exec profile requires exec_credential_file (ax enroll node --out output)".into(),
        )
    })?;
    if !credential_path.is_absolute() {
        return Err(ManagedFailure::Stop(
            "exec_credential_file must be absolute".into(),
        ));
    }
    let credential = zeroize::Zeroizing::new(
        String::from_utf8(
            crate::files::read_bounded(credential_path, 65536, true)
                .map_err(broker_configuration)?,
        )
        .map_err(broker_configuration)?,
    );
    network.hlc_enabled = true;
    network.secret_key = Some(sdk::SecretKey::from_bytes(*key.as_bytes()));
    // As the publication session (G1, mapping row `fail_closed_hooks`):
    // admission hook failures close, the library's default.
    network.hook_failure_mode = sdk::HookFailureMode::FailClosed;
    #[cfg(feature = "workspace-transfer")]
    crate::service_startup::enable_workspace_transport(&mut network);
    // The fleet document read from the policy replicas is the broker's only
    // evidence for a runner whose credential has lapsed, and native rebuilds
    // that evidence from local storage, so it must survive a restart.
    let storage = dir.join("node");
    if storage.to_str().is_none() {
        return Err(ManagedFailure::Stop(
            "node storage path must be UTF-8".into(),
        ));
    }
    network.storage_path = Some(storage);
    network.root_pubkey = Some(sdk::PublicKey::from_bytes(root));
    network.next_root_commitment = settings.next_root_commitment.clone();
    network.root_seq = settings.root_seq;
    network.root_rotations = settings.root_rotations.clone();
    network.enrollment_credential_chain = Some(credential.trim().to_owned());
    network.enrollment.audience = Some(audience.to_owned());
    network.enrollment.fleet_namespace = Some(hex::encode(namespace));
    network.enrollment.state_path = Some(dir.join("enrollment.json"));
    network.enrollment.require_synchronized_clock = true;
    network.enrollment.policy = Some(json!("tolerate_stale_policy"));
    // Renewal is left to the library default: for this root-signed
    // credential, with no `renew_from`, a server starts no renewal.
    network.enrollment.replicas =
        policy_replicas(&ctx.home, &profile, settings, &key.public_key_hex(), None)
            .map_err(broker_configuration)?;
    let runtime = initialize_runtime()?;
    // Messaging v1 needs the started server's own enrollment, so a broker
    // that serves it starts on a deferred surface and activates it once the
    // store is open. A broker without messaging serves no service of its
    // own and starts as it always did.
    let mut rpc = RpcStartup::new(&runtime);
    if messaging_config_path(ctx, &profile).exists() {
        rpc = rpc.deferred();
    }
    #[cfg(feature = "workspace-transfer")]
    let workspace = Arc::new(
        crate::workspace_host::PortalHost::new(
            runtime.clone(),
            key.public_key_hex(),
            root,
            dir.join("workspaces"),
        )
        .await?,
    );
    #[cfg(feature = "workspace-transfer")]
    {
        rpc = rpc.register_workspace(&workspace);
    }
    let peer = match rpc.start(network, enrollment_start_failure).await {
        Ok(peer) => peer,
        Err(failure) => {
            runtime.close().await;
            return Err(failure);
        }
    };
    #[cfg(feature = "workspace-transfer")]
    if let Err(failure) = workspace.attach(&peer.server) {
        let _ = peer.server.shutdown().await;
        runtime.close().await;
        return Err(failure.into());
    }
    Ok(BrokerPeer {
        peer,
        node_secret: zeroize::Zeroizing::new(*key.as_bytes()),
        profile,
        root,
        audience: audience.to_owned(),
        credential_path: credential_path.clone(),
        #[cfg(feature = "workspace-transfer")]
        workspace,
    })
}

#[cfg(unix)]
pub(super) async fn open_broker_messaging(
    ctx: &Ctx,
    profile: &str,
    root: [u8; 32],
    node: &sdk::Node,
    node_secret: &[u8; 32],
) -> std::result::Result<Option<MessagingServices>, ManagedFailure> {
    let messaging_path = messaging_config_path(ctx, profile);
    if !messaging_path.exists() {
        return Ok(None);
    }
    let config: crate::messaging::provisioning::MessagingConfig = serde_json::from_slice(
        &crate::files::read_bounded(&messaging_path, 65536, true).map_err(broker_configuration)?,
    )
    .map_err(broker_configuration)?;
    // The daemon's outbound peer link. It is composed before the local runtime
    // so a CLI peer-name resolution can run one bounded directory page
    // exchange over the same enrolled RPC surface; the forwarder later shares
    // this exact link.
    let home = ctx.home.clone();
    let profile_name = profile.to_owned();
    let routes = Arc::new(move |id: &str| {
        let config = aster_config::load(&home).ok()?;
        let profile = config.profiles.get(&profile_name)?;
        let direct_addresses = profile
            .exec_direct_addresses
            .get(id)
            .cloned()
            .unwrap_or_default();
        if direct_addresses.is_empty() {
            return None;
        }
        crate::exec_protocol::identity(id).ok()?;
        Some(sdk::NodeAddr {
            node_id: sdk::NodeId::from_hex(id.to_string()),
            relay_url: None,
            direct_addresses,
        })
    });
    let directory = ctx.home.join("messaging").join(profile);
    let node_id = node.id().into_string();
    let node_key = crate::exec_protocol::identity(&node_id)?;
    let messaging = MessagingStartup {
        config,
        adapter_directory: &directory,
        store_directory: &directory,
        agent_keys: ctx.home.join("agent-keys"),
        root: crate::messaging::keys::PublicKey(root),
        node_key: crate::messaging::keys::PublicKey(node_key),
        node_secret,
        node,
        routes,
    }
    .open(broker_configuration)
    .await?;
    Ok(Some(messaging))
}

#[cfg(unix)]
pub(super) async fn open_broker_launch_target(
    ctx: &Ctx,
    profile: &str,
    admission: Option<&aster_exec::native_authority::NativeAdmission>,
    root: [u8; 32],
    audience: &str,
    grant: Option<&crate::messaging::provisioning::SignedGrant>,
) -> (
    Option<crate::messaging::execution::target::LocalTarget>,
    Option<String>,
) {
    // Automatic startup needs an authorized local Exec target. It is composed
    // whenever this profile serves mailboxes, from the same root-signed
    // registration grant the messaging runtime verified above; the owner turns
    // launching on per mailbox, never per machine. A failed composition blocks
    // launching only: ordinary messaging keeps running on this broker.
    match (grant, admission) {
        (Some(_), None) => (None, Some("the broker node is not enrolled".into())),
        (Some(grant), Some(admission)) => {
            let authority = crate::messaging::execution::target::LaunchAuthority {
                root,
                audience,
                grant,
            };
            // A short private path of its own: each supervised job has a
            // control socket below it, and macOS limits a socket path to 104
            // bytes. Under the broker runtime directory a default home leaves
            // room for an account name of only five characters.
            let launch_directory = ctx.home.join("launch").join(profile);
            let target = async {
                crate::messaging::execution::target::open(&launch_directory, admission, &authority)
                    .await
            }
            .await;
            match target {
                Ok(target) => {
                    tracing::info!(target: "aster::exec", target_id = %target.target, "local Exec launch target ready");
                    (Some(target), None)
                }
                Err(diagnostic) => {
                    tracing::warn!(target: "aster::exec", diagnostic, "local Exec launch target blocked");
                    (None, Some(diagnostic))
                }
            }
        }
        (None, _) => (None, None),
    }
}

#[cfg(unix)]
pub(super) fn bind_broker_messaging(
    messaging: Option<&MessagingServices>,
) -> std::result::Result<Option<MessagingEndpoint>, ManagedFailure> {
    let Some(messaging) = messaging else {
        return Ok(None);
    };
    let config = &messaging.config;
    let parent = config
        .registration_socket
        .parent()
        .ok_or_else(|| broker_configuration("messaging socket requires a parent"))?;
    if let Err(error) = std::fs::symlink_metadata(parent) {
        return Err(if error.kind() == std::io::ErrorKind::NotFound {
            broker_configuration(format!(
                "configured messaging socket parent does not exist: {}",
                parent.display()
            ))
        } else {
            error.into()
        });
    }
    messaging
        .bind()
        .map(Some)
        .map_err(|error| match error.kind() {
            ErrorKind::Usage | ErrorKind::Denied => broker_configuration(error),
            _ => error.into(),
        })
}

#[cfg(unix)]
pub(super) struct BrokerServices {
    pub(super) runtime: sdk::composition::SharedRuntime,
    pub(super) remotes: Arc<Remotes>,
    pub(super) enrollment_server: Arc<AsterServer>,
    pub(super) messaging: Option<crate::messaging::v1::host::V1MessagingHost>,
    pub(super) messaging_tasks: MessagingTasks,
    pub(super) local_exec_maintenance: Option<tokio::task::JoinHandle<()>>,
    #[cfg(feature = "workspace-transfer")]
    pub(super) workspace_revocations: Option<sdk::enrollment::Revocations>,
}

#[cfg(unix)]
impl BrokerServices {
    pub(super) async fn start(
        ctx: &Ctx,
        broker: BrokerPeer,
        promotion: Arc<crate::root_maintenance::Scheduler>,
    ) -> std::result::Result<Self, ManagedFailure> {
        let BrokerPeer {
            peer: EnrolledPeer { runtime, server },
            node_secret,
            profile,
            root,
            audience,
            #[cfg(feature = "workspace-transfer")]
            workspace,
            ..
        } = broker;
        let enrollment_server = Arc::new(server);
        let node = enrollment_server.node().clone();
        let handshakes = 32;
        let admission = aster_exec::native_authority::NativeAdmission::new(&enrollment_server);
        let composed = async {
            let enrollment = admission
                .as_ref()
                .map(|admission| admission.enrollment().clone())
                .ok_or_else(|| ManagedFailure::Stop("the broker node is not enrolled".into()))?;
            let messaging = open_broker_messaging(ctx, &profile, root, &node, &node_secret).await?;
            if let Some(messaging) = &messaging {
                enrollment_server
                    .activate(
                        sdk::rpc::RpcSurface::builder()
                            .register_session(
                                crate::messaging::v1::service::V1MessagingService::sessions(
                                    messaging.host.clone(),
                                    enrollment.clone(),
                                    ax_runtime::HandlerLimit::new(),
                                ),
                            )
                            .build(),
                    )
                    .await?;
            }
            Ok::<_, ManagedFailure>((enrollment, messaging))
        }
        .await;
        let (enrollment, messaging) = match composed {
            Ok(composed) => composed,
            Err(failure) => {
                let _ = crate::service_startup::drain_server(enrollment_server).await;
                runtime.close().await;
                return Err(failure);
            }
        };
        let v1_messaging = messaging.as_ref().map(|messaging| messaging.host.clone());
        let (local_exec, local_exec_diagnostic) = open_broker_launch_target(
            ctx,
            &profile,
            admission.as_ref(),
            root,
            &audience,
            messaging.as_ref().map(|messaging| &messaging.grant),
        )
        .await;
        // Bind before exposing the local socket or starting background work.
        let messaging_socket = match bind_broker_messaging(messaging.as_ref()) {
            Ok(endpoint) => endpoint,
            Err(failure) => {
                if let Some(host) = v1_messaging {
                    let _ = host.close().await;
                }
                let _ = crate::service_startup::drain_server(enrollment_server).await;
                runtime.close().await;
                return Err(failure);
            }
        };
        // The processing scheduler reconciles any retained run before claiming new
        // work and is woken by committed v1 events. It needs both the v1 host and
        // the authorized owner-side local target; without the target it reports
        // blocked and performs no supervised launch.
        let local_messaging_ready = messaging_socket.is_some();
        let processing = MessagingProcessing::start(
            v1_messaging.clone(),
            local_exec.as_ref().map(|target| target.handle()).as_ref(),
            messaging_socket,
        );
        // The scheduler knows only that no target was supplied. When composition
        // failed, report the concrete reason to `ax admin processing show`.
        if let (Some(host), Some(reason)) = (&v1_messaging, &local_exec_diagnostic) {
            crate::messaging::execution::target::report_blocked(
                host,
                reason,
                Some(crate::service_startup::BROKER_RESTART),
            );
        }
        if let Some(diagnostic) = &processing.handle.blocked {
            tracing::warn!(target: "aster::exec", %diagnostic, "automatic messaging processing blocked");
        } else {
            tracing::info!(target: "aster::exec", "messaging processing scheduler started");
            if let Some(diagnostic) = &processing.handle.launch_blocked {
                tracing::warn!(target: "aster::exec", %diagnostic, "automatic session launching blocked; live-session notification continues");
            }
        }
        // Each consumer of the node's revocations takes its own receiver.
        #[cfg(feature = "workspace-transfer")]
        let workspace_revocations = local_exec.as_ref().map(|_| enrollment.revocations());
        let local_exec_maintenance = local_exec
            .as_ref()
            .map(|target| target.spawn_maintenance(enrollment.revocations()));
        let remotes = Arc::new(Remotes {
            messaging: local_messaging_ready,
            local_exec,
            local_exec_diagnostic,
            journal: OnceCell::new(),
            journal_ctx: ctx.clone(),
            #[cfg(feature = "workspace-transfer")]
            pull: crate::workspace_host::PullService::new(workspace.clone()),
            #[cfg(feature = "workspace-transfer")]
            workspace,
            node,
            enrollment,
            promotion,
            home: ctx.home.clone(),
            profile: profile.clone(),
            pool: Mutex::new(HashMap::new()),
            handshakes: Semaphore::new(handshakes),
        });
        // Sender-side forwarding and directory pull scheduling share one task and
        // one per-peer backoff. It is driven by committed outgoing entries, the
        // daemon RPC server's peer connection events and a bounded tick; it never
        // prompts an agent. The link is the same one the local runtime uses for an
        // on-demand resolution exchange.
        let messaging_tasks = processing.start_forwarding(
            messaging.map(|messaging| messaging.peer_link),
            Some(crate::service_startup::peer_events(&enrollment_server)),
        );
        if let Some(diagnostic) = &messaging_tasks.forwarding.blocked {
            tracing::warn!(target: "aster::exec", %diagnostic, "messaging forwarding blocked");
        } else {
            tracing::info!(target: "aster::exec", "messaging forwarder started");
        }
        Ok(Self {
            runtime,
            remotes,
            enrollment_server,
            messaging: v1_messaging,
            messaging_tasks,
            local_exec_maintenance,
            #[cfg(feature = "workspace-transfer")]
            workspace_revocations,
        })
    }
}
