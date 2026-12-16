//! Caller-owned SSH bootstrap: Aster credentials and signed Docs, no new auth wire.
use super::*;
mod enrollment;
#[cfg(unix)]
pub(super) mod windows;
use crate::platform::private::{private_dir, save_private as save};
use crate::shared::unix_now as now;
use aster_exec::{contract::*, policy::*};
use ax_runtime::{authority::OBSERVER_SCOPE, sdk};
use fs2::FileExt;
use std::collections::BTreeMap;

const LIFETIME: u64 = 7 * 86400;

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Host {
    prepared: provision::Prepared,
    grant: ExecGrantV1,
    #[serde(default)]
    registration_grant: Option<crate::messaging::provisioning::SignedGrant>,
    expires_at: u64,
    diagnostic_request: String,
    diagnostic_complete: bool,
}

fn identity(value: &str) -> Result<[u8; 32]> {
    parse_node_id(value).ok_or_else(|| Error::usage("expected a canonical node identity"))
}

pub(super) fn issue_credential(
    signer: &[u8; 32],
    subject: &str,
    audience: &str,
    issued_at: u64,
    expires_at: u64,
    scopes: Option<Vec<String>>,
) -> Result<String> {
    use ax_runtime::sdk::enrollment::{AdmissionClaims, EnrollmentIssueRequest, issue_credential};
    let mut request = EnrollmentIssueRequest::new(identity(subject)?, audience, expires_at);
    request.claims = AdmissionClaims {
        scopes: scopes.map(|scopes| scopes.into_iter().collect()),
        ..AdmissionClaims::default()
    };
    Ok(issue_credential(
        &ax_runtime::sdk::SecretKey::from_bytes(*signer),
        &request,
        issued_at,
    )?
    .into_chain())
}
/// Verify a credential offline against the pinned root and audience. The
/// result is signed chain authority only, never admission.
pub(super) fn verify_credential(
    root: &str,
    audience: &str,
    chain: &str,
    subject: &str,
    now: u64,
) -> Result<ax_runtime::sdk::enrollment::OfflineVerified> {
    Ok(ax_runtime::sdk::enrollment::verify_credential_offline(
        &ax_runtime::sdk::enrollment::OfflineVerification {
            root: identity(root)?,
            audience,
            chain,
            subject: identity(subject)?,
            now,
        },
    )?)
}

struct Local {
    root: aster_keystore::RootSecret,
    caller: aster_keystore::RootSecret,
    namespace: zeroize::Zeroizing<[u8; 32]>,
    audience: String,
    caller_expires_at: Option<u64>,
    dir: PathBuf,
    /// The owner's root publication store, shared with `ax enroll`.
    publisher: PathBuf,
    _lock: std::fs::File,
}

impl Local {
    fn open(ctx: &Ctx) -> Result<Self> {
        let cfg = aster_config::load(&ctx.home)?;
        let profile = cfg.selected_profile_name(ctx.profile.as_deref());
        aster_config::validate_profile_name(&profile)?;
        let settings = cfg.profiles.get(&profile).cloned().unwrap_or_default();
        let base = ctx.home.join("deploy-bootstrap");
        private_dir(&base)?;
        let dir = base.join(&profile);
        private_dir(&dir)?;
        private_dir(&dir.join("hosts"))?;
        private_dir(&dir.join("ssh-pins"))?;
        let mut options = std::fs::OpenOptions::new();
        options.create(true).truncate(false).read(true).write(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options
                .mode(0o600)
                .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
        }
        let lock = options.open(dir.join("bootstrap.lock"))?;
        if !lock.metadata()?.is_file() {
            return Err(Error::usage("bootstrap lock must be a regular file"));
        }
        lock.try_lock_exclusive().map_err(|_| {
            Error::new(
                ErrorKind::Unavailable,
                "another deployment owns this profile's bootstrap",
            )
        })?;
        let mut identity_ctx = ctx.clone();
        identity_ctx.profile = Some(profile.clone());
        let identities = crate::identity_bootstrap::initialize_keys(&identity_ctx)?;
        let root = identities.root;
        let caller = identities.node;
        let namespace_file = dir.join("policy.secret");
        let namespace = if namespace_file.exists() {
            let bytes =
                zeroize::Zeroizing::new(crate::files::read_bounded(&namespace_file, 128, true)?);
            identity(
                std::str::from_utf8(&bytes)
                    .map_err(|_| Error::usage("invalid namespace secret"))?
                    .trim(),
            )?
        } else {
            if settings.exec_policy_namespace.is_some() {
                return Err(Error::usage(
                    "this profile has an existing policy namespace; use its existing provisioning workflow or a fresh profile",
                ));
            }
            let secret = *aster_keystore::RootSecret::generate()?.as_bytes();
            aster_keystore::write_secret_file(
                &namespace_file,
                &zeroize::Zeroizing::new(hex::encode(secret)),
            )?;
            secret
        };
        let namespace = zeroize::Zeroizing::new(namespace);
        let namespace_id = hex::encode(
            ax_runtime::sdk::NamespaceSecret::from_bytes(*namespace)
                .id()
                .to_bytes(),
        );
        if settings
            .exec_policy_namespace
            .as_ref()
            .is_some_and(|id| id != &namespace_id)
        {
            return Err(Error::new(
                ErrorKind::Denied,
                "bootstrap namespace differs from the profile",
            ));
        }
        let audience = settings
            .exec_audience
            .clone()
            .unwrap_or_else(|| "ax-exec".into());
        let credential_path = settings
            .exec_credential_file
            .clone()
            .unwrap_or_else(|| dir.join("caller.chain"));
        let mut renew = !credential_path.exists();
        let mut caller_expires_at = None;
        if credential_path.exists() {
            let bytes =
                zeroize::Zeroizing::new(crate::files::read_bounded(&credential_path, 65536, true)?);
            let verified = verify_credential(
                &root.public_key_hex(),
                &audience,
                std::str::from_utf8(&bytes)
                    .map_err(|_| Error::usage("invalid caller credential"))?
                    .trim(),
                &caller.public_key_hex(),
                now()?,
            );
            match verified {
                Ok(verified) => {
                    caller_expires_at = verified.evidence().expires_at;
                    renew = caller_expires_at
                        .is_some_and(|expires| expires < now().unwrap_or(0) + 2 * 86400);
                }
                Err(_) => renew = true,
            }
            if renew && credential_path != dir.join("caller.chain") {
                return Err(Error::new(
                    ErrorKind::Denied,
                    "owner-supplied enrollment credential needs renewal; bootstrap will not replace it",
                ));
            }
        }
        if renew {
            let expiry = now()? + LIFETIME;
            let issued = issue_credential(
                root.as_bytes(),
                &caller.public_key_hex(),
                &audience,
                now()?,
                expiry,
                None,
            )?;
            save(&credential_path, issued.as_bytes())?;
            caller_expires_at = Some(expiry);
        }
        aster_config::update(&ctx.home, |cfg| -> Result<()> {
            let settings = cfg.profiles.entry(profile.clone()).or_default();
            settings.root_pubkey = Some(root.public_key_hex());
            settings.exec_policy_namespace = Some(namespace_id);
            settings.exec_audience = Some(audience.clone());
            settings.exec_credential_file = Some(credential_path);
            Ok(())
        })?;
        Ok(Self {
            root,
            caller,
            namespace,
            audience,
            caller_expires_at,
            dir,
            publisher: ctx.home.join("enroll-publisher").join(&profile),
            _lock: lock,
        })
    }
}

pub(crate) fn prepare_owner_transport(ctx: &Ctx) -> Result<()> {
    Local::open(ctx).map(|_| ())
}

fn root_command(binary: &str, command: &str) -> String {
    let command = format!("{} {command}", quote(binary));
    format!(r#"if [ "$(id -u)" = 0 ]; then {command}; else sudo -n {command}; fi"#)
}

async fn remote(
    args: &SshArgs,
    binary: &str,
    operation: &str,
    suffix: &str,
    payload: &[u8],
) -> Result<Value> {
    let token = marker();
    let invocation = format!(
        "deploy {operation} --marker {} {suffix} {}",
        quote(&token),
        if args.system { "" } else { "--user" }
    );
    let command = if args.system {
        root_command(binary, &invocation)
    } else {
        format!("\"$HOME\"/{} {invocation}", quote(binary))
    };
    let command = if operation == "prepare-runner" {
        format!("ax_login=$(id -un); {command}")
    } else {
        command
    };
    let reply = ssh(&args.connection, &command, Some((None, payload))).await?;
    if reply.code != Some(0) {
        return Err(ssh_error(&reply));
    }
    protocol(&reply.stdout, &token)
}

async fn publish<T>(
    local: &Local,
    address: &sdk::NodeAddr,
    host_dir: &Path,
    verify: impl std::future::Future<Output = Result<T>>,
) -> Result<T> {
    publish_on(
        local,
        address,
        host_dir,
        crate::node_config()?,
        true,
        verify,
    )
    .await
}

async fn publish_on<T>(
    local: &Local,
    address: &sdk::NodeAddr,
    host_dir: &Path,
    mut config: sdk::AsterConfig,
    require_clock: bool,
    verify: impl std::future::Future<Output = Result<T>>,
) -> Result<T> {
    let node_key = aster_keystore::RootSecret::generate()?;
    let credential = issue_credential(
        local.root.as_bytes(),
        &node_key.public_key_hex(),
        &local.audience,
        now()?,
        now()? + 3600,
        None,
    )?;
    config.secret_key = Some(sdk::SecretKey::from_bytes(*node_key.as_bytes()));
    config.hook_failure_mode = sdk::HookFailureMode::FailClosed;
    // The node works over the owner's root publication store, the one
    // `ax enroll` sessions use, under the same lock. That store holds every
    // root record the owner has published, so a registration the owner
    // revoked is known here even when no runner that received the denial is
    // reachable, and a record this deployment writes is the one later
    // deployments and revocations see. Native needs the policy state and the
    // records it describes kept together: state that remembers a registered
    // runner beside an empty record store refuses that runner.
    private_dir(&local.publisher)?;
    // An hourly promotion pass may hold the store briefly; wait for it.
    let _store = crate::enrollment_publish::lock_publisher(
        &local.publisher,
        crate::enrollment_publish::INTERACTIVE_LOCK_WAIT,
    )
    .await?;
    // The cabi node took the storage path as UTF-8 text; keep refusing a
    // path that is not.
    let storage = local.publisher.join("node");
    if storage.to_str().is_none() {
        return Err(Error::usage("publisher path must be UTF-8"));
    }
    config.storage_path = Some(storage);
    config.root_pubkey = Some(sdk::SecretKey::from_bytes(*local.root.as_bytes()).public_key());
    config.enrollment_credential_chain = Some(credential);
    config.enrollment.audience = Some(local.audience.clone());
    config.enrollment.fleet_namespace = Some(hex::encode(
        sdk::NamespaceSecret::from_bytes(*local.namespace)
            .id()
            .to_bytes(),
    ));
    config.enrollment.state_path = Some(local.publisher.join("enrollment.json"));
    config.enrollment.policy = Some(json!("tolerate_stale_policy"));
    config.enrollment.require_synchronized_clock = require_clock;
    // SSH provisioning refreshed the runner's credential before this call.
    // Start locally, then add its full address before enrolling; a hostname
    // relay must not depend on compact-ticket discovery during startup. The
    // server has no services: the node serves Docs and blobs to the runner.
    let server = sdk::rpc::AsterServer::builder()
        .config(config)
        .start()
        .await?;
    let node = server.node();
    let runner = address.node_id.as_str();
    let result = async {
        // The root signs from memory: its secret is never written to the
        // owner's store, nor installed on the runner.
        let doc = node
            .docs()
            .open_or_import_write_namespace(sdk::NamespaceSecret::from_bytes(*local.namespace))
            .await?;
        let root = local.root.public_key_hex();
        let writer = crate::enrollment_publish::Writer::root(
            node,
            local.root.as_bytes(),
            &identity(&root)?,
        )
        .await?;
        let author = writer.id().clone();
        node.add_node_addr(address.clone())?;
        super::connectivity::enroll(node, address, Duration::from_secs(20)).await?;
        let peers = [address.node_id.clone()];
        doc.sync_with_timeout(&peers, Duration::from_secs(20)).await.map_err(|e|super::connectivity::failure("aster_policy_sync",e.into()))?;
        enrollment::publish(local,node,&doc,&writer,runner).await?;
        enrollment::register(local,&doc,&writer,runner).await?;
        for entry in std::fs::read_dir(host_dir)? {
            let path = entry?.path();
            if path.extension().and_then(|x| x.to_str()) != Some("json") { continue; }
            // Read only the grant: Unix and Windows journals have different
            // prepared-identity shapes but share this field.
            #[derive(Deserialize)]
            struct JournalGrant { grant: ExecGrantV1 }
            let host: JournalGrant = serde_json::from_slice(&crate::files::read_bounded(&path, 65536, true)?)?;
            // Other hosts' newer revocations may not have reached this host.
            // Do not re-author their cached grants while bootstrapping this one.
            if host.grant.target != runner {continue;}
            let key = grant_key(&identity(&host.grant.caller)?, &identity(&host.grant.target)?);
            let deadline = tokio::time::Instant::now() + Duration::from_secs(15);
            let previous = loop {
                match doc.get_exact(&author, key.clone()).await {
                    Ok(value) => break value,
                    Err(error) if tokio::time::Instant::now() >= deadline => return Err(error.into()),
                    Err(_) => tokio::time::sleep(Duration::from_millis(50)).await,
                }
            };
            if let Some(bytes) = previous {
                let previous: ExecGrantV1 = serde_json::from_slice(&bytes)?;
                if previous != host.grant { return Err(Error::new(ErrorKind::Denied,"current root grant differs from bootstrap; refusing to overwrite a revocation or owner change")); }
            } else {
                if doc.entry_exists(&author,key.clone()).await? { return Err(Error::new(ErrorKind::Denied,"root grant was deleted; explicit reauthorization is required")); }
                writer.put(&doc,key,serde_json::to_vec(&host.grant)?).await?;
            }
        }
        doc.sync_with_timeout(&peers, Duration::from_secs(20)).await.map_err(|e| super::connectivity::failure("aster_policy_sync", e.into()))?;
        // Metadata synchronization can precede blob transfer; the authenticated
        // keep the publisher alive through authenticated readiness verification.
        tokio::time::sleep(Duration::from_secs(2)).await;
        let verified = verify.await;
        doc.leave().await?;
        verified
    }
    .await;
    // Stops serving, then closes the node and its runtime, flushing the
    // store before the publication lock is released. The SDK reports no
    // shutdown failure; the cabi close failures were ignored here as well.
    server.shutdown().await;
    result
}

/// Have the local broker adopt the runner just deployed.
///
/// The running broker puts this runner at the head of its policy replicas and
/// reads the fleet document from it, so it holds the runner's registration
/// before the deployment reports success, with its sessions and connections
/// left as they were. A broker that does not adopt the runner keeps working on
/// the runner's credential and loses the runner when that lapses, so the
/// failure is reported, not skipped. A broker that is not running starts with
/// the runner already leading its list.
pub(super) async fn adopt(ctx: &Ctx, node: &str) -> Result<()> {
    let incomplete = |error: Error| {
        Error::new(
            error.kind(),
            format!(
                "the runner is deployed, but the local broker has not adopted its registration: {}",
                error.message()
            ),
        )
        .with_hint(
            "run `ax exec daemon restart`; until then this machine reaches the runner only while its credential is valid",
        )
    };
    crate::exec::adopt_runner(ctx, node)
        .await
        .map_err(incomplete)?;
    crate::exec::bootstrap_call(ctx, node, "capabilities", json!({"target_id":node}))
        .await
        .map_err(incomplete)?;
    Ok(())
}

fn require_protocol(installation: Option<&Value>) -> Result<()> {
    if installation
        .and_then(|r| r.get("runner_bootstrap_protocol"))
        .and_then(Value::as_u64)
        != Some(5)
    {
        return Err(Error::usage(
            "installed artifact lacks runner bootstrap protocol 5; supply a current bundle or use --install-only",
        ));
    }
    Ok(())
}

/// Wait for the running host to publish the exact identity and freshly
/// installed credential. `probe` is the existing SSH runner-address operation.
async fn wait_for_runner_address<F, Fut>(
    connection: &SshConnection,
    expected_node: &str,
    expected_expiry: u64,
    mut probe: F,
) -> Result<sdk::NodeAddr>
where
    F: FnMut() -> Fut,
    Fut: std::future::Future<Output = Result<Value>>,
{
    let deadline = tokio::time::Instant::now() + Duration::from_secs(connection.timeout);
    let address = loop {
        match probe().await {
            Ok(value) => {
                let route: provision::Address = serde_json::from_value(value)?;
                identity(&route.node_id)?;
                if route.enrollment_expires_at != Some(expected_expiry) {
                    if tokio::time::Instant::now() >= deadline {
                        return Err(Error::new(
                            ErrorKind::Unavailable,
                            "runner has not yet reported its refreshed credential",
                        ));
                    }
                    tokio::time::sleep(Duration::from_millis(200)).await;
                    continue;
                }
                break sdk::NodeAddr {
                    node_id: sdk::NodeId::from_hex(route.node_id),
                    relay_url: route.relay_url,
                    direct_addresses: route.direct_addresses,
                };
            }
            Err(error) if tokio::time::Instant::now() >= deadline => return Err(error),
            Err(_) => tokio::time::sleep(Duration::from_millis(200)).await,
        }
    };
    if address.node_id.as_str() != expected_node {
        return Err(Error::new(
            ErrorKind::Denied,
            "runner address changed identity",
        ));
    }
    Ok(address)
}

pub(super) async fn provision(
    ctx: &Ctx,
    args: &SshArgs,
    report: &Deployment,
    origin: &crate::origin::Origin,
    progress: &progress::Progress,
) -> Result<Value> {
    require_protocol(report.installation.as_ref())?;
    if let Some(name) = args.name.as_deref() {
        super::validate_runner_name(name)?;
    }
    progress.note("Preparing the owner identity");
    let local = Local::open(ctx)?;
    let digest = report
        .sha256
        .as_deref()
        .ok_or_else(|| Error::usage("missing installed artifact"))?;
    let binary = if args.system {
        format!("/usr/local/share/ax/versions/{digest}/ax")
    } else {
        format!(".local/share/ax/versions/{digest}/ax")
    };
    let account = args
        .run_as
        .as_ref()
        .map(|name| quote(name))
        .unwrap_or_else(|| "\"$ax_login\"".into());
    let prepared: provision::Prepared = serde_json::from_value(
        progress
            .stage(
                "Preparing the remote runner",
                remote(
                    args,
                    &binary,
                    "prepare-runner",
                    &format!("--run-as {account}"),
                    &[],
                ),
            )
            .await?,
    )?;
    identity(&prepared.node_id)?;
    let alias = args.name.as_deref().unwrap_or(&args.connection.destination);
    let cfg = aster_config::load(&ctx.home)?;
    let profile = cfg.selected_profile_name(ctx.profile.as_deref());
    super::claim_runner_destination(
        cfg.profiles.get(&profile),
        &local.dir,
        alias,
        &args.connection.destination,
        &prepared.node_id,
        &prepared,
    )?;
    // Multiple SSH aliases for the same node share credentials and recovery IDs.
    let path = local
        .dir
        .join("hosts")
        .join(format!("{}.json", prepared.node_id));
    let mut host = if path.exists() {
        let host: Host = serde_json::from_slice(&crate::files::read_bounded(&path, 65536, true)?)?;
        if !super::journal_binding_matches(
            &host.prepared,
            &prepared,
            &host.grant.issuer,
            &host.grant.caller,
            &local.root.public_key_hex(),
            &local.caller.public_key_hex(),
        ) {
            return Err(Error::new(
                ErrorKind::Denied,
                "runner pin/account binding changed; refusing automatic replacement",
            ));
        }
        host
    } else {
        let expires_at = now()? + LIFETIME;
        Host {
            prepared: prepared.clone(),
            registration_grant: Some(crate::messaging::provisioning::issue(
                local.root.as_bytes(),
                identity(&prepared.node_id)?,
            )?),
            expires_at,
            diagnostic_request: uuid::Uuid::new_v4().to_string(),
            diagnostic_complete: false,
            grant: ExecGrantV1 {
                version: 1,
                issuer: local.root.public_key_hex(),
                audience: local.audience.clone(),
                caller: local.caller.public_key_hex(),
                target: prepared.node_id.clone(),
                revision: 1,
                issued_at: now()?,
                not_before: None,
                expires_at: None,
                status: GrantStatusV1::Active,
                account_alias: prepared.account.clone(),
                profiles: vec!["open".into()],
                operations: vec![
                    ExecOperationV1::Discover,
                    ExecOperationV1::Submit,
                    ExecOperationV1::Status,
                    ExecOperationV1::Output,
                    ExecOperationV1::Watch,
                    ExecOperationV1::Cancel,
                ],
                cwd_roots: vec!["/".into()],
                max_timeout_ms: 0,
                max_output_bytes: MAX_OUTPUT_BYTES,
                cancel_on_revocation: true,
                reauthorizes_revision: None,
                require_request_digest: false,
            },
        }
    };
    // A pre-messaging deployment journal can acquire its first grant in place.
    if host.registration_grant.is_none() {
        host.registration_grant = Some(crate::messaging::provisioning::issue(
            local.root.as_bytes(),
            identity(&prepared.node_id)?,
        )?);
    }
    let registration_grant = host.registration_grant.as_ref().unwrap().clone();
    crate::messaging::provisioning::validate(
        &registration_grant,
        identity(&local.root.public_key_hex())?,
        identity(&prepared.node_id)?,
        None,
    )?;
    // The runner credential is delivered only to its standard protected SDK
    // file on the host, never cached in the caller's deployment journal.
    host.expires_at = now()? + LIFETIME;
    let credential = issue_credential(
        local.root.as_bytes(),
        &prepared.node_id,
        &local.audience,
        now()?,
        host.expires_at,
        Some(vec![OBSERVER_SCOPE.to_owned()]),
    )?;
    if host.diagnostic_complete {
        host.diagnostic_request = uuid::Uuid::new_v4().to_string();
        host.diagnostic_complete = false;
    }
    save(&path, &serde_json::to_vec(&host)?)?;
    // A public namespace id alone is the read capability; no namespace writer
    // secret or root key is sent over SSH. The deployment writes the standalone
    // read-only policy shape and no read ticket.
    let request = provision::Configure {
        registration_grant,
        root: local.root.public_key_hex(),
        namespace: hex::encode(
            ax_runtime::sdk::NamespaceSecret::from_bytes(*local.namespace)
                .id()
                .to_bytes(),
        ),
        audience: local.audience.clone(),
        credential,
        delegation: crate::enrollment_host::runner_delegation(
            local.root.as_bytes(),
            &local.audience,
            identity(&prepared.node_id)?,
            host.expires_at - LIFETIME,
        )
        .map_err(|e| Error::usage(format!("delegation issuance failed: {e}")))?,
        owner: local.caller.public_key_hex(),
        credential_scopes: args.credential_scopes,
    };
    let observations_namespace = hex::encode(
        ax_runtime::sdk::NamespaceSecret::from_bytes(*enrollment::observations(&local)?)
            .id()
            .to_bytes(),
    );
    let payload = zeroize::Zeroizing::new(serde_json::to_vec(&request)?);
    progress
        .stage(
            "Configuring the remote runner",
            remote(args, &binary, "configure-runner", "", &payload),
        )
        .await?;
    let address = progress
        .stage(
            "Waiting for the runner to become ready",
            wait_for_runner_address(&args.connection, &prepared.node_id, host.expires_at, || {
                remote(args, &binary, "runner-address", "", &[])
            }),
        )
        .await?;
    let verification = async {
        aster_config::update(&ctx.home, |cfg| -> Result<()> {
            let settings = cfg
                .profiles
                .get_mut(&profile)
                .ok_or_else(|| Error::usage("profile disappeared during deployment"))?;
            if settings
                .exec_nodes
                .get(alias)
                .is_some_and(|id| id != &prepared.node_id)
            {
                return Err(Error::new(
                    ErrorKind::Denied,
                    "runner alias changed during deployment",
                ));
            }
            settings
                .exec_nodes
                .insert(alias.into(), prepared.node_id.clone());
            settings.exec_runner_defaults.insert(
                prepared.node_id.clone(),
                aster_config::ExecRunnerDefaults {
                    target: prepared.node_id.clone(),
                    cwd: prepared.home.to_string_lossy().into_owned(),
                    account: prepared.account.clone(),
                },
            );
            settings
                .exec_direct_addresses
                .insert(prepared.node_id.clone(), address.direct_addresses.clone());
            Ok(())
        })?;
        let caps = crate::exec::bootstrap_call(
            ctx,
            &prepared.node_id,
            "capabilities",
            json!({"target_id":prepared.node_id}),
        )
        .await
        .map_err(|e| super::connectivity::failure("aster_rpc", e))?;
        let connectivity = crate::exec::bootstrap_call(ctx, &prepared.node_id, "connection", ())
            .await
            .map_err(|e| super::connectivity::failure("aster_rpc", e))?;
        if connectivity["state"] != "connected" {
            return Err(super::connectivity::failure(
                "aster_rpc",
                Error::new(
                    ErrorKind::Unavailable,
                    "the runner's RPC connection closed during verification",
                ),
            ));
        }
        if caps["backend_ready"] != true {
            return Err(Error::new(
                ErrorKind::Unavailable,
                "runner helper is not ready",
            ));
        }
        let request = ExecRequestV1 {
            request_id: host.diagnostic_request.clone(),
            target_id: prepared.node_id.clone(),
            profile: Some("open".into()),
            cwd: prepared.home.to_string_lossy().into_owned(),
            executable: "/usr/bin/id".into(),
            argv: vec!["-u".into()],
            environment_overrides: BTreeMap::new(),
            stdin_bytes: None,
            execution_timeout_ms: Some(10000),
            output_limit_bytes: Some(4096),
            on_behalf_of: None,
        };
        let accepted =
            crate::exec::bootstrap_submit(ctx, &prepared.node_id, request, origin.clone()).await?;
        let job: JobRefV1 =
            serde_json::from_value(accepted.get("job").cloned().unwrap_or(accepted))?;
        let deadline = tokio::time::Instant::now() + Duration::from_secs(20);
        loop {
            let status: JobStatusV1 = serde_json::from_value(
                crate::exec::bootstrap_call(ctx, &prepared.node_id, "status", &job).await?,
            )?;
            if status.state.is_terminal() {
                if status.state == JobStateV1::Lost {
                    return Err(Error::new(
                        ErrorKind::Unavailable,
                        "diagnostic outcome was lost; reconcile the retained job before starting another diagnostic",
                    ));
                }
                // A known terminal outcome permits a fresh diagnostic on the next
                // deployment. Pending/ambiguous submissions keep their original ID.
                host.diagnostic_complete = true;
                save(&path, &serde_json::to_vec(&host)?)?;
                if status.state != JobStateV1::Succeeded || status.exit_code != Some(0) {
                    return Err(Error::new(
                        ErrorKind::Unavailable,
                        "runner diagnostic failed; inspect its retained job",
                    ));
                }
                break;
            }
            if tokio::time::Instant::now() >= deadline {
                return Err(Error::new(
                    ErrorKind::Unavailable,
                    "runner diagnostic still pending; retry deployment to reconcile the same request",
                ));
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        let output: OutputPageV1 = serde_json::from_value(
            crate::exec::bootstrap_call(
                ctx,
                &prepared.node_id,
                "output",
                OutputRequestV1 {
                    job: job.clone(),
                    cursor: 0,
                    max_bytes: 4096,
                },
            )
            .await?,
        )?;
        if !output.eof
            || output.truncated
            || output
                .chunks
                .iter()
                .any(|chunk| chunk.stream != OutputStreamV1::Stdout)
            || output
                .chunks
                .iter()
                .flat_map(|chunk| chunk.bytes.iter())
                .copied()
                .collect::<Vec<_>>()
                != format!("{}\n", prepared.payload_uid).as_bytes()
        {
            return Err(Error::new(
                ErrorKind::Unavailable,
                "runner diagnostic output did not match",
            ));
        }
        Ok(
            json!({"name":alias,"node_id":prepared.node_id,"target_id":prepared.node_id,"account":prepared.account,
        "default_cwd":prepared.home,"enrollment_expires_at":host.expires_at,"caller_enrollment_expires_at":local.caller_expires_at,"diagnostic_job":job,
        "connectivity":connectivity,"observations_namespace":observations_namespace,"invite_profile":"agent","issuer_delegation_expires_at":host.expires_at,
        "note":"The runner and this machine are registered with the root, so they stay admitted after the enrollment credentials expire; ax enroll invite refreshes the runner's issuer delegation when it needs one. SSH-key removal and undeploy do not revoke Aster credentials or registrations; use ax enroll revoke."}),
        )
    };
    let runner = progress
        .stage(
            "Authorizing and verifying remote execution",
            publish(&local, &address, &local.dir.join("hosts"), verification),
        )
        .await?;
    progress
        .stage(
            "Registering the runner with the local broker",
            adopt(ctx, &prepared.node_id),
        )
        .await?;
    Ok(runner)
}
