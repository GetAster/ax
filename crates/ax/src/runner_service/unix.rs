//! Shared enrolled Unix execution host; platform runtimes own jobs independently.

#[cfg(target_os = "linux")]
use aster_exec::linux_adapter::LinuxRuntime;
#[cfg(target_os = "macos")]
use aster_exec::macos_runtime::MacosRuntime;
use aster_exec::{authorization::LocalCeilingV1, contract::*, service::ExecRuntime};
use ax_runtime::sdk;
use serde::Deserialize;
use std::{
    io::Read,
    os::unix::fs::{MetadataExt, OpenOptionsExt},
    path::PathBuf,
    sync::Arc,
    time::Duration,
};
type Result<T> = std::result::Result<T, Box<dyn std::error::Error>>;

use crate::runner_config::transport::{self, PathFlavor, transport_fields};
use crate::service_startup::{
    EnrolledPeer, ManagedFailure, MessagingProcessing, MessagingServices, MessagingStartup,
    MessagingTasks, RpcStartup, enrollment_start_failure,
};

transport_fields! {
    #[derive(Deserialize)]
    struct Config {
        #[serde(default)]
        messaging: Option<MessagingSection>,
        #[serde(default)]
        issuer: Option<crate::enrollment_host::IssuerConfig>,
        state_directory: PathBuf,
        root_public_key: String,
        /// Commitment to the next root key (`aster trust show`); enables
        /// root rotation. Absent, the root can change only by reconfiguring.
        #[serde(default)]
        next_root_commitment: Option<String>,
        /// Rotations already applied to `root_public_key`.
        #[serde(default)]
        root_seq: u64,
        /// The rotation statements that produced `root_public_key`, oldest
        /// first, so this node relays them to peers on an older root.
        #[serde(default)]
        root_rotations: Vec<String>,
        helper_socket: PathBuf,
        #[serde(default)]
        user_supervisor: Option<PathBuf>,
        #[serde(default)]
        allow_sudo: Option<bool>,
        ceiling: LocalCeilingV1,
        resource_limits: ResourceLimitsV1,
        audit: Option<serde_json::Value>,
        reconcile_interval_ms: u64,
        #[serde(default)]
        local_audit_directory: Option<PathBuf>,
    }
    required
}
fn identity(value: &str) -> Result<[u8; 32]> {
    Ok(aster_exec::policy::parse_node_id(value)
        .ok_or("identity must be 64 lowercase hex characters")?)
}

/// The registration account's private agent-keys directory, where `ax agent
/// setup` wrote the local mailboxes' signing keys. The owner clear sweep
/// signs each `Cleared` disposition with the mailbox's own key, so the host
/// must be able to reach that directory even when it runs as another account
/// (a system-scope service). The default ax home is the account's
/// `$HOME/.ax`; a payload that runs agents under an explicit `AX_HOME` holds
/// their keys there instead, and the sweep then fails closed naming the
/// missing key.
fn payload_agent_keys(
    principal: &crate::platform::principal::PlatformPrincipal,
) -> std::path::PathBuf {
    let account_home = match principal {
        crate::platform::principal::PlatformPrincipal::Unix { uid, .. } => {
            account_home(*uid).or_else(|| std::env::var_os("HOME").map(std::path::PathBuf::from))
        }
        crate::platform::principal::PlatformPrincipal::Windows { .. } => {
            std::env::var_os("HOME").map(std::path::PathBuf::from)
        }
    };
    account_home
        .unwrap_or_default()
        .join(".ax")
        .join("agent-keys")
}

/// The account home directory for a uid, read from the passwd database.
/// A missing entry leaves the caller's fallback in place.
fn account_home(uid: u32) -> Option<std::path::PathBuf> {
    let mut buffer = vec![0u8; 4096];
    // SAFETY: a zeroed libc::passwd has no invalid bit patterns, and
    // getpwuid_r fills the fields it uses before this entry is read.
    let mut entry: libc::passwd = unsafe { std::mem::zeroed() };
    let mut result: *mut libc::passwd = std::ptr::null_mut();
    // SAFETY: the buffer and entry are valid for the duration of the call
    // and result points at entry on success.
    let status = unsafe {
        libc::getpwuid_r(
            uid,
            &mut entry,
            buffer.as_mut_ptr().cast(),
            buffer.len(),
            &mut result,
        )
    };
    if status != 0 || result.is_null() || entry.pw_dir.is_null() {
        return None;
    }
    // SAFETY: pw_dir is a NUL-terminated string owned by the entry.
    let home = unsafe { std::ffi::CStr::from_ptr(entry.pw_dir) }
        .to_string_lossy()
        .into_owned();
    if home.is_empty() {
        None
    } else {
        Some(std::path::PathBuf::from(home))
    }
}
fn private_file(path: &std::path::Path, limit: u64, owner: u32) -> Result<Vec<u8>> {
    let file = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)?;
    let metadata = file.metadata()?;
    if !metadata.is_file()
        || metadata.uid() != owner
        || metadata.mode() & (if owner == 0 { 0o027 } else { 0o077 }) != 0
    {
        return Err("configuration and credentials have unsafe ownership or permissions".into());
    }
    let mut bytes = Vec::new();
    file.take(limit + 1).read_to_end(&mut bytes)?;
    if bytes.len() as u64 > limit {
        return Err("configuration exceeds size limit".into());
    }
    Ok(bytes)
}
struct LoadedConfig {
    config: Config,
    namespace: [u8; 32],
    credential: String,
    replicas: Vec<String>,
}

/// Validate the deployed configuration exactly as host startup would, without
/// binding sockets or starting anything. `ax update` runs the incoming
/// binary's check before switching the launcher; see
/// [`crate::runner_service::InternalCommand::ConfigCheck`].
///
/// Deploy mode (`--deploy`, passed by install.sh only when the deployment's
/// Configure phase follows the switch) accepts exactly one refused shape: a
/// standalone config's deployment-owned policy read ticket beside the
/// credential the deployment writes, whose configuration still validates
/// with the ticket gone. The deployment's Configure step removes that ticket
/// after the switch, so a redeploy that can migrate it must not be aborted
/// before it. Every other refusal aborts the install — a refused shape the
/// Configure step cannot migrate would otherwise strand the node on the new
/// binary with the old configuration. Without deploy mode (the updater, or an
/// `--install-only` redeploy) every refusal aborts, because neither path has
/// a Configure step.
pub(crate) fn check_config(path: &std::path::Path, deploy: bool) -> aster_cli_kit::Result<()> {
    use aster_cli_kit::{Error, ErrorKind};
    let error = match load_config(path.to_path_buf()) {
        Ok(_) => return Ok(()),
        Err(error) => error,
    };
    if ticket_migration_pending(path, error.as_ref()) {
        if deploy {
            let _ = std::io::Write::write_all(
                &mut std::io::stderr(),
                b"note: the deployment's Configure step will migrate the deployment-owned policy read ticket\n",
            );
            return Ok(());
        }
        return Err(Error::new(
            ErrorKind::Failure,
            format!(
                "{error}\nthis node's configuration retains a deployment-owned policy read ticket; run `ax deploy ssh` from the owner machine to migrate it"
            ),
        ));
    }
    let diagnostic = Error::new(ErrorKind::Failure, error.to_string());
    if error.is::<LegacyMessagingConfig>() {
        return Err(
            diagnostic.with_details(serde_json::json!({"code": crate::MESSAGING_RESET_REQUIRED}))
        );
    }
    Err(diagnostic)
}

/// Whether a failed load is the shape the deploy's Configure phase migrates:
/// a standalone config whose retained ticket is the one a deployment itself
/// would have written beside the credential the deployment writes, and whose
/// configuration still validates once that ticket is gone. Every requirement
/// mirrors what Configure does after the switch: `merge` refuses a standalone
/// change, a credential byte-unequal to the generated one, or a foreign
/// ticket, and the post-merge facts are validated again, so a shape that
/// still fails after the migration would strand the node and must abort the
/// install. The validator supplies the ticket refusal code. An error from
/// any other stage cannot authorize migration.
#[cfg(any(target_os = "linux", target_os = "macos"))]
fn ticket_migration_pending(
    path: &std::path::Path,
    error: &(dyn std::error::Error + 'static),
) -> bool {
    if !error
        .downcast_ref::<TransportConfigError>()
        .is_some_and(|error| transport::is_standalone_ticket_refusal(&error.0))
    {
        return false;
    }
    let Ok(bytes) = crate::files::read_bounded(path, 65536, false) else {
        return false;
    };
    let Ok(value) = serde_json::from_slice::<serde_json::Value>(&bytes) else {
        return false;
    };
    let Ok(facts) = crate::runner_config::transport::facts_from_value(&value) else {
        return false;
    };
    let Some(ticket) = facts.policy_read_ticket_file.as_deref() else {
        return false;
    };
    // Configure's merge refuses any credential byte-unequal to the generated
    // one, so a ticket is the deployment's to migrate only beside the exact
    // path the running deployment's Configure step will generate — the fixed
    // system path, or beside this configuration for a user runner. The mode
    // is the same discriminator the host load itself uses. Deriving
    // ownership from a hand-edited credential instead would let a shape
    // through that the merge then refuses after the switch.
    let user_mode = matches!(value.get("user_supervisor"), Some(mode) if !mode.is_null());
    let expected_credential = crate::runner_config::transport::deployment_credential_file(
        path.parent().unwrap_or_else(|| std::path::Path::new("")),
        user_mode,
    );
    if facts.credential_file != expected_credential {
        return false;
    }
    if !facts.standalone_policy
        || crate::runner_config::transport::deployment_owned_ticket(&facts).as_deref()
            != Some(ticket)
    {
        return false;
    }
    // What Configure leaves behind: the ticket removed, everything else
    // preserved (merge keeps replicas and routing). If that shape does not
    // validate — a standalone config that mixes replica bootstrap, say — the
    // node would fail on the new binary after the switch.
    let mut migrated = facts;
    migrated.policy_read_ticket_file = None;
    crate::runner_config::transport::validate(&migrated, PathFlavor::Host).is_ok()
}

/// Hidden Linux-only command for `ax messaging reset` on system deployments:
/// print the privileged helper's job census as one JSON line. Root runs it
/// as the service account (`runuser -u ax-service-user`), because the helper
/// answers only that account and the host load refuses uid 0; the census is
/// the reset's reconcile gate.
///
/// The helper socket is read from the deployed configuration directly, not
/// through the full host load: the census must run while the configuration
/// still carries the legacy messaging section the reset is about to migrate,
/// and the host load refuses that section. Reading one path field duplicates
/// no schema — the helper itself stays the single source of the census.
#[cfg(target_os = "linux")]
pub(crate) fn enumerate_jobs(config: &std::path::Path) -> Result<()> {
    let socket = helper_socket_from(config)?;
    let response = aster_exec::linux_helper::call(
        &socket,
        &aster_exec::linux_helper::HelperRequestV1::Enumerate,
    )?;
    match response {
        aster_exec::linux_helper::HelperResponseV1::Jobs { jobs, complete } => {
            println!(
                "{}",
                serde_json::json!({ "active": jobs.len(), "complete": complete })
            );
            Ok(())
        }
        aster_exec::linux_helper::HelperResponseV1::Error(error) => {
            Err(format!("the job backend reported: {error}").into())
        }
        _ => Err("the job backend returned an unexpected reply".into()),
    }
}

/// The deployed helper socket path, from the configuration's own
/// `helper_socket` field. Lenient by design; see [`enumerate_jobs`]. The one
/// check the full host load also applies to this field is kept: the path
/// must be absolute.
#[cfg(target_os = "linux")]
fn helper_socket_from(config: &std::path::Path) -> Result<std::path::PathBuf> {
    let bytes = crate::files::read_bounded(config, 65536, false)
        .map_err(|error| format!("cannot read the deployed configuration: {error}"))?;
    let value: serde_json::Value = serde_json::from_slice(&bytes)
        .map_err(|error| format!("cannot parse the deployed configuration: {error}"))?;
    let socket = value
        .get("helper_socket")
        .and_then(serde_json::Value::as_str)
        .map(std::path::PathBuf::from)
        .ok_or_else(|| "the deployed configuration names no helper_socket".to_string())?;
    if !socket.is_absolute() {
        return Err("the deployed helper_socket path is not absolute"
            .to_string()
            .into());
    }
    Ok(socket)
}

#[derive(Debug)]
struct TransportConfigError(aster_cli_kit::Error);

impl std::fmt::Display for TransportConfigError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        self.0.fmt(f)
    }
}

impl std::error::Error for TransportConfigError {}

enum MessagingSection {
    Current(crate::messaging::provisioning::MessagingConfig),
    Legacy,
}

impl<'de> Deserialize<'de> for MessagingSection {
    fn deserialize<D: serde::Deserializer<'de>>(
        deserializer: D,
    ) -> std::result::Result<Self, D::Error> {
        let value = serde_json::Value::deserialize(deserializer)?;
        if crate::messaging::provisioning::is_legacy_messaging_section(&value) {
            return Ok(Self::Legacy);
        }
        serde_json::from_value(value)
            .map(Self::Current)
            .map_err(serde::de::Error::custom)
    }
}

#[derive(Debug)]
struct LegacyMessagingConfig;

impl std::fmt::Display for LegacyMessagingConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(crate::messaging::provisioning::LEGACY_MESSAGING_CONFIG)
    }
}

impl std::error::Error for LegacyMessagingConfig {}

fn parse_config(bytes: &[u8]) -> Result<Config> {
    let config: Config = serde_json::from_slice(bytes)?;
    if matches!(&config.messaging, Some(MessagingSection::Legacy)) {
        return Err(LegacyMessagingConfig.into());
    }
    Ok(config)
}

fn load_config(path: PathBuf) -> Result<LoadedConfig> {
    if crate::platform::euid() == 0 {
        return Err("Exec API must run as an unprivileged account".into());
    }
    // Inspect ownership before parsing, then enforce the selected role's owner.
    let owner = std::fs::symlink_metadata(&path)?.uid();
    let uid = crate::platform::euid();
    if owner != 0 && owner != uid {
        return Err("configuration owner is not trusted".into());
    }
    let config = parse_config(&private_file(&path, 65536, owner)?)?;
    let user_mode = config.user_supervisor.is_some();
    if config.allow_sudo == Some(true) && !user_mode {
        return Err(
            "system-mode allow_sudo must be configured in the root-owned helper configuration"
                .into(),
        );
    }
    #[cfg(target_os = "macos")]
    if !user_mode || config.allow_sudo == Some(false) {
        return Err("macOS requires a user runner with inherited OS privileges; it cannot enforce allow_sudo=false".into());
    }
    #[cfg(target_os = "macos")]
    if config.resource_limits.cpu_millis_per_second.is_some()
        || config.resource_limits.memory_bytes.is_some()
        || config.resource_limits.processes.is_some()
        || config.resource_limits.file_bytes.is_some()
    {
        return Err("macOS cannot enforce configured resource limits".into());
    }
    if config.local_audit_directory.as_ref().is_some_and(|path| {
        !config.standalone_policy || path != &config.state_directory.join("audit")
    }) {
        return Err("local audit is restricted to the standalone host audit directory".into());
    }
    if owner != (if user_mode { uid } else { 0 }) {
        return Err("configuration ownership does not match backend role".into());
    }
    identity(&config.root_public_key)?;
    let namespace = identity(&config.policy_namespace)?;
    if !config.state_directory.is_absolute()
        || !config.helper_socket.is_absolute()
        || !(200..=2000).contains(&config.reconcile_interval_ms)
        || config.ceiling.version != 1
        || config.ceiling.enabled_profiles != ["open".to_string()].into()
        || config.ceiling.default_profile != "open"
        || config.ceiling.account_alias.is_empty()
        || config
            .ceiling
            .denied_callers
            .iter()
            .any(|caller| identity(caller).is_err())
        || config.audit.as_ref().is_some_and(|audit| {
            audit["directory"].as_str().is_none_or(|directory| {
                !std::path::Path::new(directory).starts_with(&config.state_directory)
            })
        })
        || (config.audit.is_some() && config.local_audit_directory.is_some())
        || config.ceiling.cwd_roots.is_empty()
        || config
            .ceiling
            .cwd_roots
            .iter()
            .any(|root| !root.is_absolute())
        || config.ceiling.max_output_bytes == 0
        || config.ceiling.max_output_bytes > MAX_OUTPUT_BYTES
    {
        return Err("invalid local Exec configuration".into());
    }
    // The shared facts (bind address, audience, namespace, credential,
    // replicas, ticket and standalone mode) have one validator.
    transport::validate(&config.transport(), PathFlavor::Host).map_err(TransportConfigError)?;
    let credential = String::from_utf8(private_file(&config.credential_file, 65536, owner)?)?;
    if let Some(path) = &config.policy_read_ticket_file {
        // Enforce the private-state policy before Aster reads the ticket.
        private_file(path, 65536, owner)?;
    }
    let replicas = config
        .policy_replicas
        .iter()
        .map(|replica| {
            identity(&replica.node_id)?;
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
        .collect::<Result<Vec<_>>>()?;
    if let Some(issuer) = &config.issuer {
        private_file(&issuer.delegation_file, 65536, owner)?;
    }
    Ok(LoadedConfig {
        config,
        namespace,
        credential,
        replicas,
    })
}

pub(crate) async fn run(path: PathBuf) -> Result<()> {
    run_loaded(Arc::new(load_config(path)?), false)
        .await
        .map_err(|failure| Box::new(failure) as Box<dyn std::error::Error>)
}

#[cfg(target_os = "macos")]
pub(crate) async fn run_managed(path: PathBuf) -> Result<()> {
    managed_start(path, run_loaded, RetryPolicy::default()).await
}

/// A failed host start is classified as a permanent configuration stop, a
/// restart under a newly rotated root, or a transient failure that the
/// supervisor retries with backoff. A host must not spin or exit-loop on
/// network problems: retry delays double from one second to a five-minute
/// cap, and every [`RetryPolicy::direct_only_every`]th consecutive failed
/// start is attempted without relay transports, so the host keeps serving
/// direct callers while relays are unreachable.
#[cfg(target_os = "macos")]
async fn managed_start<F: std::future::Future<Output = std::result::Result<(), ManagedFailure>>>(
    path: PathBuf,
    start: impl Fn(Arc<LoadedConfig>, bool) -> F,
    policy: RetryPolicy,
) -> Result<()> {
    let loaded = match load_config(path) {
        Ok(loaded) => Arc::new(loaded),
        Err(error) => {
            eprintln!(
                "ax managed host stopped: invalid configuration: {}. Fix the configuration and deploy again.",
                error.to_string().escape_debug()
            );
            return Ok(());
        }
    };
    let mut attempt: u32 = 0;
    let mut direct_only = false;
    loop {
        let started_at = std::time::Instant::now();
        match start(loaded.clone(), direct_only).await {
            Ok(()) => return Ok(()),
            Err(ManagedFailure::Stop(message)) => {
                eprintln!(
                    "ax managed host stopped: {}. Fix the configuration and deploy again.",
                    message.escape_debug()
                );
                return Ok(());
            }
            Err(ManagedFailure::Restart(message)) => return Err(message.into()),
            Err(ManagedFailure::RetryWithRelays) => {
                attempt = 0;
                direct_only = false;
                tracing::info!(target: "aster::exec", "direct-only run ended; retrying with relays");
                tokio::time::sleep((policy.backoff)(1)).await;
            }
            Err(failure) => {
                attempt = if started_at.elapsed() >= policy.stable_run {
                    1
                } else {
                    attempt + 1
                };
                direct_only =
                    attempt > 0 && (attempt + 1).is_multiple_of(policy.direct_only_every.max(1));
                if let Some(max) = policy.max_attempts
                    && attempt >= max
                {
                    return Err(Box::new(failure));
                }
                let delay = (policy.backoff)(attempt);
                tracing::error!(target: "aster::exec", attempt, retry_delay_secs = delay.as_secs(), direct_only, %failure, "managed host start failed; retrying");
                tokio::time::sleep(delay).await;
            }
        }
    }
}

/// Where this host's jobs run: a WSL distribution when the kernel is WSL's,
/// otherwise the machine itself.
fn host_environment() -> TargetEnvironmentV1 {
    #[cfg(target_os = "linux")]
    {
        let wsl = std::fs::read_to_string("/proc/sys/kernel/osrelease")
            .is_ok_and(|kernel| kernel.to_ascii_lowercase().contains("microsoft"));
        if wsl {
            return TargetEnvironmentV1::WslDistribution(wsl_distribution());
        }
    }
    TargetEnvironmentV1::Native
}

/// The name Windows knows this WSL distribution by. WSL exports
/// `WSL_DISTRO_NAME` to login sessions but not to a systemd unit, so a
/// service asks `wslpath` for the Windows spelling of `/`.
#[cfg(target_os = "linux")]
fn wsl_distribution() -> String {
    std::env::var("WSL_DISTRO_NAME")
        .ok()
        .filter(|name| !name.is_empty())
        .or_else(|| {
            let output = std::process::Command::new("wslpath")
                .args(["-w", "/"])
                .stdin(std::process::Stdio::null())
                .output()
                .ok()?;
            wsl_distribution_in(&String::from_utf8_lossy(&output.stdout))
        })
        .unwrap_or_else(|| "unknown".into())
}

/// The distribution named by the Windows spelling of its root, such as
/// `\\wsl.localhost\Ubuntu\` or `\\wsl$\Ubuntu\`.
#[cfg(target_os = "linux")]
fn wsl_distribution_in(windows_root: &str) -> Option<String> {
    let mut parts = windows_root.trim().strip_prefix(r"\\")?.split('\\');
    let host = parts.next()?;
    if !host.eq_ignore_ascii_case("wsl.localhost") && !host.eq_ignore_ascii_case("wsl$") {
        return None;
    }
    parts
        .next()
        .filter(|name| !name.is_empty())
        .map(str::to_owned)
}

/// The Exec capabilities this host advertises before the runtime reports
/// readiness. Every Unix host composition (`ax serve` in user or system
/// scope, the macOS managed host, a runner inside WSL) builds them here.
fn host_capabilities(
    ceiling: &LocalCeilingV1,
    node_id: String,
    guarantees: GuaranteesV1,
    user_mode: bool,
) -> TargetCapabilitiesV1 {
    TargetCapabilitiesV1 {
        target_id: ceiling.target_id.clone(),
        node_id,
        os: if cfg!(target_os = "macos") {
            TargetOsV1::Macos
        } else {
            TargetOsV1::Linux
        },
        architecture: std::env::consts::ARCH.into(),
        environment: host_environment(),
        path_flavor: PathFlavorV1::Posix,
        account_alias: ceiling.account_alias.clone(),
        os_principal: ceiling.account_alias.clone(),
        profiles: vec![AvailableProfileV1 {
            id: "open".into(),
            guarantees,
        }],
        adapters: host_adapters(user_mode),
        runner_version: Some(crate::VERSION.into()),
        max_execution_timeout_ms: ceiling.max_timeout_ms,
        max_output_bytes: ceiling.max_output_bytes,
        max_stdin_bytes: MAX_STDIN_BYTES as u64,
        request_retention_ms: REQUEST_RETENTION_MS,
        output_retention_ms: OUTPUT_RETENTION_MS,
        backend_ready: false,
        unavailable_reason: None,
    }
}

fn host_adapters(user_mode: bool) -> Vec<String> {
    let mut adapters = if cfg!(feature = "workspace-transfer") && user_mode {
        vec![
            "workspace-transfer".into(),
            "workspace-transfer-direct".into(),
            "workspace-transfer-live-v1".into(),
        ]
    } else {
        vec![]
    };
    if cfg!(target_os = "macos") && user_mode {
        adapters.push("sudo".into());
    }
    adapters
}

/// A direct-only run retries a full relay start this often, so a host
/// recovers its relay transports once the network does. Exec jobs survive
/// the restart (`RestartSurvivalV1::ApiRestart`).
const DIRECT_ONLY_REATTEMPT_AFTER: Duration = Duration::from_secs(30 * 60);

/// Retry cadence for the managed host supervisor.
#[cfg(target_os = "macos")]
#[derive(Clone, Copy)]
struct RetryPolicy {
    /// Stop after this many consecutive failed starts and return the last
    /// failure. `None` retries forever (launchd throttles restarts too).
    max_attempts: Option<u32>,
    /// A start that stayed up at least this long resets the failure streak.
    stable_run: Duration,
    /// Every Nth consecutive failed start runs without relay transports.
    direct_only_every: u32,
    /// Delay before the next retry; defaults to exponential backoff.
    backoff: fn(u32) -> Duration,
}

#[cfg(target_os = "macos")]
impl Default for RetryPolicy {
    fn default() -> Self {
        Self {
            max_attempts: None,
            stable_run: Duration::from_secs(30),
            direct_only_every: 3,
            backoff: crate::backoff::backoff_delay,
        }
    }
}

/// The node's fleet policy document. None held is a configuration the
/// host cannot fix by retrying (the C ABI's NOT_FOUND); a failure to read it
/// is retried.
async fn required_policy_document(
    node: &sdk::Node,
) -> std::result::Result<sdk::Doc, ManagedFailure> {
    match node.policy_document().await {
        Ok(Some(document)) => Ok(document),
        Ok(None) => Err(ManagedFailure::Stop(
            "the enrolled host holds no fleet policy document".into(),
        )),
        Err(error) => Err(ManagedFailure::Retry(error.to_string())),
    }
}

/// Load the node's secret key file, or create it with a fresh identity when
/// it does not exist. The format and rules are the native library's secret
/// key file, which this file was before ax owned it (aster/src/id.rs:306-375
/// `SecretKey::from_hex` / `read_file_if_exists` / `write_file`, applied by
/// `AsterConfig::resolve_secret_key_file`, aster/src/config.rs:2100): the
/// content is 64 hex characters (either case) with surrounding whitespace
/// ignored; a new file is 64 lowercase hex characters and a newline, owner
/// read/write only, parent directories created, and never replaces an
/// existing file.
fn load_or_create_node_key(path: &std::path::Path) -> anyhow::Result<zeroize::Zeroizing<[u8; 32]>> {
    match std::fs::metadata(path) {
        Ok(_) => {
            let text =
                zeroize::Zeroizing::new(std::fs::read_to_string(path).map_err(|error| {
                    anyhow::anyhow!("secret key file {}: {error}", path.display())
                })?);
            let text = text.trim();
            if text.len() != 64 {
                anyhow::bail!(
                    "secret key file {}: secret key must be 64 hex characters, got {}",
                    path.display(),
                    text.len()
                );
            }
            let mut key = zeroize::Zeroizing::new([0u8; 32]);
            hex::decode_to_slice(text, key.as_mut_slice()).map_err(|error| {
                anyhow::anyhow!(
                    "secret key file {}: secret key is not hex: {error}",
                    path.display()
                )
            })?;
            Ok(key)
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            let key = zeroize::Zeroizing::new(ax_runtime::sdk::SecretKey::generate()?.to_bytes());
            if let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
                std::fs::create_dir_all(parent)?;
            }
            aster_keystore::write_secret_file(
                path,
                &zeroize::Zeroizing::new(format!("{}\n", hex::encode(*key))),
            )?;
            Ok(key)
        }
        Err(error) => anyhow::bail!("secret key file {}: {error}", path.display()),
    }
}

struct HostPeer {
    peer: EnrolledPeer,
    node_secret: zeroize::Zeroizing<[u8; 32]>,
    node_id: String,
    root: [u8; 32],
    namespace: [u8; 32],
    remote_audit: Option<sdk::audit_outbox::AuditOutbox>,
    #[cfg(feature = "workspace-transfer")]
    workspace_portal: Arc<crate::workspace_host::PortalHost>,
}

/// The host's node configuration: the network settings from the
/// environment and the bounded store caches ([`crate::node_config`]), then
/// the deployment's identity, storage, transport and trust.
fn host_node_config(
    config: &Config,
    credential: &str,
    replicas: &[String],
    direct_only: bool,
    node_secret: &[u8; 32],
) -> std::result::Result<sdk::AsterConfig, ManagedFailure> {
    let mut node_config = crate::node_config()
        .map_err(|error| ManagedFailure::Stop(format!("invalid network configuration: {error}")))?;
    node_config.hlc_enabled = true;
    // The cabi node took the storage path as UTF-8 text; keep refusing one
    // that is not.
    let storage = config.state_directory.join("node");
    if storage.to_str().is_none() {
        return Err(ManagedFailure::Stop("node path must be UTF-8".into()));
    }
    node_config.storage_path = Some(storage);
    node_config.secret_key = Some(sdk::SecretKey::from_bytes(*node_secret));
    node_config.bind_addr = Some(config.bind_address.clone());
    node_config.gc_interval = Some(Duration::from_millis(300_000));
    if config.disable_relays {
        node_config.relay_mode = sdk::RelayMode::Disabled;
    }
    if config.disable_discovery {
        node_config.discovery = sdk::DiscoveryMode::None;
    }
    node_config.clear_relay_transports = direct_only;
    #[cfg(feature = "workspace-transfer")]
    crate::service_startup::enable_workspace_transport(&mut node_config);
    node_config.root_pubkey = Some(sdk::PublicKey::from_bytes(identity(
        &config.root_public_key,
    )?));
    node_config.next_root_commitment = config.next_root_commitment.clone();
    node_config.root_seq = config.root_seq;
    node_config.root_rotations = config.root_rotations.clone();
    node_config.enrollment_credential_chain = Some(credential.trim().to_owned());
    let enrollment = &mut node_config.enrollment;
    enrollment.audience = Some(config.audience.clone());
    enrollment.fleet_namespace = Some(config.policy_namespace.clone());
    enrollment.state_path = Some(config.state_directory.join("enrollment.json"));
    enrollment.replicas = replicas.to_vec();
    enrollment.policy_ticket_file = if config.standalone_policy {
        None
    } else {
        config.policy_read_ticket_file.clone()
    };
    enrollment.require_synchronized_clock = true;
    enrollment.limits.sync_timeout_ms = Some(15_000);
    // Renewal is left to the library default: for this root-signed
    // credential, with no `renew_from`, a server starts no renewal.
    if let Some(issuer) = &config.issuer {
        enrollment.issuer_delegation_file = Some(issuer.delegation_file.clone());
        enrollment.issuer_lifetime_secs = Some(crate::enrollment_host::ISSUER_LIFETIME_SECS);
        enrollment.invites.insert(
            crate::enrollment_host::INVITE_PROFILE.into(),
            sdk::InviteProfileConfig {
                scopes: issuer.invite_scopes.iter().cloned().collect(),
                registration: Some("persistent".into()),
                ttl_secs: Some(crate::enrollment_host::INVITE_TTL_SECS),
                ..Default::default()
            },
        );
    }
    Ok(node_config)
}

async fn start_host_peer(
    config: &Config,
    credential: &str,
    replicas: &[String],
    direct_only: bool,
) -> std::result::Result<HostPeer, ManagedFailure> {
    std::fs::create_dir_all(&config.state_directory)?;
    let runtime = crate::service_startup::initialize_runtime()?;
    // ax owns the node identity file: it loads (or creates) it in the
    // native secret-key-file format and hands the node the bytes, which the
    // messaging signing key also derives from.
    let node_secret = load_or_create_node_key(&config.state_directory.join("node.key"))
        .map_err(|error| ManagedFailure::Stop(format!("node identity unavailable: {error}")))?;
    let node_config = host_node_config(config, credential, replicas, direct_only, &node_secret)?;
    // The outbox, the server and workspace transfer share one runtime, and
    // the server holds the outbox from its start.
    let remote_audit = match config.audit.clone() {
        Some(audit) => Some(
            sdk::audit_outbox::AuditOutbox::open_on_runtime(
                &runtime,
                serde_json::from_value(audit)?,
            )
            .await?,
        ),
        None => None,
    };
    let mut rpc = RpcStartup::new(&runtime).deferred();
    if let Some(outbox) = &remote_audit {
        rpc = rpc.attach_audit(outbox);
    }
    #[cfg(feature = "workspace-transfer")]
    let workspace_portal = Arc::new(
        crate::workspace_host::PortalHost::new(
            runtime.clone(),
            config.ceiling.target_id.clone(),
            identity(&config.root_public_key)?,
            config.state_directory.join("workspaces"),
        )
        .await?,
    );
    #[cfg(feature = "workspace-transfer")]
    if config.user_supervisor.is_some() {
        rpc = rpc.register_workspace(&workspace_portal);
    }
    let peer = match rpc.start(node_config, enrollment_start_failure).await {
        Ok(peer) => peer,
        Err(failure) => {
            close_audit(remote_audit.as_ref()).await;
            runtime.close().await;
            return Err(failure);
        }
    };
    let checked = async {
        let node = peer.server.node();
        let node_id = node.id().into_string();
        if node_id != config.ceiling.target_id {
            return Err(ManagedFailure::Stop(
                "local ceiling target differs from persistent node identity".into(),
            ));
        }
        let status = node.enrollment_status()?;
        Ok((node_id, status.trusted_root, status.fleet_namespace))
    }
    .await;
    let (node_id, root, namespace) = match checked {
        Ok(checked) => checked,
        Err(failure) => {
            let _ =
                close_host_owners(None, remote_audit, Arc::new(peer.server), peer.runtime).await;
            return Err(failure);
        }
    };
    #[cfg(feature = "workspace-transfer")]
    if let Err(failure) = workspace_portal.attach(&peer.server) {
        let _ = close_host_owners(None, remote_audit, Arc::new(peer.server), peer.runtime).await;
        return Err(ManagedFailure::Stop(format!(
            "workspace portal: {failure:#}"
        )));
    }
    Ok(HostPeer {
        peer,
        node_secret,
        node_id,
        root,
        namespace,
        remote_audit,
        #[cfg(feature = "workspace-transfer")]
        workspace_portal,
    })
}

async fn open_host_messaging(
    config: &Config,
    root: [u8; 32],
    node_id: &str,
    node: &sdk::Node,
    node_secret: &[u8; 32],
) -> std::result::Result<Option<MessagingServices>, ManagedFailure> {
    // The v1 host is the only messaging runtime on this host. The legacy
    // inbox path in the config is retained for provisioning compatibility but
    // is never opened; v1 uses its own marked store under the host state
    // directory.
    let messaging = match &config.messaging {
        Some(MessagingSection::Current(messaging)) => messaging,
        Some(MessagingSection::Legacy) => {
            return Err(ManagedFailure::Stop(LegacyMessagingConfig.to_string()));
        }
        None => return Ok(None),
    };
    let node_key = identity(node_id)?;
    let messaging_directory = config.state_directory.join("messaging");
    // The forwarder and the local runtime share one outbound peer
    // link: the runtime uses it for an on-demand directory page
    // exchange when a CLI peer-name resolution has no cached answer.
    let routes = crate::messaging::v1::forward::static_peer_routes(
        config
            .policy_replicas
            .iter()
            .filter_map(|replica| {
                identity(&replica.node_id).ok()?;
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
    let services = MessagingStartup {
        config: messaging.clone(),
        adapter_directory: &messaging_directory,
        store_directory: &config.state_directory,
        agent_keys: payload_agent_keys(&messaging.registration_principal),
        root: crate::messaging::keys::PublicKey(root),
        node_key: crate::messaging::keys::PublicKey(node_key),
        node_secret,
        node,
        routes,
    }
    .open(|error| ManagedFailure::Stop(format!("registration grant unavailable: {error}")))
    .await?;
    Ok(Some(services))
}

/// The host's pre-activation checks on its started node, then Exec composed
/// over the node's policy document and grants.
struct HostExec {
    service: aster_exec::service::ExecService,
    #[cfg(feature = "workspace-transfer")]
    workspace_runtime: Arc<ax_workspace::runtime::WorkspaceRuntime>,
}

impl HostExec {
    async fn open(
        config: &Config,
        host: &HostPeer,
        configured_namespace: [u8; 32],
    ) -> std::result::Result<Self, ManagedFailure> {
        let HostPeer {
            peer,
            root,
            namespace,
            node_id,
            remote_audit,
            #[cfg(feature = "workspace-transfer")]
            workspace_portal,
            ..
        } = host;
        let node = peer.server.node();
        let user_mode = config.user_supervisor.is_some();
        let document = required_policy_document(node).await?;
        if config.standalone_policy {
            if *namespace != configured_namespace {
                return Err(ManagedFailure::Stop(
                    "standalone policy cannot silently change namespace".into(),
                ));
            }
            // The read-only access assertion proves the same property the removed
            // ticket re-parse did: Aster never consumes the ticket in standalone
            // mode, and a read import never narrows a local write capability.
            transport::assert_standalone_read_only(node)
                .await
                .map_err(|error| ManagedFailure::Stop(error.to_string()))?;
        }
        if document.id()?.to_bytes() != *namespace {
            return Err(ManagedFailure::Stop(
                "policy document namespace differs from the pinned namespace".into(),
            ));
        }
        // Grants live in the Exec-grant namespace the fleet binds for this
        // node's role, when there is one; otherwise in the fleet namespace.
        let grants = aster_exec::compose::GrantSource::for_host(
            node,
            *namespace,
            configured_namespace,
            document,
        )
        .await
        .map_err(|error| match error {
            aster_exec::compose::GrantSourceError::Ambiguous => {
                ManagedFailure::Stop(error.to_string())
            }
            aster_exec::compose::GrantSourceError::InvalidNamespace => {
                ManagedFailure::Retry(error.to_string())
            }
        })?;
        let audit: Arc<dyn aster_exec::service::ExecAudit> =
            if let Some(path) = &config.local_audit_directory {
                if !config.standalone_policy || path != &config.state_directory.join("audit") {
                    return Err(
                        "local audit is restricted to the standalone host audit directory".into(),
                    );
                }
                Arc::new(crate::local_audit::LocalAudit::open(path)?)
            } else {
                match remote_audit {
                    Some(audit) => Arc::new(audit.clone()),
                    None => Arc::new(aster_exec::service::NoAudit),
                }
            };
        #[cfg(target_os = "linux")]
        let user_backend = config
            .user_supervisor
            .as_ref()
            .map(|supervisor| {
                aster_exec::linux_helper::UserBackend::open_with_sudo_policy(
                    config.state_directory.join("jobs"),
                    supervisor.clone(),
                    config.resource_limits.clone(),
                    config.allow_sudo.unwrap_or(false),
                )
                .map(Arc::new)
            })
            .transpose()?;
        let guarantees = GuaranteesV1 {
            profile: "open".into(),
            provider: if cfg!(target_os = "macos") {
                "macos-launchd-process-group"
            } else if user_mode {
                "linux-systemd-user-cgroup-v2"
            } else {
                "linux-systemd-cgroup-v2"
            }
            .into(),
            network: NetworkGuaranteeV1::Inherited,
            proxy_id: None,
            filesystem: FilesystemGuaranteeV1::Inherited,
            filesystem_policy_id: None,
            execution_identity: config.ceiling.account_alias.clone(),
            resource_limits: config.resource_limits.clone(),
            descendant_scope: if cfg!(target_os = "macos") {
                DescendantScopeV1::ProcessGroupBestEffort
            } else {
                DescendantScopeV1::Cgroup
            },
            restart_survival: RestartSurvivalV1::ApiRestart,
        };
        let caps = host_capabilities(
            &config.ceiling,
            node_id.clone(),
            guarantees.clone(),
            user_mode,
        );
        #[cfg(target_os = "linux")]
        let runtime: Arc<dyn ExecRuntime> = Arc::new(LinuxRuntime {
            user_backend,
            socket: config.helper_socket.clone(),
            target_capabilities: caps,
            guarantees,
        });
        #[cfg(target_os = "macos")]
        let runtime: Arc<dyn ExecRuntime> = Arc::new(MacosRuntime::open(
            config.state_directory.join("jobs"),
            config
                .user_supervisor
                .clone()
                .ok_or("macOS supervisor is not configured")?,
            caps,
            guarantees,
        )?);
        #[cfg(feature = "workspace-transfer")]
        let workspace_runtime = Arc::new(
            ax_workspace::runtime::WorkspaceRuntime::open(
                runtime,
                &config.state_directory.join("workspace-requests.redb"),
                crate::workspace_host::execution_journal(
                    &workspace_portal.context,
                    &config.state_directory.join("workspaces"),
                )?,
            )
            .map_err(anyhow::Error::from)?,
        );
        #[cfg(feature = "workspace-transfer")]
        let runtime: Arc<dyn ExecRuntime> = workspace_runtime.clone();
        let grant_store_path =
            aster_exec::compose::grant_store_path(&config.state_directory, &grants);
        let admission = aster_exec::native_authority::NativeAdmission::new(&peer.server)
            .ok_or_else(|| ManagedFailure::Stop("the host node is not enrolled".into()))?;
        let service = aster_exec::compose::compose(aster_exec::compose::ServiceSpec {
            ceiling: config.ceiling.clone(),
            enrollment: Arc::new(admission),
            grants,
            grant_store_path,
            root: *root,
            audience: config.audience.clone(),
            audit: audit.clone(),
            runtime,
            ledger_path: config.state_directory.join("requests.redb"),
        })?;
        // Reconcile before accepting RPCs. Callers have no enrollment session
        // yet, which leaves their running jobs untouched; helper failure is
        // reported but does not remove the endpoint needed for diagnostics.
        if let Err(failure) = service.reconcile_policy().await {
            tracing::warn!(target: "aster::exec", code = ?failure.code, "Exec startup reconciliation failed");
        }
        #[cfg(feature = "workspace-transfer")]
        if let Err(failure) = workspace_runtime.reconcile().await {
            tracing::warn!(target: "ax::workspace", code = ?failure.code, "Workspace startup reconciliation failed; ownership retained");
        }
        #[cfg(feature = "workspace-transfer")]
        if let Err(failure) = workspace_portal.restore().await {
            tracing::warn!(target:"ax::workspace", %failure, "workspace access restore unavailable");
        }
        Ok(Self {
            service,
            #[cfg(feature = "workspace-transfer")]
            workspace_runtime,
        })
    }

    /// The application surface the host activates in one step: Exec, then
    /// messaging, workspace transfer and the owner's invite service where
    /// configured, every service behind the server's one handler bound.
    fn surface(
        &self,
        #[cfg(feature = "workspace-transfer")] config: &Config,
        enrollment: &sdk::enrollment::Enrollment,
        #[cfg(feature = "workspace-transfer")] workspace_portal: &Arc<
            crate::workspace_host::PortalHost,
        >,
        messaging: Option<&crate::messaging::v1::host::V1MessagingHost>,
        owner_invites: Option<crate::enrollment_host::OwnerService>,
    ) -> std::result::Result<sdk::rpc::RpcSurface, ManagedFailure> {
        let limit = ax_runtime::HandlerLimit::new();
        let mut surface =
            sdk::rpc::RpcSurface::builder().service(limit.bound(self.service.clone()));
        if let Some(host) = messaging {
            surface = surface.register_session(
                crate::messaging::v1::service::V1MessagingService::sessions(
                    host.clone(),
                    enrollment.clone(),
                    limit.clone(),
                ),
            );
        }
        #[cfg(feature = "workspace-transfer")]
        if config.user_supervisor.is_some() {
            surface = surface.service(limit.bound(crate::workspace_host::TransferService::new(
                workspace_portal.clone(),
                config.issuer.as_ref().map(|issuer| issuer.owner.clone()),
                self.service.clone(),
                self.workspace_runtime.clone(),
            )));
        }
        if let Some(owner_invites) = owner_invites {
            surface = surface.service(limit.bound(owner_invites));
        }
        Ok(surface.build())
    }
}

/// The owner's invite service, when the host is configured as an issuer.
/// The deployment's delegation file is what the node started with; a saved
/// replacement (`<state_directory>/issuer.chain`) is verified by the
/// library and made live before the service is registered, or set aside.
async fn open_owner_invites(
    config: &Config,
    node: &sdk::Node,
    enrollment: &sdk::enrollment::Enrollment,
    root: [u8; 32],
    node_secret: &[u8; 32],
) -> std::result::Result<Option<crate::enrollment_host::OwnerService>, ManagedFailure> {
    let Some(issuer_config) = config.issuer.clone() else {
        return Ok(None);
    };
    // The issuer delegation must be loaded before the owner can create
    // invites; the cabi host refused to start without it.
    if node.issuer_info()?.is_none() {
        return Err(ManagedFailure::Retry(
            "the configured issuer delegation is not loaded".into(),
        ));
    }
    let (service, _) = crate::enrollment_host::OwnerService::open(
        enrollment.clone(),
        node.clone(),
        issuer_config,
        crate::enrollment_host::SavedDelegation::new(
            &config.state_directory,
            *node_secret,
            root,
            config.audience.clone(),
        ),
    )
    .await;
    Ok(Some(service))
}

async fn open_host_launch_target(
    config: &Config,
    admission: Option<&aster_exec::native_authority::NativeAdmission>,
    root: [u8; 32],
    grant: Option<&crate::messaging::provisioning::SignedGrant>,
) -> (
    Option<crate::messaging::execution::target::LocalTarget>,
    Option<(String, Option<&'static str>)>,
) {
    // Automatic startup launches through a local Exec target composed exactly
    // as the owner broker composes it: from the registration grant verified
    // above, under this host's own state. The owner turns launching on per
    // mailbox with `ax admin processing enable HOST/AGENT`, never per machine.
    // A system-scope service does not run as the account its agents use, and
    // the launch environment is built from the daemon's own HOME, so only a
    // user-scope host composes one. A failed composition blocks launching
    // only: ordinary messaging keeps running.
    match (grant, admission) {
        (Some(_), _) if config.user_supervisor.is_none() => (
            None,
            Some((
                "automatic session launching needs a user-scope deployment: this system-scope host service does not run as the account its agents use".to_string(),
                None,
            )),
        ),
        (Some(grant), Some(admission)) => {
            let authority = crate::messaging::execution::target::LaunchAuthority {
                root,
                audience: &config.audience,
                grant,
            };
            match crate::messaging::execution::target::open(
                &config.state_directory.join("local-exec"),
                admission,
                &authority,
            )
            .await
            {
                Ok(target) => {
                    tracing::info!(target: "aster::exec", target_id = %target.target, "local Exec launch target ready");
                    (Some(target), None)
                }
                Err(diagnostic) => {
                    tracing::warn!(target: "aster::exec", diagnostic, "local Exec launch target blocked");
                    (
                        None,
                        Some((diagnostic, Some(crate::service_startup::host_service_restart(false)))),
                    )
                }
            }
        }
        (Some(_), None) => (
            None,
            Some(("the host node is not enrolled".to_string(), None)),
        ),
        (None, _) => (None, None),
    }
}

async fn run_loaded(
    loaded: Arc<LoadedConfig>,
    direct_only: bool,
) -> std::result::Result<(), ManagedFailure> {
    let LoadedConfig {
        config,
        namespace: configured_namespace,
        credential,
        replicas,
    } = &*loaded;
    let peer = start_host_peer(config, credential, replicas, direct_only).await?;
    let exec = match HostExec::open(config, &peer, *configured_namespace).await {
        Ok(exec) => exec,
        Err(failure) => {
            let HostPeer {
                peer,
                remote_audit,
                #[cfg(feature = "workspace-transfer")]
                workspace_portal,
                ..
            } = peer;
            #[cfg(feature = "workspace-transfer")]
            workspace_portal.shutdown().await;
            let _ =
                close_host_owners(None, remote_audit, Arc::new(peer.server), peer.runtime).await;
            return Err(failure);
        }
    };
    let host = RunningHost::activate(config, peer, exec).await?;
    host.serve(config, direct_only).await
}

struct RunningHost {
    runtime: sdk::composition::SharedRuntime,
    node: sdk::Node,
    enrollment: sdk::enrollment::Enrollment,
    node_id: String,
    root: [u8; 32],
    remote_audit: Option<sdk::audit_outbox::AuditOutbox>,
    server: Arc<sdk::rpc::AsterServer>,
    messaging: Option<crate::messaging::v1::host::V1MessagingHost>,
    messaging_tasks: MessagingTasks,
    local_exec_maintenance: Option<tokio::task::JoinHandle<()>>,
    exec: HostExec,
    #[cfg(feature = "workspace-transfer")]
    workspace_portal: Arc<crate::workspace_host::PortalHost>,
    #[cfg(feature = "workspace-transfer")]
    workspace_revocations: Option<sdk::enrollment::Revocations>,
    // Own the local target through background task shutdown.
    _local_exec: Option<crate::messaging::execution::target::LocalTarget>,
}

impl RunningHost {
    async fn activate(
        config: &Config,
        peer: HostPeer,
        exec: HostExec,
    ) -> std::result::Result<Self, ManagedFailure> {
        let HostPeer {
            peer: EnrolledPeer { runtime, server },
            node_secret,
            node_id,
            root,
            remote_audit,
            #[cfg(feature = "workspace-transfer")]
            workspace_portal,
            ..
        } = peer;
        let server = Arc::new(server);
        let node = server.node().clone();
        let admission = aster_exec::native_authority::NativeAdmission::new(&server);
        let Some(enrollment) = admission
            .as_ref()
            .map(|admission| admission.enrollment().clone())
        else {
            #[cfg(feature = "workspace-transfer")]
            workspace_portal.shutdown().await;
            let _ = close_host_owners(None, remote_audit, server, runtime).await;
            return Err(ManagedFailure::Stop("the host node is not enrolled".into()));
        };
        let composed = async {
            let messaging =
                open_host_messaging(config, root, &node_id, &node, &node_secret).await?;
            let v1_messaging = messaging.as_ref().map(|messaging| messaging.host.clone());
            let (local_exec, local_exec_diagnostic) = open_host_launch_target(
                config,
                admission.as_ref(),
                root,
                messaging.as_ref().map(|messaging| &messaging.grant),
            )
            .await;
            let owner_invites =
                open_owner_invites(config, &node, &enrollment, root, &node_secret).await?;
            let surface = exec.surface(
                #[cfg(feature = "workspace-transfer")]
                config,
                &enrollment,
                #[cfg(feature = "workspace-transfer")]
                &workspace_portal,
                v1_messaging.as_ref(),
                owner_invites,
            )?;
            server.activate(surface).await?;
            // Bind before a local request can dial or the scheduler can run.
            let endpoint = messaging
                .as_ref()
                .map(MessagingServices::bind)
                .transpose()
                .map_err(|error| ManagedFailure::from(error.to_string()))?;
            Ok::<_, ManagedFailure>((
                messaging,
                v1_messaging,
                local_exec,
                local_exec_diagnostic,
                endpoint,
            ))
        }
        .await;
        let (messaging, v1_messaging, local_exec, local_exec_diagnostic, messaging_socket) =
            match composed {
                Ok(composed) => composed,
                Err(failure) => {
                    #[cfg(feature = "workspace-transfer")]
                    workspace_portal.shutdown().await;
                    let _ = close_host_owners(None, remote_audit, server, runtime).await;
                    return Err(failure);
                }
            };
        // The processing scheduler reconciles retained work before claiming.
        // Without a launch target it reports launching blocked while live-session
        // notification keeps running.
        let processing = MessagingProcessing::start(
            v1_messaging.clone(),
            local_exec.as_ref().map(|target| target.handle()).as_ref(),
            messaging_socket,
        );
        if let (Some(host), Some((reason, restart))) = (&v1_messaging, &local_exec_diagnostic) {
            crate::messaging::execution::target::report_blocked(host, reason, *restart);
        }
        // Each consumer of the node's revocations takes its own receiver.
        #[cfg(feature = "workspace-transfer")]
        let workspace_revocations = enrollment.revocations();
        let local_exec_maintenance = local_exec
            .as_ref()
            .map(|target| target.spawn_maintenance(enrollment.revocations()));
        if let Some(diagnostic) = &processing.handle.blocked {
            tracing::warn!(target: "aster::exec", %diagnostic, "automatic messaging processing blocked");
        } else if let Some(diagnostic) = &processing.handle.launch_blocked {
            tracing::warn!(target: "aster::exec", %diagnostic, "automatic session launching blocked; live-session notification continues");
        }
        let messaging_tasks = processing.start_forwarding(
            messaging.map(|messaging| messaging.peer_link),
            Some(crate::service_startup::peer_events(&server)),
        );
        if let Some(diagnostic) = &messaging_tasks.forwarding.blocked {
            tracing::warn!(target: "aster::exec", %diagnostic, "messaging forwarding blocked");
        } else {
            tracing::info!(target: "aster::exec", "messaging forwarder started");
        }
        Ok(Self {
            runtime,
            node,
            enrollment,
            node_id,
            root,
            remote_audit,
            server,
            messaging: v1_messaging,
            messaging_tasks,
            local_exec_maintenance,
            exec,
            #[cfg(feature = "workspace-transfer")]
            workspace_portal,
            #[cfg(feature = "workspace-transfer")]
            workspace_revocations: Some(workspace_revocations),
            _local_exec: local_exec,
        })
    }

    async fn serve(
        mut self,
        config: &Config,
        direct_only: bool,
    ) -> std::result::Result<(), ManagedFailure> {
        let stopped = self.wait_for_stop(config, direct_only).await;
        let cleanup = self.close().await;
        if let Err(failure) = stopped {
            if let Err(error) = cleanup {
                tracing::error!(target: "aster::exec", %error, "host cleanup failed after stop");
            }
            return Err(failure);
        }
        cleanup
    }

    async fn wait_for_stop(
        &mut self,
        config: &Config,
        direct_only: bool,
    ) -> std::result::Result<(), ManagedFailure> {
        let Self {
            node,
            enrollment,
            node_id,
            root,
            server,
            messaging_tasks,
            exec,
            #[cfg(feature = "workspace-transfer")]
            workspace_portal,
            #[cfg(feature = "workspace-transfer")]
            workspace_revocations,
            ..
        } = self;
        let root = *root;
        let user_mode = config.user_supervisor.is_some();
        if config.standalone_policy {
            // This is public routing material, read over SSH; no credential is emitted.
            let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
            while node.addr().direct_addresses.is_empty() && tokio::time::Instant::now() < deadline
            {
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
            write_address(node, &config.state_directory)
                .map_err(|error| std::io::Error::other(error.message().to_string()))?;
        }
        tracing::info!(target: "aster::exec", node_id = %node_id, "ax execution host started");
        let refresh_interval = Duration::from_millis(config.reconcile_interval_ms);
        let mut terminate =
            tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())?;
        // Grants were read under the root this process started with. A root
        // rotation learned at runtime ends the process so it restarts under
        // the new root's namespaces, with no grant from the old root.
        let rotated = {
            let node = node.clone();
            async move {
                loop {
                    tokio::time::sleep(refresh_interval).await;
                    if root_changed(&node, root)? {
                        return Ok::<(), ManagedFailure>(());
                    }
                }
            }
        };
        // Serving ends on its own only when the node is shut down or the
        // server's poller exits; either is a failure the supervisor retries.
        let serving_ended = server.finished();
        let stopped: Option<ManagedFailure> = tokio::select! {
            result = async {
                #[cfg(feature = "workspace-transfer")]
                { workspace_portal.watch_enrollment(workspace_revocations.take()).await }
                #[cfg(not(feature = "workspace-transfer"))]
                std::future::pending::<anyhow::Result<()>>().await
            } => Some(ManagedFailure::Retry(format!("workspace enrollment monitor stopped: {result:?}"))),
            () = serving_ended => Some(ManagedFailure::Retry("RPC server stopped serving".into())),
            () = crate::release_feed::watch() => None,
            () = async {
                #[cfg(feature = "workspace-transfer")]
                {
                    let mut tick = tokio::time::interval(refresh_interval);
                    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
                    loop {
                        tick.tick().await;
                        if let Err(failure) = exec.workspace_runtime.reconcile().await {
                            tracing::warn!(target: "ax::workspace", code = ?failure.code, "Workspace reconciliation failed; ownership retained");
                        }
                    }
                }
                #[cfg(not(feature = "workspace-transfer"))]
                std::future::pending::<()>().await;
            } => Some(ManagedFailure::Retry("Workspace maintenance stopped".into())),
            result = async {
                if !config.standalone_policy { return std::future::pending::<aster_cli_kit::Result<()>>().await; }
                crate::credential_reload::watch(
                    node.clone(),
                    &config.credential_file,
                    !user_mode,
                    || write_address(node, &config.state_directory),
                )
                .await
            } => {
                if let Err(error) = result {
                    tracing::error!(
                        target: "aster::exec",
                        kind = ?error.kind(),
                        "credential refresh stopped"
                    );
                }
                Some(ManagedFailure::Retry("credential refresh stopped".into()))
            },
            result = tokio::signal::ctrl_c() => { result?; None },
            _ = terminate.recv() => None,
            result = rotated => Some(match result {
                Ok(()) => ManagedFailure::Restart("Exec root rotated; restarting under the new root".into()),
                Err(failure) => failure,
            }),
            stopped = messaging_tasks.stopped() => {
                Some(ManagedFailure::Retry(format!("{stopped} stopped; restarting the host")))
            },
            failure = exec.service.maintain(refresh_interval, enrollment.revocations()) => {
                tracing::error!(target: "aster::exec", code = ?failure.code, reason = %failure.safe_message, "Exec maintenance stopped");
                Some(ManagedFailure::Retry("Exec maintenance task stopped".into()))
            },
            () = async {
                if !direct_only {
                    std::future::pending::<()>().await
                } else {
                    // Serve direct-only until the next relay re-attempt.
                    tokio::time::sleep(DIRECT_ONLY_REATTEMPT_AFTER).await
                }
            } => Some(ManagedFailure::RetryWithRelays),
        };
        stopped.map_or(Ok(()), Err)
    }

    async fn close(self) -> std::result::Result<(), ManagedFailure> {
        let Self {
            runtime,
            remote_audit,
            server,
            messaging,
            messaging_tasks,
            local_exec_maintenance,
            _local_exec,
            #[cfg(feature = "workspace-transfer")]
            workspace_portal,
            ..
        } = self;
        if let Some(maintenance) = local_exec_maintenance {
            maintenance.abort();
            let _ = maintenance.await;
        }
        // The forwarder holds the server as its peer-event source until it
        // stops.
        messaging_tasks.shutdown().await;
        #[cfg(feature = "workspace-transfer")]
        workspace_portal.shutdown().await;
        close_host_owners(messaging, remote_audit, server, runtime).await
    }
}

fn root_changed(node: &sdk::Node, root: [u8; 32]) -> std::result::Result<bool, ManagedFailure> {
    let status = node
        .enrollment_status()
        .map_err(|error| ManagedFailure::Retry(format!("cannot observe trusted root: {error}")))?;
    Ok(status.trusted_root != root)
}

async fn close_audit(audit: Option<&sdk::audit_outbox::AuditOutbox>) -> Option<ManagedFailure> {
    let audit = audit?;
    let _ = audit.flush(Duration::from_millis(5_000)).await;
    audit.close().await.err().map(ManagedFailure::from)
}

/// Stop the host's owners in the composition's order, keeping the first
/// failure and carrying on: close the messaging store, withdraw the
/// application surface (new calls answer UNAVAILABLE), drain the server with
/// a zero grace (calls in flight end UNAVAILABLE `aster.draining`, as the
/// cabi host's drain did), flush and close the audit outbox once no handler
/// can submit, and close the shared runtime last.
async fn close_host_owners(
    messaging: Option<crate::messaging::v1::host::V1MessagingHost>,
    audit: Option<sdk::audit_outbox::AuditOutbox>,
    server: Arc<sdk::rpc::AsterServer>,
    runtime: sdk::composition::SharedRuntime,
) -> std::result::Result<(), ManagedFailure> {
    let mut failure: Option<ManagedFailure> = None;
    if let Some(host) = messaging
        && let Err(error) = host.close().await
    {
        failure.get_or_insert_with(|| error.into());
    }
    let _ = server.deactivate().await;
    if let Err(error) = crate::service_startup::drain_server(server).await {
        failure.get_or_insert_with(|| error.into());
    }
    if let Some(error) = close_audit(audit.as_ref()).await {
        failure.get_or_insert(error);
    }
    runtime.close().await;
    failure.map_or(Ok(()), Err)
}

fn write_address(node: &sdk::Node, directory: &std::path::Path) -> aster_cli_kit::Result<()> {
    let record = super::routing_record(node).map_err(|error| {
        aster_cli_kit::Error::new(aster_cli_kit::ErrorKind::Unavailable, error.to_string())
    })?;
    let temp = directory.join(format!("address.tmp-{}", uuid::Uuid::new_v4().simple()));
    use std::os::unix::fs::OpenOptionsExt;
    let mut file = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&temp)?;
    use std::io::Write;
    file.write_all(&serde_json::to_vec(&record)?)?;
    file.sync_all()?;
    std::fs::rename(temp, directory.join("address.json"))?;
    Ok(())
}
