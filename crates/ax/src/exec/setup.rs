//! Idempotent owner preflight: validates existing files; never invokes sudo or
//! installs/starts a service implicitly.
#[cfg(target_os = "linux")]
use crate::exec_protocol::identity;
#[cfg(target_os = "linux")]
use crate::files::read_bounded as bounded;
use aster_cli_kit::{Error, ErrorKind, Result};
use clap::Args;
#[cfg(target_os = "linux")]
use serde::Deserialize;
#[cfg(target_os = "linux")]
use serde_json::Value;
#[cfg(target_os = "linux")]
use serde_json::json;
#[cfg(target_os = "linux")]
use std::path::Path;
use std::path::PathBuf;
#[cfg(target_os = "linux")]
use std::time::{SystemTime, UNIX_EPOCH};
#[derive(Debug, Args)]
pub(crate) struct SetupArgs {
    /// Existing root-owned server JSON configuration
    #[arg(long, default_value = "/etc/ax/server.json")]
    server_config: PathBuf,
    /// Existing root-owned privileged helper JSON configuration
    #[arg(long, default_value = "/etc/ax/helper.json")]
    helper_config: PathBuf,
    /// Explicit unprivileged API service UID
    #[arg(long)]
    api_uid: u32,
    /// Explicit dedicated payload UID, distinct from API and root
    #[arg(long)]
    payload_uid: u32,
    /// Server binary path to record in the configuration
    #[arg(long, default_value = "/usr/local/bin/ax")]
    server_bin: PathBuf,
    /// Privileged helper binary path to record in the configuration
    #[arg(long, default_value = "/usr/local/bin/ax")]
    helper_bin: PathBuf,
    /// Supervisor binary path to record in the configuration
    #[arg(long, default_value = "/usr/local/libexec/ax-supervisor")]
    supervisor_bin: PathBuf,
}
#[cfg(target_os = "linux")]
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
#[derive(Deserialize)]
struct ServerConfig {
    state_directory: PathBuf,
    root_public_key: String,
    policy_namespace: String,
    audience: String,
    /// A deployment no longer writes a read ticket; an older
    /// configuration that still carries one is read and validated.
    #[serde(default)]
    policy_read_ticket_file: Option<PathBuf>,
    credential_file: PathBuf,
    helper_socket: PathBuf,
    ceiling: aster_exec::authorization::LocalCeilingV1,
    resource_limits: aster_exec::contract::ResourceLimitsV1,
    audit: Value,
    reconcile_interval_ms: u64,
    #[serde(default)]
    standalone_policy: bool,
    #[serde(default)]
    local_audit_directory: Option<PathBuf>,
}
#[cfg(target_os = "linux")]
#[derive(Deserialize)]
struct HelperConfig {
    socket: PathBuf,
    state_root: PathBuf,
    supervisor: PathBuf,
    systemd_run: PathBuf,
    api_uid: u32,
    api_gid: u32,
    payload_uid: u32,
    payload_gid: u32,
    payload_groups: Vec<u32>,
    resource_limits: aster_exec::contract::ResourceLimitsV1,
}
#[cfg(target_os = "linux")]
fn owner_file(path: &Path, expected_uid: u32, secret: bool) -> Result<()> {
    use std::os::unix::fs::MetadataExt;
    let metadata = std::fs::symlink_metadata(path)?;
    if !metadata.is_file()
        || metadata.uid() != expected_uid
        || metadata.mode() & if secret { 0o077 } else { 0o027 } != 0
    {
        return Err(Error::new(
            ErrorKind::Denied,
            format!(
                "{} must be a regular file owned by UID {expected_uid}, mode {} or stricter",
                path.display(),
                if secret { "0600" } else { "0640" }
            ),
        ));
    }
    Ok(())
}
#[cfg(target_os = "linux")]
fn executable(path: &Path) -> Result<()> {
    use std::os::unix::fs::MetadataExt;
    if !path.is_absolute() {
        return Err(Error::usage("installed executable paths must be absolute"));
    }
    for component in path.ancestors() {
        let meta = std::fs::symlink_metadata(component)?;
        let managed_launcher =
            component == path && meta.file_type().is_symlink() && meta.uid() == 0;
        if !managed_launcher
            && (meta.file_type().is_symlink() || meta.uid() != 0 || meta.mode() & 0o022 != 0)
        {
            return Err(Error::new(
                ErrorKind::Denied,
                format!(
                    "{} and executable ancestors must be root-owned, nonsymlink and not writable by group/others",
                    path.display()
                ),
            ));
        }
    }
    let resolved = path.canonicalize()?;
    for component in resolved.ancestors() {
        let meta = std::fs::symlink_metadata(component)?;
        if meta.uid() != 0 || meta.mode() & 0o022 != 0 || meta.file_type().is_symlink() {
            return Err(Error::new(
                ErrorKind::Denied,
                "resolved executable and ancestors must be root-owned and not writable by group/others",
            ));
        }
    }
    let meta = std::fs::metadata(resolved)?;
    if !meta.is_file() || meta.mode() & 0o111 == 0 {
        return Err(Error::usage(format!(
            "{} is not an executable file",
            path.display()
        )));
    }
    Ok(())
}
#[cfg(target_os = "linux")]
fn validate_unit_paths(
    socket: &std::path::Path,
    state_root: &std::path::Path,
    api_state: &std::path::Path,
) -> Result<()> {
    if socket.parent() != Some(std::path::Path::new("/run/ax"))
        || state_root != std::path::Path::new("/var/lib/ax-helper")
        || api_state != std::path::Path::new("/var/lib/ax")
    {
        return Err(Error::usage(
            "paths must match the shipped systemd units: helper socket within /run/ax, helper state_root /var/lib/ax-helper, API state_directory /var/lib/ax; customize and review the units separately for other layouts",
        ));
    }
    Ok(())
}

/// Read and validate a retained policy read ticket: it must be a read
/// capability for the pinned fleet namespace. Deployments no longer write one
/// and only retained configurations can supply one.
#[cfg(target_os = "linux")]
fn validate_policy_ticket(path: &Path, namespace: &str) -> Result<()> {
    let ticket_text = String::from_utf8(bounded(path, 65536, false)?)?;
    // aster_root_record kind document_ticket: read without joining.
    let ticket = ax_runtime::sdk::authority::inspect_doc_ticket(ticket_text.trim())?;
    if ticket.namespace.to_bytes() != identity(namespace)? || !ticket.read_only {
        return Err(Error::usage(
            "policy ticket must be read-only and match the pinned namespace",
        ));
    }
    Ok(())
}
#[cfg(target_os = "linux")]
pub(crate) fn run(ctx: &aster_cli_kit::Ctx, args: SetupArgs) -> Result<()> {
    use std::os::unix::fs::MetadataExt;
    if crate::platform::euid() != 0 {
        return Err(Error::new(
            ErrorKind::Denied,
            "setup preflight must run as the machine owner (root) to inspect installed credentials; this command does not invoke sudo",
        ));
    }
    if args.api_uid == 0 || args.payload_uid == 0 || args.api_uid == args.payload_uid {
        return Err(Error::usage(
            "API and payload UIDs must be distinct non-root accounts",
        ));
    }
    // Enrollment judges credential validity and peer clocks against this
    // clock; the server refuses to start without NTP discipline.
    // aster_root_record kind local_clock. Only a reported unsynchronized
    // clock refuses; an unknown status passes, as before.
    if ax_runtime::sdk::authority::local_clock_synchronization()?
        == ax_runtime::sdk::enrollment::ClockSynchronization::Unsynchronized
    {
        return Err(Error::new(
            ErrorKind::Denied,
            "the system clock is not NTP-synchronized; enable time sync first (for example `systemctl enable --now systemd-timesyncd`, or keep chronyd running)",
        ));
    }
    owner_file(&args.server_config, 0, false)?;
    owner_file(&args.helper_config, 0, true)?;
    let server: ServerConfig =
        serde_json::from_slice(&bounded(&args.server_config, 65536, false)?)?;
    let helper: HelperConfig = serde_json::from_slice(&bounded(&args.helper_config, 65536, true)?)?;
    validate_unit_paths(&helper.socket, &helper.state_root, &server.state_directory)?;
    if helper.api_gid == 0
        || helper.payload_gid == 0
        || helper.api_gid == helper.payload_gid
        || helper.payload_groups.contains(&0)
        || helper.payload_groups.contains(&helper.api_gid)
    {
        return Err(Error::usage(
            "API and payload GIDs must be distinct nonzero groups; payload supplementary groups must exclude root and the API group",
        ));
    }
    if helper.api_uid != args.api_uid
        || helper.payload_uid != args.payload_uid
        || helper.socket != server.helper_socket
        || helper.supervisor != args.supervisor_bin
        || helper.resource_limits != server.resource_limits
    {
        return Err(Error::usage(
            "helper accounts, socket, supervisor path and resource limits must match the explicit setup choices and server configuration",
        ));
    }
    for path in [
        &args.server_bin,
        &args.helper_bin,
        &args.supervisor_bin,
        &helper.systemd_run,
    ] {
        executable(path)?;
    }
    for path in [
        &server.state_directory,
        &helper.state_root,
        &server.helper_socket,
    ] {
        if !path.is_absolute() {
            return Err(Error::usage(
                "state and control socket paths must be absolute",
            ));
        }
    }
    if !(200..=2000).contains(&server.reconcile_interval_ms)
        || server.ceiling.version != 1
        || server.ceiling.default_profile != "open"
        || server.ceiling.enabled_profiles != ["open".to_string()].into()
        || server.ceiling.cwd_roots.is_empty()
        || server
            .ceiling
            .cwd_roots
            .iter()
            .any(|p| !p.is_absolute() || !p.is_dir())
        || server.ceiling.max_output_bytes == 0
        || server.ceiling.max_output_bytes > aster_exec::contract::MAX_OUTPUT_BYTES
    {
        return Err(Error::usage(
            "invalid Linux open-profile ceiling, working directories, limits or reconciliation interval",
        ));
    }
    let audit = server.local_audit_directory.as_deref().or_else(|| {
        server
            .audit
            .get("directory")
            .and_then(Value::as_str)
            .map(Path::new)
    });
    if let Some(audit) = audit {
        if audit
            .components()
            .any(|part| matches!(part, std::path::Component::ParentDir))
            || !audit.starts_with(&server.state_directory)
        {
            return Err(Error::usage(
                "audit directory must be within API state directory",
            ));
        }
        if server.local_audit_directory.is_some()
            && (!server.standalone_policy || audit != server.state_directory.join("audit"))
        {
            return Err(Error::usage("invalid standalone audit path"));
        }
    }
    let key = server.state_directory.join("node.key");
    owner_file(&key, args.api_uid, true)?;
    let state = std::fs::symlink_metadata(&server.state_directory)?;
    if !state.is_dir() || state.uid() != args.api_uid || state.mode() & 0o077 != 0 {
        return Err(Error::new(
            ErrorKind::Denied,
            "API state directory must be owned by its UID with mode 0700",
        ));
    }
    let node_secret =
        aster_keystore::RootSecret::from_hex(&String::from_utf8(bounded(&key, 128, false)?)?)?;
    let target = node_secret.public_key_hex();
    if target != server.ceiling.target_id {
        return Err(Error::usage(
            "persistent node key does not match the ceiling target ID",
        ));
    }
    owner_file(&server.credential_file, 0, false)?;
    let credential = String::from_utf8(bounded(&server.credential_file, 65536, false)?)?;
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|_| Error::usage("invalid system clock"))?
        .as_secs();
    // Offline chain authority only (GAP-6): the server re-checks admission.
    ax_runtime::sdk::enrollment::verify_credential_offline(
        &ax_runtime::sdk::enrollment::OfflineVerification {
            root: identity(&server.root_public_key)?,
            audience: &server.audience,
            chain: credential.trim(),
            subject: identity(&target)?,
            now,
        },
    )?;
    // A deployment no longer writes a read ticket. Validate one only when
    // an older configuration still carries it, so the new deploy shape parses
    // and passes while a pre-16 ticket keeps its read-only/namespace check.
    if let Some(ticket) = &server.policy_read_ticket_file {
        owner_file(ticket, 0, false)?;
        validate_policy_ticket(ticket, &server.policy_namespace)?;
    }
    if !Path::new("/sys/fs/cgroup/cgroup.controllers").is_file()
        || !Path::new("/run/systemd/system").is_dir()
    {
        return Err(Error::new(
            ErrorKind::Unavailable,
            "Linux unified cgroup v2 and a running systemd are required",
        ));
    }
    ctx.emit_value(&json!({"configuration_preflight_passed":true,"target_id":target,"api_uid":args.api_uid,"payload_uid":args.payload_uid,"exec_ready":false,"next_steps":["Install the reviewed root-owned systemd units with the configured accounts and executable paths","Start ax-helper.service and ax.service using the machine owner's service manager","Publish the exact-root Exec grant and sync policy, then run ax exec check and a diagnostic job"],"note":"No files changed and no services started. Preflight does not prove remote grant acceptance, helper reachability, audit delivery or payload termination."}))?;
    Ok(())
}
#[cfg(not(target_os = "linux"))]
pub(crate) fn run(_: &aster_cli_kit::Ctx, _: SetupArgs) -> Result<()> {
    Err(Error::new(
        ErrorKind::Unavailable,
        "Exec setup preflight supports Linux systemd/cgroup v2 targets only",
    ))
}
