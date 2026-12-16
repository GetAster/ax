//! Local Exec target for supervised messaging startup.
//!
//! A messaging host launches a mailbox's harness through this target once the
//! owner has enabled launching for that mailbox. The node is not a remote Exec
//! target through this service: the only admitted caller is the node itself,
//! and the service is never registered on an RPC surface.
//!
//! Authority is the root-signed registration grant the host verifies before
//! it serves any mailbox, the same record the Windows host composes its launch
//! target from. Each launch is further gated by the owner-signed mailbox
//! policy. No profile setting, owner root secret or published grant is
//! involved, so a host that can serve mailboxes can launch for them.
//! Composition fails closed: an unusable grant, platform supervisor or state
//! directory leaves the target blocked with a diagnostic while ordinary
//! messaging keeps running.

use aster_diagnostics::Result;
use aster_exec::{
    authorization::LocalCeilingV1,
    contract::{
        AvailableProfileV1, DescendantScopeV1, FilesystemGuaranteeV1, GuaranteesV1,
        MAX_OUTPUT_BYTES, MAX_STDIN_BYTES, NetworkGuaranteeV1, OUTPUT_RETENTION_MS, PathFlavorV1,
        REQUEST_RETENTION_MS, ResourceLimitsV1, RestartSurvivalV1, TargetCapabilitiesV1,
        TargetEnvironmentV1, TargetOsV1,
    },
    policy::{ExecGrantV1, ExecOperationV1, GrantStatusV1, parse_node_id},
    service::LocalPrincipalAdmission,
};
use std::{
    io::Write,
    os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt, PermissionsExt},
    path::{Path, PathBuf},
    sync::Arc,
};

use aster_exec::compose::LocalServiceSpec;

/// A composed local target: one authorized service, its principal and its
/// target identity. The service keeps running processes supervised by the
/// platform, not by this process. The processing layer reads the identity when
/// it constructs the execution driver; the host keeps the target alive and
/// reports readiness.
pub struct LocalTarget {
    /// Exec service that owns launch admission and supervision.
    pub service: Arc<aster_exec::service::ExecService>,
    /// Authenticated local caller used for launches.
    pub caller: String,
    /// Identifier of the local Exec target.
    pub target: String,
}

impl LocalTarget {
    pub(crate) fn backend(&self) -> crate::messaging::execution::LocalExecBackend {
        crate::messaging::execution::LocalExecBackend::new(
            self.service.clone(),
            self.caller.clone(),
            self.target.clone(),
        )
        .expect("the local caller identity was validated at composition")
    }

    /// The handle the processing scheduler launches through.
    pub fn handle(&self) -> crate::messaging::execution::LocalTargetHandle {
        crate::messaging::execution::LocalTargetHandle {
            backend: Arc::new(self.backend()),
            caller: self.caller.clone(),
            target: self.target.clone(),
        }
    }

    /// Re-read admission and grant state on a fixed cadence, and apply the
    /// server's revocations as they arrive; without it cached authority
    /// would expire after the freshness window. `revocations` is this
    /// target's own receiver (`Enrollment::revocations`): every consumer on
    /// the node takes its own, so a broker that also composes workspace
    /// access gives each its own receiver.
    pub fn spawn_maintenance(
        &self,
        revocations: ax_runtime::sdk::enrollment::Revocations,
    ) -> tokio::task::JoinHandle<()> {
        let service = self.service.clone();
        tokio::spawn(async move {
            let failure = service.maintain(REFRESH, revocations).await;
            tracing::error!(target: "aster::exec", code = ?failure.code, reason = %failure.safe_message, "local Exec maintenance stopped");
        })
    }
}

/// Local Exec authority must be re-read well inside `AUTHORITY_FRESHNESS`.
const REFRESH: std::time::Duration = std::time::Duration::from_secs(10);

/// Report why this daemon composed no launch target. The processing
/// scheduler knows only that none was supplied; owner-facing status shows
/// this concrete reason instead. Composition runs once, at startup, so a
/// reason that can be fixed names `restart`, the command that retries it.
pub fn report_blocked(
    host: &crate::messaging::v1::host::V1MessagingHost,
    reason: &str,
    restart: Option<&str>,
) {
    let reason = match restart {
        Some(restart) => format!(
            "{reason}; launching is checked when ax starts, so after fixing this restart it with `{restart}`"
        ),
        None => reason.to_owned(),
    };
    host.set_launch_availability(crate::messaging::v1::local::LaunchAvailability::Blocked {
        reason,
    });
}

/// What a host supplies to launch for its own mailboxes: the trust anchors it
/// already pins and the registration grant it already verified.
pub struct LaunchAuthority<'a> {
    /// The pinned owner root public key.
    pub root: [u8; 32],
    /// The enrollment audience this host's credential was issued for.
    pub audience: &'a str,
    /// The root-signed registration grant naming this node.
    pub grant: &'a crate::messaging::provisioning::SignedGrant,
}

/// Compose the local target with its private state in `directory`. The
/// target is the node of `admission` (the daemon server's node and
/// enrollment, `NativeAdmission::new(&server)`), and its local principal is
/// admitted through that enrollment. The error is a human-readable blocked
/// reason suitable for status output.
///
/// Keep `directory` short on macOS: each supervised job has a control socket
/// below it, and a Unix socket path is limited to 104 bytes there.
pub async fn open(
    directory: &Path,
    admission: &aster_exec::native_authority::NativeAdmission,
    authority: &LaunchAuthority<'_>,
) -> std::result::Result<LocalTarget, String> {
    open_inner(directory, admission, authority, None).await
}

/// Test composition seam: use a caller-supplied supervisor executable instead
/// of the wrapper that re-executes this binary. The lib test binary is not the
/// `ax` executable the production wrapper re-enters.
#[cfg(feature = "test-support")]
pub async fn open_with_supervisor(
    directory: &Path,
    admission: &aster_exec::native_authority::NativeAdmission,
    authority: &LaunchAuthority<'_>,
    supervisor: PathBuf,
) -> std::result::Result<LocalTarget, String> {
    open_inner(directory, admission, authority, Some(supervisor)).await
}

async fn open_inner(
    directory: &Path,
    admission: &aster_exec::native_authority::NativeAdmission,
    authority: &LaunchAuthority<'_>,
    supervisor: Option<PathBuf>,
) -> std::result::Result<LocalTarget, String> {
    if !directory.is_absolute() {
        return Err("local execution state directory is not absolute".into());
    }
    let target = admission.node().id().as_str().to_owned();
    let principal = parse_node_id(&target)
        .ok_or_else(|| "node identity is not a canonical node id".to_string())?;
    // The grant is re-authenticated here rather than trusted from the caller:
    // only an active root-signed grant naming this node produces a target.
    crate::messaging::provisioning::validate(authority.grant, authority.root, principal, None)
        .map_err(|error| format!("registration grant unavailable: {error}"))?;
    let account_alias = os_account_alias();
    private_dir(directory).map_err(|error| error.to_string())?;
    for child in ["jobs", "audit"] {
        private_dir(&directory.join(child)).map_err(|error| error.to_string())?;
    }
    let audit = Arc::new(
        crate::local_audit::LocalAudit::open(&directory.join("audit"))
            .map_err(|error| format!("local Exec audit unavailable: {error}"))?,
    );
    let ceiling = LocalCeilingV1 {
        version: 1,
        target_id: target.clone(),
        account_alias: account_alias.clone(),
        default_profile: "open".into(),
        enabled_profiles: ["open".to_string()].into(),
        // Every operation the supervised driver uses carries its own grant
        // entry; watch includes output, which is not interchangeable with
        // repeated status checks.
        enabled_operations: ExecOperationV1::ALL.into(),
        cwd_roots: vec!["/".into()],
        max_timeout_ms: 0,
        max_output_bytes: MAX_OUTPUT_BYTES,
        denied_callers: Default::default(),
        credential_scopes: false,
    };
    let guarantees = local_guarantees(&account_alias);
    let caps = local_capabilities(&target, &account_alias, guarantees.clone());
    let runtime = platform_runtime(directory, caps, guarantees, supervisor)
        .map_err(|error| format!("local Exec runtime unavailable: {error}"))?;
    let service = aster_exec::compose::compose_local(LocalServiceSpec {
        ceiling,
        enrollment: Arc::new(LocalPrincipalAdmission::new(admission.clone(), principal)),
        principal,
        grant: launch_grant(authority, &target, &account_alias),
        audit,
        runtime,
        ledger_path: directory.join("requests.redb"),
    })
    .map_err(|error| format!("local Exec service unavailable: {error}"))?;
    // Reconcile retained jobs before calling the target ready. A failure is
    // reported but does not remove the endpoint used for diagnostics.
    if let Err(failure) = service.reconcile_policy().await {
        tracing::warn!(target: "aster::exec", code = ?failure.code, "local Exec startup reconciliation failed");
    }
    // Report the target ready only after the authorized capability probe says
    // the platform supervisor can actually launch jobs. A blocked backend is
    // a concrete diagnostic, never an implicit unsupervised fallback.
    let caller_identity = aster_exec::service::ExecCaller::node(target.clone())
        .map_err(|failure| failure.safe_message)?;
    match service
        .capabilities(
            &caller_identity,
            &aster_exec::contract::TargetRefV1 {
                target_id: target.clone(),
            },
        )
        .await
    {
        Ok(caps) if caps.backend_ready => {}
        Ok(caps) => {
            return Err(caps
                .unavailable_reason
                .unwrap_or_else(|| "local execution backend is not ready".into()));
        }
        Err(failure) => {
            return Err(format!(
                "local execution admission probe failed: {}",
                failure.safe_message
            ));
        }
    }
    Ok(LocalTarget {
        service: Arc::new(service),
        caller: target.clone(),
        target,
    })
}

/// The in-memory Exec grant for the node's own launches, bounded by the same
/// ceiling the service applies. It exists only while the verified registration
/// grant does and is never stored or published.
fn launch_grant(authority: &LaunchAuthority<'_>, node: &str, account_alias: &str) -> ExecGrantV1 {
    ExecGrantV1 {
        version: 1,
        issuer: hex::encode(authority.root),
        audience: authority.audience.into(),
        caller: node.into(),
        target: node.into(),
        revision: 1,
        issued_at: aster_exec::unix_millis() / 1000,
        not_before: None,
        expires_at: None,
        status: GrantStatusV1::Active,
        account_alias: account_alias.into(),
        profiles: vec!["open".into()],
        operations: ExecOperationV1::ALL.to_vec(),
        cwd_roots: vec!["/".into()],
        max_timeout_ms: 0,
        max_output_bytes: MAX_OUTPUT_BYTES,
        cancel_on_revocation: true,
        reauthorizes_revision: None,
        require_request_digest: false,
    }
}

fn private_dir(path: &Path) -> std::io::Result<()> {
    std::fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(path)?;
    let metadata = std::fs::symlink_metadata(path)?;
    if !metadata.is_dir()
        || metadata.uid() != crate::platform::euid()
        || metadata.mode() & 0o077 != 0
    {
        return Err(std::io::Error::other(
            "local execution state must be a private directory owned by this user",
        ));
    }
    Ok(())
}

fn valid_alias(alias: &str) -> bool {
    !alias.is_empty()
        && alias.len() <= 64
        && alias
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-' || byte == b'_')
}

/// The OS account name, or a stable fallback when it is not a grant-compatible
/// alias. The same account must produce the same alias across restarts.
fn os_account_alias() -> String {
    use std::ffi::CStr;
    // SAFETY: zeroing a POD passwd struct is sound, and getpwuid_r fully
    // overwrites the fields it reports before the null checks read them.
    let mut record: libc::passwd = unsafe { std::mem::zeroed() };
    let mut found: *mut libc::passwd = std::ptr::null_mut();
    let mut buffer = vec![0u8; 16 * 1024];
    // SAFETY: the record, buffer and found out-parameters are valid for
    // the call, and the buffer stays alive until the returned pointer is
    // consumed below.
    let code = unsafe {
        libc::getpwuid_r(
            libc::geteuid(),
            &mut record,
            buffer.as_mut_ptr().cast(),
            buffer.len(),
            &mut found,
        )
    };
    if code == 0 && !found.is_null() && !record.pw_name.is_null() {
        // SAFETY: the pointer was checked non-null and belongs to the
        // passwd record, whose buffer stays alive for this scope;
        // getpwuid_r NUL-terminates the name it reports.
        let name = unsafe { CStr::from_ptr(record.pw_name) }
            .to_string_lossy()
            .into_owned();
        if valid_alias(&name) {
            return name;
        }
    }
    "owner".into()
}

fn local_guarantees(account_alias: &str) -> GuaranteesV1 {
    GuaranteesV1 {
        profile: "open".into(),
        provider: if cfg!(target_os = "macos") {
            "macos-launchd-process-group"
        } else {
            "linux-systemd-user-cgroup-v2"
        }
        .into(),
        network: NetworkGuaranteeV1::Inherited,
        proxy_id: None,
        filesystem: FilesystemGuaranteeV1::Inherited,
        filesystem_policy_id: None,
        execution_identity: account_alias.into(),
        resource_limits: ResourceLimitsV1 {
            cpu_millis_per_second: None,
            memory_bytes: None,
            processes: None,
            file_bytes: None,
        },
        descendant_scope: if cfg!(target_os = "macos") {
            DescendantScopeV1::ProcessGroupBestEffort
        } else {
            DescendantScopeV1::Cgroup
        },
        restart_survival: RestartSurvivalV1::ApiRestart,
    }
}

fn local_capabilities(
    target: &str,
    account_alias: &str,
    guarantees: GuaranteesV1,
) -> TargetCapabilitiesV1 {
    TargetCapabilitiesV1 {
        target_id: target.into(),
        node_id: target.to_string(),
        os: if cfg!(target_os = "macos") {
            TargetOsV1::Macos
        } else {
            TargetOsV1::Linux
        },
        architecture: std::env::consts::ARCH.into(),
        environment: TargetEnvironmentV1::Native,
        path_flavor: PathFlavorV1::Posix,
        account_alias: account_alias.into(),
        os_principal: account_alias.into(),
        profiles: vec![AvailableProfileV1 {
            id: "open".into(),
            guarantees,
        }],
        adapters: vec![],
        runner_version: Some(crate::VERSION.into()),
        max_execution_timeout_ms: 0,
        max_output_bytes: MAX_OUTPUT_BYTES,
        max_stdin_bytes: MAX_STDIN_BYTES as u64,
        request_retention_ms: REQUEST_RETENTION_MS,
        output_retention_ms: OUTPUT_RETENTION_MS,
        backend_ready: false,
        unavailable_reason: None,
    }
}

/// A wrapper that runs the platform supervisor from this same binary. The
/// deployed host installs the same `internal user-supervisor` entry point.
fn supervisor_wrapper(directory: &Path) -> Result<PathBuf> {
    let path = directory.join("supervisor");
    let executable = std::fs::canonicalize(std::env::current_exe()?)?;
    let quoted = executable.to_string_lossy().replace('\'', "'\\''");
    let text = format!("#!/bin/sh\nexec '{quoted}' internal user-supervisor \"$@\"\n");
    if std::fs::read_to_string(&path).is_ok_and(|existing| existing == text) {
        let metadata = std::fs::symlink_metadata(&path)?;
        if metadata.is_file()
            && metadata.uid() == crate::platform::euid()
            && metadata.mode() & 0o022 == 0
            && metadata.mode() & 0o111 != 0
        {
            return Ok(path);
        }
    }
    let temp = directory.join(format!(".supervisor-{}", uuid::Uuid::new_v4().simple()));
    {
        let mut file = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o700)
            .open(&temp)?;
        file.write_all(text.as_bytes())?;
        file.sync_all()?;
    }
    std::fs::set_permissions(&temp, std::fs::Permissions::from_mode(0o700))?;
    std::fs::rename(&temp, &path)?;
    std::fs::File::open(directory)?.sync_all()?;
    Ok(path)
}

#[cfg(target_os = "macos")]
fn platform_runtime(
    directory: &Path,
    caps: TargetCapabilitiesV1,
    guarantees: GuaranteesV1,
    supervisor: Option<PathBuf>,
) -> Result<Arc<dyn aster_exec::service::ExecRuntime>> {
    let supervisor = match supervisor {
        Some(supervisor) => supervisor,
        None => supervisor_wrapper(directory)?,
    };
    // A launched harness reads its credentials from the login keychain, which
    // only a job in the account's login session can read. Without a login
    // session the capability probe reports the target blocked.
    let runtime = aster_exec::macos_runtime::MacosRuntime::open_in(
        directory.join("jobs"),
        supervisor,
        caps,
        guarantees,
        aster_exec::macos_runtime::MacosSession::Login,
    )?;
    Ok(Arc::new(runtime))
}

#[cfg(target_os = "linux")]
fn platform_runtime(
    directory: &Path,
    caps: TargetCapabilitiesV1,
    guarantees: GuaranteesV1,
    supervisor: Option<PathBuf>,
) -> Result<Arc<dyn aster_exec::service::ExecRuntime>> {
    let supervisor = match supervisor {
        Some(supervisor) => supervisor,
        None => supervisor_wrapper(directory)?,
    };
    let backend = aster_exec::linux_helper::UserBackend::open_with_sudo_policy(
        directory.join("jobs"),
        supervisor,
        guarantees.resource_limits.clone(),
        false,
    )?;
    Ok(Arc::new(aster_exec::linux_adapter::LinuxRuntime {
        user_backend: Some(Arc::new(backend)),
        socket: directory.join("unused-helper.sock"),
        target_capabilities: caps,
        guarantees,
    }))
}

#[cfg(not(any(target_os = "macos", target_os = "linux")))]
fn platform_runtime(
    _: &Path,
    _: TargetCapabilitiesV1,
    _: GuaranteesV1,
    _: Option<PathBuf>,
) -> Result<Arc<dyn aster_exec::service::ExecRuntime>> {
    Err(aster_diagnostics::Error::new(
        aster_diagnostics::ErrorKind::Unavailable,
        "the local Exec launch target requires macOS or Linux supervision",
    ))
}
