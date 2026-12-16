//! The deployed host service: the long-lived process a deployed machine runs
//! to serve its owner (`ax serve`; macOS deployments use the managed-host
//! entry point). It owns everything on the deployed node — the native Exec
//! service, the v1 messaging store and endpoint, the workspace-transfer
//! service and the enrollment issuer — and this module also carries the
//! privileged helper and job supervisor entry points (`ax internal …`) the
//! service starts as separate processes. It is a distinct process role from
//! the owner-side broker, which stays on the owner's machine and reaches
//! this service over the transport.
use aster_cli_kit::{Error, ErrorKind, Result};
use clap::Subcommand;
#[cfg(any(target_os = "linux", target_os = "macos"))]
use std::path::Path;
use std::path::PathBuf;

#[cfg(any(target_os = "linux", target_os = "macos"))]
mod unix;
#[cfg(target_os = "windows")]
pub(crate) mod windows;

/// The public routing record a deployed host publishes as `address.json`:
/// its node address, relay URL, direct addresses and enrollment credential
/// expiry. The owner's deployment publisher reads it over SSH and requires
/// the expiry to match the credential it just issued. A lapsed credential is
/// not presented, so the node holds none; a registered host keeps running on
/// its root registration and publishes a null expiry.
fn routing_record(node: &ax_runtime::sdk::Node) -> ax_runtime::sdk::Result<serde_json::Value> {
    let addr = node.addr();
    let expires = node
        .credential()?
        .map(|credential| credential.evidence().expires_at);
    Ok(serde_json::json!({
        "node_id": addr.node_id.as_str(),
        "relay_url": addr.relay_url,
        "direct_addresses": addr.direct_addresses,
        "enrollment_expires_at": expires,
    }))
}
#[derive(Debug, Subcommand)]
pub(crate) enum InternalCommand {
    /// Privileged helper configuration file
    Helper {
        /// Configuration file
        config: PathBuf,
    },
    #[cfg(target_os = "macos")]
    /// Managed host configuration file
    ManagedHost {
        /// Configuration file
        #[arg(long)]
        config: PathBuf,
    },
    /// Supervisor spec file
    Supervisor {
        /// Spec file
        spec: PathBuf,
    },
    /// User-mode supervisor spec file
    UserSupervisor {
        /// Spec file
        spec: PathBuf,
    },
    /// One detached Windows Exec job supervisor. Started by the messaging
    /// backend; never a user-facing command.
    #[cfg(target_os = "windows")]
    WindowsSupervisor {
        /// Supervisor spec file
        #[arg(long)]
        spec: PathBuf,
    },
    /// Validate the deployed configuration exactly as host startup would,
    /// without binding sockets or starting services. `ax update` runs the
    /// incoming binary's check before switching the launcher, so an update
    /// never installs a version that cannot start on this node's config.
    /// With `--deploy` the check accepts the one refusal the deployment's
    /// Configure step migrates (the deployment-owned policy read ticket);
    /// install.sh passes it only when Configure follows the switch — the
    /// updater and `--install-only` do not.
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    ConfigCheck {
        /// Deployed configuration file
        #[arg(long, value_name = "FILE")]
        config: PathBuf,
        /// Accept the one deployment-migration refusal (Configure must follow)
        #[arg(long)]
        deploy: bool,
    },
    /// Hidden Linux-only command for `ax messaging reset` on system
    /// deployments: print the privileged helper's job census as one JSON line
    /// on stdout. Root runs it as the service account via `runuser`, because
    /// the helper answers only its API account and the host load refuses
    /// uid 0.
    #[cfg(target_os = "linux")]
    ExecEnumerate {
        /// Privileged-helper configuration file
        #[arg(long, value_name = "FILE")]
        config: PathBuf,
    },
    /// Hidden host-side step of `ax admin processing HOST/AGENT`: print the
    /// unsigned facts the owner signs against (this host's root and node, the
    /// mailbox key and the workspace selection's allowlist) as JSON.
    ProcessingFacts {
        /// Local agent name
        agent: String,
    },
    /// Hidden host-side step of `ax admin processing HOST/AGENT`: read one
    /// signed owner request as JSON on stdin, submit it to this host's
    /// messaging endpoint and print the result as JSON.
    ProcessingSubmit,
    /// Hidden host-side step of `ax admin clear HOST/AGENT`: print the
    /// unsigned facts the owner signs against (this host's root and node and
    /// the mailbox key) as JSON.
    ClearFacts {
        /// Local agent name
        agent: String,
    },
    /// Hidden host-side step of `ax admin clear HOST/AGENT`: read one signed
    /// owner clear request as JSON on stdin, submit it to this host's
    /// messaging endpoint and print the result as JSON.
    ClearSubmit,
    /// Place the ax agent skill in each installed harness's skill folder and
    /// print what was done. The installer and `ax update` run it with the
    /// new release; every outcome, including a skip, exits 0.
    Skill,
    /// The Claude Code hook waiter: read the hook input on stdin, wait for
    /// an ax notice for this interactive session, print it on stdout and
    /// exit 10. Every other outcome exits 0 and prints nothing on stdout.
    SessionWait {
        /// Harness that runs the hook; only `claude` waits
        #[arg(long)]
        harness: String,
    },
    /// The Claude Code session-start context hook: read the hook input on
    /// stdin and, when mailboxes of the workspace are attached to this
    /// interactive session, print one line saying so for the session's
    /// context. Every other outcome prints nothing. Always exits 0.
    SessionContext {
        /// Harness that runs the hook; only `claude` prints
        #[arg(long)]
        harness: String,
    },
}

pub(crate) async fn serve(config: PathBuf) -> Result<()> {
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    return unix::run(config)
        .await
        .map_err(|e| Error::new(ErrorKind::Failure, e.to_string()));
    // On Windows the host owns the v1 messaging store and serves the local
    // named-pipe endpoint. When the configuration's transport mode is `true`
    // it also serves enrolled peers, the native Windows Exec v1 runner, and
    // forwarding over the aster transport. Built-in harness endpoints remain
    // reported as blocked in their own diagnostics.
    #[cfg(target_os = "windows")]
    return windows::run(config).await;
    #[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "windows")))]
    {
        let _ = config;
        Err(Error::new(
            ErrorKind::Unavailable,
            "the native ax execution host requires Linux, macOS or Windows",
        ))
    }
}

#[cfg(target_os = "macos")]
pub(crate) async fn managed(config: PathBuf) -> Result<()> {
    unix::run_managed(config)
        .await
        .map_err(|error| Error::new(ErrorKind::Failure, error.to_string()))
}

pub(crate) fn internal(command: &InternalCommand) -> Result<()> {
    #[cfg(target_os = "linux")]
    {
        match command {
            InternalCommand::Helper { config } => {
                let bytes = root_file(config, 65536)?;
                let config: aster_exec::linux_helper::HelperConfig =
                    serde_json::from_slice(&bytes)?;
                config.serve()?;
            }
            InternalCommand::UserSupervisor { spec } => {
                let bytes = aster_exec_user_spec(spec)?;
                aster_exec::linux_supervisor::run_user(serde_json::from_slice(&bytes)?)?;
            }
            InternalCommand::Supervisor { spec } => {
                let bytes = root_file(spec, aster_exec::contract::MAX_LOCAL_MESSAGE_BYTES as u64)?;
                let spec: aster_exec::linux_supervisor::SupervisorSpecV1 =
                    serde_json::from_slice(&bytes)?;
                aster_exec::linux_supervisor::run(spec)?;
            }
            InternalCommand::ConfigCheck { config, deploy } => {
                unix::check_config(config, *deploy)?;
            }
            InternalCommand::ExecEnumerate { config } => {
                unix::enumerate_jobs(config)
                    .map_err(|error| Error::new(ErrorKind::Failure, error.to_string()))?;
            }
            InternalCommand::ProcessingFacts { .. }
            | InternalCommand::ProcessingSubmit
            | InternalCommand::ClearFacts { .. }
            | InternalCommand::ClearSubmit
            | InternalCommand::Skill
            | InternalCommand::SessionWait { .. }
            | InternalCommand::SessionContext { .. } => {
                return Err(Error::new(
                    ErrorKind::Failure,
                    "processing helpers and skill placement run on the async command path",
                ));
            }
        }
        Ok(())
    }
    #[cfg(target_os = "macos")]
    {
        match command {
            InternalCommand::UserSupervisor { spec } => {
                let bytes = aster_exec_user_spec(spec)?;
                aster_exec::macos_supervisor::run(serde_json::from_slice(&bytes)?)?;
                Ok(())
            }
            InternalCommand::ConfigCheck { config, deploy } => {
                unix::check_config(config, *deploy)?;
                Ok(())
            }
            _ => Err(Error::new(
                ErrorKind::Unavailable,
                "macOS supports the user supervisor and configuration check; privileged Linux runtime commands are unavailable",
            )),
        }
    }
    #[cfg(target_os = "windows")]
    {
        match command {
            InternalCommand::WindowsSupervisor { spec } => {
                crate::messaging::execution::windows::supervisor::run(spec.clone())
            }
            _ => Err(Error::new(
                ErrorKind::Unavailable,
                "this internal runtime command is not available on Windows",
            )),
        }
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "windows")))]
    {
        let _ = command;
        Err(Error::new(
            ErrorKind::Unavailable,
            "ax privileged runtime currently requires Linux",
        ))
    }
}

#[cfg(target_os = "linux")]
fn root_file(path: &Path, limit: u64) -> Result<Vec<u8>> {
    use std::{
        io::Read,
        os::unix::fs::{MetadataExt, OpenOptionsExt},
    };
    let file = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW)
        .open(path)?;
    let metadata = file.metadata()?;
    if !metadata.is_file() || metadata.uid() != 0 || metadata.mode() & 0o077 != 0 {
        return Err(Error::new(
            ErrorKind::Denied,
            "runtime specification must be a root-owned private regular file",
        ));
    }
    let mut bytes = Vec::new();
    file.take(limit + 1).read_to_end(&mut bytes)?;
    if bytes.len() as u64 > limit {
        return Err(Error::usage("runtime specification exceeds size limit"));
    }
    Ok(bytes)
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
fn aster_exec_user_spec(path: &Path) -> Result<Vec<u8>> {
    use std::{
        io::Read,
        os::unix::fs::{MetadataExt, OpenOptionsExt},
    };
    let uid = crate::platform::euid();
    let file = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)?;
    let meta = file.metadata()?;
    let limit = aster_exec::contract::MAX_LOCAL_MESSAGE_BYTES as u64;
    if uid == 0
        || !meta.is_file()
        || meta.uid() != uid
        || meta.mode() & 0o077 != 0
        || meta.len() > limit
    {
        return Err(Error::new(
            ErrorKind::Denied,
            "user job specification must be private and owned by this non-root user",
        ));
    }
    let mut bytes = Vec::new();
    file.take(limit + 1).read_to_end(&mut bytes)?;
    if bytes.len() as u64 > limit {
        return Err(Error::usage("job specification exceeds size limit"));
    }
    Ok(bytes)
}
