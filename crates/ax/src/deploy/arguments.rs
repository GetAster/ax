//! Argument definitions for deployment commands.

use clap::{Args, Subcommand};
use std::path::PathBuf;

#[derive(Debug, Subcommand)]
pub(crate) enum DeployCommand {
    /// Detect a host and install ax (user scope by default)
    Ssh(SshArgs),
    /// List deployment attempts for this profile and local workspace
    #[command(name = "ls", alias = "list")]
    List {
        /// Include every workspace in the selected profile
        #[arg(short = 'a', long)]
        all: bool,
    },
    /// Package this native executable with a checksum manifest in a new directory
    Bundle {
        /// New directory to create with the executable and manifest
        #[arg(long, value_name = "NEW_DIR")]
        out: PathBuf,
    },
    #[command(hide = true)]
    InstalledReport(InstalledArgs),
    #[command(hide = true)]
    PrepareRunner {
        /// Deployment attempt marker from the install transfer
        #[arg(long)]
        marker: String,
        /// User-mode deployment
        #[arg(long)]
        user: bool,
        /// Linux system-mode job account; ignored on Windows, where the SSH
        /// account is always the runner account
        #[arg(long)]
        run_as: Option<String>,
    },
    #[command(hide = true)]
    ConfigureRunner {
        /// Deployment attempt marker from the install transfer
        #[arg(long)]
        marker: String,
        /// User-mode deployment
        #[arg(long)]
        user: bool,
    },
    #[command(hide = true)]
    StartHost {
        /// Deployment attempt marker from the install transfer
        #[arg(long)]
        marker: String,
        /// User-mode deployment
        #[arg(long)]
        user: bool,
    },
    #[command(hide = true)]
    RunnerAddress {
        /// Deployment attempt marker from the install transfer
        #[arg(long)]
        marker: String,
        /// User-mode deployment
        #[arg(long)]
        user: bool,
    },
}

#[derive(Debug, Args)]
pub(crate) struct SshArgs {
    #[command(flatten)]
    pub(super) connection: SshConnection,
    /// Install machine-wide on Linux using root or noninteractive sudo
    #[arg(long)]
    pub(super) system: bool,
    /// Probe and show an installation plan without writing remote files
    #[arg(long)]
    pub(super) plan: bool,
    /// Hide deployment progress; still print the final result or error
    #[arg(long)]
    pub(super) quiet: bool,
    /// Trusted local bundle manifest for unpublished builds or offline deployment
    #[arg(long, value_name = "MANIFEST")]
    pub(super) bundle: Option<PathBuf>,
    /// Back up and replace an unmanaged user-installed ax launcher
    #[arg(long)]
    pub(super) replace: bool,
    /// Job account for Linux system mode (defaults to the SSH account, never
    /// root; ignored on Windows, where the SSH account is always used)
    #[arg(long, requires = "system")]
    pub(super) run_as: Option<String>,
    /// Saved local runner name (defaults to the SSH destination)
    #[arg(long)]
    pub(super) name: Option<String>,
    /// Transfer/register only, preserving existing configuration and credentials
    #[arg(long)]
    pub(super) install_only: bool,
    /// Allow admission scopes to authorize Exec (new runners: true; existing: preserved)
    #[arg(long, value_name = "true|false", action = clap::ArgAction::Set, conflicts_with = "install_only")]
    pub(super) credential_scopes: Option<bool>,
}

#[derive(Debug, Args)]
pub(crate) struct SshConnection {
    /// OpenSSH destination or SSH-config host alias
    pub(super) destination: String,
    /// SSH port
    #[arg(short = 'p', long)]
    pub(super) port: Option<u16>,
    /// SSH identity file
    #[arg(short = 'i', long, value_name = "FILE")]
    pub(super) identity: Option<PathBuf>,
    /// SSH config file
    #[arg(short = 'F', long, value_name = "FILE")]
    pub(super) ssh_config: Option<PathBuf>,
    /// SSH jump destination
    #[arg(short = 'J', long, value_name = "DESTINATION")]
    pub(super) jump: Option<String>,
    /// Permit SSH's terminal authentication prompts (key/agent auth is default)
    #[arg(long)]
    pub(super) interactive: bool,
    /// Bound each SSH operation and runner-readiness wait, including transfer and verification
    #[arg(long, default_value_t = 120, value_parser = clap::value_parser!(u64).range(1..=3600))]
    pub(super) timeout: u64,
    /// OpenSSH executable to use
    #[arg(long, default_value = "ssh", value_name = "FILE")]
    pub(super) ssh_bin: PathBuf,
    /// Encode commands for a Windows OpenSSH dispatcher into WSL Bash
    #[arg(long)]
    pub(super) wsl_dispatcher: bool,
}

#[derive(Debug, Args)]
pub(crate) struct InstalledArgs {
    /// Deployment attempt marker from the install transfer
    #[arg(long)]
    pub(super) marker: String,
    /// Launcher path on the host
    #[arg(long)]
    pub(super) launcher: String,
    /// Installed binary path on the host
    #[arg(long)]
    pub(super) binary: String,
    /// Checksum of the installed binary
    #[arg(long)]
    pub(super) sha256: String,
    /// Whether the transfer changed the installation
    #[arg(long, value_parser = clap::value_parser!(bool), action = clap::ArgAction::Set)]
    pub(super) changed: bool,
    /// Backup path of a replaced launcher
    #[arg(long, default_value = "")]
    pub(super) backup: String,
    /// System-mode installation
    #[arg(long)]
    pub(super) system: bool,
    /// A launcher was replaced
    #[arg(long)]
    pub(super) replace: bool,
    /// Report without changing anything
    #[arg(long)]
    pub(super) check_only: bool,
}
