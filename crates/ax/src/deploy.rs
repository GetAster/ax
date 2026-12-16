//! SSH is a bootstrap transport. Ordinary Exec continues to use Aster directly.
mod arguments;
mod artifact;
pub(crate) mod bootstrap;
mod connectivity;
mod handlers;
mod progress;
mod provision;
pub(crate) mod services;
mod ssh;
pub(crate) mod undeploy;
mod views;
mod wsl;

pub(crate) use arguments::DeployCommand;
pub(crate) use handlers::{
    Forgotten, claim_runner_destination, deployed_runner, forget_runner, run, validate_runner_name,
};

use arguments::{SshArgs, SshConnection};
use aster_cli_kit::{Ctx, Error, ErrorKind, Report, Result};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
#[cfg(unix)]
use ssh::windows_exec_readiness;
use ssh::{Probe, marker, powershell_stdin, probe, protocol, ps_literal, quote, ssh, ssh_error};
use std::{
    path::{Path, PathBuf},
    time::Duration,
};
use views::Deployment;

use handlers::{journal_binding_matches, validate_destination};
use ssh::RemoteInstall;

/// Per-stage completion for a deployment. A failure returns the same object
/// (in the error details) so a caller can see exactly how far the deployment
/// got instead of only "remote outcome unverified".
#[derive(Clone, Copy, Debug, Default, Deserialize, Serialize, PartialEq, Eq)]
struct Stages {
    installation: bool,
    host_startup: bool,
    authenticated_connectivity: bool,
    authorization: bool,
    successful_execution: bool,
}

impl Stages {
    fn all() -> Self {
        Self {
            installation: true,
            host_startup: true,
            authenticated_connectivity: true,
            authorization: true,
            successful_execution: true,
        }
    }
}
