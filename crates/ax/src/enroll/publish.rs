//! CLI arguments for publishing fleet records.

use aster_cli_kit::{Ctx, Result};
use clap::Args;
use std::path::PathBuf;

#[derive(Debug, Args)]
pub(crate) struct FleetArgs {
    /// Fleet namespace public ID (64 lowercase hex characters)
    #[arg(long)]
    pub fleet_namespace: String,
    /// Owner-only file containing the fleet namespace write secret (64 hex characters)
    #[arg(long, value_name = "FILE")]
    pub fleet_secret_file: PathBuf,
    /// Fleet audience; records name it and verifiers pin it
    #[arg(long)]
    pub audience: String,
    /// Policy replica to reconcile with before writing and deliver to after:
    /// its `aster1…` address (as the server prints it), `<node id>@<ip:port>[,<ip:port>…]`,
    /// or a node id (dialled at the profile's `exec_direct_addresses` for it, else
    /// found by discovery); repeatable
    #[arg(long, required = true)]
    pub peer: Vec<String>,
}

pub(super) async fn start_session(
    ctx: &Ctx,
    fleet: &FleetArgs,
) -> Result<crate::enrollment_publish::Session> {
    crate::enrollment_publish::Session::start_as(
        ctx,
        &fleet.fleet_namespace,
        &fleet.audience,
        &fleet.peer,
        None,
    )
    .await
}
