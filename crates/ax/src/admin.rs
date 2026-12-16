//! Optional owner identity setup, shared with first deployment.
use aster_cli_kit::{Ctx, Report, Result, out::Styler};
use clap::Subcommand;
use serde::Serialize;

pub(crate) mod nodes;

#[derive(Debug, Subcommand)]
pub(crate) enum AdminCommand {
    /// Create or reuse the profile's root and local node identities
    Setup,
    /// Inspect locally retained message routing state
    Status {
        /// Only the record for this message ID
        id: Option<String>,
        /// Include terminal records, not only outstanding ones
        #[arg(long)]
        all: bool,
    },
    /// Cancel a retained message; acknowledgement may remain pending
    Cancel {
        /// Message ID from send or status
        id: String,
    },
    /// Send a signed message as this profile’s owner root
    // The owner always sends as the root identity; `--from` (a local agent
    // sender) belongs to `ax send` and is refused here, so it is not offered.
    #[command(mut_arg("agent", |arg| arg.hide(true)))]
    Send(Box<crate::messaging_cli::SendArgs>),
    /// Discard every queued unfetched message in one mailbox, as this
    /// profile's owner root
    // The same addressing as `ax admin send` and the same owner authority;
    // `--from` does not apply. No destination opens the host/session picker.
    Clear {
        /// Local agent name or HOST/AGENT
        recipient: Option<String>,
    },
    /// Let mail start a harness session for a mailbox, here or on HOST
    #[command(subcommand)]
    Processing(crate::messaging_cli::processing::ProcessingCommand),
    /// Retire or rename the nodes this profile deployed
    #[command(subcommand)]
    Nodes(nodes::NodesCommand),
}

#[derive(Serialize)]
struct Setup {
    profile: String,
    root_pubkey: String,
    node_id: String,
}

impl Report for Setup {
    fn human(&self, _style: Styler) -> String {
        format!(
            "profile `{}`\n  root public key  {}\n  local node id    {}\nBack up the root key: `ax key root export --out <FILE>`, kept offline.",
            self.profile, self.root_pubkey, self.node_id
        )
    }
}

pub(crate) async fn run(ctx: &Ctx, command: AdminCommand) -> Result<()> {
    match command {
        AdminCommand::Status { id, all } => crate::messaging_cli::owner_status(ctx, id, all).await,
        AdminCommand::Cancel { id } => crate::messaging_cli::owner_cancel(ctx, id).await,
        AdminCommand::Send(args) => crate::messaging_cli::send(ctx, *args, true).await,
        AdminCommand::Clear { recipient } => {
            crate::messaging_cli::clear::run(ctx, recipient.as_deref()).await
        }
        AdminCommand::Processing(command) => {
            crate::messaging_cli::processing::run(ctx, command).await
        }
        AdminCommand::Nodes(command) => nodes::run(ctx, command).await,
        AdminCommand::Setup => {
            let identities = crate::identity_bootstrap::initialize(ctx)?;
            crate::deploy::bootstrap::prepare_owner_transport(ctx)?;
            ctx.emit(&Setup {
                profile: identities.profile,
                root_pubkey: identities.root.public_key_hex(),
                node_id: identities.node.public_key_hex(),
            })
        }
    }
}
