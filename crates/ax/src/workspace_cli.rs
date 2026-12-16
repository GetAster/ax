use crate::workspace_client::{self, PullOptions, PushOptions};
use aster_cli_kit::{Ctx, Result};
use clap::{Args, Subcommand};
use std::path::PathBuf;

#[derive(Debug, Subcommand)]
pub(crate) enum WorkspaceCommand {
    /// Configure workspace access for this profile's owner and runner
    Setup {
        /// Remote host: node ID or saved name
        #[arg(long = "host", alias = "node")]
        node: String,
    },
    /// Push selected files and wait for receiver verification
    Push(PushArgs),
    /// Pull selected runner files to the client and wait for verification
    Pull(PullArgs),
    /// Recover a retained transfer by ID
    Status {
        /// Remote host: node ID or saved name
        #[arg(long = "host", alias = "node")]
        node: String,
        /// Transfer ID from push or pull
        id: String,
    },
}
#[derive(Debug, Args)]
pub(crate) struct PushArgs {
    /// Remote host: node ID or saved name
    #[arg(long = "host", alias = "node")]
    pub node: String,
    /// Local source directory (default: current directory)
    #[arg(long, default_value = ".")]
    pub source: PathBuf,
    /// Remote directory on the runner to copy into
    #[arg(long)]
    pub to: String,
    /// Transfer ID from an earlier attempt to recover
    #[arg(long)]
    pub id: Option<String>,
    /// Select tracked working-tree files; otherwise auto-detect Git at the source root
    #[arg(long, conflicts_with = "directory")]
    pub git: bool,
    /// Select directory contents instead of Git tracked files
    #[arg(long)]
    pub directory: bool,
    /// Skip files matching this pattern; repeatable
    #[arg(long)]
    pub exclude: Vec<String>,
    /// Include only files matching this pattern; repeatable
    #[arg(long)]
    pub include: Vec<String>,
    /// Exact sensitive file path to permit
    #[arg(long)]
    pub allow_sensitive: Vec<String>,
    /// Delete tracked paths missing from the Git working tree
    #[arg(long)]
    pub delete: bool,
    /// Explicit source-absent relative path to delete remotely
    #[arg(long)]
    pub delete_path: Vec<String>,
    /// Show selection and destination changes without transferring
    #[arg(long)]
    pub dry_run: bool,
    /// Destination file-data durability; inputs remain verifiable in either mode
    #[arg(long, value_enum, default_value = "reconstructible")]
    pub durability: crate::workspace_host::TransferDurability,
}
#[derive(Debug, Args)]
pub(crate) struct PullArgs {
    /// Remote host: node ID or saved name
    #[arg(long = "host", alias = "node")]
    pub node: String,
    /// Absolute remote directory on the runner to copy from
    #[arg(long)]
    pub from: String,
    /// Local destination directory
    #[arg(long)]
    pub to: PathBuf,
    /// Transfer ID from an earlier attempt to recover
    #[arg(long)]
    pub id: Option<String>,
    /// Select tracked working-tree files; otherwise auto-detect Git at the remote source root
    #[arg(long, conflicts_with = "directory")]
    pub git: bool,
    /// Select directory contents instead of Git tracked files
    #[arg(long)]
    pub directory: bool,
    /// Skip files matching this pattern; repeatable
    #[arg(long)]
    pub exclude: Vec<String>,
    /// Include only files matching this pattern; repeatable
    #[arg(long)]
    pub include: Vec<String>,
    /// Exact sensitive file path to permit
    #[arg(long)]
    pub allow_sensitive: Vec<String>,
    /// Plan and verify without transferring
    #[arg(long)]
    pub dry_run: bool,
    /// Destination file-data durability; inputs remain verifiable in either mode
    #[arg(long, value_enum, default_value = "reconstructible")]
    pub durability: crate::workspace_host::TransferDurability,
}
pub(crate) async fn run(ctx: &Ctx, command: WorkspaceCommand) -> Result<()> {
    match command {
        WorkspaceCommand::Setup { node } => {
            ctx.emit_value(&workspace_client::setup(ctx, &node).await?)
        }
        WorkspaceCommand::Status { node, id } => {
            ctx.emit_value(&workspace_client::status(ctx, &node, &id).await?)
        }
        WorkspaceCommand::Push(args) => {
            let value = workspace_client::push(ctx, &args.into(), None).await?;
            ctx.emit_value(&value)
        }
        WorkspaceCommand::Pull(args) => {
            let value = workspace_client::pull(ctx, &args.into()).await?;
            ctx.emit_value(&value)
        }
    }
}

impl From<PushArgs> for PushOptions {
    fn from(args: PushArgs) -> Self {
        Self {
            node: args.node,
            source: args.source,
            to: args.to,
            id: args.id,
            git: args.git,
            directory: args.directory,
            exclude: args.exclude,
            include: args.include,
            allow_sensitive: args.allow_sensitive,
            delete: args.delete,
            delete_path: args.delete_path,
            dry_run: args.dry_run,
            durability: args.durability,
        }
    }
}

impl From<PullArgs> for PullOptions {
    fn from(args: PullArgs) -> Self {
        Self {
            node: args.node,
            from: args.from,
            to: args.to,
            id: args.id,
            git: args.git,
            directory: args.directory,
            exclude: args.exclude,
            include: args.include,
            allow_sensitive: args.allow_sensitive,
            dry_run: args.dry_run,
            durability: args.durability,
        }
    }
}
