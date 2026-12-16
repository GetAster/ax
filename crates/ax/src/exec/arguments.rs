//! Argument definitions for Exec commands.

use super::{grants, setup, wait};
use clap::Subcommand;

#[derive(Debug, Subcommand)]
pub(crate) enum ExecCommand {
    /// List saved nodes in the selected profile (no network discovery)
    Nodes {
        /// Check reachability and execution readiness within a total ten-second budget
        #[arg(long)]
        refresh: bool,
    },
    /// Inspect a node and its authorized execution targets without launching a job
    Info {
        /// Remote node ID or a saved local node name
        node: String,
    },
    /// Save a local name for a node ID (does not enroll or grant access)
    Alias {
        /// Local name to save the node under
        name: String,
        /// Node ID the name resolves to
        node: String,
    },
    /// List locally recorded jobs for this caller and exact local working directory
    #[command(name = "ls", alias = "list")]
    List {
        /// Include jobs from every local working directory for this caller node
        #[arg(short = 'a', long)]
        all: bool,
        /// Refresh remote status within a total ten-second budget; preserve cached data on failure
        #[arg(long)]
        refresh: bool,
    },
    /// Print the existing profile caller node ID without generating a key
    Whoami,
    /// Validate an owner-provisioned Linux installation and print safe next steps
    #[command(hide = true)]
    Setup(setup::SetupArgs),
    /// Durably publish a root-authored active Exec grant in the pinned policy namespace
    #[command(hide = true)]
    Grant(grants::PublishArgs),
    /// Durably publish a root-authored revoked Exec grant (never delete the record)
    #[command(hide = true)]
    Revoke(grants::PublishArgs),
    /// Check authenticated remote target readiness without launching a job
    Check {
        /// Remote host: node ID or saved name
        #[arg(long = "host", alias = "node")]
        node: String,
        /// Remote target name
        #[arg(long)]
        target: String,
    },
    /// Discover authorized targets on a remote node
    Targets {
        /// Remote host: node ID or saved name
        #[arg(long = "host", alias = "node")]
        node: String,
    },
    /// Inspect the target's effective execution guarantees
    Capabilities {
        /// Remote host: node ID or saved name
        #[arg(long = "host", alias = "node")]
        node: String,
        /// Remote target name
        target: String,
    },
    /// Submit exact executable arguments (no implicit shell)
    Run {
        /// Remote host: node ID or saved name
        #[arg(long = "host", alias = "node")]
        node: String,
        /// Remote target name
        #[arg(long)]
        target: Option<String>,
        /// Directory on the runner the command starts in
        #[arg(long)]
        cwd: Option<String>,
        /// Execution profile the target applies
        #[arg(long)]
        execution_profile: Option<String>,
        /// Caller-chosen request UUID (an exact retry reuses it)
        #[arg(long)]
        request_id: Option<String>,
        /// Synchronize this local directory before submitting the command;
        /// the transfer channel for files larger than the 1 MiB stdin limit
        #[cfg(feature = "workspace-transfer")]
        #[arg(long, id = "transfer_workspace", value_name = "DIRECTORY", conflicts_with_all = ["on_behalf_of", "print_request_digest"])]
        workspace: Option<std::path::PathBuf>,
        /// Read bounded stdin to EOF (1 MiB limit) and include it in the
        /// immutable request; move files with `ax workspace push`, not stdin
        #[arg(long)]
        stdin: bool,
        /// Execution deadline in milliseconds (a hard kill)
        #[arg(long)]
        timeout_ms: Option<u64>,
        /// Follow output until terminal; default submission returns immediately
        #[arg(long, conflicts_with = "detach")]
        follow: bool,
        /// Stop waiting after this long without new output; the job keeps running
        #[arg(long, value_name = "DURATION", value_parser = wait::parse_duration, conflicts_with = "detach")]
        output_idle: Option<std::time::Duration>,
        /// Return immediately (compatibility flag; this is already the default)
        #[arg(long)]
        detach: bool,
        /// With --follow or --output-idle, print only the last N output lines
        /// and a closing status line when the wait ends
        #[arg(long, value_name = "N", value_parser = clap::value_parser!(u32).range(1..), conflicts_with = "detach")]
        tail: Option<u32>,
        /// Submit under another principal's grant with this action chain file
        #[arg(long, value_name = "FILE", requires = "principal")]
        on_behalf_of: Option<std::path::PathBuf>,
        /// The principal (64 hex characters) the action chain is rooted at
        #[arg(long, requires = "on_behalf_of")]
        principal: Option<String>,
        /// Print the request digest an action chain can bind, then exit
        /// without submitting; pass the same --request-id when submitting
        #[arg(long)]
        print_request_digest: bool,
        /// Exact executable and arguments, one element each (no shell)
        #[arg(required = true, trailing_var_arg = true)]
        command: Vec<String>,
    },
    /// Recover a job's status as one line of text; --json for the record
    Status {
        /// Remote host: node ID or saved name
        #[arg(long = "host", alias = "node")]
        node: Option<String>,
        /// Remote target name
        #[arg(long)]
        target: Option<String>,
        /// Job ID from the submission receipt
        job: String,
    },
    /// Read retained output as text; --json for the page record
    #[command(alias = "logs")]
    Output {
        /// Remote host: node ID or saved name
        #[arg(long = "host", alias = "node")]
        node: Option<String>,
        /// Remote target name
        #[arg(long)]
        target: Option<String>,
        /// Job ID from the submission receipt
        job: String,
        /// Sequence cursor from the previous output page
        #[arg(long, default_value_t = 0)]
        cursor: u64,
        /// Print the last N lines of retained output and a closing status line
        #[arg(long, value_name = "N", value_parser = clap::value_parser!(u32).range(1..), conflicts_with = "cursor")]
        tail: Option<u32>,
    },
    /// Request cancellation; inspect status to establish termination
    Cancel {
        /// Remote host: node ID or saved name
        #[arg(long = "host", alias = "node")]
        node: Option<String>,
        /// Remote target name
        #[arg(long)]
        target: Option<String>,
        /// Job ID from the submission receipt
        job: String,
    },
    /// Follow output as text until terminal; --json for the event stream
    #[command(alias = "wait")]
    Watch {
        /// Remote host: node ID or saved name
        #[arg(long = "host", alias = "node")]
        node: Option<String>,
        /// Remote target name
        #[arg(long)]
        target: Option<String>,
        /// Job ID from the submission receipt
        job: String,
        /// Sequence cursor from the previous output page
        #[arg(long, default_value_t = 0)]
        cursor: u64,
        /// Stop waiting after this long without new output; the job keeps running
        #[arg(long, value_name = "DURATION", value_parser = wait::parse_duration)]
        output_idle: Option<std::time::Duration>,
        /// Print only the last N output lines and a closing status line when
        /// the wait ends
        #[arg(long, value_name = "N", value_parser = clap::value_parser!(u32).range(1..), conflicts_with = "cursor")]
        tail: Option<u32>,
    },
    /// Local connection broker diagnostics and lifecycle
    #[command(hide = true, subcommand)]
    Daemon(DaemonCommand),
}
#[derive(Debug, Subcommand)]
pub(crate) enum DaemonCommand {
    Status,
    Stop,
    Restart,
    #[command(hide = true)]
    Foreground,
}
