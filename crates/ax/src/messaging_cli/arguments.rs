//! Argument definitions for agent and message commands.

use super::contexts::ContextsCommand;
use clap::{Args, Subcommand};
use std::path::PathBuf;

#[derive(Debug, Subcommand)]
pub(crate) enum AgentCommand {
    /// Discover running Claude, Codex and adapter-harness (such as opencode) sessions on this host
    Sessions {
        /// Host whose sessions to list (default: this machine)
        host: Option<String>,
        /// Only sessions from this harness
        #[arg(long)]
        harness: Option<String>,
        /// Only sessions discovered under this context name (`default` selects
        /// the host's ambient configuration)
        #[arg(long)]
        context: Option<String>,
    },
    /// List local agent names, workspaces and session attachments
    List,
    /// Register harness configuration contexts for session discovery
    #[command(hide = true)]
    Contexts {
        #[command(subcommand)]
        command: ContextsCommand,
    },
    /// Install the executable-hook adapters ax ships (opencode)
    #[command(hide = true)]
    Adapters {
        #[command(subcommand)]
        command: crate::messaging_cli::adapters::AdaptersCommand,
    },
    /// Move an existing agent to another workspace without replacing its identity
    Move {
        /// Agent name to move
        name: String,
        /// New workspace directory
        #[arg(long)]
        workspace: PathBuf,
        /// Replace another session already attached to this mailbox
        #[arg(long)]
        takeover: bool,
    },
    /// Remove local messaging registration, retaining keys and messages
    Remove {
        /// Agent name to remove
        name: String,
    },
    /// Register this workspace's agent with the existing local node
    Setup {
        /// Mailbox name (default: `<directory>-<harness>`)
        #[arg(long)]
        name: Option<String>,
        /// Workspace directory for this mailbox
        #[arg(long)]
        workspace: Option<PathBuf>,
        /// Harness for this mailbox (normally detected from the current session)
        #[arg(long)]
        harness: Option<String>,
        /// Opaque live session id for a local executable-adapter harness
        #[arg(long)]
        session: Option<String>,
        /// Replace another session already attached to this mailbox
        #[arg(long)]
        takeover: bool,
    },
}

#[derive(Debug, Default, Args)]
pub(crate) struct SendArgs {
    /// Local agent name or HOST/AGENT
    pub recipient: Option<String>,
    /// Message text (positional form; one argument, quote it)
    pub text: Option<String>,
    /// Logical recipient workspace; does not require a running session
    #[arg(long)]
    pub destination_workspace: Option<PathBuf>,
    /// Destination machine: a saved host name, node ID or address
    #[arg(long)]
    pub host: Option<String>,
    /// Destination session UUID (session-directed form)
    #[arg(long)]
    pub session: Option<String>,
    /// Destination harness (session-directed form)
    #[arg(long)]
    pub harness: Option<String>,
    /// Message text for the explicit session-target form
    #[arg(long)]
    pub message: Option<String>,
    /// Sender workspace (default: current directory)
    #[arg(long)]
    pub workspace: Option<PathBuf>,
    /// Your local agent that sends; only needed when several agents share this workspace (the recipient is the first argument)
    #[arg(long = "from", value_name = "NAME")]
    pub agent: Option<String>,
}

#[derive(Debug, Args)]
pub(crate) struct ReplyArgs {
    /// Message ID to reply to (shown by inbox and fetch)
    pub id: String,
    /// Reply text
    pub text: String,
    /// Workspace whose mailbox replies (default: the mailbox the message was delivered to)
    #[arg(long)]
    pub workspace: Option<PathBuf>,
    /// Your local agent that sends the reply (default: the mailbox the message was delivered to; the message ID is the first argument)
    #[arg(long = "from", value_name = "NAME")]
    pub agent: Option<String>,
    /// The supervised attempt that launched this session, as its launch instructions name it (harness use); the host accepts the reply when that attempt is the mailbox's active run and holds the message
    #[arg(long)]
    pub attempt: Option<String>,
}

#[derive(Debug, Subcommand)]
pub(crate) enum MessagesCommand {
    /// Report the retained local status of a message
    Status {
        /// Message ID from send or the inbox
        id: String,
        /// Workspace whose mailbox holds the record
        #[arg(long)]
        workspace: Option<PathBuf>,
        /// Your own mailbox on this machine that holds the record; only needed when several agents share the workspace
        #[arg(long)]
        agent: Option<String>,
    },
    /// Recheck a retained message and wake sender-side forwarding
    Retry {
        /// Message ID from send or the inbox
        id: String,
        /// Workspace whose mailbox holds the record
        #[arg(long)]
        workspace: Option<PathBuf>,
        /// Your own mailbox on this machine that holds the record; only needed when several agents share the workspace
        #[arg(long)]
        agent: Option<String>,
    },
    /// Inspect only the selected local agent's inbox
    #[command(alias = "list")]
    Inbox {
        /// Workspace whose mailbox is inspected
        #[arg(long)]
        workspace: Option<PathBuf>,
        /// Your own mailbox on this machine to inspect; only needed when several agents share the workspace
        #[arg(long)]
        agent: Option<String>,
    },
    /// Fetch a local message and record pickup; repeat fetches return the same message
    Fetch {
        /// Message ID from the notification or the inbox
        id: String,
        /// Workspace whose mailbox holds the message (default: the mailbox the message was delivered to)
        #[arg(long)]
        workspace: Option<PathBuf>,
        /// Your own mailbox on this machine that received the message (default: the mailbox the message was delivered to)
        #[arg(long)]
        agent: Option<String>,
        /// Attribute pickup to this supervised attempt (harness use)
        #[arg(long)]
        attempt: Option<String>,
    },
    /// Stream durable lifecycle events; Ctrl-C stops the watch without touching retained state
    Watch {
        /// Only events for this message
        id: Option<String>,
        /// Resume after this event sequence (default: start at the current position)
        #[arg(long)]
        cursor: Option<u64>,
        /// Watch this agent's mailbox events instead of the owner's
        #[arg(long)]
        workspace: Option<PathBuf>,
        /// Your own mailbox on this machine to watch instead of the owner's; only needed when several agents share the workspace
        #[arg(long)]
        agent: Option<String>,
    },
}
