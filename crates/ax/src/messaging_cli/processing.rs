//! `ax admin processing`: the owner's automatic-launch controls for one
//! mailbox, on this machine or on a deployed host.
//!
//! Every request is signed with the profile's root key on the owner machine;
//! the local socket account alone is not owner authority. A host needs three
//! unsigned facts before the owner can sign for it (its root and node, the
//! mailbox key and the allowlist in the agent's workspace selection), and it
//! submits the signed request to its own messaging endpoint. Both steps run
//! where the mailbox is: in process for this machine, and through the hidden
//! `ax internal processing-facts` / `processing-submit` helpers over Exec for
//! a deployed host. The two forms share every other function.

use crate::messaging::harness::visible;
use crate::messaging::keys::PublicKey;
use crate::messaging::local::{Endpoint, call};
use crate::messaging::v1::local::{
    LocalAgent, LocalOwnerOperation, LocalOwnerPayload, LocalOwnerRequest, LocalRequest,
    ProcessingPolicyView, StopProcessingResult,
};
use crate::messaging::v1::message::Author;
use crate::messaging::v1::records::{AllowedSender, MailboxKey, ResumePolicy, RetryLimits};
use crate::messaging_cli::claude_permissions::{ClaudeHooks, ClaudePermissions};
use crate::messaging_cli::codex_permissions::CodexPermissions;
use crate::messaging_cli::harness_permissions::HarnessPermissions;
use crate::messaging_cli::opencode_permissions::OpencodePermissions;
use crate::messaging_cli::{
    handlers::{endpoint, identity, key, resolve_host_node},
    views::hex_key,
};
use aster_cli_kit::{Ctx, Error, ErrorKind, Result};
use clap::Subcommand;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

/// Owner processing controls. AGENT is a local agent name, or HOST/AGENT for
/// a mailbox on a deployed host, as in `ax admin send`.
#[derive(Debug, Subcommand)]
pub(crate) enum ProcessingCommand {
    /// Show the policy, whether the host can launch sessions, and retries
    Show {
        /// Local agent name or HOST/AGENT
        agent: String,
    },
    /// Enable automatic session launching for a mailbox
    ///
    /// Notifying a live attached session about mail never depends on this.
    /// Only senders listed under `[[agents.NAME.allowed_senders]]` in the
    /// workspace's agent.ax.toml can start a session. The list is read when
    /// this command runs; run it again after changing the list. For a Claude
    /// mailbox it also allows `ax messages fetch`, `inbox` and `status` and
    /// `ax reply` in the workspace's `.claude/settings.local.json`; for a
    /// Codex mailbox it allows the fetch
    /// and reply commands in `.codex/rules/ax.rules` and trusts the workspace
    /// in `$CODEX_HOME/config.toml` when Codex does not trust it yet.
    Enable {
        /// Local agent name or HOST/AGENT
        agent: String,
        /// Program to launch for a built-in claude or codex harness instead of
        /// the one found on the launch PATH; no sender can supply one. An
        /// empty value clears it
        #[arg(long, value_name = "PATH")]
        executable: Option<String>,
        /// Session a launch starts: `fresh`, a new one every time (the
        /// default); `resume`, the previous session, or a new one when it is
        /// gone; `resume-only`, the previous session or nothing
        #[arg(long, value_enum)]
        session: Option<SessionChoice>,
        /// Model for launched sessions, passed to the harness as one argument
        /// (opencode spells it provider/model); no sender can supply one. An
        /// empty value clears it, leaving the harness's default
        #[arg(long, value_name = "NAME")]
        model: Option<String>,
        /// Total submitted attempts per message, including the initial one
        #[arg(long, value_parser = clap::value_parser!(u32).range(1..=100))]
        max_attempts: Option<u32>,
        /// First retry delay in milliseconds
        #[arg(long, value_parser = clap::value_parser!(u64).range(1..=604_800_000))]
        initial_delay_ms: Option<u64>,
        /// Retry delay cap in milliseconds
        #[arg(long, value_parser = clap::value_parser!(u64).range(1..=604_800_000))]
        max_delay_ms: Option<u64>,
        /// Jitter upper bound in percent (0-20)
        #[arg(long, value_parser = clap::value_parser!(u8).range(0..=20))]
        jitter_percent: Option<u8>,
        /// Elapsed retry budget in milliseconds
        #[arg(long, value_parser = clap::value_parser!(u64).range(1..=2_592_000_000))]
        budget_ms: Option<u64>,
    },
    /// Disable automatic session launching for a mailbox
    Disable {
        /// Local agent name or HOST/AGENT
        agent: String,
    },
    /// Suppress further automatic attempts; optionally cancel the whole run
    Stop {
        /// Local agent name or HOST/AGENT
        agent: String,
        /// Explicitly cancel the whole supervised job, not one message
        #[arg(long)]
        cancel_run: bool,
    },
}

/// `--session`: which session a launch starts.
#[derive(Debug, Clone, Copy, clap::ValueEnum)]
pub(crate) enum SessionChoice {
    Fresh,
    Resume,
    ResumeOnly,
}

impl From<SessionChoice> for ResumePolicy {
    fn from(choice: SessionChoice) -> Self {
        match choice {
            SessionChoice::Fresh => Self::Fresh,
            SessionChoice::Resume => Self::ResumePrevious,
            SessionChoice::ResumeOnly => Self::ResumeOnly,
        }
    }
}

impl ProcessingCommand {
    fn recipient(&self) -> &str {
        match self {
            Self::Show { agent }
            | Self::Enable { agent, .. }
            | Self::Disable { agent }
            | Self::Stop { agent, .. } => agent,
        }
    }
}

/// What the owner needs from a host before it can sign a request for one of
/// its mailboxes. Unsigned: the owner checks the root and node itself.
#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct ProcessingFacts {
    root: PublicKey,
    node: PublicKey,
    agent: PublicKey,
    /// The workspace selection's allowlist, read on the host.
    allowed_senders: Vec<AllowedSender>,
}

/// The host's answer to one submitted owner request.
#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Submitted {
    result: Value,
    /// Present after a successful enable of a Claude mailbox.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    claude_permissions: Option<ClaudePermissions>,
    /// Present after a successful enable of a Codex mailbox.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    codex_permissions: Option<CodexPermissions>,
    /// Present after a successful enable of an opencode mailbox.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    opencode_permissions: Option<OpencodePermissions>,
    /// The Claude hook outcome of an enable answered on this machine. It is
    /// not part of the answer a deployed host prints: the owner and host may
    /// run different versions, and this record refuses unknown fields.
    #[serde(skip)]
    claude_hooks: Option<ClaudeHooks>,
}

/// Where a request is answered: this machine's endpoint, or a deployed host
/// reached over Exec.
enum Host {
    Local(Endpoint),
    Remote { node: String },
}

impl Host {
    async fn facts(&self, ctx: &Ctx, agent: &str) -> Result<ProcessingFacts> {
        match self {
            Self::Local(endpoint) => host_facts(endpoint, agent).await,
            Self::Remote { node } => {
                remote(ctx, node, &["internal", "processing-facts", agent], None).await
            }
        }
    }

    async fn submit(&self, ctx: &Ctx, request: LocalOwnerRequest) -> Result<Submitted> {
        match self {
            Self::Local(endpoint) => host_submit(endpoint, request).await,
            Self::Remote { node } => {
                remote(
                    ctx,
                    node,
                    &["internal", "processing-submit"],
                    Some(serde_json::to_vec(&request)?),
                )
                .await
            }
        }
    }
}

/// Run one hidden helper with the host's own `ax` and parse its JSON output.
/// The bare name resolves on the job's PATH, which starts with the deployed
/// launcher's directory.
async fn remote<T: serde::de::DeserializeOwned>(
    ctx: &Ctx,
    node: &str,
    args: &[&str],
    stdin: Option<Vec<u8>>,
) -> Result<T> {
    super::remote_helper::run(ctx, node, args, stdin, "the host's ax predates remote processing control; run `ax update` on the host or redeploy it").await
}

/// Host side: the unsigned facts for one local agent name.
pub(crate) async fn host_facts(endpoint: &Endpoint, name: &str) -> Result<ProcessingFacts> {
    let identity = identity(endpoint).await?;
    let local: LocalAgent =
        serde_json::from_value(call(endpoint, LocalRequest::Resolve { name: name.into() }).await?)?;
    if local.node != identity.node {
        return Err(Error::usage("local agent belongs to another node"));
    }
    Ok(ProcessingFacts {
        root: identity.root,
        node: identity.node,
        agent: local.agent,
        allowed_senders: crate::messaging::selection::allowed_senders(
            &local.workspace,
            local.agent,
        )?,
    })
}

/// Host side: submit one signed owner request to the local messaging
/// endpoint. The host authenticates it again; a request that does not even
/// carry a valid owner signature is refused here. A successful enable of a
/// Claude or Codex mailbox also allows the launch commands in its workspace.
pub(crate) async fn host_submit(
    endpoint: &Endpoint,
    request: LocalOwnerRequest,
) -> Result<Submitted> {
    let payload = request
        .authenticate()
        .map_err(|error| Error::usage(format!("refused owner request: {error}")))?;
    let enabling = matches!(
        payload.operation,
        LocalOwnerOperation::SetProcessing { enabled: true, .. }
    );
    let local = match payload.operation {
        LocalOwnerOperation::StopProcessing { .. } => LocalRequest::StopProcessing { request },
        _ => LocalRequest::ProcessingPolicy { request },
    };
    let result = call(endpoint, local).await?;
    let permissions = if enabling {
        let view: ProcessingPolicyView = serde_json::from_value(result.clone())?;
        HarnessPermissions::ensure_for(&view.harness.harness, &view.workspace)
    } else {
        HarnessPermissions::default()
    };
    Ok(Submitted {
        result,
        claude_permissions: permissions.claude,
        codex_permissions: permissions.codex,
        opencode_permissions: permissions.opencode,
        claude_hooks: permissions.claude_hooks,
    })
}

/// `ax internal processing-facts AGENT`.
pub(crate) async fn internal_facts(ctx: &Ctx, agent: &str) -> Result<()> {
    let endpoint = endpoint(ctx).await?;
    ctx.emit_value(&serde_json::to_value(host_facts(&endpoint, agent).await?)?)
}

/// `ax internal processing-submit`: one signed owner request as JSON on stdin.
pub(crate) async fn internal_submit(ctx: &Ctx) -> Result<()> {
    use std::io::Read;
    const LIMIT: u64 = 1 << 20;
    let mut bytes = Vec::new();
    std::io::stdin().take(LIMIT + 1).read_to_end(&mut bytes)?;
    if bytes.len() as u64 > LIMIT {
        return Err(Error::usage("owner request exceeds the size limit"));
    }
    let request: LocalOwnerRequest = serde_json::from_slice(&bytes)
        .map_err(|error| Error::usage(format!("refused owner request: {error}")))?;
    let endpoint = endpoint(ctx).await?;
    ctx.emit_value(&serde_json::to_value(
        host_submit(&endpoint, request).await?,
    )?)
}

/// The owner command, for this machine or `HOST/AGENT`.
pub(crate) async fn run(ctx: &Ctx, command: ProcessingCommand) -> Result<()> {
    let socket = endpoint(ctx).await?;
    let identity = identity(&socket).await?;
    let recipient = command.recipient().to_owned();
    let (host, node, name) = match recipient.split_once('/') {
        Some((host, name)) => {
            let node = resolve_host_node(ctx, &identity, host)?;
            if node == identity.node {
                (Host::Local(socket), node, name)
            } else {
                (
                    Host::Remote {
                        node: hex_key(node),
                    },
                    node,
                    name,
                )
            }
        }
        None => (Host::Local(socket), identity.node, recipient.as_str()),
    };
    let facts = host.facts(ctx, name).await?;
    // Sign only for the host the owner named, trusting this owner's root.
    if facts.root != identity.root {
        return Err(Error::new(
            ErrorKind::Denied,
            format!(
                "`{}` trusts another owner root ({}); this profile will not sign for it",
                visible(&recipient),
                hex_key(facts.root)
            ),
        ));
    }
    if facts.node != node {
        return Err(Error::new(
            ErrorKind::Denied,
            format!(
                "the host answered as node {}, not {}; refusing to sign",
                hex_key(facts.node),
                hex_key(node)
            ),
        ));
    }
    // Processing policy is an owner decision, signed by the owner root key. A
    // deployed host never holds that key, so say where the command belongs
    // instead of reporting a missing key.
    let signing = key(ctx, Author::Root(identity.root)).map_err(|error| {
        Error::usage(format!(
            "{error}: automatic session launching is controlled by the owner, and this machine does not hold the owner key"
        ))
        .with_hint("run `ax admin processing … HOST/AGENT` on the owner machine")
    })?;
    let sign = |operation| {
        LocalOwnerRequest::sign(
            &LocalOwnerPayload {
                root: facts.root,
                node: facts.node,
                operation,
            },
            &signing,
        )
        .map_err(|error| Error::usage(error.to_string()))
    };
    let mailbox = MailboxKey {
        node: facts.node,
        agent: facts.agent,
    };
    // A change is bound to the revision it was signed against, read here.
    let status = || async {
        let read = host
            .submit(
                ctx,
                sign(LocalOwnerOperation::ProcessingStatus { mailbox })?,
            )
            .await?;
        Ok::<ProcessingPolicyView, Error>(serde_json::from_value(read.result)?)
    };
    let submitted = match command {
        ProcessingCommand::Show { .. } => {
            let view = status().await?;
            emit_policy(ctx, &view, &HarnessPermissions::default())?;
            // The policy shown is the stored one; the workspace list applies
            // only when enable runs, so say when the two differ.
            let same = view.allowed_senders.len() == facts.allowed_senders.len()
                && view
                    .allowed_senders
                    .iter()
                    .all(|sender| facts.allowed_senders.contains(sender));
            if !same && !ctx.structured() {
                ctx.print(&format!(
                    "The workspace agent.ax.toml lists different allowed senders; they apply when `ax admin processing enable {}` runs again",
                    visible(&recipient)
                ))?;
            }
            return Ok(());
        }
        ProcessingCommand::Enable {
            executable,
            session,
            model,
            max_attempts,
            initial_delay_ms,
            max_delay_ms,
            jitter_percent,
            budget_ms,
            ..
        } => {
            let mut retry = RetryLimits::default();
            let mut overridden = false;
            if let Some(value) = max_attempts {
                retry.max_attempts = value;
                overridden = true;
            }
            if let Some(value) = initial_delay_ms {
                retry.initial_delay_ms = value;
                overridden = true;
            }
            if let Some(value) = max_delay_ms {
                retry.max_delay_ms = value;
                overridden = true;
            }
            if let Some(value) = jitter_percent {
                retry.max_jitter_percent = value;
                overridden = true;
            }
            if let Some(value) = budget_ms {
                retry.elapsed_budget_ms = value;
                overridden = true;
            }
            let expected_revision = status().await?.revision;
            // The workspace selection is the owner's allowlist surface:
            // automatic processing is default-deny, so enabling applies
            // exactly the senders this mailbox's `agent.ax.toml` names (an
            // absent entry or file admits nobody).
            host.submit(
                ctx,
                sign(LocalOwnerOperation::SetProcessing {
                    mailbox,
                    enabled: true,
                    expected_revision,
                    retry: overridden.then_some(retry),
                    executable,
                    allowed_senders: Some(facts.allowed_senders.clone()),
                    session: session.map(ResumePolicy::from),
                    model,
                })?,
            )
            .await?
        }
        ProcessingCommand::Disable { .. } => {
            let expected_revision = status().await?.revision;
            host.submit(
                ctx,
                sign(LocalOwnerOperation::SetProcessing {
                    mailbox,
                    enabled: false,
                    expected_revision,
                    retry: None,
                    executable: None,
                    allowed_senders: None,
                    session: None,
                    model: None,
                })?,
            )
            .await?
        }
        ProcessingCommand::Stop { cancel_run, .. } => {
            let stopped = host
                .submit(
                    ctx,
                    sign(LocalOwnerOperation::StopProcessing {
                        mailbox,
                        cancel_run,
                    })?,
                )
                .await?;
            return emit_stop(ctx, &recipient, serde_json::from_value(stopped.result)?);
        }
    };
    emit_policy(
        ctx,
        &serde_json::from_value(submitted.result)?,
        &HarnessPermissions {
            claude: submitted.claude_permissions,
            claude_hooks: submitted.claude_hooks,
            codex: submitted.codex_permissions,
            opencode: submitted.opencode_permissions,
        },
    )
}

fn emit_stop(ctx: &Ctx, recipient: &str, result: StopProcessingResult) -> Result<()> {
    if ctx.structured() {
        let mut value = serde_json::to_value(&result)?;
        value["mailbox"]["node"] = json!(hex_key(result.mailbox.node));
        value["mailbox"]["agent"] = json!(hex_key(result.mailbox.agent));
        return ctx.emit_value(&value);
    }
    ctx.print(&format!(
        "Suppressed automatic attempts for {} message(s) in {}",
        result.affected_messages.len(),
        visible(recipient)
    ))?;
    if let Some(attempt) = &result.attempt_id
        && result.cancellation_pending
    {
        ctx.print(&format!(
            "Cancellation pending for supervised run {attempt}; Exec has not confirmed a terminal outcome"
        ))?;
    }
    Ok(())
}

fn emit_policy(
    ctx: &Ctx,
    view: &ProcessingPolicyView,
    permissions: &HarnessPermissions,
) -> Result<()> {
    if ctx.structured() {
        let mut value = serde_json::to_value(view)?;
        value["mailbox"]["node"] = json!(hex_key(view.mailbox.node));
        value["mailbox"]["agent"] = json!(hex_key(view.mailbox.agent));
        let allowed: Vec<Value> = view
            .allowed_senders
            .iter()
            .map(|sender| match sender {
                AllowedSender::Owner(root) => {
                    json!({"kind":"owner", "key": hex_key(*root)})
                }
                AllowedSender::Agent { node, agent } => {
                    json!({"kind":"agent", "key":{"node":hex_key(*node), "agent":hex_key(*agent)}})
                }
            })
            .collect();
        value["allowed_senders"] = json!(allowed);
        value["model"] = json!(view.harness.model);
        permissions.insert_into(&mut value)?;
        return ctx.emit_value(&value);
    }
    let allowed = if view.allowed_senders.is_empty() {
        "none (automatic processing admits nobody)".to_owned()
    } else {
        view.allowed_senders
            .iter()
            .map(|sender| match sender {
                AllowedSender::Owner(root) => {
                    format!("owner {}", hex::encode(root.0))
                }
                AllowedSender::Agent { node, agent } => format!(
                    "agent {} on node {}",
                    hex::encode(agent.0),
                    hex::encode(node.0)
                ),
            })
            .collect::<Vec<_>>()
            .join(", ")
    };
    use crate::messaging::v1::local::LaunchAvailability;
    let launching = match &view.launch {
        Some(LaunchAvailability::Available) => "available on this host".to_owned(),
        Some(LaunchAvailability::Blocked { reason }) => {
            format!("unavailable on this host ({})", visible(reason))
        }
        None => "not reported yet (the host is still starting)".to_owned(),
    };
    let session = match view.session {
        Some(ResumePolicy::Fresh) => "fresh (a new session for every launch)",
        Some(ResumePolicy::ResumePrevious) => {
            "resume (the previous session; a new one when it is gone)"
        }
        Some(ResumePolicy::ResumeOnly) => {
            "resume-only (the previous session; held when there is none)"
        }
        None => {
            "not reported (the host's ax predates this setting and resumes the previous session)"
        }
    };
    ctx.print(&format!(
        "Agent: {}\nAutomatic processing: {}\nSession launching: {}\nAllowed senders: {}\nPolicy revision: {}\nHarness: {}\nExecutable: {}\nLaunched session: {}\nModel: {}\nAttempts: {} total\nRetry delays (ms): {:?}\nElapsed budget (ms): {}",
        visible(&view.agent),
        if view.enabled { "enabled" } else { "disabled" },
        launching,
        allowed,
        view.revision,
        visible(&view.harness.harness),
        view.harness
            .executable
            .as_deref()
            .map(visible)
            .unwrap_or_else(|| "(not configured)".into()),
        session,
        view.harness
            .model
            .as_deref()
            .map(visible)
            .unwrap_or_else(|| "harness default".into()),
        view.retry.max_attempts,
        view.delay_schedule_ms,
        view.retry.elapsed_budget_ms,
    ))?;
    if let Some(executable) = &view.launch_executable {
        use crate::messaging::v1::local::LaunchExecutableSource;
        ctx.print(&format!(
            "Launch executable: {} ({})",
            visible(&executable.path),
            match executable.source {
                LaunchExecutableSource::Owner => "set by the owner with --executable".into(),
                LaunchExecutableSource::RecordedAtSetup => "recorded at agent setup".into(),
                LaunchExecutableSource::SearchPath => "found on the launch search path".into(),
                LaunchExecutableSource::PassedToAdapter => format!(
                    "recorded at agent setup and passed to the {} adapter, which chooses the program; its registration may name another",
                    visible(&view.harness.harness)
                ),
            }
        ))?;
    }
    if let Some(permissions) = permissions.description() {
        ctx.print(&permissions)?;
    }
    Ok(())
}
