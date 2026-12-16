//! Interactive and scripted session-target sends share the local v1 host.
//!
//! Same-account discovery is the only session directory: the v1 peer surface
//! carries node-signed mailbox directory pages, and a descriptor deliberately
//! has no workspace path, session reference or token. Session IDs and
//! workspace paths therefore remain node-local, so a remote `--host` session
//! or `--destination-workspace` target fails closed and points at the
//! peer-addressed `HOST/AGENT` form instead of falling back to another path.

use crate::messaging::harness::{DiscoveryIssue, SessionDiscovery, SessionInfo};
use crate::messaging::local::call;
use crate::messaging::v1::local::{LocalAgent, LocalRequest};
use crate::messaging::v1::message::Destination;
use crate::messaging_cli::presentation;
use crate::messaging_cli::{
    SendArgs,
    handlers::{self, endpoint, identity, workspace},
    views,
};
use aster_cli_kit::{Ctx, Error, ErrorKind, Result};
use serde::Serialize;
use serde_json::Value;
use std::{io::IsTerminal, path::PathBuf, time::Duration};

#[derive(Serialize)]
struct HostSessions {
    host: String,
    node_id: String,
    aliases: Vec<String>,
    sessions: Vec<SessionInfo>,
    diagnostics: Vec<String>,
    error: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    error_details: Option<Value>,
    #[serde(skip)]
    issue: Option<DiscoveryIssue>,
    #[serde(skip)]
    local: bool,
}

fn require_local_host(
    ctx: &Ctx,
    host: Option<&str>,
    local: crate::messaging::keys::PublicKey,
) -> Result<()> {
    let Some(host) = host else {
        return Ok(());
    };
    if host.eq_ignore_ascii_case("localhost") {
        return Ok(());
    }
    // The saved profile address book is shared by every platform; without it
    // only the local node (and its aliases) is addressable, and a remote host
    // fails closed below.
    let local_alias = crate::exec::resolve_node(ctx, host)
        .ok()
        .is_some_and(|node| node == hex::encode(local.0));
    if local_alias {
        return Ok(());
    }
    // Remote discovery needs a peer session-discovery operation. The
    // directory pages carry only public mailbox descriptors, and a session id,
    // harness attachment and workspace path are node-local facts that were
    // deliberately excluded from them. Label the absence instead of inventing
    // a parallel discovery path.
    Err(Error::new(
        ErrorKind::Unavailable,
        format!(
            "remote session or workspace discovery for `{host}` is not available: the v1 peer surface exposes mailbox directory pages only, and session ids and workspace paths stay node-local; use `ax admin send {host}/AGENT \"TEXT\"` (or `ax send {host}/AGENT \"TEXT\"`) for a named mailbox"
        ),
    ))
}

async fn discover(socket: &crate::messaging::local::Endpoint) -> Result<SessionDiscovery> {
    // The host bounds one entire local discovery (every configuration context,
    // saved-attachment re-probes and mailbox annotation) at 20 s and reports
    // what it could not verify. This wait is a margin above that ceiling for
    // the reply to cross the socket, not a per-endpoint guess.
    tokio::time::timeout(
        Duration::from_secs(30),
        call(socket, LocalRequest::Discover),
    )
    .await
    .map_err(|_| Error::new(ErrorKind::Unavailable, "Host discovery timed out"))?
    .and_then(|value| Ok(serde_json::from_value(value)?))
}

async fn hosts(ctx: &Ctx, only: Option<&str>) -> Result<Vec<HostSessions>> {
    let socket = endpoint(ctx).await?;
    let identity = identity(&socket).await?;
    require_local_host(ctx, only, identity.node)?;
    let mut row = HostSessions {
        host: "Localhost".into(),
        node_id: hex::encode(identity.node.0),
        aliases: vec!["Localhost".into()],
        sessions: Vec::new(),
        diagnostics: Vec::new(),
        error: None,
        error_details: None,
        issue: None,
        local: true,
    };
    match discover(&socket).await {
        Ok(result) => {
            row.sessions = result.sessions;
            row.diagnostics = result.diagnostics;
        }
        Err(error) => {
            row.issue = Some(DiscoveryIssue::Other);
            row.error_details = error.details().cloned();
            row.error = Some(error.to_string());
        }
    }
    Ok(vec![row])
}

/// Apply the discovery filters the CLI exposes. `--context default` selects
/// rows discovered under the host's ambient configuration; any other value
/// matches the recorded context label exactly.
fn session_matches(session: &SessionInfo, harness: Option<&str>, context: Option<&str>) -> bool {
    harness.is_none_or(|harness| session.target.harness == harness)
        && context.is_none_or(|name| {
            if name == "default" {
                session.context.is_none()
            } else {
                session.context.as_deref() == Some(name)
            }
        })
}

/// Structured host row: the same fields `HostSessions` carries, with every
/// session's mailbox key rendered as a hex string.
fn host_sessions_view(row: &HostSessions) -> Result<Value> {
    let sessions = row
        .sessions
        .iter()
        .map(views::session_info_view)
        .collect::<Result<Vec<_>>>()?;
    let mut value = serde_json::json!({
        "host": row.host,
        "node_id": row.node_id,
        "aliases": row.aliases,
        "sessions": sessions,
        "diagnostics": row.diagnostics,
        "error": row.error,
    });
    if let Some(details) = &row.error_details {
        value["error_details"] = details.clone();
    }
    Ok(value)
}

pub(crate) async fn sessions(
    ctx: &Ctx,
    host: Option<&str>,
    harness: Option<&str>,
    context: Option<&str>,
) -> Result<()> {
    let harness = harness
        .map(|value| crate::messaging::selection::harness(Some(value)))
        .transpose()?;
    let mut rows = hosts(ctx, host).await?;
    for row in &mut rows {
        row.sessions
            .retain(|session| session_matches(session, harness.as_deref(), context));
    }
    if ctx.structured() {
        let values = rows
            .iter()
            .map(host_sessions_view)
            .collect::<Result<Vec<_>>>()?;
        return ctx.emit_value(&serde_json::json!(values));
    }
    for row in rows {
        ctx.print(&format!(
            "{} — {} running sessions",
            crate::messaging::harness::visible(&row.host),
            row.sessions.len()
        ))?;
        if let Some(error) = &row.error {
            ctx.print(&format!("  {}", crate::messaging::harness::visible(error)))?;
        }
        for diagnostic in &row.diagnostics {
            ctx.print(&format!(
                "  {}",
                crate::messaging::harness::visible(diagnostic)
            ))?;
        }
        let home = local_home(&row);
        let table = presentation::sessions(
            &row.sessions,
            home.as_deref(),
            presentation::terminal_width(),
        );
        if !table.rows.is_empty() {
            ctx.print(&format!("  {}", table.header))?;
            for session in table.rows {
                ctx.print(&format!("  {}", session.display))?;
            }
        }
    }
    Ok(())
}

fn local_home(row: &HostSessions) -> Option<PathBuf> {
    row.local
        .then(crate::messaging::harness::home_directory)
        .flatten()
        .map(|p| p.canonicalize().unwrap_or(p))
}

#[cfg_attr(not(unix), allow(dead_code))]
pub(crate) fn choose(prompt: &str, items: Vec<String>) -> Result<Option<usize>> {
    let table = presentation::Table {
        header: "Mailbox".into(),
        rows: items
            .into_iter()
            .map(|search| presentation::Row {
                display: console::truncate_str(
                    &search,
                    presentation::terminal_width().saturating_sub(2),
                    "…",
                )
                .into_owned(),
                search,
            })
            .collect(),
    };
    presentation::choose(prompt, &table, false)
}

fn recipient_context(session: &SessionInfo) -> String {
    let recipient = session
        .mailbox
        .as_ref()
        .map(|m| m.name.as_str())
        .or(session.name.as_deref())
        .unwrap_or(&session.target.session_id);
    let harness = match session.target.harness.as_str() {
        "claude" => "Claude",
        "codex" => "Codex",
        other => other,
    };
    let mut context = format!(
        "To: Localhost / {}\nHarness: {}\nWorkspace: {}",
        crate::messaging::harness::visible(recipient),
        crate::messaging::harness::visible(harness),
        crate::messaging::harness::visible(&session.target.workspace.to_string_lossy())
    );
    if session.mailbox.is_some()
        && let Some(name) = &session.name
    {
        context.push_str(&format!(
            "\nSession: {}",
            crate::messaging::harness::visible(name)
        ));
    }
    if session.mailbox.is_none() {
        context.push_str("\nThis session has no mailbox; run ax agent setup in it before sending.");
    }
    context
}

fn mailbox_destination(
    session: &SessionInfo,
    node: crate::messaging::keys::PublicKey,
) -> Result<Destination> {
    let mailbox = session.mailbox.as_ref().ok_or_else(|| {
        Error::usage(
            "selected session has no mailbox; run `ax agent setup` in that session, then retry",
        )
    })?;
    Ok(Destination::Mailbox {
        node,
        agent: mailbox.agent,
    })
}

async fn workspace_destination(
    socket: &crate::messaging::local::Endpoint,
    node: crate::messaging::keys::PublicKey,
    path: &std::path::Path,
    harness: &str,
) -> Result<Destination> {
    let agents: Vec<LocalAgent> =
        serde_json::from_value(call(socket, LocalRequest::Registrations).await?)?;
    let matching: Vec<_> = agents
        .into_iter()
        .filter(|agent| {
            agent.active
                && agent.workspace == path
                && (agent.harness == harness || harness.is_empty())
        })
        .collect();
    match matching.as_slice() {
        [agent] => Ok(Destination::Mailbox {
            node,
            agent: agent.agent,
        }),
        [] => Err(Error::usage(
            "no local agent is registered for this workspace and harness; run ax agent setup",
        )),
        _ => {
            // Two candidate mailboxes whose live sessions were discovered under
            // different configuration contexts are a cross-context ambiguity:
            // name both contexts instead of picking one. A single candidate
            // mailbox is not ambiguous even when other live sessions share the
            // workspace, because only the candidate can receive the message.
            if let Some(contexts) = destination_contexts(socket, path, harness, &matching).await {
                return Err(Error::usage(format!(
                    "several live {harness} sessions match workspace {} across discovery contexts {contexts}; select one with --session UUID",
                    crate::messaging::harness::visible(&path.display().to_string())
                )));
            }
            Err(Error::usage(
                "several local agents match this workspace and harness; use a named recipient",
            ))
        }
    }
}

/// The discovery contexts of the live sessions behind several candidate
/// mailboxes, joined for an ambiguity message. `None` when the candidates do
/// not span more than one context (including when discovery cannot answer, in
/// which case the existing mailbox ambiguity is reported unchanged).
async fn destination_contexts(
    socket: &crate::messaging::local::Endpoint,
    path: &std::path::Path,
    harness: &str,
    matching: &[LocalAgent],
) -> Option<String> {
    let discovery = discover(socket).await.ok()?;
    let mut contexts = std::collections::BTreeSet::new();
    for session in &discovery.sessions {
        if session.target.harness != harness || !same_workspace(&session.target.workspace, path) {
            continue;
        }
        let Some(mailbox) = &session.mailbox else {
            continue;
        };
        if !matching.iter().any(|agent| agent.agent == mailbox.agent) {
            continue;
        }
        contexts.insert(session.context.clone().unwrap_or_else(|| "default".into()));
    }
    (contexts.len() > 1).then(|| contexts.into_iter().collect::<Vec<_>>().join(", "))
}

/// Compare a discovered workspace with the command's canonical path. Windows
/// discovery reports the harness-recorded plain path while `canonicalize`
/// returns a verbatim path.
fn same_workspace(discovered: &std::path::Path, path: &std::path::Path) -> bool {
    discovered == path
        || crate::messaging::harness::shell_path(path)
            .is_some_and(|plain| std::path::Path::new(&plain) == discovered)
}

/// The owner-clear picker: choose one running local session's mailbox, the
/// same picker `ax admin send` opens when no destination is given. Returns
/// the mailbox key and the name to show in the outcome; `None` means the
/// user cancelled.
pub(crate) async fn pick_local_mailbox(
    ctx: &Ctx,
) -> Result<Option<(crate::messaging::v1::records::MailboxKey, String)>> {
    if !std::io::stdin().is_terminal() || !std::io::stderr().is_terminal() || ctx.structured() {
        return Err(Error::usage(
            "ax admin clear needs a terminal for the picker; use ax admin clear NAME, or ax admin clear HOST/AGENT",
        ));
    }
    let socket = endpoint(ctx).await?;
    let local = identity(&socket).await?;
    eprintln!("Looking for running sessions…");
    let rows = hosts(ctx, None).await?;
    for row in &rows {
        if let Some(error) = &row.error {
            eprintln!("{}", crate::messaging::harness::visible(error));
        }
        for diagnostic in &row.diagnostics {
            eprintln!("{}", crate::messaging::harness::visible(diagnostic));
        }
    }
    let row = rows
        .into_iter()
        .find(|row| !row.sessions.is_empty())
        .ok_or_else(|| Error::usage("no running agent sessions found"))?;
    let home = local_home(&row);
    let table = presentation::sessions(
        &row.sessions,
        home.as_deref(),
        presentation::terminal_width(),
    );
    let Some(index) = presentation::choose("Agent on Localhost", &table, true)? else {
        return Ok(None);
    };
    let session = &row.sessions[index];
    ctx.print(&recipient_context(session))?;
    let name = session
        .mailbox
        .as_ref()
        .map(|mailbox| mailbox.name.clone())
        .unwrap_or_default();
    match mailbox_destination(session, local.node) {
        Ok(Destination::Mailbox { node, agent }) => Ok(Some((
            crate::messaging::v1::records::MailboxKey { node, agent },
            name,
        ))),
        Ok(Destination::Owner { .. }) => Err(Error::usage(
            "the picker can only select an agent mailbox, never the owner inbox",
        )),
        Err(error) => Err(Error::usage(format!(
            "selected session has no clearable mailbox: {}",
            crate::messaging::harness::visible(&error.to_string())
        ))),
    }
}

pub(crate) async fn run(ctx: &Ctx, args: SendArgs, admin: bool) -> Result<()> {
    let exact = args.destination_workspace.is_some()
        || args.host.is_some()
        || args.session.is_some()
        || args.harness.is_some()
        || args.message.is_some();
    if args.recipient.is_some() || args.text.is_some() {
        return Err(Error::usage(
            "do not combine positional send with session-target flags",
        ));
    }
    let interactive = !exact;
    if interactive
        && (!std::io::stdin().is_terminal() || !std::io::stderr().is_terminal() || ctx.structured())
    {
        let command = if admin { "ax admin send" } else { "ax send" };
        return Err(Error::usage(format!(
            "{command} needs a terminal for the picker; use {command} NAME TEXT, or --host HOST --session UUID --harness HARNESS --message TEXT",
        )));
    }
    if exact
        && (args.host.is_none()
            || (args.session.is_none() == args.destination_workspace.is_none())
            || args.harness.is_none()
            || args.message.is_none())
    {
        return Err(Error::usage(
            "logical send requires --host HOST --harness HARNESS --message TEXT and exactly one of --session UUID or --destination-workspace PATH",
        ));
    }
    let socket = endpoint(ctx).await?;
    let local = identity(&socket).await?;
    require_local_host(ctx, args.host.as_deref(), local.node)?;
    let source = handlers::sender(ctx, &socket, &args, interactive, admin).await?;
    if !ctx.structured() {
        ctx.print(&source.description())?;
    }
    let (destination, text) = if interactive {
        loop {
            eprintln!("Looking for running sessions…");
            let rows = hosts(ctx, None).await?;
            for row in &rows {
                if let Some(error) = &row.error {
                    eprintln!("{}", crate::messaging::harness::visible(error));
                }
                for diagnostic in &row.diagnostics {
                    eprintln!("{}", crate::messaging::harness::visible(diagnostic));
                }
            }
            let row = rows
                .into_iter()
                .find(|row| !row.sessions.is_empty())
                .ok_or_else(|| Error::usage("no running agent sessions found"))?;
            let home = local_home(&row);
            let table = presentation::sessions(
                &row.sessions,
                home.as_deref(),
                presentation::terminal_width(),
            );
            let Some(index) = presentation::choose("Agent on Localhost", &table, true)? else {
                return ctx.print("Send cancelled");
            };
            ctx.print(&recipient_context(&row.sessions[index]))?;
            let destination = match mailbox_destination(&row.sessions[index], local.node) {
                Ok(destination) => destination,
                Err(error) => {
                    eprintln!("{}", crate::messaging::harness::visible(&error.to_string()));
                    continue;
                }
            };
            ctx.print("Enter Send / Ctrl-C Cancel")?;
            let text: String = dialoguer::Input::new()
                .with_prompt("Message")
                .interact_text()
                .map_err(|e| Error::usage(format!("message entry cancelled: {e}")))?;
            break (destination, text);
        }
    } else if let Some(path) = &args.destination_workspace {
        let path = workspace(Some(path.clone()))?;
        (
            workspace_destination(&socket, local.node, &path, args.harness.as_deref().unwrap())
                .await?,
            args.message.clone().unwrap(),
        )
    } else {
        let session_id = args.session.as_deref().unwrap();
        let harness = args.harness.as_deref().unwrap();
        let discovery = discover(&socket).await?;
        let session = discovery
            .sessions
            .into_iter()
            .find(|s| s.target.session_id == session_id && s.target.harness == harness)
            .ok_or_else(|| {
                let mut message = String::from("selected running session not found");
                if !discovery.diagnostics.is_empty() {
                    message.push_str(": ");
                    message.push_str(&discovery.diagnostics.join("; "));
                }
                Error::usage(message)
            })?;
        (
            mailbox_destination(&session, local.node)?,
            args.message.clone().unwrap(),
        )
    };
    let status =
        handlers::enqueue(ctx, &socket, &local, &source, destination, Some(text), None).await?;
    let status: crate::messaging::v1::local::LocalStatus = serde_json::from_value(status)?;
    if ctx.structured() {
        ctx.emit_value(&views::local_status_view(&status)?)
    } else {
        views::print_local_status(ctx, &status)
    }
}
