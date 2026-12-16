//! Local registration recovery and narrowly retained move/remove cleanup.
use crate::messaging::{
    harness::{DiscoveryContext, visible},
    keys::PublicKey,
    local::{attach, call, session_conflict},
    selection::{self, Selection},
    v1::local::{LocalAgent, LocalRequest},
    v1::message::Author,
};
use crate::messaging_cli::{AgentCommand, handlers::*};
use aster_cli_kit::{
    Ctx, Error, Result,
    out::{Styler, table},
};
use serde::{Deserialize, Serialize};
use serde_json::json;
use std::path::{Path, PathBuf};

pub(super) fn lock(ctx: &Ctx) -> Result<std::fs::File> {
    use fs2::FileExt;
    let keys = ctx.home.join("agent-keys");
    crate::platform::private::private_dir(&keys)?;
    let path = keys.join("setup.lock");
    #[cfg(unix)]
    let file = {
        use std::os::unix::fs::OpenOptionsExt;
        std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW)
            .open(&path)?
    };
    #[cfg(windows)]
    let file = crate::platform::windows::open_private_file(&path)?;
    #[cfg(not(any(unix, windows)))]
    let file = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .open(&path)?;
    file.try_lock_exclusive().map_err(|_| {
        Error::usage("another agent management command is running; retry after it finishes")
    })?;
    Ok(file)
}
fn selected(local: &LocalAgent, root: PublicKey, node: PublicKey) -> Selection {
    // Carry the workspace's allowed-sender configuration across a move: the
    // selection file is rewritten as a whole, so a field dropped here would be
    // erased from `agent.ax.toml`.
    let allowed_senders = selection::read(&local.workspace)
        .ok()
        .and_then(|entries| entries.into_iter().find(|entry| entry.agent == local.agent))
        .map(|entry| entry.allowed_senders)
        .unwrap_or_default();
    Selection {
        version: 1,
        agent: local.agent,
        root,
        node,
        name: local.name.clone(),
        workspace: local.workspace.clone(),
        harness: local.harness.clone(),
        allowed_senders,
    }
}
async fn registrations(socket: &crate::messaging::local::Endpoint) -> Result<Vec<LocalAgent>> {
    Ok(serde_json::from_value(
        call(socket, LocalRequest::Registrations).await?,
    )?)
}

/// `ax agent list` for a terminal: one aligned row per agent. The agent key
/// and session id stay in the JSON form; diagnostics follow the table so a
/// tolerated failure is still visible.
fn agent_table(style: Styler, rows: &[serde_json::Value]) -> Result<String> {
    if rows.is_empty() {
        return Ok(
            "No local agents registered. Register one with `ax agent setup --name NAME --workspace /absolute/path`.".into(),
        );
    }
    let mut cells = Vec::new();
    let mut notes = Vec::new();
    for row in rows {
        let status: crate::messaging::attachment::SessionStatus =
            serde_json::from_value(row["session"].clone())?;
        let name = visible(row["name"].as_str().unwrap_or_default());
        let mut session = visible(&status.status);
        if !status.pending_ids.is_empty() {
            session.push_str(&format!(", {} pending", status.pending_ids.len()));
        }
        for diagnostic in &status.diagnostics {
            notes.push(format!("{name}: {}", visible(diagnostic)));
        }
        cells.push(vec![
            name,
            visible(row["harness"].as_str().unwrap_or_default()),
            session,
            visible(row["workspace"].as_str().unwrap_or_default()),
        ]);
    }
    let mut text = table(style, &["NAME", "HARNESS", "SESSION", "WORKSPACE"], &cells);
    if !notes.is_empty() {
        text.push_str("\n\nDiagnostics:\n  ");
        text.push_str(&notes.join("\n  "));
    }
    Ok(text)
}

fn valid_workspace(ctx: &Ctx, path: &Path) -> Result<()> {
    if !path.is_dir()
        || ctx
            .home
            .join("agent-keys")
            .canonicalize()?
            .starts_with(path)
    {
        return Err(Error::usage(
            "workspace must be a directory outside the private agent keys",
        ));
    }
    Ok(())
}
fn operation_path(ctx: &Ctx, node: PublicKey) -> PathBuf {
    ctx.home
        .join("agent-keys")
        .join(format!("management-{}.json", hex::encode(node.0)))
}
fn destination_selection(
    ctx: &Ctx,
    target: &Selection,
    records: &[LocalAgent],
    backup: bool,
) -> Result<()> {
    for old in selection::read(&target.workspace)? {
        if old.root != target.root || old.node != target.node {
            return Err(Error::usage(
                "workspace selection belongs to another node or owner; it was not changed",
            ));
        }
        if old.name == target.name && old.agent != target.agent {
            if records.iter().any(|r| r.agent == old.agent) {
                return Err(Error::usage(
                    "workspace selection belongs to another retained registration; inspect ax agent list",
                ));
            }
            if backup {
                selection::backup(&ctx.home, &target.workspace)?;
            }
        }
    }
    Ok(())
}
/// Git exclusion is best-effort. The warning is returned so structured output
/// can carry it instead of interleaving a progress line with the JSON.
fn ignore(path: &Path) -> Option<String> {
    ignore_selection(path).err().map(|error| {
        format!(
            "Git exclusion needs attention: {}",
            visible(&error.to_string())
        )
    })
}
pub(super) async fn select_for_setup(
    ctx: &Ctx,
    socket: &crate::messaging::local::Endpoint,
    path: &Path,
    name: Option<&str>,
    harness: &str,
    root: PublicKey,
    node: PublicKey,
) -> Result<Selection> {
    valid_workspace(ctx, path)?;
    if operation_path(ctx, node).exists() {
        return Err(Error::usage(
            "an agent move/remove has unfinished cleanup; rerun that command first",
        ));
    }
    let records = registrations(socket).await?;
    let mut active = Vec::new();
    for record in &records {
        if record.active {
            active.push(record);
        }
    }
    let entries = selection::read(path)?;
    let name = match name {
        Some(name) => name.to_owned(),
        None => {
            let matching: Vec<_> = active
                .iter()
                .filter(|r| {
                    r.workspace == path
                        && (crate::messaging::harness::canonical_harness(&r.harness)
                            == crate::messaging::harness::canonical_harness(harness)
                            || r.harness.is_empty())
                })
                .collect();
            match matching.as_slice() {
                [local] => local.name.clone(),
                [] => {
                    let matching: Vec<_> = entries
                        .iter()
                        .filter(|e| {
                            crate::messaging::harness::canonical_harness(&e.harness)
                                == crate::messaging::harness::canonical_harness(harness)
                                || e.harness.is_empty()
                        })
                        .collect();
                    match matching.as_slice() {
                        [entry] => entry.name.clone(),
                        [] => selection::suggested_name(path, harness),
                        _ => {
                            return Err(Error::usage(
                                "several agents match this harness; repeat setup with --name NAME",
                            ));
                        }
                    }
                }
                _ => {
                    return Err(Error::usage(
                        "several agents match this harness; repeat setup with --name NAME",
                    ));
                }
            }
        }
    };
    if let Some(local) = active.iter().find(|r| r.name == name) {
        if local.workspace != path {
            return Err(Error::usage(format!(
                "agent `{name}` is already registered at {}; use `ax agent move {name} --workspace <path>` to move it",
                local.workspace.display()
            )));
        }
        let stored_harness = crate::messaging::harness::canonical_harness(&local.harness);
        if !stored_harness.is_empty()
            && stored_harness != "manual"
            && stored_harness != crate::messaging::harness::canonical_harness(harness)
            && harness != "manual"
        {
            return Err(Error::usage(format!(
                "agent `{name}` belongs to harness {}; choose another --name",
                local.harness
            )));
        }
        key(ctx, Author::Agent(local.agent))?;
        let mut target = selected(local, root, node);
        if target.harness.is_empty() || target.harness == "manual" {
            target.harness = harness.into();
        }
        destination_selection(ctx, &target, &records, true)?;
        return Ok(target);
    }
    if let Some(old) = entries.into_iter().find(|e| e.name == name) {
        if records.iter().any(|r| r.agent == old.agent) {
            return Err(Error::usage(
                "this selection refers to a moved or removed agent; inspect ax agent list and finish the move/remove before setup",
            ));
        }
        if old.root != root
            || old.node != node
            || (!old.harness.is_empty()
                && crate::messaging::harness::canonical_harness(&old.harness)
                    != crate::messaging::harness::canonical_harness(harness))
        {
            return Err(Error::usage(
                "agent setup conflicts with this workspace's retained identity",
            ));
        }
        key(ctx, Author::Agent(old.agent))?;
        return Ok(Selection {
            harness: harness.into(),
            ..old
        });
    }
    // New entries may share a workspace, but never mix node/owner selections.
    if selection::read(path)?
        .iter()
        .any(|e| e.root != root || e.node != node)
    {
        return Err(Error::usage(
            "workspace selection belongs to another node or owner; it was not changed",
        ));
    }
    let secret = aster_keystore::RootSecret::generate()?;
    let signing = ed25519_dalek::SigningKey::from_bytes(secret.as_bytes());
    let agent = PublicKey(signing.verifying_key().to_bytes());
    aster_keystore::write_secret_file(&key_path(ctx, agent), &hex::encode(secret.as_bytes()))?;
    Ok(Selection {
        version: 1,
        agent,
        root,
        node,
        name,
        workspace: path.into(),
        harness: harness.into(),
        allowed_senders: Vec::new(),
    })
}
#[derive(Serialize, Deserialize, PartialEq)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
enum Change {
    Move { to: PathBuf },
    Remove,
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct PendingChange {
    selection: Selection,
    change: Change,
}

pub(super) async fn run(ctx: &Ctx, command: AgentCommand) -> Result<()> {
    let socket = endpoint(ctx).await?;
    let identity = call(&socket, LocalRequest::Identity).await?;
    let root: PublicKey = serde_json::from_value(identity["root"].clone())?;
    let node: PublicKey = serde_json::from_value(identity["node"].clone())?;
    let _lock = lock(ctx)?;
    let records = registrations(&socket).await?;
    if matches!(command, AgentCommand::List) {
        let mut rows = Vec::new();
        for local in &records {
            if !local.active {
                continue;
            }
            let session = call(
                &socket,
                LocalRequest::Attach {
                    agent: local.agent,
                    workspace: local.workspace.clone(),
                    attachment: None,
                    codex_thread: None,
                    session: None,
                    takeover: false,
                    discovery: None,
                },
            )
            .await?;
            rows.push(json!({"name":local.name,"agent":hex::encode(local.agent.0),"workspace":local.workspace,"harness":local.harness,"session":session}));
        }
        if ctx.structured() {
            return ctx.emit_value(&json!(rows));
        }
        return ctx.print(&agent_table(ctx.out(), &rows)?);
    }
    let (name, change, takeover) = match command {
        AgentCommand::Move {
            name,
            workspace: path,
            takeover,
        } => (
            name,
            Change::Move {
                to: workspace(Some(path))?,
            },
            takeover,
        ),
        AgentCommand::Remove { name } => (name, Change::Remove, false),
        _ => unreachable!(),
    };
    let journal = operation_path(ctx, node);
    let resumed = journal.exists();
    let pending: PendingChange = if journal.exists() {
        let pending: PendingChange =
            serde_json::from_slice(&crate::files::read_bounded(&journal, 65536, true)?)?;
        if pending.selection.root != root
            || pending.selection.node != node
            || pending.selection.name != name
            || pending.change != change
        {
            return Err(Error::usage(
                "another agent move/remove has unfinished cleanup; rerun the original command first",
            ));
        }
        pending
    } else {
        let local = records
            .iter()
            .find(|r| r.name == name && r.active)
            .ok_or_else(|| {
                Error::usage(format!(
                    "unknown active local agent `{name}`; inspect ax agent list"
                ))
            })?;
        PendingChange {
            selection: selected(local, root, node),
            change,
        }
    };
    let original = &pending.selection;
    let current = records
        .iter()
        .find(|r| r.agent == original.agent)
        .ok_or_else(|| Error::usage("the retained operation's agent is unavailable"))?;
    if let Change::Move { to } = &pending.change {
        valid_workspace(ctx, to)?;
        key(ctx, Author::Agent(original.agent))?;
        let mut target = original.clone();
        target.workspace = to.clone();
        destination_selection(ctx, &target, &records, false)?;
        // Probe writability before changing host state. The retained operation covers
        // a later filesystem failure, without replacing another selection.
        let probe = to.join(format!(".ax-move-{}", uuid::Uuid::new_v4()));
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            let probe_file = std::fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .open(&probe)?;
            drop(probe_file);
        }
        #[cfg(windows)]
        drop(crate::platform::windows::create_private_file_new(&probe)?);
        #[cfg(not(any(unix, windows)))]
        drop(
            std::fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(&probe)?,
        );
        std::fs::remove_file(probe)?;
    }
    if current.name != name
        || (current.workspace != original.workspace
            && !matches!(&pending.change, Change::Move { to } if current.workspace == *to))
    {
        return Err(Error::usage(
            "agent assignment changed; the retained operation was not applied",
        ));
    }
    selection::read(&original.workspace)?;
    crate::platform::private::save_private(&journal, &serde_json::to_vec(&pending)?)?;
    let request = match &pending.change {
        Change::Move { to } => LocalRequest::MoveAgent {
            agent: original.agent,
            from: original.workspace.clone(),
            to: to.clone(),
            takeover,
            session: selection::session_id(&original.harness),
        },
        Change::Remove => LocalRequest::RemoveAgent {
            agent: original.agent,
            workspace: original.workspace.clone(),
        },
    };
    if let Err(error) = call(&socket, request).await {
        // A definite rejection before mutation does not leave a fresh operation
        // blocking later commands. An uncertain or committed change stays resumable.
        if !resumed
            && let Ok(latest) = registrations(&socket).await
            && latest
                .iter()
                .any(|r| r.agent == original.agent && r.workspace == original.workspace && r.active)
        {
            std::fs::remove_file(&journal)?;
        }
        return Err(error);
    }
    match &pending.change {
        Change::Move { to } => {
            let mut target = original.clone();
            target.workspace = to.clone();
            destination_selection(ctx, &target, &registrations(&socket).await?, true)?;
            let mut warnings: Vec<String> = ignore(to).into_iter().collect();
            // A move to a different workspace detached the stored attachment
            // before this re-attach, so there is no record to inherit a
            // context from: pass the move command's own environment, which is
            // the session's when a live re-attach is possible. A same-
            // workspace move kept the attachment, and the attach conflict
            // check decides whether this session may replace it.
            let attached = match attach(
                &socket,
                &target,
                None,
                takeover,
                DiscoveryContext::for_harness(&target.harness),
            )
            .await
            {
                Ok(status) => Ok(status),
                // A same-workspace move is only a re-attach. The typed
                // conflict proves nothing was mutated, so the move fails
                // instead of warning and the journal does not block later
                // commands. The selection write has not run yet.
                Err(error) if original.workspace == *to && session_conflict(&error) => {
                    let mut error = error;
                    if let Err(cleanup) = std::fs::remove_file(&journal) {
                        let warning = format!(
                            "could not clear the unfinished move journal {:?}: {}",
                            journal,
                            visible(&cleanup.to_string())
                        );
                        // Structured output keeps its single JSON document:
                        // the warning rides inside the error details instead
                        // of an extra stderr line.
                        if ctx.structured() {
                            let mut details = error.details().cloned().unwrap_or_else(|| json!({}));
                            if let Some(details) = details.as_object_mut() {
                                details.insert("warning".into(), json!(warning));
                            }
                            error = error.with_details(details);
                        } else {
                            eprintln!("Warning: {warning}");
                        }
                    }
                    return Err(error);
                }
                Err(error) => Err(error),
            };
            // Only a non-conflicting outcome reaches the selection write, so
            // a refused move leaves agent.ax.toml untouched.
            selection::save(&target)?;
            if original.workspace != *to {
                selection::remove(original)?;
            }
            // The new workspace needs the same harness rules setup writes;
            // the old workspace's settings are left alone.
            let permissions =
                crate::messaging_cli::harness_permissions::HarnessPermissions::ensure_for(
                    &target.harness,
                    to,
                );
            let session = match &attached {
                Ok(status) => serde_json::to_value(status)?,
                Err(error) => {
                    warnings.push(format!(
                        "agent moved, but session attachment needs attention: {}",
                        visible(&error.to_string())
                    ));
                    json!({"status":"error","error":error.to_string()})
                }
            };
            if ctx.structured() {
                let mut value = json!({"name":name,"workspace":to,"agent":hex::encode(original.agent.0),"session":session,"warnings":warnings});
                permissions.insert_into(&mut value)?;
                ctx.emit_value(&value)?;
            } else {
                for warning in &warnings {
                    eprintln!("Warning: {warning}");
                }
                ctx.print(&format!(
                    "Moved agent: {}\nWorkspace: {}",
                    visible(&name),
                    visible(&to.display().to_string())
                ))?;
                if let Ok(status) = attached {
                    ctx.print(&status.description())?;
                }
                if let Some(permissions) = permissions.description() {
                    ctx.print(&permissions)?;
                }
            }
        }
        Change::Remove => {
            selection::remove(original)?;
            // What ax wrote for the harness stays: other agents may share the
            // workspace, and the user may rely on it. Say what is left, unless
            // another agent of the same harness still works there.
            let others: Vec<&Path> = records
                .iter()
                .filter(|r| r.active && r.agent != original.agent && r.harness == original.harness)
                .map(|r| r.workspace.as_path())
                .collect();
            let left = crate::messaging_cli::harness_permissions::left_in_place(
                &original.harness,
                &original.workspace,
                &others,
            );
            if ctx.structured() {
                ctx.emit_value(&json!({"name":name,"removed":true,"agent":hex::encode(original.agent.0),"messages_retained":true,"left_in_place":left}))?;
            } else {
                ctx.print(&format!(
                    "Removed agent: {}\nKeys and messages retained",
                    visible(&name)
                ))?;
                for item in &left {
                    ctx.print(&item.description())?;
                }
            }
        }
    }
    std::fs::remove_file(journal)?;
    Ok(())
}
