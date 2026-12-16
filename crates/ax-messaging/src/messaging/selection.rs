//! Public workspace mailbox selections; private keys and session tokens stay local.
use super::attachment::{Attachment, SessionStatus};
use super::harness::{DiscoveryContext, visible};
use super::keys::PublicKey;
use super::local::{attach, call, session_conflict};
use super::v1::host::V1MessagingHost;
use super::v1::local::{LocalAgent, LocalRequest, LocalStatus};
use super::v1::message::Destination;
use super::v1::records::AllowedSender;
use super::v1::rpc::V1Error;
use aster_diagnostics::{Error, Result};
use serde::{Deserialize, Serialize};
use std::{
    collections::BTreeMap,
    path::{Path, PathBuf},
};

/// Name of the public workspace mailbox selection file.
pub const FILE: &str = "agent.ax.toml";

/// One public mailbox selection retained in `agent.ax.toml`.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Selection {
    /// Version of the selection record.
    pub version: u32,
    /// Public key of the selected mailbox agent.
    pub agent: PublicKey,
    /// Owner root of the host that serves this mailbox.
    pub root: PublicKey,
    /// Identity of the node that serves this mailbox.
    pub node: PublicKey,
    /// Registered host-local name of the selected mailbox.
    pub name: String,
    /// Workspace registered with the selected mailbox.
    pub workspace: PathBuf,
    /// Harness selected by the mailbox setup.
    #[serde(default)]
    pub harness: String,
    /// Senders whose mail this mailbox may process automatically. An empty list
    /// admits nobody; `ax processing enable` seeds the effective policy from
    /// this selection. Keys, never names: a renamed or replaced registration
    /// cannot inherit an allowance.
    #[serde(default)]
    pub allowed_senders: Vec<AllowedSender>,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Document {
    version: u32,
    agents: BTreeMap<String, Entry>,
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Entry {
    id: String,
    root: String,
    node: String,
    harness: String,
    workspace: PathBuf,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    allowed_senders: Vec<AllowedSenderEntry>,
}

/// The `agent.ax.toml` form of one allowed sender. It mirrors the stored
/// [`AllowedSender`] variant shape but carries hex public keys, because TOML is
/// edited by hand while the v1 record keeps the byte-array wire form.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(
    tag = "kind",
    content = "key",
    rename_all = "snake_case",
    deny_unknown_fields
)]
enum AllowedSenderEntry {
    Owner(String),
    Agent { node: String, agent: String },
}

impl AllowedSenderEntry {
    fn to_allowed(&self) -> Result<AllowedSender> {
        match self {
            Self::Owner(root) => Ok(AllowedSender::Owner(public_key(root)?)),
            Self::Agent { node, agent } => Ok(AllowedSender::Agent {
                node: public_key(node)?,
                agent: public_key(agent)?,
            }),
        }
    }

    fn from_allowed(sender: &AllowedSender) -> Self {
        match sender {
            AllowedSender::Owner(root) => Self::Owner(hex::encode(root.0)),
            AllowedSender::Agent { node, agent } => Self::Agent {
                node: hex::encode(node.0),
                agent: hex::encode(agent.0),
            },
        }
    }
}
fn public_key(value: &str) -> Result<PublicKey> {
    let bytes = hex::decode(value).map_err(|_| Error::usage("invalid public agent identity"))?;
    Ok(PublicKey(bytes.try_into().map_err(|_| {
        Error::usage("invalid public agent identity")
    })?))
}
fn exists(path: &Path) -> Result<bool> {
    match std::fs::symlink_metadata(path) {
        Ok(_) => Ok(true),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(e) => Err(e.into()),
    }
}
/// Load and validate the mailbox selections in the given workspace file.
pub fn read(path: &Path) -> Result<Vec<Selection>> {
    let mut selections = BTreeMap::new();
    if exists(&path.join(FILE))? {
        let bytes = crate::files::read_bounded(&path.join(FILE), 262144, false)?;
        let doc: Document = toml::from_str(std::str::from_utf8(&bytes)?)
            .map_err(|e| Error::usage(format!("invalid {FILE}: {e}")))?;
        if doc.version != 1 {
            return Err(Error::usage("unsupported agent selection version"));
        }
        for (name, entry) in doc.agents {
            let allowed_senders = entry
                .allowed_senders
                .iter()
                .map(AllowedSenderEntry::to_allowed)
                .collect::<Result<Vec<_>>>()?;
            let selection = Selection {
                version: 1,
                agent: public_key(&entry.id)?,
                root: public_key(&entry.root)?,
                node: public_key(&entry.node)?,
                name: name.clone(),
                workspace: entry.workspace,
                harness: entry.harness,
                allowed_senders,
            };
            validate(&selection, path)?;
            selections.insert(name, selection);
        }
    }
    Ok(selections.into_values().collect())
}
fn validate(selected: &Selection, path: &Path) -> Result<()> {
    if selected.version != 1 || selected.workspace != path {
        return Err(Error::usage(
            "agent selection belongs to another workspace or version",
        ));
    }
    Ok(())
}
/// Back up the existing selection file into the local profile state.
pub fn backup(home: &Path, path: &Path) -> Result<()> {
    let bytes = crate::files::read_bounded(&path.join(FILE), 262144, false)?;
    crate::platform::private::save_private(
        &home
            .join("agent-keys")
            .join(format!("selection-backup-{}.toml", uuid::Uuid::new_v4())),
        &bytes,
    )
    .map_err(Into::into)
}
fn write(path: &Path, entries: Vec<Selection>) -> Result<()> {
    let agents = entries
        .into_iter()
        .map(|s| {
            (
                s.name,
                Entry {
                    id: hex::encode(s.agent.0),
                    root: hex::encode(s.root.0),
                    node: hex::encode(s.node.0),
                    harness: s.harness,
                    workspace: s.workspace,
                    allowed_senders: s
                        .allowed_senders
                        .iter()
                        .map(AllowedSenderEntry::from_allowed)
                        .collect(),
                },
            )
        })
        .collect();
    let doc = Document { version: 1, agents };
    let bytes = toml::to_string_pretty(&doc)
        .map_err(|e| Error::usage(format!("cannot serialize agent selection: {e}")))?;
    crate::platform::private::save_private(&path.join(FILE), bytes.as_bytes())?;
    Ok(())
}
/// Persist the public selection for this mailbox in its workspace.
pub fn save(selected: &Selection) -> Result<()> {
    let mut entries = read(&selected.workspace)?;
    entries.retain(|s| s.name != selected.name);
    entries.push(selected.clone());
    write(&selected.workspace, entries)
}

/// The automatic-processing allowlist one workspace selection names for a
/// mailbox identity. A missing file or entry admits nobody: automatic
/// processing is default-deny.
pub fn allowed_senders(path: &Path, agent: PublicKey) -> Result<Vec<AllowedSender>> {
    Ok(read(path)?
        .into_iter()
        .find(|entry| entry.agent == agent)
        .map(|entry| entry.allowed_senders)
        .unwrap_or_default())
}
/// Remove the matching selection while preserving other mailbox entries.
pub fn remove(selected: &Selection) -> Result<()> {
    let mut entries = read(&selected.workspace)?;
    let before = entries.len();
    entries.retain(|s| {
        s.agent != selected.agent || s.root != selected.root || s.node != selected.node
    });
    if before != entries.len() {
        let empty = entries.is_empty();
        write(&selected.workspace, entries)?;
        if empty {
            std::fs::remove_file(selected.workspace.join(FILE))?;
        }
    }
    Ok(())
}
/// Resolve an explicit harness choice or detect it from the invoking session.
pub fn harness(explicit: Option<&str>) -> Result<String> {
    let value = explicit.map(str::to_owned).unwrap_or_else(|| {
        if std::env::var_os("CLAUDE_CODE_SESSION_ID").is_some() {
            "claude".into()
        } else if std::env::var_os("CODEX_THREAD_ID").is_some() {
            "codex".into()
        } else if std::env::var_os(OPENCODE_SESSION).is_some() {
            // opencode exports its session id to every tool shell. It is served
            // by the executable-hook adapter ax ships, registered with
            // `ax agent adapters install opencode`, not by a built-in.
            "opencode".into()
        } else {
            "manual".into()
        }
    });
    let value = if value == "claude-code" {
        "claude".into()
    } else {
        value
    };
    if value != "manual" {
        crate::messaging::v1::records::validate_harness_id(&value)
            .map_err(|_| Error::usage("harness must begin with a lowercase letter and contain only lowercase letters, numbers, dots, hyphens or underscores"))?;
    }
    Ok(value)
}
/// Derive a default mailbox label from the workspace and harness.
pub fn suggested_name(path: &Path, harness: &str) -> String {
    let directory = path.file_name().and_then(|n| n.to_str()).unwrap_or("agent");
    let directory: String = directory
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '-' || c == '_' {
                c
            } else {
                '-'
            }
        })
        .collect();
    format!("{directory}-{harness}")
}
/// Which command option names the selected mailbox, so selection errors
/// print the flag the caller can actually type.
#[derive(Clone, Copy, Debug)]
pub enum Role {
    /// `--agent NAME`: the caller's own mailbox (fetch, inbox, status, watch).
    Mailbox,
    /// `--from NAME` on `ax send`: the local agent that sends.
    SendFrom,
    /// `--from NAME` on `ax reply`: the local agent that replies.
    ReplyFrom,
}

impl Role {
    fn flag(self) -> &'static str {
        match self {
            Self::Mailbox => "--agent",
            Self::SendFrom | Self::ReplyFrom => "--from",
        }
    }
}

fn ambiguous(entries: &[Selection], role: Role) -> Error {
    Error::usage(format!(
        "several agents match this workspace; select one with {} NAME: {}",
        role.flag(),
        entries
            .iter()
            .map(|e| e.name.as_str())
            .collect::<Vec<_>>()
            .join(", ")
    ))
    .with_details(serde_json::json!({"code": "ambiguous_agent_selection"}))
}

/// Whether selecting an agent requires a choice among several mailboxes.
pub fn is_ambiguous(error: &Error) -> bool {
    error.details().and_then(|details| details["code"].as_str())
        == Some("ambiguous_agent_selection")
}

/// Choose a registered workspace mailbox and confirm it with the local host.
pub async fn select(
    socket: &crate::messaging::local::Endpoint,
    path: &Path,
    name: Option<&str>,
    role: Role,
) -> Result<Selection> {
    let entries = read(path)?;
    if let Some(name) = name {
        return entries.into_iter().find(|e| e.name == name).ok_or_else(|| {
            Error::usage(match role {
                Role::Mailbox => {
                    format!("no agent `{name}` selected in this workspace; inspect ax agent list")
                }
                Role::SendFrom => format!(
                    "no agent `{name}` is registered in this workspace; --from selects your local agent that sends, not the recipient. Send with `ax send RECIPIENT \"text\"` (add --from NAME only when several agents share this workspace); inspect ax agent list"
                ),
                Role::ReplyFrom => format!(
                    "no agent `{name}` is registered in this workspace; --from selects your local agent that replies. Reply with `ax reply MESSAGE_ID \"text\"` (add --from NAME only when several agents share this workspace); inspect ax agent list"
                ),
            })
        });
    }
    if entries.is_empty() {
        return Err(Error::usage(
            "no agent selected in this workspace; run ax agent setup to send as an agent, or ax admin send to send as owner",
        ));
    }
    if entries.len() == 1 {
        return Ok(entries.into_iter().next().unwrap());
    }
    let harness = harness(None)?;
    if let Some(session) = session_id(&harness) {
        let mut matches = Vec::new();
        for selected in &entries {
            let status = call(
                socket,
                LocalRequest::Attach {
                    agent: selected.agent,
                    workspace: path.into(),
                    attachment: None,
                    codex_thread: None,
                    session: None,
                    takeover: false,
                    discovery: None,
                },
            )
            .await
            .map_err(|error| unregistered_entry(error, selected, &entries, role))?;
            let status: SessionStatus = serde_json::from_value(status)?;
            if status.session_id.as_deref() == Some(&session)
                && status
                    .harness
                    .as_deref()
                    .map(|h| h.trim_end_matches("-code"))
                    == Some(harness.as_str())
            {
                matches.push(selected.clone());
            }
        }
        if matches.len() == 1 {
            return Ok(matches.remove(0));
        }
        if matches.len() > 1 {
            return Err(ambiguous(&matches, role));
        }
        // In a session, a harness-only match does not establish that the
        // mailbox belongs to this conversation. Automatic selection stops
        // here; an explicitly named mailbox is still checked by
        // [`ensure_session_owned`], so ownership is enforced either way.
        return Err(Error::usage(format!(
            "no agent in this workspace is attached to this session; select one with {} NAME: {}",
            role.flag(),
            entries
                .iter()
                .map(|e| e.name.as_str())
                .collect::<Vec<_>>()
                .join(", ")
        )));
    }
    // Session-less callers (scripts, cron, manual harness) keep the
    // harness-only fallback: no live conversation can be mismatched.
    let mut matching: Vec<_> = entries
        .iter()
        .filter(|e| e.harness == harness)
        .cloned()
        .collect();
    if matching.len() == 1 {
        return Ok(matching.remove(0));
    }
    if matching.len() > 1 {
        return Err(ambiguous(&matching, role));
    }
    Err(ambiguous(&entries, role))
}

/// A workspace entry the host has no registration for, named with the
/// agents that share the workspace and the flag that selects one. Any other
/// failure is returned unchanged.
fn unregistered_entry(error: Error, entry: &Selection, entries: &[Selection], role: Role) -> Error {
    if error.message() != V1MessagingHost::UNKNOWN_LOCAL_AGENT {
        return error;
    }
    Error::usage(format!(
        "unknown local agent: `{}` in this workspace's {FILE} is not registered on this host; agents sharing this workspace: {}; select one with {} NAME",
        visible(&entry.name),
        entries
            .iter()
            .map(|e| visible(&e.name))
            .collect::<Vec<_>>()
            .join(", "),
        role.flag(),
    ))
}

/// The mailbox on this host that message `id` was delivered to, for `ax
/// messages fetch` and `ax reply` run without `--workspace` and without a
/// mailbox flag. Works from any directory.
///
/// The host's record of the message decides: its signed destination names
/// the mailbox. Nothing is guessed from the directory or the session, and
/// nothing falls back to owner authority.
pub async fn select_for_message(
    socket: &crate::messaging::local::Endpoint,
    id: &str,
    node: PublicKey,
) -> Result<Selection> {
    let unknown = V1Error::UnknownMessage {
        message_id: id.to_owned(),
    }
    .to_string();
    let destination = match call(socket, LocalRequest::Status { id: id.to_owned() }).await {
        Ok(value) => Some(serde_json::from_value::<LocalStatus>(value)?.destination),
        Err(error) if error.message() == unknown => None,
        Err(error) => return Err(error),
    };
    let registrations: Vec<LocalAgent> =
        serde_json::from_value(call(socket, LocalRequest::Registrations).await?)?;
    message_mailbox(id, destination, node, &registrations)
}

/// The active registration on `node` that `destination` names. `None` is a
/// message ID this host holds no record of. An owner destination, another
/// node's mailbox and an unregistered mailbox each fail with what they are.
fn message_mailbox(
    id: &str,
    destination: Option<Destination>,
    node: PublicKey,
    registrations: &[LocalAgent],
) -> Result<Selection> {
    let id = visible(id);
    let refused = |what: &str| Error::usage(format!("message {id} is addressed to {what}"));
    let Some(destination) = destination else {
        return Err(Error::not_found(format!(
            "message {id} is not known on this host"
        )));
    };
    let Destination::Mailbox {
        node: destination_node,
        agent,
    } = destination
    else {
        return Err(refused(
            "the owner, not to a mailbox registered on this host",
        ));
    };
    if destination_node != node {
        return Err(refused(
            "a mailbox on another host, not to one registered on this host",
        ));
    }
    let local = registrations
        .iter()
        .find(|local| local.active && local.agent == agent && local.node == node)
        .ok_or_else(|| refused("a mailbox that is not registered on this host"))?;
    Ok(Selection {
        version: 1,
        agent: local.agent,
        root: local.root,
        node: local.node,
        name: local.name.clone(),
        workspace: local.workspace.clone(),
        harness: local.harness.clone(),
        // Fetch and reply never read the processing allowlist.
        allowed_senders: Vec::new(),
    })
}

/// The caller's live session id for one detected harness, if the environment
/// exports one. This is the single session detection point for automatic
/// selection and for the send/reply ownership guard; an explicit `--harness`
/// argument never establishes a session.
pub fn session_id(harness: &str) -> Option<String> {
    match harness {
        "claude" => std::env::var("CLAUDE_CODE_SESSION_ID").ok(),
        "codex" => std::env::var("CODEX_THREAD_ID").ok(),
        "opencode" => std::env::var(OPENCODE_SESSION).ok(),
        _ => None,
    }
}

/// The variable opencode sets in its tool shells to the session's id
/// (observed on opencode 2.2.5).
const OPENCODE_SESSION: &str = "OPENCODE_SESSION_ID";

/// Refuse to send or reply as a mailbox whose stored session attachment is a
/// different, reachable session.
///
/// Replies route to the mailbox identity's attached session, so using a
/// mailbox attached elsewhere would deliver the answer to another
/// conversation. A session-less caller (manual, scripted or cron) cannot
/// mismatch and proceeds, as does a mailbox with no stored attachment. The
/// stored record is probed through the daemon instead of trusted from a status
/// word, so a dead or invisible record is never mistaken for a live owner.
pub async fn ensure_session_owned(
    socket: &crate::messaging::local::Endpoint,
    selected: &Selection,
) -> Result<()> {
    let caller_harness = harness(None)?;
    let Some(caller_session) = session_id(&caller_harness) else {
        return Ok(());
    };
    let stored: crate::messaging::harness::StoredAttachment = serde_json::from_value(
        call(
            socket,
            LocalRequest::StoredAttachment {
                agent: selected.agent,
                workspace: selected.workspace.clone(),
            },
        )
        .await?,
    )?;
    match stored {
        crate::messaging::harness::StoredAttachment::None => Ok(()),
        crate::messaging::harness::StoredAttachment::Reachable(target) => {
            if target.session_id == caller_session {
                return Ok(());
            }
            let attached_harness = target.harness.trim_end_matches("-code").to_owned();
            Err(Error::usage(format!(
                "agent `{}` is attached to {} session {}, not this session ({} session {}); a reply to `{}` would reach that session. Repeat `ax agent setup --takeover` from this session to take the mailbox over, or select a different --from.",
                visible(&selected.name),
                visible(&attached_harness),
                visible(&target.session_id),
                visible(&caller_harness),
                visible(&caller_session),
                visible(&selected.name),
            )))
        }
        // An unreadable record cannot prove a live owner, and a send never
        // deletes or rewrites it. Proceed without rebinding: the asymmetry with
        // setup (which cannot overwrite it either) is deliberate.
        crate::messaging::harness::StoredAttachment::Unreadable { .. } => Ok(()),
        crate::messaging::harness::StoredAttachment::Stale { session_id, .. } => {
            if session_id == caller_session {
                return Ok(());
            }
            // The stored attachment does not answer, so setup would replace it
            // without `--takeover`; apply the same rule here instead of blocking
            // sends behind a dead record. Only a caller that can name its own
            // live attachment rebinds; a partial harness environment still sends
            // and leaves the record alone.
            let can_replace = match selected.harness.as_str() {
                "claude" | "claude-code" | "" => Attachment::capture().ok().flatten().is_some(),
                "codex" => std::env::var_os("CODEX_THREAD_ID").is_some(),
                _ => false,
            };
            if !can_replace {
                return Ok(());
            }
            // The replacement is best-effort: a caller that cannot record its
            // own live attachment still sends (the dead record is healed by the
            // next delivery refresh). Only a typed conflict — the endpoint
            // answered while this check ran — blocks, because a reachable
            // session is exactly what `--takeover` governs.
            match attach(
                socket,
                selected,
                None,
                false,
                DiscoveryContext::for_harness(&selected.harness),
            )
            .await
            {
                Ok(_) => Ok(()),
                Err(error) if session_conflict(&error) => Err(error),
                Err(_) => Ok(()),
            }
        }
    }
}
