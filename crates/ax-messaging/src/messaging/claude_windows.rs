//! Live Claude Code session attachment on Windows.
//!
//! Claude Code 2.1.318 publishes each running session in
//! `<CLAUDE_CONFIG_DIR>/sessions/<pid>.json`: the session id, the workspace,
//! the process start time and a local named-pipe endpoint
//! (`\\.\pipe\LOCAL\cc-msg-...`). A sibling `<pid>.<hash>.key` file carries the
//! peer token the endpoint requires. This module validates that endpoint the
//! way the Unix implementation validates its socket, and speaks the same
//! newline-delimited JSON notification frames over the pipe.
//!
//! Identity is the stronger Windows analogue of the Unix peer check: the
//! registry file must be private and owned by this account, its recorded PID
//! and `procStart` must match the live process, the pipe's server process must
//! be that same PID, and the server token's account SID must be this account.
//! A different account, a reused PID or a replaced pipe is refused; an
//! unreadable or vanished endpoint is uncertain, never proof of a closed
//! session.
//!
//! A pipe write is a notification attempt, never a pickup receipt. Whether the
//! session acts on the notice is decided only by the harness's own fetch.

use anyhow::{Result, anyhow, ensure};
use serde::{Deserialize, Serialize};
use std::{
    path::{Path, PathBuf},
    time::Duration,
};
use tokio::{
    io::AsyncWriteExt,
    net::windows::named_pipe::{ClientOptions, NamedPipeClient},
};

use crate::messaging::attachment::{Attachment, AttachmentProbe};
use crate::platform::principal::PlatformPrincipal;

use crate::messaging::harness::{
    SessionInfo, SessionTarget, command_json, command_json_with_env, fetch_notice,
};

/// Named-pipe namespace prefix for the local machine. A path outside this
/// namespace is not a local endpoint and is refused.
const PIPE_PREFIX: &str = r"\\.\pipe\";

/// One session row from `claude agents --json`. Unknown fields are ignored so
/// a harness that adds display metadata does not break discovery. Historical
/// background rows may omit the PID: a row that cannot name its registry entry
/// is skipped and counted, never fatal for the whole listing.
#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct ClaudeRow {
    session_id: String,
    cwd: PathBuf,
    name: Option<String>,
    pid: Option<i32>,
}

/// One configuration context's tolerant listing result.
#[derive(Default)]
pub(crate) struct ClaudeListing {
    pub(crate) sessions: Vec<Discovered>,
    pub(crate) diagnostics: Vec<String>,
}

/// Per-context cap on row diagnostics, matching the Unix listing.
const MAX_ROW_DIAGNOSTICS: usize = 5;

/// The private per-process registry Claude writes at `<config>/sessions/<pid>.json`.
#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct ClaudeRegistry {
    pid: i32,
    session_id: String,
    cwd: PathBuf,
    #[serde(default)]
    pid_domain: Option<String>,
    #[serde(default)]
    proc_start: Option<String>,
    messaging_socket_path: Option<PathBuf>,
}

/// The peer key file Claude writes next to the registry entry.
#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct PeerKey {
    peer_token: String,
    #[serde(default)]
    proc_start_ft: Option<String>,
}

/// Identity of a live Claude session endpoint. `pipe` is the registry-reported
/// named-pipe path, `server_pid` the process that owns the server end and
/// `server_start` its raw `FILETIME` creation time. Rechecking all three
/// detects a replaced pipe or a reused process ID.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Endpoint {
    pub(crate) pipe: String,
    pub(crate) server_pid: u32,
    pub(crate) server_start: u64,
}

/// A validated same-account session candidate.
pub(crate) struct Discovered {
    pub(crate) info: SessionInfo,
    /// The validated attachment and endpoint are the evidence behind the
    /// candidate; discovery publishes only `info`.
    pub(crate) attachment: Attachment,
    pub(crate) endpoint: Endpoint,
}

/// Same-account Claude Code discovery and live attachment. `root` is the
/// Claude configuration directory (`CLAUDE_CONFIG_DIR` or
/// `%USERPROFILE%\.claude`); `None` means the location is unknown and every
/// operation reports that instead of scanning a guess.
pub(crate) struct ClaudeSessions {
    root: Option<PathBuf>,
    principal: PlatformPrincipal,
    /// Whether discovery runs the harness CLI with the host's ambient
    /// environment (the default context) or sets `CLAUDE_CONFIG_DIR` for the
    /// child to the context's own root.
    ambient: bool,
}

impl ClaudeSessions {
    pub(crate) fn new(root: Option<PathBuf>, principal: PlatformPrincipal) -> Result<Self> {
        ensure!(
            principal.windows_sid().is_some(),
            "Claude session discovery requires a Windows account principal"
        );
        Ok(Self {
            root,
            principal,
            ambient: true,
        })
    }

    /// A discovery context's own configuration root. The root is set for the
    /// child CLI only; the host process environment is never mutated.
    pub(crate) fn for_context(root: PathBuf, principal: PlatformPrincipal) -> Result<Self> {
        ensure!(
            root.is_absolute(),
            "Claude configuration root must be absolute"
        );
        let mut sessions = Self::new(Some(root), principal)?;
        sessions.ambient = false;
        Ok(sessions)
    }

    fn sessions_dir(&self) -> Result<PathBuf> {
        self.root.as_ref().map(|root| root.join("sessions")).ok_or_else(|| {
            anyhow!("CLAUDE_CONFIG_DIR and USERPROFILE are unavailable, so Claude's session store cannot be located")
        })
    }

    /// Enumerate live sessions Claude reports and keep only candidates whose
    /// registry, process and pipe identity agree and admit this account. One
    /// malformed row is skipped and named; it never discards the valid rows
    /// beside it. Rows enter the caller-owned buffer as they validate, so a
    /// caller that bounds the whole context keeps the rows observed before its
    /// deadline instead of losing them with the cancelled future.
    pub(crate) async fn discover_into(&self, listing: &mut ClaudeListing) -> Result<()> {
        let sessions = self.sessions_dir()?;
        let document = self.listing_json().await?;
        let (rows, malformed) = Self::parse_rows(document)?;
        if !malformed.is_empty() {
            listing.diagnostics.push(format!(
                "skipped {} malformed session row(s)",
                malformed.len()
            ));
            for entry in malformed.iter().take(MAX_ROW_DIAGNOSTICS) {
                listing
                    .diagnostics
                    .push(format!("malformed session {entry}"));
            }
            if malformed.len() > MAX_ROW_DIAGNOSTICS {
                listing.diagnostics.push(format!(
                    "{} more malformed row(s) were skipped",
                    malformed.len() - MAX_ROW_DIAGNOSTICS
                ));
            }
        }
        if let Err(error) = crate::platform::windows::verify_private_directory(&sessions) {
            // A missing directory is simply "no sessions"; a shared or
            // reparse-point directory is never trusted.
            if std::fs::symlink_metadata(&sessions).is_ok() {
                return Err(anyhow!(
                    "Claude's local session store is not private: {error}"
                ));
            }
        }
        let mut invalid = 0usize;
        for row in rows {
            let row_session = crate::messaging::harness::visible(&row.session_id);
            match self.candidate(row).await {
                Ok(candidate) => listing.sessions.push(candidate),
                Err(error) => {
                    invalid += 1;
                    if invalid <= MAX_ROW_DIAGNOSTICS {
                        // The wrapped cause (a pipe open error, for example)
                        // is persisted into LiveRefresh/StaleBinding
                        // diagnostics and shown by `ax agent sessions`, so the
                        // OS cause must survive rendering.
                        listing
                            .diagnostics
                            .push(format!("session {row_session}: {error:#}"));
                    }
                }
            }
        }
        if invalid > MAX_ROW_DIAGNOSTICS {
            listing.diagnostics.push(format!(
                "{} more session(s) could not be validated",
                invalid - MAX_ROW_DIAGNOSTICS
            ));
        }
        Ok(())
    }

    /// Run the harness listing command for this configuration context.
    async fn listing_json(&self) -> Result<serde_json::Value> {
        match (self.ambient, self.root.as_deref()) {
            (false, Some(root)) => {
                command_json_with_env(
                    "claude",
                    &["agents", "--json"],
                    Some(("CLAUDE_CONFIG_DIR", root.as_os_str())),
                )
                .await
            }
            _ => command_json("claude", &["agents", "--json"]).await,
        }
    }

    /// Parse one listing tolerantly. A malformed row is named by index (and
    /// by session id when one is readable) and skipped.
    fn parse_rows(value: serde_json::Value) -> Result<(Vec<ClaudeRow>, Vec<String>)> {
        let rows = value
            .as_array()
            .ok_or_else(|| anyhow!("Claude returned an invalid session listing"))?;
        ensure!(
            rows.len() <= 256,
            "Claude returned more than 256 sessions; narrow the local session set"
        );
        let mut parsed = Vec::new();
        let mut malformed = Vec::new();
        for (index, row) in rows.iter().enumerate() {
            let name = row
                .get("sessionId")
                .and_then(serde_json::Value::as_str)
                .map(|id| format!("row {index} ({})", crate::messaging::harness::visible(id)))
                .unwrap_or_else(|| format!("row {index}"));
            match serde_json::from_value::<ClaudeRow>(row.clone()) {
                Ok(row) if row.pid.is_some_and(|pid| pid > 0) => parsed.push(row),
                Ok(_) => malformed.push(format!("{name} has no valid pid")),
                Err(error) => malformed.push(format!("{name}: {error}")),
            }
        }
        Ok((parsed, malformed))
    }

    async fn candidate(&self, row: ClaudeRow) -> Result<Discovered> {
        let pid = row
            .pid
            .filter(|pid| *pid > 0)
            .ok_or_else(|| anyhow!("invalid Claude PID"))?;
        let pid = pid as u32;
        let registry = self.registry(pid)?;
        ensure!(
            registry.pid == pid as i32
                && registry.session_id == row.session_id
                && same_workspace(&registry.cwd, &row.cwd),
            "Claude registry identity mismatch"
        );
        if let (Some(recorded), Some(local)) = (registry.pid_domain.as_deref(), pid_domain()) {
            ensure!(
                recorded.eq_ignore_ascii_case(&local),
                "Claude session registry belongs to another host"
            );
        }
        let proc_start = registry
            .proc_start
            .as_deref()
            .and_then(|value| value.parse::<u64>().ok())
            .ok_or_else(|| anyhow!("Claude session registry has no process start time"))?;
        ensure!(
            crate::platform::windows::process_creation_filetime(pid) == Some(proc_start),
            "Claude session process differs from its registry entry"
        );
        let pipe = registry
            .messaging_socket_path
            .ok_or_else(|| anyhow!("Claude session has no messaging pipe"))?;
        let token = self.peer_token(&self.sessions_dir()?, pid, proc_start)?;
        let attachment = Attachment {
            socket: pipe,
            session_id: row.session_id.clone(),
            token: Some(token),
        };
        let (_, endpoint) = self.connect(&attachment, None).await?;
        ensure!(
            endpoint.server_pid == pid,
            "Claude pipe process differs from discovery"
        );
        let target = SessionTarget {
            harness: "claude".into(),
            session_id: row.session_id,
            workspace: row.cwd,
        };
        target.validate()?;
        Ok(Discovered {
            info: SessionInfo {
                target,
                name: row.name,
                mailbox: None,
                ambiguous_mailboxes: Vec::new(),
                context: None,
            },
            attachment,
            endpoint,
        })
    }

    fn registry(&self, pid: u32) -> Result<ClaudeRegistry> {
        let path = self.sessions_dir()?.join(format!("{pid}.json"));
        let bytes = crate::files::read_bounded(&path, 65536, true)
            .map_err(|error| anyhow!("Claude session registry cannot be read: {error}"))?;
        Ok(serde_json::from_slice(&bytes)?)
    }

    /// Read the peer token for a session. Claude names the key
    /// `<pid>.<hash>.key` and records the same process creation time in it, so
    /// a stale key from a previous process with the same PID is rejected.
    fn peer_token(&self, sessions: &Path, pid: u32, proc_start: u64) -> Result<String> {
        let expected = proc_start.to_string();
        let prefix = format!("{pid}.");
        let mut found = None;
        let mut examined = 0usize;
        for entry in std::fs::read_dir(sessions)?.take(512) {
            examined += 1;
            let Ok(entry) = entry else { continue };
            let name = entry.file_name();
            let Some(name) = name.to_str() else { continue };
            if !name.starts_with(&prefix) || !name.ends_with(".key") {
                continue;
            }
            let Ok(bytes) = crate::files::read_bounded(&entry.path(), 65536, true) else {
                continue;
            };
            let Ok(key) = serde_json::from_slice::<PeerKey>(&bytes) else {
                continue;
            };
            if key.proc_start_ft.as_deref() != Some(expected.as_str()) {
                continue;
            }
            if found.is_some() {
                return Err(anyhow!(
                    "Claude published more than one peer key for this session"
                ));
            }
            found = Some(key.peer_token);
        }
        let token = found.ok_or_else(|| {
            anyhow!(if examined >= 512 {
                "Claude's session listing exceeded its bound before the peer key was found"
            } else {
                "Claude session peer key is unavailable"
            })
        })?;
        ensure!(
            !token.is_empty() && token.len() <= 4096 && !token.chars().any(char::is_control),
            "Claude session peer key is invalid"
        );
        Ok(token)
    }

    /// Find the session registry entry named by an environment-captured
    /// attachment and replace the harness's session token with the peer token
    /// the notification endpoint requires.
    pub(crate) fn resolve_attachment(&self, attachment: &Attachment) -> Result<Attachment> {
        attachment.validate()?;
        pipe_name(&attachment.socket)?;
        let sessions = self.sessions_dir()?;
        let mut resolved = None;
        let mut examined = 0usize;
        for entry in std::fs::read_dir(&sessions)?.take(512) {
            examined += 1;
            let Ok(entry) = entry else { continue };
            let name = entry.file_name();
            let Some(name) = name.to_str() else { continue };
            if !name.ends_with(".json") {
                continue;
            }
            let Ok(bytes) = crate::files::read_bounded(&entry.path(), 65536, true) else {
                continue;
            };
            let Ok(registry) = serde_json::from_slice::<ClaudeRegistry>(&bytes) else {
                continue;
            };
            if registry.session_id != attachment.session_id {
                continue;
            }
            let Some(pipe) = registry.messaging_socket_path else {
                continue;
            };
            if !same_pipe(&pipe, &attachment.socket) {
                continue;
            }
            let Some(proc_start) = registry
                .proc_start
                .as_deref()
                .and_then(|value| value.parse::<u64>().ok())
            else {
                continue;
            };
            if crate::platform::windows::process_creation_filetime(registry.pid as u32)
                != Some(proc_start)
            {
                continue;
            }
            if resolved.is_some() {
                return Err(anyhow!(
                    "Claude published more than one registry entry for this session"
                ));
            }
            resolved = Some((registry.pid as u32, proc_start, pipe));
        }
        let (pid, proc_start, pipe) = resolved.ok_or_else(|| {
            anyhow!(if examined >= 512 {
                "Claude's session listing exceeded its bound before the attached session was found"
            } else {
                "Claude's session registry does not list the attached session"
            })
        })?;
        let token = self.peer_token(&sessions, pid, proc_start)?;
        Ok(Attachment {
            socket: pipe,
            session_id: attachment.session_id.clone(),
            token: Some(token),
        })
    }

    /// Open a session endpoint and prove it belongs to this account and, when
    /// an expected identity is supplied, to the same process as before.
    pub(crate) async fn connect(
        &self,
        attachment: &Attachment,
        expected: Option<&Endpoint>,
    ) -> Result<(NamedPipeClient, Endpoint)> {
        attachment.validate()?;
        let pipe = pipe_name(&attachment.socket)?;
        let client = ClientOptions::new()
            .open(&attachment.socket)
            .map_err(|error| {
                // Preserve the typed io error in the chain: the notice path
                // classifies a missing pipe as definite absence, and a formatted
                // message would hide the error kind.
                anyhow::Error::new(error).context("Claude session pipe cannot be opened")
            })?;
        let endpoint = self.inspect(&client, &pipe)?;
        if let Some(expected) = expected {
            ensure!(
                endpoint == *expected,
                "Claude session endpoint was replaced; repeat setup from the intended session"
            );
        }
        Ok((client, endpoint))
    }

    fn inspect(&self, client: &NamedPipeClient, pipe: &str) -> Result<Endpoint> {
        use std::os::windows::io::AsRawHandle;
        use windows_sys::Win32::Foundation::HANDLE;

        let handle = client.as_raw_handle() as HANDLE;
        // SAFETY: `handle` is the live session pipe handle from
        // `client.as_raw_handle()`; `client` stays open for this call.
        let (server_pid, sid) = unsafe { crate::platform::windows::pipe_server_process(handle) }
            .map_err(|error| anyhow!("{error}"))?;
        let server = PlatformPrincipal::windows(&sid).map_err(|error| anyhow!("{error}"))?;
        ensure!(
            self.principal.admits(&server),
            "Claude session pipe belongs to another account"
        );
        let server_start = crate::platform::windows::process_creation_filetime(server_pid)
            .ok_or_else(|| anyhow!("Claude session pipe server is no longer running"))?;
        Ok(Endpoint {
            pipe: pipe.to_owned(),
            server_pid,
            server_start,
        })
    }

    /// Inspect a saved live attachment without deciding whether the saved
    /// session is gone. Only a missing pipe is definite absence; permission
    /// failures, identity changes and timeouts are uncertain.
    pub(crate) async fn probe_attachment(
        &self,
        attachment: &Attachment,
        endpoint: &Endpoint,
    ) -> AttachmentProbe {
        let pipe = match pipe_name(&attachment.socket) {
            Ok(pipe) => pipe,
            Err(error) => {
                return AttachmentProbe::Uncertain(format!(
                    "the saved Claude session endpoint is invalid: {error}"
                ));
            }
        };
        let client = match ClientOptions::new().open(&attachment.socket) {
            Ok(client) => client,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                return AttachmentProbe::Absent(
                    "the saved Claude session pipe no longer exists".into(),
                );
            }
            Err(error) => {
                return AttachmentProbe::Uncertain(format!(
                    "the saved Claude session pipe cannot be opened: {error}"
                ));
            }
        };
        match self.inspect(&client, &pipe) {
            Ok(current) if current == *endpoint => AttachmentProbe::Alive,
            Ok(_) => {
                AttachmentProbe::Uncertain("the saved Claude session endpoint was replaced".into())
            }
            Err(error) => AttachmentProbe::Uncertain(format!(
                "the saved Claude session could not be verified: {error}"
            )),
        }
    }

    /// Send one fetch notice per assigned message. `attempt_id` is `None` on
    /// the no-launch pending-notice path, which renders no `--attempt`. The
    /// endpoint requires the session's peer token as a separate auth frame
    /// before the user frame; without it the session silently ignores the
    /// connection. Best effort: the caller treats any error as an uncertain
    /// notification, never as pickup.
    pub(crate) async fn send_notice(
        &self,
        attachment: &Attachment,
        endpoint: &Endpoint,
        attempt_id: Option<&str>,
        agent_name: &str,
        messages: &[String],
    ) -> Result<()> {
        for message_id in messages {
            let content = fetch_notice(message_id, attempt_id, agent_name, None);
            self.send_text(attachment, Some(endpoint), message_id, &content)
                .await?;
        }
        Ok(())
    }

    async fn send_text(
        &self,
        attachment: &Attachment,
        expected: Option<&Endpoint>,
        id: &str,
        content: &str,
    ) -> Result<()> {
        let (mut client, _) = self.connect(attachment, expected).await?;
        let frame = serde_json::json!({
            "type": "user",
            "message": {"role": "user", "content": content},
            "session_id": attachment.session_id,
            "uuid": uuid::Uuid::new_v4().to_string(),
            "msg_id": id,
            "msgV": 1,
            "priority": "next"
        });
        let mut bytes = Vec::new();
        if let Some(token) = &attachment.token {
            serde_json::to_writer(
                &mut bytes,
                &serde_json::json!({"type": "auth", "token": token}),
            )?;
            bytes.push(b'\n');
        }
        serde_json::to_writer(&mut bytes, &frame)?;
        bytes.push(b'\n');
        tokio::time::timeout(Duration::from_secs(3), async {
            client.write_all(&bytes).await?;
            client.shutdown().await
        })
        .await
        .map_err(|_| anyhow!("Claude notification write timed out"))??;
        Ok(())
    }
}

/// Validate and return a local named-pipe path. `\\.\pipe\` is the local
/// machine namespace; a remote `\\server\pipe\` path or a non-UTF-8 path is
/// refused.
fn pipe_name(path: &Path) -> Result<String> {
    let value = path
        .to_str()
        .ok_or_else(|| anyhow!("Claude session pipe path is not UTF-8"))?;
    let Some(rest) = value
        .get(..PIPE_PREFIX.len())
        .filter(|prefix| prefix.eq_ignore_ascii_case(PIPE_PREFIX))
        .map(|_| &value[PIPE_PREFIX.len()..])
    else {
        return Err(anyhow!(
            "Claude session endpoint must be a local named pipe"
        ));
    };
    ensure!(
        !rest.is_empty() && value.len() <= 4096 && !value.chars().any(char::is_control),
        "Claude session pipe path is invalid"
    );
    Ok(value.to_owned())
}

pub(crate) fn same_pipe(a: &Path, b: &Path) -> bool {
    match (a.to_str(), b.to_str()) {
        (Some(a), Some(b)) => a.eq_ignore_ascii_case(b),
        _ => a == b,
    }
}

/// Windows workspace comparison: canonicalise both paths (the harness records
/// the process cwd, which may be a short or long form) and compare
/// case-insensitively, as NTFS does.
pub(crate) fn same_workspace(recorded: &Path, expected: &Path) -> bool {
    if recorded == expected {
        return true;
    }
    let canonical = |path: &Path| {
        std::fs::canonicalize(path)
            .ok()
            .map(|path| path.to_string_lossy().to_lowercase())
    };
    matches!(
        (canonical(recorded), canonical(expected)),
        (Some(recorded), Some(expected)) if recorded == expected
    )
}

/// The harness's own process-domain label for this machine.
fn pid_domain() -> Option<String> {
    std::env::var("COMPUTERNAME")
        .ok()
        .filter(|name| !name.is_empty())
        .map(|name| format!("win32:{}", name.to_lowercase()))
}
