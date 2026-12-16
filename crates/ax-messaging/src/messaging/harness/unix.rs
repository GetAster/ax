//! Unix same-account harness discovery, attachment and session channel.
//!
//! Discovers running Claude and Codex sessions under the same OS account,
//! validates their private socket endpoints and reports which local mailbox,
//! if any, is attached. The platform-neutral orchestration (the v1 binding
//! record, discovery contexts, the conflict table, refresh and the session
//! channel) lives in [`super::shared`]; this module supplies the Unix
//! transport: Claude's private socket registry, the Codex app-server RPC and
//! the one-shot socket/queue delivery. A socket write is never a pickup
//! receipt; supervised launch and session capture belong to the processing
//! scheduler.

use anyhow::{Context, Result, anyhow, ensure};
use futures_util::{SinkExt, StreamExt};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::{
    os::unix::fs::{FileTypeExt, MetadataExt},
    path::{Path, PathBuf},
    time::Duration,
};
use tokio::net::UnixStream;

use crate::messaging::attachment::{Attachment, AttachmentProbe, SessionStatus, definite_absence};
use crate::messaging::claude::{ClaudeSessions, Endpoint};
use crate::messaging::keys::PublicKey;
use crate::messaging::v1::adapters::{self, AdapterEnvironment};
use crate::messaging::v1::local::LocalAgent;
use crate::messaging::v1::records::SessionReference;
use crate::platform::principal::PlatformPrincipal;

use super::refresh::{
    LiveRefresh, STALE_REASON_NO_MATCH, STALE_REASON_REPLACED_IDENTITY, harness_root,
};
use super::shared::{
    Binding, BuiltinAttach, ContextListing, DeliveryError, Discovered, LiveProbe, LiveTransport,
    Notice, PreparedLive,
};
use super::{
    CODEX_REPLY_QUOTING, DiscoveryContext, SessionInfo, SessionTarget, fetch_notice,
    session_reference, visible,
};

mod waiters;
pub(crate) use waiters::{HookSession, WaitRequest};

/// The Unix composition: the shared orchestration over [`UnixTransport`].
pub(crate) type Harnesses = super::shared::Harnesses<UnixTransport>;

/// The Unix v1 binding record: the shared record over the tagged live
/// transport.
#[allow(dead_code)]
pub(super) type V1Binding = Binding<LiveBinding>;

/// Per-context bound on row-validation diagnostics, so one noisy malformed
/// listing cannot bury the sessions that did validate.
const MAX_ROW_DIAGNOSTICS: usize = 5;

// Codex publishes a managed symlink to its private daemon socket. Validate the
// alias before resolving it; connection checks still validate the final socket.
fn codex_socket(path: &Path, uid: u32) -> Result<PathBuf> {
    let metadata = std::fs::symlink_metadata(path)
        .with_context(|| format!("Codex daemon socket {}", path.display()))?;
    if !metadata.file_type().is_symlink() {
        return Ok(path.to_owned());
    }
    ensure!(
        metadata.uid() == uid,
        "Codex socket link must be owned by this user"
    );
    let parent = path
        .parent()
        .ok_or_else(|| anyhow!("Codex socket link needs a parent directory"))?;
    let directory = std::fs::symlink_metadata(parent)
        .with_context(|| format!("Codex socket link directory {}", parent.display()))?;
    ensure!(
        directory.is_dir() && directory.uid() == uid && directory.mode() & 0o077 == 0,
        "Codex socket link directory must be private and owned by this user"
    );
    path.canonicalize()
        .with_context(|| format!("Codex daemon socket link {}", path.display()))
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct ClaudeRow {
    session_id: String,
    cwd: PathBuf,
    name: Option<String>,
    /// Historical background rows may omit the PID. A row that cannot name
    /// its registry entry is skipped and counted, never fatal for the listing.
    pid: Option<i32>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct ClaudeRegistry {
    session_id: String,
    cwd: PathBuf,
    pid: i32,
    messaging_socket_path: Option<PathBuf>,
    /// Optional current-process token. No known Unix registry schema publishes
    /// a token today (live rows carry `messagingSocketPath` only; Claude's
    /// sibling `<pid>.<sha256>.key` file holds `peerToken`), so this read is
    /// forward-compatible and normally yields `None`. That is safe on Unix,
    /// where the endpoint admits unauthenticated same-account connections.
    /// Reading the sibling key file's `peerToken` would be a possible future
    /// refinement, not implemented here. A refreshed attachment never carries
    /// the dead process's token.
    #[serde(default, alias = "messagingSocketToken")]
    messaging_token: Option<String>,
    /// How the session was started: `cli` for a session a person runs in a
    /// terminal. Headless runs (`claude -p`, including sessions ax launches)
    /// say `sdk-cli` while still listing as interactive.
    #[serde(default)]
    entrypoint: Option<String>,
}

/// One validated Unix discovery row: the endpoint evidence a live record is
/// built from.
pub(crate) struct UnixCandidate {
    socket: PathBuf,
    endpoint: Endpoint,
    /// Current auth token published by the harness row, when one exists.
    token: Option<String>,
    /// Whether the mailbox offer may tell this session. A Claude session
    /// qualifies only when its registry row says a person started it in a
    /// terminal; a headless run never takes an ended session's mailbox.
    offerable: bool,
}

/// What the shared Codex daemon reports for one thread it answered about.
/// The app-server `ThreadStatus` is `notLoaded`, `idle`, `systemError` or
/// `active` (with `waitingOnApproval`/`waitingOnUserInput` flags); a thread
/// the daemon does not know is a `thread/read` error, which callers see as
/// `Err`, never as one of these.
#[derive(Debug)]
enum ThreadRead {
    /// Loaded (idle or active), accepting direct input and not ephemeral.
    Live(SessionInfo),
    /// The daemon answered and positively reports the thread is not loaded:
    /// no turn of it runs in this daemon. Whether the thread can be resumed
    /// is a question for the harness's own session store.
    NotLoaded,
    /// The daemon reports a status that cannot take a notice now: a system
    /// error, an ephemeral thread, a loaded thread not accepting direct input,
    /// an active turn waiting on an approval or on user input, or a status
    /// this client does not recognize.
    Unaddressable(&'static str),
}

/// The discovered Codex session for `thread` whose directory is `workspace`.
///
/// A Codex thread attaches only to a mailbox whose workspace is the directory
/// the thread runs in. A thread the daemon serves from another directory is a
/// wrong `--workspace`, not a missing thread, so that refusal names the
/// thread's directory.
fn codex_thread_in<C>(
    sessions: Vec<Discovered<C>>,
    thread: &str,
    workspace: &Path,
) -> Result<Discovered<C>> {
    let mut elsewhere = None;
    for session in sessions {
        if session.info.target.session_id != thread {
            continue;
        }
        if session.info.target.workspace == workspace {
            return Ok(session);
        }
        elsewhere = Some(session.info.target.workspace);
    }
    match elsewhere {
        Some(directory) => Err(anyhow!(
            "this Codex thread runs in {}, not in {}; a Codex thread attaches only to a mailbox whose workspace is the directory the thread runs in",
            directory.display(),
            workspace.display()
        )),
        None => Err(anyhow!(
            "current Codex thread is not addressable through the shared daemon in this workspace"
        )),
    }
}

struct CodexRpc {
    stream: tokio_websockets::WebSocketStream<UnixStream>,
    next_id: u64,
}

impl CodexRpc {
    async fn open(
        checker: &ClaudeSessions,
        socket: &Path,
        expected: Option<&Endpoint>,
    ) -> Result<(Self, Endpoint)> {
        let attachment = Attachment {
            socket: socket.into(),
            session_id: uuid::Uuid::nil().to_string(),
            token: None,
        };
        let (stream, endpoint) = checker.connect(&attachment, expected).await?;
        let (stream, _) = tokio::time::timeout(
            Duration::from_secs(3),
            tokio_websockets::ClientBuilder::new()
                .uri("ws://localhost/")?
                .connect_on(stream),
        )
        .await??;
        let mut client = Self { stream, next_id: 1 };
        client.call("initialize", json!({"clientInfo":{"name":"ax","version":crate::VERSION},"capabilities":{"experimentalApi":true}})).await?;
        client
            .stream
            .send(tokio_websockets::Message::text(
                json!({"jsonrpc":"2.0","method":"initialized"}).to_string(),
            ))
            .await?;
        Ok((client, endpoint))
    }

    async fn call(&mut self, method: &str, params: Value) -> Result<Value> {
        let id = self.next_id;
        self.next_id += 1;
        tokio::time::timeout(Duration::from_secs(3), async {
            self.stream
                .send(tokio_websockets::Message::text(
                    json!({"jsonrpc":"2.0","id":id,"method":method,"params":params}).to_string(),
                ))
                .await?;
            while let Some(frame) = self.stream.next().await {
                let frame = frame?;
                let Some(text) = frame.as_text() else {
                    continue;
                };
                ensure!(
                    text.len() <= 2_097_152,
                    "Codex metadata response exceeded its bound"
                );
                let value: Value = serde_json::from_str(text)?;
                if value["id"] != id {
                    continue;
                }
                ensure!(
                    value.get("error").is_none(),
                    "Codex {method} failed: {}",
                    value["error"]["message"]
                        .as_str()
                        .unwrap_or("unsupported request")
                );
                return value
                    .get("result")
                    .cloned()
                    .ok_or_else(|| anyhow!("Codex response missing result"));
            }
            Err(anyhow!("Codex daemon disconnected"))
        })
        .await
        .map_err(|_| anyhow!("Codex {method} timed out"))?
    }

    /// Read one thread's runtime status from the shared daemon. An error is
    /// returned when the daemon does not answer or rejects the read (an
    /// unknown or deleted thread is a JSON-RPC error, not a status).
    async fn thread(&mut self, id: &str) -> Result<ThreadRead> {
        let value = self
            .call("thread/read", json!({"threadId":id,"includeTurns":false}))
            .await?;
        let thread = &value["thread"];
        match thread["status"]["type"].as_str() {
            Some("idle" | "active") => {}
            Some("notLoaded") => return Ok(ThreadRead::NotLoaded),
            Some("systemError") => {
                return Ok(ThreadRead::Unaddressable(
                    "the thread reports a system error",
                ));
            }
            _ => {
                return Ok(ThreadRead::Unaddressable(
                    "the thread status is not recognized",
                ));
            }
        }
        if thread["ephemeral"] == true {
            return Ok(ThreadRead::Unaddressable("the thread is ephemeral"));
        }
        if thread["canAcceptDirectInput"] != true {
            return Ok(ThreadRead::Unaddressable(
                "the thread is not accepting direct input",
            ));
        }
        // An active turn stopped on a prompt cannot act on a notice until
        // someone answers it, and nobody may be watching. The thread is
        // addressable again once the prompt is answered.
        if let Some(flags) = thread["status"]["activeFlags"].as_array() {
            let waiting = |flag: &str| flags.iter().any(|value| value == flag);
            if waiting("waitingOnApproval") {
                return Ok(ThreadRead::Unaddressable(
                    "the thread is waiting for an approval to be answered",
                ));
            }
            if waiting("waitingOnUserInput") {
                return Ok(ThreadRead::Unaddressable(
                    "the thread is waiting for the user to answer a question",
                ));
            }
        }
        let target = SessionTarget {
            harness: "codex".into(),
            session_id: thread["id"]
                .as_str()
                .ok_or_else(|| anyhow!("Codex thread ID missing"))?
                .into(),
            workspace: PathBuf::from(
                thread["cwd"]
                    .as_str()
                    .ok_or_else(|| anyhow!("Codex cwd missing"))?,
            )
            .canonicalize()?,
        };
        target.validate()?;
        ensure!(target.session_id == id, "Codex returned another thread");
        Ok(ThreadRead::Live(SessionInfo {
            target,
            name: thread["name"].as_str().map(str::to_owned),
            mailbox: None,
            ambiguous_mailboxes: Vec::new(),
            context: None,
        }))
    }

    /// Add one client message to the thread queue. The queue is reconciled
    /// first so a repeated notification for the same ax message ID is not
    /// added twice. Notification acceptance is never a pickup receipt.
    async fn notify(&mut self, target: &SessionTarget, id: &str, content: &str) -> Result<()> {
        let ThreadRead::Live(live) = self.thread(&target.session_id).await? else {
            return Err(anyhow!("Codex session is no longer available"));
        };
        ensure!(live.target == *target, "Codex session workspace changed");
        if self
            .scan_queue(&target.session_id, |row| row["clientUserMessageId"] == id)
            .await?
        {
            return Ok(());
        }
        self.call(
            "thread/queue/add",
            json!({
                "threadId": target.session_id,
                "clientUserMessageId": id,
                "input": [{"type": "text", "text": content}]
            }),
        )
        .await?;
        Ok(())
    }

    /// Remove every queued submission whose `clientUserMessageId` is exactly
    /// `id`. A fetched message's notice is stale, and Codex releases queued
    /// input only when the current turn ends, so a notice left queued would
    /// announce a message the session already read. Rows carrying any other
    /// client ID (offer and setup notices among them) are never touched. An ID
    /// with no queued row is a success that deletes nothing.
    async fn withdraw(&mut self, thread_id: &str, id: &str) -> Result<()> {
        let mut rows = Vec::new();
        self.scan_queue(thread_id, |row| {
            if row["clientUserMessageId"] == id
                && let Some(row_id) = row["id"].as_str()
            {
                rows.push(row_id.to_owned());
            }
            false
        })
        .await?;
        for row_id in rows {
            self.call(
                "thread/queue/delete",
                json!({"threadId": thread_id, "queuedSubmissionId": row_id}),
            )
            .await?;
        }
        Ok(())
    }

    /// Visit the thread's queued submissions page by page until `visit`
    /// returns true. Returns whether a visit stopped the scan. The scan reads
    /// at most eight pages of one hundred rows; a longer queue is an error, so
    /// a caller never acts on a partial view as if it were complete.
    async fn scan_queue(
        &mut self,
        thread_id: &str,
        mut visit: impl FnMut(&Value) -> bool,
    ) -> Result<bool> {
        let mut cursor: Option<String> = None;
        for _ in 0..8 {
            let queued = self
                .call(
                    "thread/queue/list",
                    json!({"threadId":thread_id,"cursor":cursor,"limit":100}),
                )
                .await?;
            if let Some(rows) = queued["data"].as_array() {
                for row in rows {
                    if visit(row) {
                        return Ok(true);
                    }
                }
            }
            cursor = queued["nextCursor"].as_str().map(str::to_owned);
            if cursor.is_none() {
                break;
            }
        }
        ensure!(
            cursor.is_none(),
            "Codex queue exceeds bounded reconciliation; notification remains uncertain"
        );
        Ok(false)
    }
}

/// A live interactive harness attachment recorded by setup. A supervised
/// capture has no live endpoint and stores no variant.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "harness", content = "live", rename_all = "snake_case")]
pub(crate) enum LiveBinding {
    Claude {
        attachment: Attachment,
        endpoint: Endpoint,
        /// Present after a delivery-side transport refresh; older records
        /// parse without it.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        refresh: Option<LiveRefresh>,
    },
    Codex {
        target: SessionTarget,
        socket: PathBuf,
        endpoint: Endpoint,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        refresh: Option<LiveRefresh>,
    },
}

impl LiveBinding {
    /// The endpoint path this live transport currently names.
    fn socket(&self) -> &Path {
        match self {
            Self::Claude { attachment, .. } => &attachment.socket,
            Self::Codex { socket, .. } => socket,
        }
    }

    /// Provenance of the most recent delivery-side refresh, if any.
    fn refresh(&self) -> Option<&LiveRefresh> {
        match self {
            Self::Claude { refresh, .. } | Self::Codex { refresh, .. } => refresh.as_ref(),
        }
    }
}

/// The Unix transport behind the shared [`super::shared::Harnesses`]: Claude's
/// private socket registry, the Codex app-server RPC and one-shot delivery.
pub(crate) struct UnixTransport {
    pub(super) claude: ClaudeSessions,
    /// The Claude Code hook waiters, by Claude process.
    pub(super) waiters: waiters::Waiters,
    principal: PlatformPrincipal,
    environment: AdapterEnvironment,
}

/// One attach request after Unix pre-probe validation.
pub(crate) enum UnixValidated {
    Claude,
    Codex(Box<Discovered<UnixCandidate>>),
}

#[async_trait::async_trait]
impl LiveTransport for UnixTransport {
    type Live = LiveBinding;
    type Candidate = UnixCandidate;
    type Validated = UnixValidated;

    fn new(environment: &AdapterEnvironment, principal: &PlatformPrincipal) -> Result<Self> {
        let uid = principal
            .unix_uid()
            .ok_or_else(|| anyhow!("local harness discovery requires a Unix account"))?;
        Ok(Self {
            claude: ClaudeSessions::new(uid)?,
            waiters: waiters::Waiters::default(),
            principal: principal.clone(),
            environment: environment.clone(),
        })
    }

    fn builtin_harnesses(&self) -> &'static [&'static str] {
        &["claude", "codex"]
    }

    fn attach_supported(&self, harness: &str) -> bool {
        adapters::builtin(harness).is_some()
    }

    fn unsupported_attach_error(&self, _harness: &str) -> anyhow::Error {
        anyhow!("harness attachment is not supported on this platform")
    }

    fn discovery_diagnostics(&self) -> Vec<String> {
        Vec::new()
    }

    fn refresh_unsupported_diagnostic(&self, harness: &str) -> String {
        format!(
            "the {} harness has no resolvable live endpoint; the saved session cannot be re-verified",
            visible(harness)
        )
    }

    fn socket(live: &Self::Live) -> &Path {
        live.socket()
    }

    fn refresh(live: &Self::Live) -> Option<&LiveRefresh> {
        live.refresh()
    }

    fn trim_advisory(live: &mut Self::Live) {
        match live {
            LiveBinding::Claude { refresh, .. } | LiveBinding::Codex { refresh, .. } => {
                if let Some(refresh) = refresh.as_mut() {
                    refresh.diagnostics.clear();
                    refresh.uninspected.clear();
                    refresh.uninspected_remainder = None;
                }
            }
        }
    }

    fn validate_live(live: &Self::Live, harness: &str, reference: &SessionReference) -> Result<()> {
        match live {
            LiveBinding::Claude { attachment, .. } => {
                ensure!(
                    harness == "claude" && attachment.session_id == reference.session_id,
                    "live Claude attachment differs from the saved session"
                );
            }
            LiveBinding::Codex { target, .. } => {
                ensure!(
                    harness == "codex" && target.session_id == reference.session_id,
                    "live Codex attachment differs from the saved session"
                );
                target.validate()?;
            }
        }
        Ok(())
    }

    /// Full live-transport equality, including the auth token and endpoint
    /// identity. A race guard that compared only the socket path would let a
    /// same-path setup replacement be overwritten by a stale discovery
    /// snapshot.
    fn same_live(left: &Self::Live, right: &Self::Live) -> bool {
        match (left, right) {
            (
                LiveBinding::Claude {
                    attachment: left_attachment,
                    endpoint: left_endpoint,
                    ..
                },
                LiveBinding::Claude {
                    attachment: right_attachment,
                    endpoint: right_endpoint,
                    ..
                },
            ) => {
                left_attachment.socket == right_attachment.socket
                    && left_attachment.session_id == right_attachment.session_id
                    && left_attachment.token == right_attachment.token
                    && left_endpoint == right_endpoint
            }
            (
                LiveBinding::Codex {
                    target: left_target,
                    socket: left_socket,
                    endpoint: left_endpoint,
                    ..
                },
                LiveBinding::Codex {
                    target: right_target,
                    socket: right_socket,
                    endpoint: right_endpoint,
                    ..
                },
            ) => {
                left_target == right_target
                    && left_socket == right_socket
                    && left_endpoint == right_endpoint
            }
            _ => false,
        }
    }

    async fn list_context(
        &self,
        harness: &str,
        context: &DiscoveryContext,
        ambient: bool,
        only_session: Option<&str>,
        // Unix rows stream directly into the shared caller-owned buffer, so
        // the shared outer timeout already keeps the rows validated before
        // the deadline; the transport does not need to self-bound.
        _limit: std::time::Duration,
        listing: &mut ContextListing<Self::Candidate>,
    ) -> Result<()> {
        match harness {
            "claude" => {
                self.claude_sessions_into(context, ambient, only_session, listing)
                    .await
            }
            "codex" => self.codex_sessions_into(context, ambient, listing).await,
            _ => Ok(()),
        }
    }

    fn target_matches(row: &SessionInfo, target: &SessionTarget) -> bool {
        row.target == *target
    }

    fn offerable(candidate: &Self::Candidate) -> bool {
        candidate.offerable
    }

    fn same_endpoint(left: &Self::Candidate, right: &Self::Candidate) -> bool {
        // Endpoint paths compare exactly as configuration roots do:
        // canonical form when the path exists, lexical otherwise.
        crate::messaging::contexts::same_root(&left.socket, &right.socket)
    }

    fn make_live(
        target: &SessionTarget,
        candidate: Self::Candidate,
        refresh: LiveRefresh,
    ) -> Self::Live {
        match target.harness.as_str() {
            "claude" => LiveBinding::Claude {
                // The resumed process rotates its token. The refreshed
                // attachment uses only the token published by the current
                // registry row (or none); the dead process's token is never
                // carried across.
                attachment: Attachment {
                    socket: candidate.socket,
                    session_id: target.session_id.clone(),
                    token: candidate.token,
                },
                endpoint: candidate.endpoint,
                refresh: Some(refresh),
            },
            "codex" => LiveBinding::Codex {
                target: target.clone(),
                socket: candidate.socket,
                endpoint: candidate.endpoint,
                refresh: Some(refresh),
            },
            other => unreachable!("the built-in harness set is fixed: {other}"),
        }
    }

    fn display_workspace(path: &Path) -> PathBuf {
        path.to_owned()
    }

    async fn probe_live(&self, live: &Self::Live) -> LiveProbe {
        match live {
            LiveBinding::Claude {
                attachment,
                endpoint,
                ..
            } => LiveProbe {
                probe: self.claude.probe_attachment(attachment, endpoint).await,
                replaced_identity: false,
            },
            LiveBinding::Codex {
                target,
                socket,
                endpoint,
                ..
            } => self.probe_codex_live(target, socket, endpoint).await,
        }
    }

    async fn status(&self, harnesses: &Harnesses, local: &LocalAgent) -> Result<SessionStatus> {
        if harnesses.adapters.has_hook(&local.harness) {
            return harnesses.hook_status(local).await;
        }
        let mut diagnostics = harnesses.refresh_context_visibility(local.agent, &local.harness);
        let mut status = self
            .v1_status(harnesses, local, &mut diagnostics)
            .await?
            .unwrap_or(SessionStatus {
                pending_ids: Vec::new(),
                status: "none".into(),
                harness: None,
                session_id: None,
                diagnostics: Vec::new(),
            });
        status.diagnostics = diagnostics;
        Ok(status)
    }

    async fn validate_attach(
        &self,
        local: &LocalAgent,
        request: BuiltinAttach<'_>,
        discovery: Option<&DiscoveryContext>,
    ) -> Result<Self::Validated> {
        if let Some(thread) = request.thread {
            let candidate = codex_thread_in(
                self.discovered_codex(discovery).await?,
                thread,
                &local.workspace,
            )?;
            return Ok(UnixValidated::Codex(Box::new(candidate)));
        }
        let attachment = request
            .attachment
            .expect("a Claude attach request carries an attachment");
        attachment.validate()?;
        Ok(UnixValidated::Claude)
    }

    async fn prepare_attach(
        &self,
        local: &LocalAgent,
        request: BuiltinAttach<'_>,
        validated: Self::Validated,
        discovery: Option<&DiscoveryContext>,
    ) -> Result<PreparedLive<Self::Live>> {
        match validated {
            UnixValidated::Claude => {
                let attachment = request
                    .attachment
                    .expect("a Claude attach request carries an attachment")
                    .clone();
                let (attachment, endpoint) = self.claude.prepare_attachment(attachment).await?;
                Ok(PreparedLive {
                    reference: session_reference(
                        "claude",
                        &attachment.session_id,
                        &local.workspace,
                    )?,
                    live: LiveBinding::Claude {
                        attachment,
                        endpoint,
                        refresh: None,
                    },
                    discovery: discovery.cloned(),
                })
            }
            UnixValidated::Codex(candidate) => {
                let candidate = *candidate;
                let session_id = candidate.info.target.session_id.clone();
                Ok(PreparedLive {
                    reference: session_reference("codex", &session_id, &local.workspace)?,
                    live: LiveBinding::Codex {
                        target: candidate.info.target,
                        socket: candidate.candidate.socket,
                        endpoint: candidate.candidate.endpoint,
                        refresh: None,
                    },
                    discovery: discovery.cloned(),
                })
            }
        }
    }

    /// Read-only validation of an attach target before a mailbox-harness
    /// transition commits. It performs no write: Codex runs the same discovery
    /// the attach will run, and Claude checks that the socket exists and is a
    /// socket. The full connect stays in the attach itself, so a failure at
    /// that point can still leave the transition committed.
    async fn prevalidate_attach(
        &self,
        local: &LocalAgent,
        claude: Option<&Attachment>,
        codex: Option<&str>,
        discovery: Option<&DiscoveryContext>,
    ) -> Result<()> {
        if let Some(thread) = codex {
            codex_thread_in(
                self.discovered_codex(discovery).await?,
                thread,
                &local.workspace,
            )?;
            return Ok(());
        }
        if let Some(attachment) = claude {
            attachment.validate()?;
            ensure!(
                std::fs::symlink_metadata(&attachment.socket)?
                    .file_type()
                    .is_socket(),
                "Harness endpoint must be a socket"
            );
        }
        Ok(())
    }

    /// Deliver a fetch notice through the recorded live transport. A
    /// connection-level absence to the stored endpoint is refreshable. For
    /// Codex, a present endpoint whose identity was replaced by a restarted
    /// daemon is also refreshable (its socket path is service-stable). A write
    /// error on a live socket, a protocol failure and any identity change on
    /// Claude stay fatal: Claude's socket path is pid-keyed, so a same-path
    /// change is a different or reused process, not the same session.
    async fn deliver(
        &self,
        live: &Self::Live,
        local: &LocalAgent,
        notice: Notice<'_>,
    ) -> std::result::Result<(), DeliveryError> {
        match live {
            LiveBinding::Claude {
                attachment,
                endpoint,
                ..
            } => {
                // A session served by its notice hook takes every notice from
                // its waiter and none through the socket.
                let text = crate::messaging::claude::render_notices(
                    notice.attempt_id,
                    &local.name,
                    notice.messages,
                )
                .into_iter()
                .map(|(_, content)| content)
                .collect::<Vec<_>>()
                .join("\n\n");
                if let Some(outcome) = self.waiters.hand_off(endpoint, text).await {
                    return outcome.map_err(DeliveryError::Fatal);
                }
                self.claude_socket_notice(attachment, endpoint, local, notice)
                    .await
            }
            LiveBinding::Codex {
                target: thread,
                socket,
                endpoint,
                ..
            } => {
                // Codex's daemon socket path is service-stable, so a present
                // endpoint with a replaced identity is a restarted daemon and
                // may be healed. Claude keeps identity replacement fatal: its
                // socket path is pid-keyed, so a same-path change is a
                // different or reused process, not the same session.
                let (mut rpc, _) = match CodexRpc::open(&self.claude, socket, Some(endpoint)).await
                {
                    Ok(open) => open,
                    Err(error) if definite_absence(&error) => {
                        return Err(DeliveryError::Stale {
                            reason: STALE_REASON_NO_MATCH,
                            error,
                        });
                    }
                    Err(error) if crate::messaging::claude::socket_identity_changed(&error) => {
                        return Err(DeliveryError::Stale {
                            reason: STALE_REASON_REPLACED_IDENTITY,
                            error,
                        });
                    }
                    Err(error) => return Err(DeliveryError::Fatal(error)),
                };
                for message_id in notice.messages {
                    let content = fetch_notice(
                        message_id,
                        notice.attempt_id,
                        &local.name,
                        Some(CODEX_REPLY_QUOTING),
                    );
                    rpc.notify(thread, message_id, &content)
                        .await
                        .map_err(DeliveryError::Fatal)?;
                }
                Ok(())
            }
        }
    }

    /// Claude receives one socket frame with the notice ID as its message
    /// ID. Codex receives one queued client message; the queue is reconciled
    /// by the notice ID first, so a repeat is not queued twice.
    async fn deliver_text(
        &self,
        session: &Discovered<Self::Candidate>,
        id: &str,
        text: &str,
    ) -> Result<()> {
        let target = &session.info.target;
        match target.harness.as_str() {
            "claude" => {
                if let Some(outcome) = self
                    .waiters
                    .hand_off(&session.candidate.endpoint, text.to_owned())
                    .await
                {
                    return outcome;
                }
                let attachment = Attachment {
                    socket: session.candidate.socket.clone(),
                    session_id: target.session_id.clone(),
                    token: session.candidate.token.clone(),
                };
                self.claude
                    .send_text(&attachment, Some(&session.candidate.endpoint), id, text)
                    .await
                    .map_err(|error| error.into_anyhow())
            }
            "codex" => {
                let (mut rpc, _) = CodexRpc::open(
                    &self.claude,
                    &session.candidate.socket,
                    Some(&session.candidate.endpoint),
                )
                .await?;
                rpc.notify(target, id, text).await
            }
            other => Err(anyhow!(
                "the {} harness has no notice transport",
                visible(other)
            )),
        }
    }

    /// Codex holds a queued notice until the thread's current turn ends, so
    /// a notice for a message fetched mid-turn is removed from the queue. The
    /// daemon is opened with the same endpoint validation the notice uses.
    /// Claude takes a socket frame at once and has nothing queued.
    async fn withdraw_notice(&self, live: &Self::Live, message_id: &str) -> Result<()> {
        let LiveBinding::Codex {
            target,
            socket,
            endpoint,
            ..
        } = live
        else {
            return Ok(());
        };
        let (mut rpc, _) = CodexRpc::open(&self.claude, socket, Some(endpoint)).await?;
        rpc.withdraw(&target.session_id, message_id).await
    }

    fn legacy_detach_paths(&self, directory: &Path, agent: PublicKey) -> Vec<PathBuf> {
        let hex = hex::encode(agent.0);
        vec![
            directory.join("claude").join(format!("{hex}.json")),
            directory.join(format!("codex-{hex}.json")),
        ]
    }
}

impl UnixTransport {
    /// Write fetch notices to a Claude session's messaging socket. Only a
    /// connection-level absence is refreshable.
    async fn claude_socket_notice(
        &self,
        attachment: &Attachment,
        endpoint: &Endpoint,
        local: &LocalAgent,
        notice: Notice<'_>,
    ) -> std::result::Result<(), DeliveryError> {
        self.claude
            .send_notice(
                attachment,
                Some(endpoint),
                notice.attempt_id,
                &local.name,
                notice.messages,
            )
            .await
            .map_err(|error| {
                if error.stale() {
                    DeliveryError::Stale {
                        reason: STALE_REASON_NO_MATCH,
                        error: error.into_anyhow(),
                    }
                } else {
                    DeliveryError::Fatal(error.into_anyhow())
                }
            })
    }

    /// The program discovery runs for one built-in harness.
    fn harness_program<'a>(&'a self, harness: &'a str) -> &'a str {
        harness
    }

    /// The child-only marker that tells an injected fixture stub it is serving
    /// the host's ambient context. Production discovery passes no variable.
    fn ambient_environment(&self) -> Option<(&'static str, &'static std::ffi::OsStr)> {
        None
    }

    /// The host's default context: the ambient environment captured at
    /// construction, exactly as discovery behaved before contexts existed.
    fn default_discovery_context(&self) -> DiscoveryContext {
        DiscoveryContext {
            label: None,
            claude_config_dir: self.environment.claude_config_dir.clone(),
            codex_home: self.environment.codex_home.clone(),
        }
    }

    /// Parse one `claude agents --json` listing tolerantly. One malformed row
    /// (including the historical PID-less background row) is skipped and named;
    /// it never discards the valid rows beside it.
    fn parse_claude_rows(value: Value) -> Result<(Vec<ClaudeRow>, Vec<String>)> {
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
                .and_then(Value::as_str)
                .map(|id| format!("row {index} ({})", visible(id)))
                .unwrap_or_else(|| format!("row {index}"));
            match serde_json::from_value::<ClaudeRow>(row.clone()) {
                Ok(row) if row.pid.is_some_and(|pid| pid > 0) => parsed.push(row),
                Ok(_) => malformed.push(format!("{name} has no valid pid")),
                Err(error) => malformed.push(format!("{name}: {error}")),
            }
        }
        Ok((parsed, malformed))
    }

    /// Claude's own registry row for one session process under a
    /// configuration root, after the same ownership and mode checks discovery
    /// makes.
    ///
    /// The row must belong to this account, and no other account may be able
    /// to write it. Claude Code writes the row under the account's umask,
    /// which is 002 where every user has a private group (Ubuntu's default),
    /// so the row itself is then group-writable. Its `sessions` directory is
    /// created private, and a row inside a directory only this account can
    /// enter is out of every other account's reach whatever its own mode.
    fn claude_registry(&self, root: &Path, pid: i32) -> Result<ClaudeRegistry> {
        let sessions = root.join("sessions");
        let path = sessions.join(format!("{pid}.json"));
        let metadata = std::fs::symlink_metadata(&path)?;
        let account = self.principal.unix_uid();
        let private_directory = std::fs::symlink_metadata(&sessions).is_ok_and(|directory| {
            directory.is_dir() && Some(directory.uid()) == account && directory.mode() & 0o077 == 0
        });
        ensure!(
            Some(metadata.uid()) == account && (private_directory || metadata.mode() & 0o022 == 0),
            "untrusted Claude registry"
        );
        Ok(serde_json::from_slice(
            &crate::files::read_bounded(&path, 65536, false).map_err(|e| anyhow!("{e}"))?,
        )?)
    }

    /// List Claude sessions for one configuration context into the caller's
    /// bounded buffer. The context root is set for the child process only; the
    /// host environment is never mutated. Rows are validated against the
    /// context's own registry root, and each per-row validation failure becomes
    /// a diagnostic instead of vanishing. `only_session` narrows validation to
    /// one session id for a delivery-side refresh; the filtered rows still pass
    /// exactly the same registry and endpoint checks as a full listing. Rows
    /// are returned unlabelled and diagnostics unprefixed; the shared loop
    /// applies the context label and the `{prefix}:` decoration.
    async fn claude_sessions_into(
        &self,
        context: &DiscoveryContext,
        ambient: bool,
        only_session: Option<&str>,
        listing: &mut ContextListing<UnixCandidate>,
    ) -> Result<()> {
        ensure!(
            self.principal.unix_uid() == Some(crate::platform::euid()),
            "harness discovery requires the same OS account"
        );
        let program = self.harness_program("claude");
        let document = match (ambient, context.claude_config_dir.as_deref()) {
            (false, Some(root)) => {
                super::command_json_with_env(
                    program,
                    &["agents", "--json"],
                    Some(("CLAUDE_CONFIG_DIR", root.as_os_str())),
                )
                .await?
            }
            _ => match self.ambient_environment() {
                Some(environment) => {
                    super::command_json_with_env(program, &["agents", "--json"], Some(environment))
                        .await?
                }
                None => super::command_json(program, &["agents", "--json"]).await?,
            },
        };
        let (rows, malformed) = Self::parse_claude_rows(document)?;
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
        // `ambient` is true only for the host's default context, so the
        // context carries the ambient root in that case.
        let root = match (ambient, context.claude_config_dir.clone()) {
            (false, Some(root)) => root,
            _ => context.claude_config_dir.clone().unwrap_or_else(|| {
                PathBuf::from(std::env::var_os("HOME").unwrap_or_default()).join(".claude")
            }),
        };
        let mut invalid = 0usize;
        for row in rows {
            if only_session.is_some_and(|only| row.session_id != only) {
                continue;
            }
            let row_session = visible(&row.session_id);
            let candidate: Result<Discovered<UnixCandidate>> = async {
                let pid = row.pid.ok_or_else(|| anyhow!("invalid Claude PID"))?;
                let registry = self.claude_registry(&root, pid)?;
                let workspace = row.cwd.canonicalize()?;
                ensure!(
                    registry.pid == pid
                        && registry.session_id == row.session_id
                        && registry.cwd.canonicalize()? == workspace,
                    "Claude registry identity mismatch"
                );
                let socket = registry
                    .messaging_socket_path
                    .ok_or_else(|| anyhow!("Claude session has no socket"))?;
                if let Some(token) = &registry.messaging_token {
                    ensure!(
                        !token.is_empty()
                            && token.len() <= 4096
                            && !token.chars().any(char::is_control),
                        "Claude session token is invalid"
                    );
                }
                let attachment = Attachment {
                    socket: socket.clone(),
                    session_id: row.session_id.clone(),
                    token: None,
                };
                let (_, endpoint) = self.claude.connect(&attachment, None).await?;
                ensure!(
                    endpoint.pid == Some(pid),
                    "Claude socket process differs from discovery"
                );
                let target = SessionTarget {
                    harness: "claude".into(),
                    session_id: row.session_id,
                    workspace,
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
                    candidate: UnixCandidate {
                        socket,
                        endpoint,
                        token: registry.messaging_token,
                        offerable: registry.entrypoint.as_deref() == Some("cli"),
                    },
                    context_root: harness_root(context, "claude").cloned(),
                })
            }
            .await;
            match candidate {
                Ok(candidate) => listing.sessions.push(candidate),
                Err(error) => {
                    invalid += 1;
                    if invalid <= MAX_ROW_DIAGNOSTICS {
                        listing
                            .diagnostics
                            .push(format!("session {row_session}: {error}"));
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

    /// List Codex sessions through the shared daemon one configuration context
    /// names. A nondefault context sets `CODEX_HOME` for the child CLI that
    /// locates the daemon socket, for that child only; the existing socket
    /// ownership checks still apply to the reported endpoint.
    async fn codex_sessions(
        &self,
        context: &DiscoveryContext,
        ambient: bool,
    ) -> Result<Vec<Discovered<UnixCandidate>>> {
        let mut listing = ContextListing::default();
        self.codex_sessions_into(context, ambient, &mut listing)
            .await?;
        Ok(listing.sessions)
    }

    /// Streaming form of [`Self::codex_sessions`]; see
    /// [`Self::claude_sessions_into`] for why rows enter a caller-owned buffer.
    async fn codex_sessions_into(
        &self,
        context: &DiscoveryContext,
        ambient: bool,
        listing: &mut ContextListing<UnixCandidate>,
    ) -> Result<()> {
        let program = self.harness_program("codex");
        let version = match (ambient, context.codex_home.as_deref()) {
            (false, Some(root)) => {
                super::command_json_with_env(
                    program,
                    &["app-server", "daemon", "version"],
                    Some(("CODEX_HOME", root.as_os_str())),
                )
                .await?
            }
            _ => match self.ambient_environment() {
                Some(environment) => {
                    super::command_json_with_env(
                        program,
                        &["app-server", "daemon", "version"],
                        Some(environment),
                    )
                    .await?
                }
                None => super::command_json(program, &["app-server", "daemon", "version"]).await?,
            },
        };
        ensure!(
            version["status"] == "running",
            "Codex shared daemon is not running"
        );
        let socket = PathBuf::from(
            version["socketPath"]
                .as_str()
                .ok_or_else(|| anyhow!("Codex daemon socket not reported"))?,
        );
        let uid = self
            .principal
            .unix_uid()
            .ok_or_else(|| anyhow!("local harness discovery requires a Unix account"))?;
        let socket = codex_socket(&socket, uid)?;
        let (mut rpc, endpoint) = CodexRpc::open(&self.claude, &socket, None).await?;
        let mut cursor = Value::Null;
        let mut seen = std::collections::HashSet::new();
        loop {
            let loaded = rpc
                .call("thread/loaded/list", json!({"cursor":cursor,"limit":64}))
                .await?;
            let ids = loaded["data"]
                .as_array()
                .ok_or_else(|| anyhow!("invalid Codex loaded-thread response"))?;
            for id in ids {
                let id = id
                    .as_str()
                    .ok_or_else(|| anyhow!("invalid Codex thread ID"))?;
                ensure!(
                    seen.insert(id.to_owned()) && seen.len() <= 256,
                    "Codex loaded-thread listing exceeded its bound or repeated a thread"
                );
                if let ThreadRead::Live(info) = rpc.thread(id).await? {
                    listing.sessions.push(Discovered {
                        info,
                        candidate: UnixCandidate {
                            socket: socket.clone(),
                            endpoint: endpoint.clone(),
                            token: None,
                            offerable: true,
                        },
                        context_root: harness_root(context, "codex").cloned(),
                    });
                }
            }
            cursor = loaded["nextCursor"].clone();
            if cursor.is_null() {
                break;
            }
        }
        Ok(())
    }

    /// One bounded Codex discovery for attachment, using the context the
    /// caller recorded or the host's ambient environment.
    async fn discovered_codex(
        &self,
        context: Option<&DiscoveryContext>,
    ) -> Result<Vec<Discovered<UnixCandidate>>> {
        let default = self.default_discovery_context();
        let future = match context {
            Some(context) => self.codex_sessions(context, false),
            None => self.codex_sessions(&default, true),
        };
        tokio::time::timeout(Duration::from_secs(10), future)
            .await
            .map_err(|_| anyhow!("codex discovery timed out"))?
    }

    /// Status for one persisted v1 binding, probing its recorded live
    /// endpoint. An endpoint that answers is `attached`; a dead or uncertain
    /// one is `unavailable`; a capture-only binding (a supervised run) is
    /// `captured` because it has no interactive endpoint. Status feeds display
    /// only, so the bounded probe cannot change claim or delivery decisions.
    async fn v1_status(
        &self,
        harnesses: &Harnesses,
        local: &LocalAgent,
        diagnostics: &mut Vec<String>,
    ) -> Result<Option<SessionStatus>> {
        if !harnesses.adapters.has_adapter(&local.harness) {
            return Ok(None);
        }
        let binding = match harnesses.v1_binding(local.agent, &local.harness) {
            Ok(binding) => binding,
            Err(error) => {
                // A corrupt v1 binding hides only its own session, and the
                // tolerated failure stays visible to the operator.
                tracing::warn!(
                    target: "ax::messaging",
                    agent = %hex::encode(local.agent.0),
                    %error,
                    "saved session binding is unreadable"
                );
                diagnostics.push(crate::messaging::v1::sessions::bounded_diagnostic(format!(
                    "saved session binding could not be read: {error}"
                )));
                return Ok(None);
            }
        };
        let Some(binding) = binding else {
            return Ok(None);
        };
        let status = if std::path::Path::new(&binding.reference.workspace) != local.workspace {
            "unavailable"
        } else {
            match &binding.live {
                None => "captured",
                Some(live) => match self.probe_live(live).await.probe {
                    AttachmentProbe::Alive => "attached",
                    AttachmentProbe::Absent(_) | AttachmentProbe::Uncertain(_) => "unavailable",
                },
            }
        };
        Ok(Some(SessionStatus {
            pending_ids: Vec::new(),
            status: status.into(),
            harness: Some(binding.reference.harness),
            session_id: Some(binding.reference.session_id),
            diagnostics: Vec::new(),
        }))
    }

    /// Inspect a live Codex attachment. A missing daemon endpoint, or a
    /// daemon that answers and reports the saved thread as not loaded, is
    /// definite absence of a live endpoint and is handed to the adapter's
    /// store verification; a replaced endpoint identity is flagged so the
    /// claim gate can reconcile a restarted daemon at its service-stable path;
    /// every other unreadable or unaddressable response stays uncertain.
    async fn probe_codex_live(
        &self,
        target: &SessionTarget,
        socket: &Path,
        endpoint: &Endpoint,
    ) -> LiveProbe {
        let (mut rpc, _) = match CodexRpc::open(&self.claude, socket, Some(endpoint)).await {
            Ok(open) => open,
            Err(error) if definite_absence(&error) => {
                return LiveProbe {
                    probe: AttachmentProbe::Absent(
                        "the saved Codex daemon endpoint is no longer available".into(),
                    ),
                    replaced_identity: false,
                };
            }
            Err(error) => {
                let replaced_identity = crate::messaging::claude::socket_identity_changed(&error);
                if replaced_identity && self.restarted_codex_not_loaded(target, socket).await {
                    return LiveProbe {
                        probe: AttachmentProbe::Absent(
                            "the restarted Codex daemon reports the saved thread is not loaded"
                                .into(),
                        ),
                        replaced_identity: false,
                    };
                }
                return LiveProbe {
                    probe: AttachmentProbe::Uncertain(format!(
                        "the saved Codex session could not be verified: {error}"
                    )),
                    replaced_identity,
                };
            }
        };
        let probe = match rpc.thread(&target.session_id).await {
            Ok(ThreadRead::Live(info)) if info.target == *target => AttachmentProbe::Alive,
            Ok(ThreadRead::Live(_)) => AttachmentProbe::Uncertain(
                "the saved Codex thread identity or workspace changed".into(),
            ),
            // Nothing runs the thread in the daemon the binding names. The
            // store check decides between resuming it and the confirmed
            // missing path; one supervised run per mailbox still applies.
            Ok(ThreadRead::NotLoaded) => AttachmentProbe::Absent(
                "the Codex daemon reports the saved thread is not loaded".into(),
            ),
            // A loaded thread that cannot take input now stays uncertain:
            // resuming it concurrently could duplicate a live run.
            Ok(ThreadRead::Unaddressable(reason)) => AttachmentProbe::Uncertain(format!(
                "the saved Codex thread is not currently accepting direct input: {reason}"
            )),
            Err(error) => AttachmentProbe::Uncertain(format!(
                "the saved Codex session could not be verified: {error}"
            )),
        };
        LiveProbe {
            probe,
            replaced_identity: false,
        }
    }

    /// Whether the daemon now answering at the saved service-stable path
    /// positively reports the saved thread as not loaded. The new daemon gets
    /// the same validation discovery applies (a private socket owned by this
    /// account and a same-account peer). Every other answer leaves the
    /// replaced endpoint to the claim-time reconciliation, which re-attaches a
    /// live thread and holds a busy or unreadable one.
    async fn restarted_codex_not_loaded(&self, target: &SessionTarget, socket: &Path) -> bool {
        let Ok((mut rpc, _)) = CodexRpc::open(&self.claude, socket, None).await else {
            return false;
        };
        matches!(
            rpc.thread(&target.session_id).await,
            Ok(ThreadRead::NotLoaded)
        )
    }
}

impl super::shared::Harnesses<UnixTransport> {}
