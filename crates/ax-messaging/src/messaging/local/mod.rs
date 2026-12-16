//! Narrow local API: account-authenticated local transport, never Exec helper
//! authority.
//!
//! The framing and request/response protocol are shared. Only the endpoint is
//! platform-specific:
//!
//! * Unix: a Unix domain socket whose file owner identifies the service, with
//!   `SO_PEERCRED`/`getpeereid` peer-credential admission.
//! * Windows: a local named pipe created with a restrictive security
//!   descriptor (`PIPE_REJECT_REMOTE_CLIENTS`, an owner/Administrators/System
//!   DACL) and token-SID admission by impersonating the connected client.
//!
//! Both halves use [`crate::platform::principal::PlatformPrincipal`] for the
//! intended account, so admission never compares a Windows account as a
//! numeric UID.

use super::attachment::{Attachment, SessionStatus};
use super::provisioning::MessagingConfig;
use super::selection::Selection;
use super::v1::local::LocalRequest;
use aster_diagnostics::{Error, ErrorKind, Result};
use serde_json::Value;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

#[cfg(unix)]
mod unix;
#[cfg(windows)]
mod windows;

/// Bounded JSON frame, matching the local request limit used by the CLI.
const LIMIT: usize = 16 * 1024 * 1024;

/// One addressable local endpoint: the configured socket path plus the
/// per-install Windows pipe secret.
///
/// Unix binds and connects a real socket and ignores the secret. Windows uses
/// the path only to derive the named-pipe name, so the secret is what makes
/// that name unguessable before the service starts. Carrying both in one value
/// keeps callers from addressing the squattable pre-secret name by accident.
#[derive(Clone)]
pub struct Endpoint {
    path: PathBuf,
    #[cfg_attr(not(windows), allow(dead_code))]
    pipe_secret: Option<Vec<u8>>,
}

impl std::fmt::Debug for Endpoint {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Endpoint")
            .field("path", &self.path)
            .finish_non_exhaustive()
    }
}

impl Endpoint {
    /// Construct a local endpoint from its configured path and optional pipe secret.
    pub fn new(path: PathBuf, pipe_secret: Option<Vec<u8>>) -> Self {
        Self { path, pipe_secret }
    }

    pub(crate) fn path(&self) -> &Path {
        &self.path
    }

    /// The decoded Windows pipe secret. A caller that did not load the
    /// discovery record has no unguessable name to address and fails closed
    /// instead of falling back to the legacy deterministic pipe.
    #[cfg(windows)]
    pub(crate) fn pipe_secret(&self) -> Result<&[u8]> {
        self.pipe_secret.as_deref().ok_or_else(|| {
            aster_diagnostics::Error::new(
                aster_diagnostics::ErrorKind::Denied,
                "the local messaging endpoint has no pipe secret; re-run `ax admin setup` on an owner-managed machine, or redeploy this host (deploy-managed hosts refuse local setup)",
            )
        })
    }
}

impl std::ops::Deref for Endpoint {
    type Target = Path;

    fn deref(&self) -> &Path {
        &self.path
    }
}

pub(crate) async fn read<S: AsyncRead + Unpin>(stream: &mut S) -> Result<Value> {
    let size = stream.read_u32().await? as usize;
    if size > LIMIT {
        return Err(aster_diagnostics::Error::usage(
            "local messaging frame exceeds 16 MiB",
        ));
    }
    let mut bytes = vec![0; size];
    stream.read_exact(&mut bytes).await?;
    Ok(serde_json::from_slice(&bytes)?)
}

pub(crate) async fn write<S: AsyncWrite + Unpin>(stream: &mut S, value: &Value) -> Result<()> {
    let bytes = serde_json::to_vec(value)?;
    if bytes.len() > LIMIT {
        return Err(aster_diagnostics::Error::usage(
            "local messaging frame exceeds 16 MiB",
        ));
    }
    stream.write_u32(bytes.len() as u32).await?;
    stream.write_all(&bytes).await?;
    Ok(())
}

/// Decode one local reply frame. Both platform transports share the framing,
/// so they must also share the error-envelope shape: `{error:{kind,message,
/// details?}}` or `{result:...}`. A missing result is a malformed reply, never
/// a silent success.
pub(super) fn decode_reply(reply: &Value) -> Result<Value> {
    if let Some(error) = reply.get("error") {
        let kind = serde_json::from_value(error["kind"].clone()).unwrap_or(ErrorKind::Failure);
        let mut decoded = Error::new(
            kind,
            error["message"]
                .as_str()
                .unwrap_or("messaging request failed"),
        );
        if let Some(details) = error.get("details") {
            decoded = decoded.with_details(details.clone());
        }
        return Err(decoded);
    }
    reply
        .get("result")
        .cloned()
        .ok_or_else(|| Error::new(ErrorKind::Failure, "messaging reply has no result"))
}

/// Local request dispatch, implemented by the host composition. The transport
/// only carries bounded JSON frames: it authenticates the operating-system
/// account and never interprets a request itself. Keeping the transport free
/// of v1 types lets the Windows named-pipe half compile and run without the
/// Unix host composition, which owns store and harness state.
#[async_trait::async_trait]
pub(crate) trait LocalHandler: Send + Sync + 'static {
    async fn dispatch(&self, request: Value) -> Result<Value>;

    /// Called once when the listener stops, before it waits for the requests
    /// in flight. A handler that holds a request open answers it now. Only
    /// the Unix listener calls it: no Windows request is held open.
    #[cfg_attr(not(unix), allow(dead_code))]
    fn shutdown(&self) {}
}

/// Send one raw local request value and decode the reply. The endpoint carries
/// the configured `registration_socket` path on every platform; Windows derives
/// its local pipe name from that path and the install's pipe secret.
pub async fn call_raw(endpoint: &Endpoint, request: &Value) -> Result<Value> {
    #[cfg(unix)]
    {
        unix::call(endpoint.path(), request).await
    }
    #[cfg(windows)]
    {
        windows::call(endpoint, request).await
    }
    #[cfg(not(any(unix, windows)))]
    {
        let _ = (endpoint, request);
        Err(aster_diagnostics::Error::new(
            aster_diagnostics::ErrorKind::Unavailable,
            "local messaging transport is not implemented on this platform",
        ))
    }
}

/// Send a typed request over the authenticated local transport.
pub async fn call(socket: &Endpoint, request: LocalRequest) -> Result<Value> {
    call_raw(socket, &serde_json::to_value(request)?).await
}

/// Attach the selected mailbox to a live harness session through its host.
pub async fn attach(
    socket: &Endpoint,
    selected: &Selection,
    session: Option<&str>,
    takeover: bool,
    discovery: Option<crate::messaging::harness::DiscoveryContext>,
) -> Result<SessionStatus> {
    // A retained selection may still spell the historic `claude-code`
    // alias; the attach dispatch names harnesses the registry knows, so the
    // alias must never fall through as "no attachment".
    let harness = crate::messaging::harness::canonical_harness(&selected.harness);
    let value = call(
        socket,
        LocalRequest::Attach {
            agent: selected.agent,
            workspace: selected.workspace.clone(),
            attachment: if harness == "claude" || harness.is_empty() {
                Attachment::capture()?
            } else {
                None
            },
            codex_thread: if harness == "codex" {
                std::env::var("CODEX_THREAD_ID").ok()
            } else {
                None
            },
            // A hook harness that exports its session id (opencode) binds the
            // calling session as `--session` would; the built-ins carry their
            // own attachment above.
            session: session.map(str::to_owned).or_else(|| match harness {
                "claude" | "codex" | "" => None,
                other => crate::messaging::selection::session_id(other),
            }),
            takeover,
            discovery,
        },
    )
    .await?;
    Ok(serde_json::from_value(value)?)
}

/// Whether a local-transport attach failure is a typed attachment conflict
/// (an owned session, unreadable record, or mailbox-harness mismatch).
/// Setup reports it as a failed outcome instead of a warning.
pub fn session_conflict(error: &Error) -> bool {
    matches!(
        error
            .details()
            .and_then(|details| details.get("reason"))
            .and_then(Value::as_str),
        Some(crate::messaging::attachment::SessionConflict::REASON)
            | Some(crate::messaging::attachment::HarnessMismatch::REASON)
    )
}

/// The Windows endpoint a host serves, read from the private discovery record
/// the configuration names. The server and the host's readiness probe must
/// agree on the secret, so both go through this one reader.
#[cfg(windows)]
pub fn endpoint_from_config(config: &MessagingConfig) -> Result<Endpoint> {
    windows::endpoint_from_config(config)
}

/// Running local messaging listener. Dropping the last [`Server`] stops it.
pub struct Server {
    stop: tokio::sync::watch::Sender<bool>,
    task: tokio::task::JoinHandle<()>,
}

impl Server {
    fn from_parts(
        stop: tokio::sync::watch::Sender<bool>,
        task: tokio::task::JoinHandle<()>,
    ) -> Self {
        Self { stop, task }
    }

    /// Start the local transport for the configured registration principal.
    pub fn start(
        config: &MessagingConfig,
        handler: Arc<super::v1::local::LocalRuntime>,
    ) -> Result<Self> {
        #[cfg(unix)]
        {
            unix::start(config, handler)
        }
        #[cfg(windows)]
        {
            windows::start(config, handler)
        }
        #[cfg(not(any(unix, windows)))]
        {
            let _ = (config, handler);
            Err(aster_diagnostics::Error::new(
                aster_diagnostics::ErrorKind::Unavailable,
                "local messaging transport is not implemented on this platform",
            ))
        }
    }

    /// Stop the listener and wait for its task to shut down.
    pub async fn close(self) {
        self.stop.send_replace(true);
        let _ = self.task.await;
    }
}
