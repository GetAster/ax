//! Local Claude session attachment; a socket write is never a pickup receipt.
//!
//! Discovery, attachment and take-over checks are format-independent. This
//! module keeps the private socket identity and reachability state, and exposes
//! an explicit live-attachment inspection for the v1 session channel. Whether a
//! dead socket means a closed session is decided by the adapter's own store
//! verification in [`crate::messaging::v1::adapters`], not here.

use anyhow::{Context, Result, anyhow, ensure};
use serde::{Deserialize, Serialize};
use std::{
    fmt,
    os::unix::fs::{FileTypeExt, MetadataExt},
    path::Path,
    time::Duration,
};
use tokio::{io::AsyncWriteExt, net::UnixStream};

use super::attachment::{Attachment, AttachmentProbe, definite_absence, io_error_kind};

#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub(crate) struct Endpoint {
    device: u64,
    inode: u64,
    uid: u32,
    pub(crate) pid: Option<i32>,
    /// The listening socket's kernel inode from /proc/net/unix, where it is
    /// available. The socket file's own inode cannot detect a same-path
    /// unlink-and-rebind: tmpfs reuses freed file inode numbers, so a
    /// replaced listener can look identical. The kernel does not reuse a
    /// freed listener socket's number.
    #[serde(default)]
    listener_inode: Option<u64>,
}

/// Why one notice write failed. Only a connection-level failure can be healed
/// by rediscovering the session; a write error on an already-connected live
/// socket cannot, and must not trigger a refresh.
#[derive(Debug)]
pub(crate) enum NoticeError {
    /// The stored endpoint could not be validated or connected to.
    Connect(anyhow::Error),
    /// The endpoint accepted the connection but the frame write failed.
    Write(anyhow::Error),
}

impl NoticeError {
    /// Whether the stored endpoint is definitely gone (the socket path no
    /// longer exists or the connection was refused). This is the only Claude
    /// notice-path refresh trigger; timeouts, permission failures and identity
    /// changes stay uncertain here. The Codex delivery arm separately
    /// classifies a replaced endpoint identity before consulting this helper.
    pub(crate) fn stale(&self) -> bool {
        matches!(self, Self::Connect(error) if definite_absence(error))
    }

    pub(crate) fn into_anyhow(self) -> anyhow::Error {
        match self {
            Self::Connect(error) | Self::Write(error) => error,
        }
    }
}

/// A recorded socket identity no longer matches the live endpoint: the path
/// was replaced, the process changed, or the endpoint was swapped while
/// connecting. Codex delivery treats this as a refreshable transport change
/// because its daemon socket path is service-stable across restarts; Claude
/// keeps it fatal because its socket path is pid-keyed, so a same-path
/// identity change is a different (or reused) process, not the same session.
#[derive(Debug)]
pub(crate) struct SocketIdentityChanged {
    detail: &'static str,
}

impl fmt::Display for SocketIdentityChanged {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.detail)
    }
}

impl std::error::Error for SocketIdentityChanged {}

/// Whether an error is the typed socket-identity replacement rather than a
/// transport absence or an untrusted endpoint.
pub(crate) fn socket_identity_changed(error: &anyhow::Error) -> bool {
    error
        .chain()
        .any(|cause| cause.downcast_ref::<SocketIdentityChanged>().is_some())
}

/// Bound one connection attempt. Extracted so the timeout and its error
/// mapping are the production code path, testable without a hang.
pub(crate) async fn bounded_connect<T>(
    connect: impl std::future::Future<Output = std::io::Result<T>>,
    timeout: Duration,
) -> Result<T> {
    tokio::time::timeout(timeout, connect)
        .await
        .map_err(|_| anyhow!("Harness socket connection timed out"))?
        .map_err(Into::into)
}

/// The kernel inode of the listener bound at `path`, from /proc/net/unix.
/// Resolves to None when the listing is unavailable (procfs hidden by a
/// sandbox) or no listening socket is bound at the path; callers then keep
/// the file-metadata and peer-pid checks alone.
#[cfg(target_os = "linux")]
fn unix_listener_inode(path: &Path) -> Option<u64> {
    use std::os::unix::ffi::OsStrExt;
    let name = path.as_os_str().as_bytes();
    let listing = std::fs::read("/proc/net/unix").ok()?;
    for line in listing.split(|byte| *byte == b'\n') {
        // Num RefCount Protocol Flags Type St Inode Path; the path column
        // comes last, so a real entry ends with " <name>".
        let Some(rest) = line.strip_suffix(name) else {
            continue;
        };
        if !rest.ends_with(b" ") {
            continue;
        }
        let mut fields = rest.split(|byte| *byte == b' ').filter(|f| !f.is_empty());
        let _num = fields.next()?;
        let _refcount = fields.next()?;
        let _protocol = fields.next()?;
        let flags = fields.next()?;
        let _type = fields.next()?;
        let _st = fields.next()?;
        let inode = fields.next()?;
        // 00010000 is SO_ACCEPTCON: the entry for the listening socket.
        if flags == b"00010000" {
            return std::str::from_utf8(inode).ok()?.parse().ok();
        }
    }
    None
}

#[cfg(not(target_os = "linux"))]
fn unix_listener_inode(_path: &Path) -> Option<u64> {
    None
}

/// The Claude fetch notice for each message, paired with its message ID.
/// `attempt_id` is `None` on the no-launch pending-notice path, which has no
/// attempt: the rendered fetch command then names no `--attempt`.
pub(crate) fn render_notices(
    attempt_id: Option<&str>,
    agent_name: &str,
    messages: &[String],
) -> Vec<(String, String)> {
    messages
        .iter()
        .map(|message_id| {
            let content = super::harness::fetch_notice(message_id, attempt_id, agent_name, None);
            (message_id.clone(), content)
        })
        .collect()
}

pub(crate) struct ClaudeSessions {
    uid: u32,
}

impl ClaudeSessions {
    pub(crate) fn new(uid: u32) -> Result<Self> {
        Ok(Self { uid })
    }

    fn metadata(&self, path: &Path) -> Result<Endpoint> {
        ensure!(
            self.uid == crate::platform::euid(),
            "Harness attachment requires ax and the harness under the same OS account"
        );
        let parent = path
            .parent()
            .ok_or_else(|| anyhow!("Harness socket needs a parent directory"))?;
        let directory = std::fs::symlink_metadata(parent)
            .with_context(|| format!("Harness socket directory {}", parent.display()))?;
        ensure!(
            directory.is_dir() && directory.uid() == self.uid && directory.mode() & 0o077 == 0,
            "Harness socket directory must be private and owned by this user"
        );
        let meta = std::fs::symlink_metadata(path)
            .with_context(|| format!("Harness socket {}", path.display()))?;
        ensure!(
            meta.file_type().is_socket() && meta.uid() == self.uid && meta.mode() & 0o077 == 0,
            "Harness endpoint must be a private socket owned by this user"
        );
        Ok(Endpoint {
            device: meta.dev(),
            inode: meta.ino(),
            uid: meta.uid(),
            pid: None,
            listener_inode: None,
        })
    }

    pub(crate) async fn connect(
        &self,
        attachment: &Attachment,
        expected: Option<&Endpoint>,
    ) -> Result<(UnixStream, Endpoint)> {
        attachment.validate()?;
        let before = self.metadata(&attachment.socket)?;
        let before_listener = unix_listener_inode(&attachment.socket);
        if let Some(expected) = expected
            && (before.device != expected.device
                || before.inode != expected.inode
                || before.uid != expected.uid
                || matches!(
                    (before_listener, expected.listener_inode),
                    (Some(live), Some(recorded)) if live != recorded
                ))
        {
            return Err(anyhow::Error::new(SocketIdentityChanged {
                detail: "Harness socket was replaced; repeat setup from the intended session",
            }));
        }
        let stream = bounded_connect(
            UnixStream::connect(&attachment.socket),
            Duration::from_secs(3),
        )
        .await
        .with_context(|| format!("Harness socket {}", attachment.socket.display()))?;
        let peer = stream.peer_cred()?;
        ensure!(
            peer.uid() == self.uid,
            "Harness socket peer belongs to another account"
        );
        let after = self.metadata(&attachment.socket)?;
        let after_listener = unix_listener_inode(&attachment.socket);
        if before != after
            || matches!(
                (before_listener, after_listener),
                (Some(live), Some(after)) if live != after
            )
        {
            return Err(anyhow::Error::new(SocketIdentityChanged {
                detail: "Harness socket changed while connecting",
            }));
        }
        let endpoint = Endpoint {
            pid: peer.pid(),
            listener_inode: after_listener,
            ..after
        };
        if let Some(expected) = expected
            && expected.pid.is_some()
            && endpoint.pid != expected.pid
        {
            return Err(anyhow::Error::new(SocketIdentityChanged {
                detail: "Harness socket process changed; repeat setup from the intended session",
            }));
        }
        Ok((stream, endpoint))
    }

    /// Validate and resolve one explicit live attachment without persisting
    /// anything. The caller owns the v1 binding write.
    pub(crate) async fn prepare_attachment(
        &self,
        mut attachment: Attachment,
    ) -> Result<(Attachment, Endpoint)> {
        attachment.validate()?;
        // Resolve the directory's platform aliases, but never accept a socket symlink.
        ensure!(
            std::fs::symlink_metadata(&attachment.socket)?
                .file_type()
                .is_socket(),
            "Harness endpoint must be a socket"
        );
        attachment.socket = attachment.socket.canonicalize()?;
        let (_, endpoint) = self.connect(&attachment, None).await?;
        Ok((attachment, endpoint))
    }

    /// Inspect a live attachment without deciding whether a saved session is
    /// gone. Only a missing socket path or an actively refused connection is
    /// definite absence; timeouts, permission failures and identity changes
    /// stay uncertain.
    pub(crate) async fn probe_attachment(
        &self,
        attachment: &Attachment,
        endpoint: &Endpoint,
    ) -> AttachmentProbe {
        match self.metadata(&attachment.socket) {
            Err(error) if io_error_kind(&error) == Some(std::io::ErrorKind::NotFound) => {
                return AttachmentProbe::Absent(
                    "the saved Claude session socket no longer exists".into(),
                );
            }
            Err(error) => {
                return AttachmentProbe::Uncertain(format!(
                    "the saved Claude session socket cannot be inspected: {error}"
                ));
            }
            Ok(_) => {}
        }
        match self.connect(attachment, Some(endpoint)).await {
            Ok(_) => AttachmentProbe::Alive,
            Err(error) if definite_absence(&error) => AttachmentProbe::Absent(
                "the saved Claude session endpoint refused the connection".into(),
            ),
            Err(error) => AttachmentProbe::Uncertain(format!(
                "the saved Claude session could not be verified: {error}"
            )),
        }
    }

    /// Deliver notices through an explicit live attachment (the v1 binding
    /// path). Never marks pickup. `attempt_id` is `None` on the no-launch
    /// pending-notice path, which has no attempt: the rendered fetch command
    /// then names no `--attempt`, because the CLI rejects a message ID there.
    /// The error distinguishes a connection-level failure, which delivery-side
    /// refresh may heal, from a write that failed on a live socket, which must
    /// not rewrite the binding.
    pub(crate) async fn send_notice(
        &self,
        attachment: &Attachment,
        endpoint: Option<&Endpoint>,
        attempt_id: Option<&str>,
        agent_name: &str,
        messages: &[String],
    ) -> Result<(), NoticeError> {
        for (message_id, content) in render_notices(attempt_id, agent_name, messages) {
            self.send_text(attachment, endpoint, &message_id, &content)
                .await?;
        }
        Ok(())
    }

    /// Write one Claude messaging frame. The frame's own uuid stays a
    /// Claude-style UUID; `msg_id` carries the ax message identifier for
    /// attempt correlation. The token is written as its own frame and never
    /// enters a store record.
    pub(crate) async fn send_text(
        &self,
        attachment: &Attachment,
        expected: Option<&Endpoint>,
        id: &str,
        content: &str,
    ) -> Result<(), NoticeError> {
        let (mut stream, _) = self
            .connect(attachment, expected)
            .await
            .map_err(NoticeError::Connect)?;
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
            )
            .map_err(|error| NoticeError::Write(error.into()))?;
            bytes.push(b'\n');
        }
        serde_json::to_writer(&mut bytes, &frame)
            .map_err(|error| NoticeError::Write(error.into()))?;
        bytes.push(b'\n');
        let outcome = tokio::time::timeout(Duration::from_secs(3), async {
            stream.write_all(&bytes).await?;
            stream.shutdown().await
        })
        .await
        .map_err(|_| NoticeError::Write(anyhow!("Claude notification write timed out")))?;
        outcome.map_err(|error| NoticeError::Write(error.into()))?;
        Ok(())
    }
}
