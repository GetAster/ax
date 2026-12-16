//! Unix domain socket local transport with peer-credential admission.
//!
//! The socket file owner is the service account; after connecting, the client
//! compares the peer uid with the socket's owner, and the server compares the
//! accepted peer's uid with the configured principal. These are the same
//! checks the transport has always made; they now read the uid through
//! [`PlatformPrincipal`].

use super::LocalHandler;
use super::{Server, read, write};
use crate::messaging::provisioning::MessagingConfig;
use crate::platform::principal::PlatformPrincipal;
use aster_diagnostics::{Error, ErrorKind, Result};
use serde_json::Value;
use std::{
    future::Future,
    io,
    os::unix::fs::{FileTypeExt, MetadataExt, PermissionsExt},
    path::{Path, PathBuf},
    pin::Pin,
    sync::Arc,
    time::Duration,
};
use tokio::net::unix::SocketAddr;
use tokio::net::{UnixListener, UnixStream};

/// The configured principal must be a Unix account; a Windows SID in a Unix
/// deployment configuration is a configuration error, not a fallback.
fn unix_uid(principal: &PlatformPrincipal) -> Result<u32> {
    principal.unix_uid().ok_or_else(|| {
        Error::new(
            ErrorKind::Denied,
            "messaging endpoint principal is not a Unix account",
        )
    })
}

/// The error for a local endpoint that cannot be reached. Every local command
/// (`ax admin status`, `ax agent setup`, `ax agent list`, ...) starts here, so
/// the message names the socket and the likely state of the service instead of
/// a bare OS error. The host service creates the socket only once its node and
/// messaging store are open, so a just-restarted service reports this briefly.
///
/// A permission error (`EACCES` or `EPERM`) says nothing about the service:
/// the caller was not allowed to reach the socket, which is what a harness
/// sandbox (Codex's default, for one) reports. That case names the access
/// that is missing instead of calling the service down.
fn unreachable(socket: &Path, error: &std::io::Error) -> Error {
    if error.kind() == std::io::ErrorKind::PermissionDenied {
        return Error::new(
            ErrorKind::Denied,
            format!(
                "access to the ax host service socket at {} was denied ({error}); a sandboxed \
                 harness session must be allowed to run ax: Claude Code through the allow \
                 rules in the workspace's .claude/settings.local.json, Codex through \
                 .codex/rules/ax.rules in a workspace Codex trusts. The first `ax agent setup` \
                 inside Codex writes those rules, so approve that one command (in Codex: \
                 /permissions, choose \"Ask for approval\", then approve it)",
                socket.display()
            ),
        );
    }
    let reason = match error.kind() {
        std::io::ErrorKind::NotFound => {
            "the socket does not exist; the service is stopped or still starting".to_owned()
        }
        std::io::ErrorKind::ConnectionRefused => {
            "nothing accepted the connection; the service is stopped".to_owned()
        }
        _ => error.to_string(),
    };
    Error::new(
        ErrorKind::Unavailable,
        format!(
            "the ax host service is not listening at {}: {reason}",
            socket.display()
        ),
    )
}

pub(super) async fn call(socket: &Path, request: &Value) -> Result<Value> {
    let meta = std::fs::symlink_metadata(socket).map_err(|error| unreachable(socket, &error))?;
    if !meta.file_type().is_socket() {
        return Err(Error::usage("messaging endpoint must be a Unix socket"));
    }
    let mut stream = UnixStream::connect(socket)
        .await
        .map_err(|error| unreachable(socket, &error))?;
    let peer = stream.peer_cred()?;
    let owner = PlatformPrincipal::unix_unnamed(meta.uid(), 0);
    let peer = PlatformPrincipal::unix_unnamed(peer.uid(), peer.gid());
    if !owner.admits(&peer) {
        return Err(Error::new(
            ErrorKind::Denied,
            "messaging service owner changed",
        ));
    }
    write(&mut stream, request).await?;
    let reply = tokio::time::timeout(Duration::from_secs(40), read(&mut stream))
        .await
        .map_err(|_| {
            Error::new(
                ErrorKind::Unavailable,
                "local messaging outcome uncertain; reconcile with the original message ID",
            )
        })??;
    super::decode_reply(&reply)
}

pub(super) fn start(config: &MessagingConfig, handler: Arc<dyn LocalHandler>) -> Result<Server> {
    let uid = unix_uid(&config.registration_principal)?;
    let socket = config.registration_socket.clone();
    let parent = std::fs::symlink_metadata(
        socket
            .parent()
            .ok_or_else(|| Error::usage("messaging socket requires a parent"))?,
    )?;
    if !parent.is_dir() || parent.uid() != crate::platform::euid() || parent.mode() & 0o022 != 0 {
        return Err(Error::new(
            ErrorKind::Denied,
            "messaging socket directory must be owned by the service and not writable by other users",
        ));
    }
    if let Ok(meta) = std::fs::symlink_metadata(&socket) {
        if !meta.file_type().is_socket() || meta.uid() != crate::platform::euid() {
            return Err(Error::new(
                ErrorKind::Denied,
                "refusing to replace untrusted messaging socket",
            ));
        }
        if std::os::unix::net::UnixStream::connect(&socket).is_ok() {
            return Err(Error::usage("messaging service already running"));
        }
        std::fs::remove_file(&socket)?;
    }
    let listener = UnixListener::bind(&socket)?;
    // The socket admits exactly the account that runs the service when the
    // service runs as the registration principal (the ordinary case), instead
    // of the world-connectable default. A root service serving another
    // account keeps the permissive mode, because an owner-only root socket
    // would lock that account out; peer credentials are the admission check
    // in both cases.
    let mode = if uid == crate::platform::euid() {
        0o600
    } else {
        0o666
    };
    std::fs::set_permissions(&socket, std::fs::Permissions::from_mode(mode))?;
    let (stop, stopped) = tokio::sync::watch::channel(false);
    let task = tokio::spawn(async move {
        accept_loop(
            socket,
            stopped,
            &listener,
            uid,
            handler,
            |listener| Box::pin(listener.accept()),
            || Box::pin(tokio::time::sleep(Duration::from_millis(100))),
        )
        .await;
    });
    Ok(Server::from_parts(stop, task))
}

/// The Unix accept loop. One connection at a time is admitted by account and
/// dispatched in the shared request set; the stop watch and completed requests
/// are serviced while listening. The accept call and the error-arm yield are
/// injected so the error-handling contract is testable: an accept error is a
/// fact about that call, not about the service, so it is logged and the loop
/// keeps listening.
async fn accept_loop<F, D>(
    socket: PathBuf,
    mut stopped: tokio::sync::watch::Receiver<bool>,
    listener: &tokio::net::UnixListener,
    uid: u32,
    handler: Arc<dyn LocalHandler>,
    mut accept: F,
    mut yield_delay: D,
) where
    F: for<'a> FnMut(
        &'a tokio::net::UnixListener,
    ) -> Pin<
        Box<dyn Future<Output = io::Result<(UnixStream, SocketAddr)>> + Send + 'a>,
    >,
    D: FnMut() -> Pin<Box<dyn Future<Output = ()> + Send>>,
{
    let mut requests = tokio::task::JoinSet::new();
    loop {
        tokio::select! {
            _ = stopped.changed() => break,
            Some(_) = requests.join_next(), if !requests.is_empty() => {},
            accepted = accept(listener) => {
                let (mut stream, _) = match accepted {
                    Ok(connection) => connection,
                    Err(error) => {
                        // A transient descriptor or interruption failure is a
                        // fact about that call, not about the service: it must
                        // not silently end local messaging. A persistent
                        // failure (descriptor exhaustion) must also not become
                        // a hot loop, so the retry yields briefly first.
                        tracing::warn!(
                            target: "ax::messaging",
                            %error,
                            "local messaging accept failed; continuing to listen"
                        );
                        yield_delay().await;
                        continue;
                    }
                };
                if !stream.peer_cred().is_ok_and(|peer| peer.uid() == uid) {
                    let denial = Error::new(ErrorKind::Denied, "local messaging account is not authorized").to_json();
                    let _ = tokio::time::timeout(Duration::from_secs(1), write(&mut stream, &denial)).await;
                    continue;
                }
                let handler = handler.clone();
                requests.spawn(async move {
                    let result = async {
                        let request = tokio::time::timeout(Duration::from_secs(10), read(&mut stream)).await.map_err(|_| Error::usage("local messaging request deadline exceeded"))??;
                        handler.dispatch(request).await
                    }.await;
                    let reply = match result { Ok(value) => serde_json::json!({"result":value}), Err(error) => error.to_json() };
                    let _ = write(&mut stream, &reply).await;
                });
            }
        }
    }
    handler.shutdown();
    while requests.join_next().await.is_some() {}
    let _ = std::fs::remove_file(socket);
}
