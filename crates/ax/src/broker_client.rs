//! Client-side access to the profile's private broker socket.

use crate::exec_protocol::Invocation;
#[cfg(unix)]
use crate::exec_protocol::Method;
use aster_cli_kit::{Ctx, Error, ErrorKind, Result};
use serde_json::Value;
#[cfg(unix)]
use {
    fs2::FileExt,
    serde_json::json,
    std::{
        os::unix::fs::{DirBuilderExt, MetadataExt},
        time::Duration,
    },
    tokio::{
        io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt},
        net::UnixStream,
    },
};

#[cfg(unix)]
pub(crate) fn directory(ctx: &Ctx) -> Result<std::path::PathBuf> {
    let profile = aster_config::load(&ctx.home)?.selected_profile_name(ctx.profile.as_deref());
    aster_config::validate_profile_name(&profile)?;
    let path = ctx.home.join("exec-runtime").join(profile);
    std::fs::create_dir_all(ctx.home.join("exec-runtime"))?;
    match std::fs::DirBuilder::new().mode(0o700).create(&path) {
        Ok(()) => (),
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => (),
        Err(e) => return Err(e.into()),
    }
    let metadata = std::fs::symlink_metadata(&path)?;
    if !metadata.is_dir()
        || metadata.uid() != crate::platform::euid()
        || metadata.mode() & 0o077 != 0
    {
        return Err(Error::new(
            ErrorKind::Denied,
            "Exec runtime directory must be owned by this user with mode 0700",
        ));
    }
    Ok(path)
}
#[cfg(unix)]
pub(crate) async fn write<W: AsyncWrite + Unpin>(stream: &mut W, value: &Value) -> Result<()> {
    let bytes = serde_json::to_vec(value)?;
    if bytes.len() > 16 * 1024 * 1024 {
        return Err(Error::usage("local Exec message exceeds 16 MiB"));
    }
    stream.write_u32(bytes.len() as u32).await?;
    stream.write_all(&bytes).await?;
    Ok(())
}
#[cfg(unix)]
pub(crate) async fn read<R: AsyncRead + Unpin>(stream: &mut R) -> Result<Value> {
    let len = stream.read_u32().await? as usize;
    if len > 16 * 1024 * 1024 {
        return Err(Error::usage("local Exec message exceeds 16 MiB"));
    }
    let mut bytes = vec![0; len];
    stream.read_exact(&mut bytes).await?;
    Ok(serde_json::from_slice(&bytes)?)
}
#[cfg(unix)]
pub(crate) async fn exchange(
    path: &std::path::Path,
    request: impl serde::Serialize,
) -> Result<Value> {
    exchange_budget(path, request, Duration::from_secs(45)).await
}
#[cfg(unix)]
pub(crate) async fn exchange_budget(
    path: &std::path::Path,
    request: impl serde::Serialize,
    budget: Duration,
) -> Result<Value> {
    let mut stream = UnixStream::connect(path).await?;
    if stream.peer_cred()?.uid() != crate::platform::euid() {
        return Err(Error::new(
            ErrorKind::Denied,
            "local daemon is owned by another user",
        ));
    }
    write(
        &mut stream,
        &json!({"protocol":1,"request":request,"budget_ms":budget.as_millis().min(45000) as u64}),
    )
    .await?;
    let reply = tokio::time::timeout(budget, read(&mut stream))
        .await
        .map_err(|_| {
            Error::new(
                ErrorKind::Unavailable,
                "local Exec protocol deadline exceeded",
            )
        })??;
    decode_reply(reply)
}

#[cfg(unix)]
pub(crate) fn journal_call(
    ctx: &Ctx,
    command: &crate::journal::jobs::Command,
) -> Result<Option<Value>> {
    use std::io::{Read, Write};
    use std::os::unix::{
        fs::{FileTypeExt, MetadataExt},
        net::UnixStream as BlockingStream,
    };
    let profile = aster_config::load(&ctx.home)?.selected_profile_name(ctx.profile.as_deref());
    aster_config::validate_profile_name(&profile)?;
    let dir = ctx.home.join("exec-runtime").join(profile);
    let socket = dir.join("client.sock");
    let metadata = match std::fs::symlink_metadata(&socket) {
        Ok(m) => m,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(e.into()),
    };
    let parent = std::fs::symlink_metadata(&dir)?;
    if !parent.is_dir()
        || parent.uid() != crate::platform::euid()
        || parent.mode() & 0o077 != 0
        || !metadata.file_type().is_socket()
        || metadata.uid() != crate::platform::euid()
    {
        return Err(Error::new(
            ErrorKind::Denied,
            "job journal broker socket must be owned by this user in a private directory",
        ));
    }
    let exchange = |request: Value| -> Result<Option<Value>> {
        let mut stream = match BlockingStream::connect(&socket) {
            Ok(stream) => stream,
            Err(error)
                if matches!(
                    error.kind(),
                    std::io::ErrorKind::ConnectionRefused | std::io::ErrorKind::NotFound
                ) =>
            {
                return Ok(None);
            }
            Err(error) => return Err(error.into()),
        };
        stream.set_read_timeout(Some(Duration::from_secs(15)))?;
        stream.set_write_timeout(Some(Duration::from_secs(15)))?;
        let bytes = serde_json::to_vec(&json!({"protocol":1,"request":request,"budget_ms":15000}))?;
        if bytes.len() > 16 * 1024 * 1024 {
            return Err(Error::usage("local Exec message exceeds 16 MiB"));
        }
        stream.write_all(&(bytes.len() as u32).to_be_bytes())?;
        stream.write_all(&bytes)?;
        let mut size = [0; 4];
        stream.read_exact(&mut size)?;
        let len = u32::from_be_bytes(size) as usize;
        if len > 16 * 1024 * 1024 {
            return Err(Error::usage("local Exec message exceeds 16 MiB"));
        }
        let mut bytes = vec![0; len];
        stream.read_exact(&mut bytes)?;
        decode_reply(serde_json::from_slice(&bytes)?).map(Some)
    };
    let Some(ping) = exchange(serde_json::to_value(Operation::Ping)?)? else {
        return Ok(None);
    };
    if ping["job_journal"] != 1 {
        return Ok(None);
    }
    let mut request = serde_json::to_value(Operation::JobJournal)?;
    request["command"] = serde_json::to_value(command)?;
    exchange(request)
}

#[cfg(unix)]
pub(crate) fn decode_reply(reply: Value) -> Result<Value> {
    if reply["protocol"] != 1 {
        return Err(Error::new(
            ErrorKind::Unavailable,
            "incompatible Exec daemon; explicitly stop it with its matching CLI before upgrading",
        ));
    }
    if let Some(error) = reply.get("error") {
        let kind = error
            .get("kind")
            .and_then(|value| serde_json::from_value::<ErrorKind>(value.clone()).ok())
            .unwrap_or(ErrorKind::Failure);
        let message = error
            .get("message")
            .and_then(Value::as_str)
            .or_else(|| error.as_str())
            .unwrap_or("daemon failed");
        let mapped = Error::new(kind, message);
        return Err(if let Some(details) = error.get("details") {
            mapped.with_details(details.clone())
        } else {
            mapped
        });
    }
    Ok(reply["result"].clone())
}
#[cfg(unix)]
pub(crate) async fn ensure(ctx: &Ctx) -> Result<std::path::PathBuf> {
    let started = std::time::Instant::now();
    let dir = directory(ctx)?;
    let socket = dir.join("client.sock");
    if exchange(&socket, Operation::Ping).await.is_ok() {
        return Ok(socket);
    }
    let lock = std::fs::OpenOptions::new()
        .create(true)
        .truncate(false)
        .read(true)
        .write(true)
        .open(dir.join("startup.lock"))?;
    // Nonblocking OS lock with a bounded wait; never identify owners by PID.
    // The spawned daemon below gets its own deadline so lock contention does
    // not eat its startup budget.
    let lock_deadline = tokio::time::Instant::now() + Duration::from_secs(15);
    loop {
        if lock.try_lock_exclusive().is_ok() {
            break;
        }
        if tokio::time::Instant::now() >= lock_deadline {
            return Err(Error::new(
                ErrorKind::Unavailable,
                "Exec daemon startup lock timed out",
            ));
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    if exchange(&socket, Operation::Ping).await.is_ok() {
        return Ok(socket);
    }
    // A recovering foreground owner keeps its control socket and lock. Wait
    // for that owner instead of starting another detached process.
    let log_path = dir.join("daemon.log");
    if !owner_running(&dir)? {
        let mut command = std::process::Command::new(std::env::current_exe()?);
        crate::library_logs::without_library_log_defaults(&mut command);
        command.arg("--home").arg(&ctx.home);
        // A launched harness runs `ax` commands with the broker's environment and
        // its own working directory. Name the served home there too, absolute, so
        // they reach it however this command was given its home.
        command.env("AX_HOME", std::path::absolute(&ctx.home)?);
        if let Some(profile) = &ctx.profile {
            command.arg("--profile").arg(profile);
            // The same for the profile: without it their commands act as the
            // home's active profile, not the one this broker serves.
            command.env("AX_PROFILE", profile);
        }
        use std::os::unix::process::CommandExt;
        command.process_group(0);
        let log = open_log(&log_path)?;
        command
            .args(["exec", "daemon", "foreground"])
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::null())
            .stderr(log)
            .spawn()?;
    }
    // A fresh, generous budget measured from spawn time: a broker that also
    // starts the messaging host does a node start and an enrollment install
    // before it answers, and a loaded CI machine has missed tighter bounds.
    // Ordinary callers wrap this in their own 45 s budget.
    let ready_deadline = tokio::time::Instant::now() + Duration::from_secs(60);
    loop {
        if exchange(&socket, Operation::Ping).await.is_ok() {
            tracing::debug!(target: "ax::workspace_profile", phase = "daemon.ensure_cold", elapsed_us = started.elapsed().as_micros() as u64, "workspace phase");
            return Ok(socket);
        }
        if tokio::time::Instant::now() >= ready_deadline {
            return Err(Error::new(
                ErrorKind::Unavailable,
                format!(
                    "Exec daemon did not become ready; see {}",
                    log_path.display()
                ),
            ));
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}
/// The daemon's private log, restarted once it exceeds 1 MiB.
#[cfg(unix)]
fn open_log(path: &std::path::Path) -> Result<std::fs::File> {
    use std::os::unix::fs::OpenOptionsExt;
    let oversized = std::fs::metadata(path).is_ok_and(|m| m.len() > 1024 * 1024);
    Ok(std::fs::OpenOptions::new()
        .create(true)
        .append(!oversized)
        .write(true)
        .truncate(oversized)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW)
        .open(path)?)
}
#[cfg(unix)]
pub(crate) async fn ensure_messaging(ctx: &Ctx) -> Result<()> {
    let socket = ensure(ctx).await?;
    let ping = exchange(&socket, Operation::Ping).await?;
    if ping["messaging"] != true {
        return Err(Error::usage(
            "broker predates messaging configuration; restart with ax exec daemon restart",
        ));
    }
    Ok(())
}

/// `ax enroll invite` needs a broker that knows `owner_invite_v2`.
#[cfg(unix)]
pub(crate) async fn ensure_owner_invite_v2(ctx: &Ctx) -> Result<()> {
    let socket = ensure(ctx).await?;
    let ping = exchange(&socket, Operation::Ping).await?;
    if ping["owner_invite_v2"] != 1 {
        return Err(Error::usage(
            "the running ax broker predates invite-time delegation refresh; run `ax exec daemon restart` and retry",
        ));
    }
    Ok(())
}

#[cfg(not(unix))]
pub(crate) async fn ensure_owner_invite_v2(_: &Ctx) -> Result<()> {
    Err(Error::new(
        ErrorKind::Unavailable,
        "local Exec broker requires a supported Unix socket platform",
    ))
}

#[cfg(unix)]
pub(crate) async fn call(ctx: &Ctx, call: Invocation) -> Result<Value> {
    call_within(ctx, call, Duration::from_secs(45)).await
}

#[cfg(unix)]
pub(crate) async fn connections(
    ctx: &Ctx,
) -> Result<std::collections::BTreeMap<String, crate::exec_protocol::connection::ConnectionInfo>> {
    let profile = aster_config::load(&ctx.home)?.selected_profile_name(ctx.profile.as_deref());
    aster_config::validate_profile_name(&profile)?;
    let socket = ctx
        .home
        .join("exec-runtime")
        .join(profile)
        .join("client.sock");
    if !socket.exists() {
        return Ok(Default::default());
    }
    let value = exchange_budget(&socket, Operation::Connections, Duration::from_secs(1)).await?;
    Ok(serde_json::from_value(value)?)
}

#[cfg(not(unix))]
pub(crate) async fn connections(
    _: &Ctx,
) -> Result<std::collections::BTreeMap<String, crate::exec_protocol::connection::ConnectionInfo>> {
    Ok(Default::default())
}
/// Call the daemon, giving it and its remote call no more than `budget`.
#[cfg(unix)]
pub(crate) async fn call_within(ctx: &Ctx, call: Invocation, budget: Duration) -> Result<Value> {
    let started = std::time::Instant::now();
    let call = Invocation {
        node: crate::exec_protocol::aliases::resolve(ctx, &call.node)?,
        ..call
    };
    let submit = call.method == Method::Submit;
    let deadline = tokio::time::Instant::now() + budget;
    tokio::time::timeout_at(deadline, async {
        let socket = ensure(ctx).await?;
        let ready = started.elapsed();
        let method = String::from(call.method.clone());
        let result = exchange_budget(
            &socket,
            call,
            deadline.saturating_duration_since(tokio::time::Instant::now()),
        )
        .await;
        tracing::debug!(
            target: "ax_exec_profile",
            method,
            setup_ms = ready.as_secs_f64() * 1000.0,
            exchange_ms = (started.elapsed() - ready).as_secs_f64() * 1000.0,
            "broker call"
        );
        result.map_err(|error| {
            if submit {
                error.with_hint(
                    "If acceptance is uncertain, reconcile submission with the same request ID",
                )
            } else {
                error
            }
        })
    })
    .await
    .map_err(|_| {
        Error::new(
            ErrorKind::Unavailable,
            if submit {
                "Exec submission deadline exceeded; reconcile submission with the same request ID"
            } else {
                "Exec control deadline exceeded"
            },
        )
    })?
}
#[cfg(unix)]
fn owner_running(dir: &std::path::Path) -> Result<bool> {
    let lock = std::fs::OpenOptions::new()
        .create(true)
        .truncate(false)
        .read(true)
        .write(true)
        .open(dir.join("owner.lock"))?;
    match lock.try_lock_exclusive() {
        Ok(()) => Ok(false),
        Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => Ok(true),
        Err(error) => Err(error.into()),
    }
}

/// Where a profile's node (caller) key lives.
pub(crate) fn node_key_path(ctx: &Ctx, profile: &str) -> std::path::PathBuf {
    ctx.home.join("keys").join(format!("{profile}.node.key"))
}
/// Load an existing node key. A missing key is an error, never generated.
pub(crate) fn load_node_key(path: &std::path::Path) -> Result<aster_keystore::RootSecret> {
    let bytes = zeroize::Zeroizing::new(crate::files::read_bounded(path, 128, true)?);
    let text =
        std::str::from_utf8(&bytes).map_err(|_| Error::usage("node key must contain hex"))?;
    let seed = crate::exec_protocol::identity(text.trim())?;
    Ok(aster_keystore::RootSecret::from_bytes(seed))
}
/// The daemon's own broker identity. Remote Exec targets live on deployed
/// runner nodes, so this node is hidden from the nodes listing and
/// `ax exec info` refuses it up front instead of letting the exec client
/// report a self-connection error. Owner-side automatic startup may compose
/// it as a local target, which is never remotely addressable.
pub(crate) fn self_node_id(ctx: &Ctx, profile: &str) -> Result<String> {
    Ok(load_node_key(&node_key_path(ctx, profile))?.public_key_hex())
}
/// One tagged local broker operation. The `operation` field is the tag; each
/// arm parses its own payload so a malformed payload keeps the same error it
/// produced before the protocol was typed.
#[cfg(unix)]
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(tag = "operation", rename_all = "snake_case")]
pub(crate) enum Operation {
    Ping,
    Follow,
    JobJournal,
    Stop,
    Connections,
}

/// One subscribed local broker watch stream.
#[cfg(unix)]
pub(crate) struct FollowStream {
    stream: UnixStream,
}
#[cfg(unix)]
impl FollowStream {
    pub(crate) async fn next(&mut self) -> Result<Value> {
        let reply = read(&mut self.stream).await.map_err(|_| {
            Error::new(
                ErrorKind::Unavailable,
                "watch connection closed; resume the existing job",
            )
        })?;
        decode_reply(reply)
    }
}
#[cfg(unix)]
pub(crate) async fn follow(
    ctx: &Ctx,
    node: &str,
    request: &aster_exec_client::WatchRequestV1,
) -> Result<FollowStream> {
    tokio::time::timeout(Duration::from_secs(15), async {
        let socket = ensure(ctx).await?;
        let capabilities = exchange(&socket, Operation::Ping).await?;
        if capabilities["follow_stream"] != 1 {
            return Err(Error::usage(format!("Restart the local broker with `ax exec daemon restart`, then resume job {} with `ax exec watch`", request.job.job_id)));
        }
        let mut stream = UnixStream::connect(socket).await?;
        if stream.peer_cred()?.uid() != crate::platform::euid() {
            return Err(Error::new(
                ErrorKind::Denied,
                "local daemon is owned by another user",
            ));
        }
        let mut operation = serde_json::to_value(Operation::Follow)?;
        operation["node"] = json!(node);
        operation["request"] = serde_json::to_value(request)?;
        write(&mut stream, &json!({"protocol":1,"request":operation})).await?;
        let ready = decode_reply(read(&mut stream).await?)?;
        if ready["subscribed"] != true {
            return Err(Error::new(
                ErrorKind::Unavailable,
                "broker did not establish a watch",
            ));
        }
        Ok(FollowStream { stream })
    })
    .await
    .map_err(|_| Error::new(ErrorKind::Unavailable, "watch setup deadline exceeded"))?
}
#[cfg(not(unix))]
pub(crate) struct FollowStream;
#[cfg(not(unix))]
impl FollowStream {
    pub(crate) async fn next(&mut self) -> Result<Value> {
        Err(Error::usage("watch requires a Unix socket broker"))
    }
}
#[cfg(not(unix))]
pub(crate) async fn follow(
    _: &Ctx,
    _: &str,
    _: &aster_exec_client::WatchRequestV1,
) -> Result<FollowStream> {
    Err(Error::usage("watch requires a Unix socket broker"))
}

#[cfg(not(unix))]
pub(crate) async fn call(_: &Ctx, _: Invocation) -> Result<Value> {
    Err(Error::new(
        ErrorKind::Unavailable,
        "local Exec broker requires a supported Unix socket platform",
    ))
}

#[cfg(not(unix))]
pub(crate) async fn call_within(
    ctx: &Ctx,
    invocation: Invocation,
    _: std::time::Duration,
) -> Result<Value> {
    call(ctx, invocation).await
}
