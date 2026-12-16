//! On Unix, `ax internal session-wait --harness claude` is the waiter the Claude Code
//! hook entries run (see [`super::claude_permissions::HOOK_COMMAND`]).
//!
//! It reads the hook input on stdin and the session's environment, then polls
//! the local ax service until the service hands it a notice for this
//! interactive session. It prints the notice on stdout, confirms it to the
//! service and exits with status 10. The hook command turns that
//! into a wake. Every other outcome exits 0 and prints nothing: a headless
//! session, a session the service does not serve, a newer waiter for the same
//! session, SIGTERM, the hook's shell going away, a service that is not
//! running, a service unreachable for longer than 60 seconds, or
//! any error.
//!
//! `ax internal session-context --harness claude` is the synchronous
//! session-start hook beside it (see
//! [`super::claude_permissions::CONTEXT_HOOK_COMMAND`]). It reads the same
//! hook input and environment, asks the running service which mailboxes of the
//! workspace are attached to this session, and prints
//! [`crate::messaging::harness::session_context`] for them, which Claude Code
//! adds to the session's context. It never starts the service, never changes
//! an attachment or delivery state, and gives up after two seconds. Every
//! outcome without an attached mailbox exits 0 and prints nothing.

#[cfg(unix)]
use super::claude_permissions::NOTICE_EXIT_CODE;
use aster_cli_kit::{Ctx, Result};

/// How long a waiter keeps polling a service that stopped answering (a
/// restart during an update) before it stops.
#[cfg(unix)]
const UNREACHABLE_LIMIT: std::time::Duration = std::time::Duration::from_secs(60);
/// Pause between polls while the service is unreachable, and between checks
/// that the hook's shell is still the parent.
#[cfg(unix)]
const RETRY_INTERVAL: std::time::Duration = std::time::Duration::from_secs(2);
/// Bound on the hook input Claude Code writes on stdin.
#[cfg(unix)]
const MAX_HOOK_INPUT: u64 = 65_536;
/// How long the session-context hook may take before it exits silently, so
/// it never holds up a session start.
#[cfg(unix)]
const CONTEXT_LIMIT: std::time::Duration = std::time::Duration::from_secs(2);

pub(crate) async fn run(ctx: &Ctx, harness: &str) -> Result<()> {
    #[cfg(unix)]
    if harness == "claude"
        && let Some(notice) = unix::wait(ctx).await
    {
        use std::io::Write;
        let mut stdout = std::io::stdout().lock();
        if stdout
            .write_all(printed(&notice.text).as_bytes())
            .and_then(|()| stdout.flush())
            .is_ok()
        {
            drop(stdout);
            unix::confirm(&notice).await;
            std::process::exit(i32::from(NOTICE_EXIT_CODE));
        }
    }
    #[cfg(not(unix))]
    let _ = (ctx, harness);
    Ok(())
}

/// The notice as the waiter prints it. Claude Code labels the wake
/// `ax notice:` itself, so the notice's own leading `ax: ` is dropped.
#[cfg(unix)]
fn printed(text: &str) -> &str {
    text.strip_prefix("ax: ").unwrap_or(text)
}

pub(crate) async fn context(ctx: &Ctx, harness: &str) -> Result<()> {
    #[cfg(unix)]
    if harness == "claude" {
        // A stdin that stays open keeps the blocking hook-input read, and
        // with it the runtime, alive: the limit ends the process instead.
        let Ok(line) = tokio::time::timeout(CONTEXT_LIMIT, unix::context(ctx)).await else {
            std::process::exit(0);
        };
        if let Some(line) = line {
            use std::io::Write;
            let mut stdout = std::io::stdout().lock();
            let _ = writeln!(stdout, "{line}").and_then(|()| stdout.flush());
        }
    }
    #[cfg(not(unix))]
    let _ = (ctx, harness);
    Ok(())
}

#[cfg(unix)]
mod unix {
    use super::{MAX_HOOK_INPUT, RETRY_INTERVAL, UNREACHABLE_LIMIT};
    use crate::messaging::local::{Endpoint, call};
    use crate::messaging::v1::local::{LocalRequest, LocalSessionWait};
    use aster_cli_kit::{Ctx, ErrorKind};
    use std::path::PathBuf;
    use std::time::{Duration, Instant};

    /// One notice the service handed to this waiter.
    pub(super) struct Notice {
        pub(super) text: String,
        id: u64,
        endpoint: Endpoint,
        waiter: u64,
    }

    /// The fields of the Claude Code hook input this waiter reads.
    #[derive(serde::Deserialize)]
    struct HookInput {
        session_id: String,
        cwd: PathBuf,
    }

    fn hook_input() -> Option<HookInput> {
        use std::io::Read;
        let mut bytes = Vec::new();
        std::io::stdin()
            .take(MAX_HOOK_INPUT + 1)
            .read_to_end(&mut bytes)
            .ok()?;
        if bytes.len() as u64 > MAX_HOOK_INPUT {
            return None;
        }
        serde_json::from_slice(&bytes).ok()
    }

    fn parent() -> i32 {
        // SAFETY: getppid has no preconditions and cannot fail.
        unsafe { libc::getppid() }
    }

    /// Resolves when the process that started this waiter (the hook's
    /// shell) is gone: a waiter never outlives its hook.
    async fn orphaned(parent: i32) {
        loop {
            tokio::time::sleep(RETRY_INTERVAL).await;
            if self::parent() != parent {
                return;
            }
        }
    }

    /// The interactive session a hook runs for: its messaging socket, its
    /// Claude configuration root and the hook input.
    struct Session {
        socket: PathBuf,
        claude_config_dir: Option<PathBuf>,
        input: HookInput,
    }

    /// The hook's session, or `None` for a headless session, a missing or
    /// relative socket or workspace, or unreadable hook input.
    async fn session() -> Option<Session> {
        if std::env::var("CLAUDE_CODE_ENTRYPOINT").ok().as_deref() != Some("cli") {
            return None;
        }
        let socket = PathBuf::from(std::env::var_os("CLAUDE_CODE_MESSAGING_SOCKET")?);
        let claude_config_dir = std::env::var_os("CLAUDE_CONFIG_DIR").map(PathBuf::from);
        // Claude Code closes stdin after the hook input. A stdin that stays
        // open would keep the blocking read, and with it the runtime, alive.
        let Ok(read) = tokio::time::timeout(
            Duration::from_secs(5),
            tokio::task::spawn_blocking(hook_input),
        )
        .await
        else {
            std::process::exit(0);
        };
        let input = read.ok()??;
        if !socket.is_absolute() || !input.cwd.is_absolute() {
            return None;
        }
        Some(Session {
            socket,
            claude_config_dir,
            input,
        })
    }

    /// The context line for the mailboxes the running service reports as
    /// attached to the hook's session, or `None` when there are none or the
    /// service does not answer.
    pub(super) async fn context(ctx: &Ctx) -> Option<String> {
        let Session {
            socket,
            claude_config_dir,
            input,
        } = session().await?;
        let endpoint = crate::messaging_cli::handlers::endpoint_without_starting(ctx)
            .await
            .ok()?;
        let request = LocalRequest::SessionMailboxes {
            socket,
            session_id: input.session_id,
            workspace: input.cwd,
            claude_config_dir,
        };
        let names: Vec<String> =
            serde_json::from_value(call(&endpoint, request).await.ok()?).ok()?;
        (!names.is_empty()).then(|| crate::messaging::harness::session_context(&names))
    }

    pub(super) async fn wait(ctx: &Ctx) -> Option<Notice> {
        let parent = parent();
        let Session {
            socket,
            claude_config_dir,
            input,
        } = session().await?;
        let endpoint = crate::messaging_cli::handlers::endpoint_without_starting(ctx)
            .await
            .ok()?;
        let waiter = loop {
            let candidate = rand_waiter();
            if candidate != 0 {
                break candidate;
            }
        };
        let mut terminate =
            tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()).ok()?;
        let mut answered = false;
        let mut unreachable_since: Option<Instant> = None;
        loop {
            let request = LocalRequest::SessionWait {
                socket: socket.clone(),
                session_id: input.session_id.clone(),
                workspace: input.cwd.clone(),
                claude_config_dir: claude_config_dir.clone(),
                waiter,
            };
            let outcome = tokio::select! {
                outcome = call(&endpoint, request) => outcome,
                _ = terminate.recv() => break,
                _ = orphaned(parent) => break,
            };
            match outcome {
                Ok(value) => {
                    answered = true;
                    unreachable_since = None;
                    match serde_json::from_value::<LocalSessionWait>(value).ok()? {
                        LocalSessionWait::Notice { id, text } => {
                            return Some(Notice {
                                text,
                                id,
                                endpoint,
                                waiter,
                            });
                        }
                        LocalSessionWait::Idle => {}
                        LocalSessionWait::Exit => return None,
                    }
                }
                // A service that never answered is not running; one that
                // answered before may be restarting.
                Err(error) if answered && error.kind() == ErrorKind::Unavailable => {
                    let since = *unreachable_since.get_or_insert_with(Instant::now);
                    if since.elapsed() >= UNREACHABLE_LIMIT {
                        return None;
                    }
                    tokio::select! {
                        _ = tokio::time::sleep(RETRY_INTERVAL) => {}
                        _ = terminate.recv() => return None,
                    }
                }
                Err(_) => return None,
            }
        }
        // Stopped by SIGTERM or because the hook went away: tell the service
        // this waiter is gone, so its notices are not handed to it.
        done(&endpoint, waiter, None).await;
        None
    }

    fn rand_waiter() -> u64 {
        let bytes = uuid::Uuid::new_v4().into_bytes();
        u64::from_le_bytes(bytes[..8].try_into().expect("eight bytes"))
    }

    async fn done(endpoint: &Endpoint, waiter: u64, ack: Option<u64>) {
        let _ = tokio::time::timeout(
            Duration::from_secs(5),
            call(endpoint, LocalRequest::SessionWaitDone { waiter, ack }),
        )
        .await;
    }

    /// Confirm a printed notice. A confirmation that does not arrive leaves
    /// the message unnotified, so it is repeated with the same message ID.
    pub(super) async fn confirm(notice: &Notice) {
        done(&notice.endpoint, notice.waiter, Some(notice.id)).await;
    }
}
