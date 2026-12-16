//! Claude Code hook waiters: `ax internal session-wait` processes that wait
//! for an ax notice for one interactive Claude session and print it, which
//! the session's `asyncRewake` hook turns into a wake.
//!
//! The registry is in memory and keyed by the Claude process's messaging
//! endpoint (socket file identity, peer process and listener), so a recycled
//! process ID never matches. Invariants:
//!
//! * A Claude process has at most one current waiter. A newer waiter replaces
//!   an older one, and the older one's poll answers [`LocalSessionWait::Exit`].
//! * While a process is served (a waiter polled within [`SERVED_FOR`]), its
//!   notices go only to a waiter, never to the socket. With no waiter running
//!   (the last one delivered a notice and the turn has not ended), a notice
//!   fails with [`WaiterBetweenTurns`] and stays unnotified for the next pass.
//! * A notice counts as delivered only when the waiter confirms it printed
//!   it. A waiter that dies first never confirms, so the hand-off fails and
//!   the message is retried like a failed socket notice.

use std::collections::{HashMap, VecDeque};
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::{Duration, Instant};

use anyhow::{Result, anyhow};
use tokio::sync::{Notify, oneshot};

use crate::messaging::attachment::Attachment;
use crate::messaging::claude::Endpoint;
use crate::messaging::harness::WaiterBetweenTurns;
use crate::messaging::v1::local::{LocalAgent, LocalSessionWait};

use super::{Harnesses, LiveBinding};

/// How long after its last poll a waiter that holds no poll still counts as
/// running: the time a live waiter takes to send its next poll.
pub(crate) const LEASE: Duration = Duration::from_secs(5);
/// How long after the last poll a Claude process stays served. A turn that
/// the user interrupts runs no `Stop` hook, so no waiter follows it; after
/// this long, notices use the socket again.
pub(crate) const SERVED_FOR: Duration = Duration::from_secs(10 * 60);
/// How long a hand-off waits for the waiter to take, print and confirm it.
/// It stays below the scheduler's per-notice budget.
pub(crate) const HAND_OFF_WAIT: Duration = Duration::from_secs(5);
/// Replaced waiter IDs remembered per process, so a replaced waiter that
/// polls again is told to stop instead of replacing its successor.
const MAX_REPLACED: usize = 8;

/// One notice handed to the registry and not yet taken by a waiter.
struct Pending {
    id: u64,
    text: String,
    confirmed: oneshot::Sender<()>,
}

/// One served Claude process.
struct Entry {
    /// The waiter that may take notices, if one is running.
    current: Option<u64>,
    replaced: VecDeque<u64>,
    /// Polls held open right now.
    polls: usize,
    last_seen: Instant,
    pending: Option<Pending>,
    /// Notices a waiter took and has not confirmed.
    taken: Vec<(u64, oneshot::Sender<()>)>,
}

impl Entry {
    fn running(&self, now: Instant) -> bool {
        self.current.is_some() && (self.polls > 0 || now.duration_since(self.last_seen) < LEASE)
    }

    fn served(&self, now: Instant) -> bool {
        self.polls > 0 || !self.taken.is_empty() || now.duration_since(self.last_seen) < SERVED_FOR
    }
}

/// The outcome of registering one poll.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Registered {
    /// A newer waiter serves the process; this one stops.
    Replaced,
    /// This waiter serves the process. `new` is true when it was not the
    /// current waiter before this poll.
    Current { new: bool },
}

/// The in-memory waiter registry of one host service.
#[derive(Default)]
pub(crate) struct Waiters {
    entries: Mutex<HashMap<Endpoint, Entry>>,
    changed: Notify,
    closed: AtomicBool,
    next_notice: AtomicU64,
}

impl Waiters {
    fn entries(&self) -> std::sync::MutexGuard<'_, HashMap<Endpoint, Entry>> {
        crate::platform::unpoisoned(self.entries.lock())
    }

    fn prune(entries: &mut HashMap<Endpoint, Entry>, now: Instant) {
        entries.retain(|_, entry| entry.served(now));
    }

    /// Register one poll of `waiter` for the process at `endpoint`.
    pub(crate) fn register(&self, endpoint: &Endpoint, waiter: u64) -> Registered {
        let now = Instant::now();
        let mut entries = self.entries();
        Self::prune(&mut entries, now);
        let entry = entries.entry(endpoint.clone()).or_insert_with(|| Entry {
            current: None,
            replaced: VecDeque::new(),
            polls: 0,
            last_seen: now,
            pending: None,
            taken: Vec::new(),
        });
        if entry.replaced.contains(&waiter) {
            return Registered::Replaced;
        }
        entry.last_seen = now;
        if entry.current == Some(waiter) {
            return Registered::Current { new: false };
        }
        if let Some(previous) = entry.current.replace(waiter) {
            entry.replaced.push_back(previous);
            if entry.replaced.len() > MAX_REPLACED {
                entry.replaced.pop_front();
            }
        }
        drop(entries);
        self.changed.notify_waiters();
        Registered::Current { new: true }
    }

    /// Hold one poll of the current `waiter` until a notice is pending, a
    /// newer waiter replaces it, the registry closes or `hold` passes.
    pub(crate) async fn wait(
        &self,
        endpoint: &Endpoint,
        waiter: u64,
        hold: Duration,
    ) -> LocalSessionWait {
        let deadline = tokio::time::Instant::now() + hold;
        match self.entries().get_mut(endpoint) {
            Some(entry) => entry.polls += 1,
            None => return LocalSessionWait::Exit,
        }
        let _poll = PollGuard {
            waiters: self,
            endpoint,
        };
        loop {
            let changed = self.changed.notified();
            tokio::pin!(changed);
            changed.as_mut().enable();
            if self.closed.load(Ordering::SeqCst) {
                return LocalSessionWait::Idle;
            }
            {
                let mut entries = self.entries();
                let Some(entry) = entries.get_mut(endpoint) else {
                    return LocalSessionWait::Exit;
                };
                if entry.current != Some(waiter) {
                    return LocalSessionWait::Exit;
                }
                if let Some(pending) = entry.pending.take() {
                    // The waiter stops after printing; until the next one
                    // polls, the process has no waiter running.
                    entry.current = None;
                    entry.taken.push((pending.id, pending.confirmed));
                    return LocalSessionWait::Notice {
                        id: pending.id,
                        text: pending.text,
                    };
                }
            }
            tokio::select! {
                _ = changed => {}
                _ = tokio::time::sleep_until(deadline) => return LocalSessionWait::Idle,
            }
        }
    }

    /// The waiter `waiter` confirmed notice `confirmed` was printed, or is
    /// stopping without one.
    pub(crate) fn done(&self, waiter: u64, confirmed: Option<u64>) {
        let now = Instant::now();
        let mut entries = self.entries();
        for entry in entries.values_mut() {
            if let Some(id) = confirmed
                && let Some(index) = entry.taken.iter().position(|(taken, _)| *taken == id)
            {
                let (_, sender) = entry.taken.swap_remove(index);
                let _ = sender.send(());
                entry.last_seen = now;
            }
            if entry.current == Some(waiter) {
                entry.current = None;
                entry.last_seen = now;
            }
        }
    }

    /// Hand one notice to the waiter of the process at `endpoint`. `None`
    /// when no waiter serves that process, so the caller writes the socket.
    /// Otherwise the hand-off result: delivered once the waiter confirms it,
    /// [`WaiterBetweenTurns`] while no waiter is running, or an error when
    /// the waiter did not confirm in time.
    pub(crate) async fn hand_off(&self, endpoint: &Endpoint, text: String) -> Option<Result<()>> {
        let now = Instant::now();
        let id = self.next_notice.fetch_add(1, Ordering::SeqCst) + 1;
        let (confirmed, receipt) = oneshot::channel();
        {
            let mut entries = self.entries();
            Self::prune(&mut entries, now);
            let entry = entries.get_mut(endpoint)?;
            if !entry.running(now) || entry.pending.is_some() {
                return Some(Err(anyhow::Error::new(WaiterBetweenTurns)));
            }
            entry.pending = Some(Pending {
                id,
                text,
                confirmed,
            });
        }
        self.changed.notify_waiters();
        match tokio::time::timeout(HAND_OFF_WAIT, receipt).await {
            Ok(Ok(())) => Some(Ok(())),
            _ => {
                if let Some(entry) = self.entries().get_mut(endpoint) {
                    if entry
                        .pending
                        .as_ref()
                        .is_some_and(|pending| pending.id == id)
                    {
                        entry.pending = None;
                    }
                    entry.taken.retain(|(taken, _)| *taken != id);
                }
                Some(Err(anyhow!(
                    "the session's ax notice hook did not confirm the notice; the next pass tries again"
                )))
            }
        }
    }

    /// Answer every held poll at once; the service is stopping.
    pub(crate) fn close(&self) {
        self.closed.store(true, Ordering::SeqCst);
        self.changed.notify_waiters();
    }
}

/// Ends one held poll: the process stays served from this moment.
struct PollGuard<'a> {
    waiters: &'a Waiters,
    endpoint: &'a Endpoint,
}

impl Drop for PollGuard<'_> {
    fn drop(&mut self) {
        if let Some(entry) = self.waiters.entries().get_mut(self.endpoint) {
            entry.polls = entry.polls.saturating_sub(1);
            entry.last_seen = Instant::now();
        }
    }
}

/// One interactive Claude session as its hook reported it.
pub(crate) struct HookSession {
    pub(crate) socket: PathBuf,
    pub(crate) session_id: String,
    pub(crate) workspace: PathBuf,
    pub(crate) claude_config_dir: Option<PathBuf>,
}

/// One waiter poll as the hook reported it.
pub(crate) struct WaitRequest {
    pub(crate) session: HookSession,
    pub(crate) waiter: u64,
}

impl Harnesses {
    /// Validate the hook's session, move a mailbox attachment to it after
    /// `/clear`, register the waiter and hold its poll. `mailboxes` are the
    /// active Claude mailboxes in the session's workspace. `registered` runs
    /// when the waiter newly serves the process. Every failure is
    /// [`LocalSessionWait::Exit`]: the hook never reports an error.
    pub(crate) async fn session_wait(
        &self,
        request: WaitRequest,
        mailboxes: &[LocalAgent],
        hold: Duration,
        registered: impl FnOnce(),
    ) -> LocalSessionWait {
        let endpoint = match self.hook_session(&request.session).await {
            Ok(endpoint) => endpoint,
            Err(error) => {
                tracing::debug!(
                    target: "ax::messaging",
                    %error,
                    "Claude hook waiter was not registered"
                );
                return LocalSessionWait::Exit;
            }
        };
        self.rebind_cleared(&request.session, &endpoint, mailboxes)
            .await;
        match self.transport.waiters.register(&endpoint, request.waiter) {
            Registered::Replaced => LocalSessionWait::Exit,
            Registered::Current { new } => {
                if new {
                    registered();
                }
                self.transport
                    .waiters
                    .wait(&endpoint, request.waiter, hold)
                    .await
            }
        }
    }

    /// The names of `mailboxes` (the active Claude mailboxes in the session's
    /// workspace) whose live attachment names the hook's Claude process: the
    /// session's own attachment, or the one [`Self::rebind_cleared`] moves to
    /// it after `/clear`. Read-only: no binding changes. A session that does
    /// not validate has none.
    pub(crate) async fn session_mailboxes(
        &self,
        session: &HookSession,
        mailboxes: &[LocalAgent],
    ) -> Vec<String> {
        let Ok(endpoint) = self.hook_session(session).await else {
            return Vec::new();
        };
        mailboxes
            .iter()
            .filter(|local| self.process_binding(local, &endpoint).is_some())
            .map(|local| local.name.clone())
            .collect()
    }

    pub(crate) fn session_wait_done(&self, waiter: u64, confirmed: Option<u64>) {
        self.transport.waiters.done(waiter, confirmed);
    }

    pub(crate) fn close_waiters(&self) {
        self.transport.waiters.close();
    }

    /// The live endpoint of the hook's session, after checking that Claude's
    /// own registry row for that process names the same session ID, socket
    /// and workspace, and that a person started it in a terminal.
    async fn hook_session(&self, request: &HookSession) -> Result<Endpoint> {
        anyhow::ensure!(
            self.principal.unix_uid() == Some(crate::platform::euid()),
            "hook waiters require the same OS account"
        );
        let attachment = Attachment {
            socket: request.socket.clone(),
            session_id: request.session_id.clone(),
            token: None,
        };
        let (_, endpoint) = self.transport.claude.connect(&attachment, None).await?;
        let pid = endpoint
            .pid
            .ok_or_else(|| anyhow!("the Claude socket names no process"))?;
        let root = match &request.claude_config_dir {
            Some(root) => root.clone(),
            None => crate::messaging::harness::home_directory()
                .ok_or_else(|| anyhow!("no home directory"))?
                .join(".claude"),
        };
        let registry = self.transport.claude_registry(&root, pid)?;
        let socket = registry
            .messaging_socket_path
            .as_deref()
            .ok_or_else(|| anyhow!("the Claude registry row names no socket"))?;
        anyhow::ensure!(
            registry.pid == pid
                && registry.session_id == request.session_id
                && registry.entrypoint.as_deref() == Some("cli")
                && socket.canonicalize()? == request.socket.canonicalize()?
                && registry.cwd.canonicalize()? == request.workspace.canonicalize()?,
            "the Claude registry row does not match the hook's session"
        );
        Ok(endpoint)
    }

    /// The mailbox's saved Claude binding when its live attachment names the
    /// Claude process at `endpoint` in the mailbox's own workspace, under
    /// whichever session ID that process ran when the binding was saved.
    fn process_binding(&self, local: &LocalAgent, endpoint: &Endpoint) -> Option<super::V1Binding> {
        let binding = self.v1_binding(local.agent, "claude").ok().flatten()?;
        let Some(LiveBinding::Claude {
            endpoint: recorded, ..
        }) = &binding.live
        else {
            return None;
        };
        (recorded == endpoint && Path::new(&binding.reference.workspace) == local.workspace)
            .then_some(binding)
    }

    /// After `/clear`, the same Claude process runs under a new session ID.
    /// A Claude mailbox whose live attachment names this very process keeps
    /// it: the attachment moves to the new ID. No other binding changes. The
    /// bindings lock is taken only when a binding needs the move, so a poll
    /// never waits behind a notice hand-off that holds it.
    async fn rebind_cleared(
        &self,
        request: &HookSession,
        endpoint: &Endpoint,
        mailboxes: &[LocalAgent],
    ) {
        let moves = |local: &LocalAgent| -> Option<super::V1Binding> {
            let binding = self
                .process_binding(local, endpoint)
                .filter(|binding| binding.reference.session_id != request.session_id)?;
            let mut moved = binding;
            moved.reference.session_id = request.session_id.clone();
            if let Some(LiveBinding::Claude { attachment, .. }) = moved.live.as_mut() {
                attachment.session_id = request.session_id.clone();
            }
            Some(moved)
        };
        if !mailboxes.iter().any(|local| moves(local).is_some()) {
            return;
        }
        let _lock = self.bindings.lock().await;
        for local in mailboxes {
            let Some(moved) = moves(local) else {
                continue;
            };
            match self.save_v1_binding(&moved) {
                Ok(()) => tracing::info!(
                    target: "ax::messaging",
                    mailbox = %local.name,
                    "Claude mailbox attachment moved to the same process's new session after /clear"
                ),
                Err(error) => tracing::warn!(
                    target: "ax::messaging",
                    mailbox = %local.name,
                    %error,
                    "Claude mailbox attachment could not move to the session's new ID"
                ),
            }
        }
    }
}
