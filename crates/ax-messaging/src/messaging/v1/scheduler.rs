//! The processing scheduler: wake on committed work, reconcile before
//! claiming, and supervise one run per mailbox with a host-wide limit.
//!
//! The scheduler owns no durable state. It reads due work from the store, calls
//! host methods for every transition, and drives the qualified
//! `ExecutionDriver` outside the
//! host operation lock. A bounded tick catches missed wake hints; it never
//! prompts an agent. A timer expiring never proves that an old process stopped:
//! only Exec observation does.
//!
//! Concurrency is bounded twice: a mailbox is only claimed when its durable
//! [`MailboxRun`](super::records::MailboxRun) has no current attempt, and at
//! most [`ProcessingConfig::host_concurrency`] runs are supervised per host.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Result, anyhow, ensure};
use aster_exec_client::{JobStateV1, OutputChunkV1, OutputStreamV1};
use tokio::sync::{Mutex, Notify, Semaphore, watch};
use tokio::task::JoinSet;

use crate::messaging::execution::{ExecutionDriver, ExecutionError, LocalTargetHandle};

use super::host::V1MessagingHost;
use super::local::LocalAgent;
use super::processing::{ClaimOutcome, IssueOutcome, harness_for};
use super::records::{
    Attempt, AttemptState, ExecFailureSummary, MailboxKey, MailboxPolicy, SessionIntent,
    SessionReference,
};
use super::sessions::{SessionChannel, SessionProbe, TerminalOutput};

/// Default supervised runs per host from the supervision policy.
pub(crate) const DEFAULT_HOST_CONCURRENCY: usize = 4;
const MAX_HOST_CONCURRENCY: usize = 64;

/// Scheduler timing and concurrency. Tests inject short values; production
/// reads bounded environment overrides.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProcessingConfig {
    /// Supervised runs per host, including recovery of an existing run.
    pub host_concurrency: usize,
    /// Periodic scan that catches a missed wake hint and persisted retry due
    /// times. It never prompts an agent.
    pub tick_ms: u64,
    /// How long one follow call waits before returning to the scheduler.
    pub follow_wait_ms: u64,
    /// Optional deadline for escalating a processing cancellation, in milliseconds.
    pub cancel_grace_ms: Option<u32>,
    /// Bound for one notification attempt. `None` uses `NOTIFY_TIMEOUT`;
    /// tests inject a short budget to exercise delivery-side refresh deadlines
    /// through the real scheduler path.
    pub notify_timeout_ms: Option<u64>,
}

impl Default for ProcessingConfig {
    fn default() -> Self {
        Self {
            host_concurrency: DEFAULT_HOST_CONCURRENCY,
            tick_ms: 15_000,
            follow_wait_ms: 5_000,
            cancel_grace_ms: Some(2_000),
            notify_timeout_ms: None,
        }
    }
}

impl ProcessingConfig {
    /// Proposed configuration surface: bounded environment overrides. Values
    /// outside the bounds fall back to the default instead of disabling the
    /// scheduler silently.
    pub fn from_env() -> Self {
        let mut config = Self::default();
        if let Some(value) = bounded_env(
            "AX_MESSAGING_PROCESSING_CONCURRENCY",
            1,
            MAX_HOST_CONCURRENCY as u64,
        ) {
            config.host_concurrency = value as usize;
        }
        if let Some(value) = bounded_env("AX_MESSAGING_PROCESSING_TICK_MS", 100, 600_000) {
            config.tick_ms = value;
        }
        if let Some(value) = bounded_env("AX_MESSAGING_PROCESSING_FOLLOW_MS", 50, 600_000) {
            config.follow_wait_ms = value;
        }
        if let Some(value) = bounded_env("AX_MESSAGING_PROCESSING_CANCEL_GRACE_MS", 0, 60_000) {
            config.cancel_grace_ms = Some(value as u32);
        }
        config
    }
}

pub(super) fn bounded_env(name: &str, min: u64, max: u64) -> Option<u64> {
    let value = std::env::var(name).ok()?.parse::<u64>().ok()?;
    (min..=max).contains(&value).then_some(value)
}

struct SchedulerInner {
    host: V1MessagingHost,
    /// `None` until an authorized owner-side local Exec target exists: the
    /// scheduler still delivers fetch notices to live attached sessions, and
    /// skips every launch because there is no supervised work it could start.
    driver: Option<Arc<ExecutionDriver>>,
    sessions: Arc<dyn SessionChannel>,
    config: ProcessingConfig,
    permits: Semaphore,
    /// Scheduling hint only; the durable mailbox run is the authority.
    active: Mutex<BTreeSet<MailboxKey>>,
    wake: Arc<Notify>,
}

/// How long one claim's best-effort fetch notices may take before submission
/// proceeds. A notification never blocks a launch indefinitely.
const NOTIFY_TIMEOUT: Duration = Duration::from_secs(10);

/// Bounded output window read for adapter evidence after a terminal
/// observation. The head page covers stream initialization (session capture)
/// and early diagnostics; the tail window covers a final error. The total
/// retained evidence is bounded again per stream in [`SchedulerInner::terminal_output`].
const EVIDENCE_PAGE_BYTES: u32 = 128 * 1024;
const EVIDENCE_TAIL_CHUNKS: u64 = 32;
const EVIDENCE_HEAD_BYTES: usize = 64 * 1024;
const EVIDENCE_TAIL_BYTES: usize = 64 * 1024;

/// One host's processing scheduler. Cloneable through [`Arc`].
pub(crate) struct ProcessingScheduler {
    inner: Arc<SchedulerInner>,
    tasks: Mutex<JoinSet<MailboxKey>>,
}

impl ProcessingScheduler {
    pub(crate) fn new(
        host: V1MessagingHost,
        driver: Option<Arc<ExecutionDriver>>,
        sessions: Arc<dyn SessionChannel>,
        config: ProcessingConfig,
    ) -> Result<Arc<Self>> {
        ensure!(
            (1..=MAX_HOST_CONCURRENCY).contains(&config.host_concurrency),
            "processing host concurrency must be between 1 and {MAX_HOST_CONCURRENCY}"
        );
        ensure!(config.tick_ms > 0, "processing tick must be nonzero");
        ensure!(
            config.follow_wait_ms > 0,
            "processing follow wait must be nonzero"
        );
        let wake = host.processing_wake();
        Ok(Arc::new(Self {
            inner: Arc::new(SchedulerInner {
                host,
                driver,
                sessions,
                permits: Semaphore::new(config.host_concurrency),
                config,
                active: Mutex::new(BTreeSet::new()),
                wake,
            }),
            tasks: Mutex::new(JoinSet::new()),
        }))
    }

    /// Run the startup recovery scan from durable active work, then supervise
    /// every run that already owns a generation.
    pub(crate) async fn recover(&self, now: u64) -> Result<()> {
        let work = self.inner.host.store().active_work().await?;
        let owned: BTreeSet<MailboxKey> = work.runs.iter().map(|run| run.mailbox).collect();
        // Processing records owned by a retained run are recovered by that
        // run's supervision, including a terminal attempt whose settlement was
        // interrupted. A record whose named attempt no run owns cannot launch
        // again; hold the evidence instead of guessing a replacement.
        let run_attempts: BTreeSet<&str> = work
            .runs
            .iter()
            .filter_map(|run| run.current_attempt.as_deref())
            .collect();
        for processing in &work.processing {
            if let Some(attempt_id) = &processing.current_attempt
                && !run_attempts.contains(attempt_id.as_str())
            {
                self.inner
                    .host
                    .hold_orphaned_processing(processing, now)
                    .await?;
            }
        }
        for run in &work.runs {
            if let Some(attempt_id) = &run.current_attempt
                && self.inner.host.attempt_record(attempt_id).await?.is_none()
            {
                for processing in &work.processing {
                    if processing.current_attempt.as_ref() == Some(attempt_id) {
                        self.inner
                            .host
                            .hold_orphaned_processing(processing, now)
                            .await?;
                    }
                }
            }
        }
        for mailbox in owned {
            self.spawn(mailbox).await;
        }
        Ok(())
    }

    /// One scheduling pass: spawn a task for every mailbox with an owned run
    /// or due pending/retry-wait work. A mailbox already under supervision is
    /// skipped.
    pub(crate) async fn pass(&self, now: u64) -> Result<()> {
        self.reap().await;
        for mailbox in self.inner.host.due_mailboxes(now).await? {
            self.spawn(mailbox).await;
        }
        Ok(())
    }

    /// Run until shutdown. The first scan is a recovery scan; later ticks and
    /// committed hints only start new work.
    pub(crate) async fn run(self: Arc<Self>, mut shutdown: watch::Receiver<bool>) {
        // Store transactions commit atomically; cancelling a scan leaves its
        // durable records for the next recovery. Mailbox submission persists
        // the exact request before calling Exec, so cancellation never invents
        // a replacement request or cancels an accepted platform job.
        if !*shutdown.borrow() {
            tokio::select! {
                biased;
                _ = shutdown.changed() => {},
                result = self.recover(self.inner.host.now()) => {
                    if let Err(error) = result {
                        tracing::warn!(target: "ax::messaging", %error, "messaging processing recovery scan failed");
                    }
                }
            }
        }
        let period = Duration::from_millis(self.inner.config.tick_ms);
        while !*shutdown.borrow() {
            tokio::select! {
                _ = tokio::time::sleep(period) => {}
                _ = self.inner.wake.notified() => {}
                changed = shutdown.changed() => {
                    if changed.is_err() || *shutdown.borrow() { break; }
                }
            }
            let now = self.inner.host.now();
            tokio::select! {
                biased;
                _ = shutdown.changed() => break,
                result = async {
                    let result = self.pass(now).await;
                    self.reap().await;
                    result
                } => {
                    if let Err(error) = result {
                        tracing::warn!(target: "ax::messaging", %error, "messaging processing pass failed");
                    }
                }
            }
        }
        let mut tasks = self.tasks.lock().await;
        tasks.abort_all();
        // abort_all only requests cancellation. Joining releases every backend
        // owner before the caller can reopen the local request ledger.
        while tasks.join_next().await.is_some() {}
    }

    async fn spawn(&self, mailbox: MailboxKey) {
        let mut active = self.inner.active.lock().await;
        if !active.insert(mailbox) {
            return;
        }
        drop(active);
        let inner = self.inner.clone();
        self.tasks.lock().await.spawn(async move {
            // The permit bounds supervised runs per host; recovery of an
            // existing run counts against the same limit.
            let permit = inner
                .permits
                .acquire()
                .await
                .expect("processing semaphore is never closed");
            let outcome = inner.drive(mailbox).await;
            drop(permit);
            if let Err(error) = outcome {
                tracing::warn!(target: "ax::messaging", %error, "messaging processing run failed");
            }
            mailbox
        });
    }

    async fn reap(&self) {
        let mut tasks = self.tasks.lock().await;
        while let Some(result) = tasks.try_join_next() {
            match result {
                Ok(mailbox) => {
                    self.inner.active.lock().await.remove(&mailbox);
                }
                Err(error) => {
                    // A panicking task cannot report its mailbox. Clearing the
                    // hint set is safe: the durable run and claim transaction
                    // still prevent a second launch.
                    tracing::error!(target: "ax::messaging", %error, "messaging processing task panicked");
                    self.inner.active.lock().await.clear();
                }
            }
        }
    }
}

impl SchedulerInner {
    async fn drive(&self, mailbox: MailboxKey) -> Result<()> {
        let Some(driver) = self.driver.as_deref() else {
            // Without a driver there is no run to supervise either: a mailbox
            // that owns one cannot have launched it on this scheduler.
            let now = self.host.now();
            return self.claim_and_supervise(None, mailbox, now).await;
        };
        // One driver instance per mailbox run: a blocked external submit in
        // one mailbox must not serialize another mailbox's supervised run.
        let driver = driver.isolated();
        let now = self.host.now();
        let run = self.host.mailbox_run(mailbox).await?;
        match run.and_then(|run| run.current_attempt) {
            Some(attempt_id) => self.supervise(&driver, attempt_id).await,
            None => self.claim_and_supervise(Some(&driver), mailbox, now).await,
        }
    }

    async fn claim_and_supervise(
        &self,
        driver: Option<&ExecutionDriver>,
        mailbox: MailboxKey,
        now: u64,
    ) -> Result<()> {
        let Some(local) = self
            .host
            .store()
            .get::<LocalAgent>(&hex::encode(mailbox.agent.0))
            .await?
        else {
            return Ok(());
        };
        if !local.active {
            return Ok(());
        }
        // A mailbox without a stored policy keeps the default: no automatic
        // startup, while delivery to a live attached session still applies.
        // Synthesizing the same default the policy view shows keeps the
        // scheduler consistent with `ax admin processing show` for a mailbox
        // the owner has never configured.
        let policy = match self
            .host
            .store()
            .get::<MailboxPolicy>(&mailbox.storage_id())
            .await?
        {
            Some(policy) => policy,
            None => MailboxPolicy::default_for(mailbox, harness_for(&local)),
        };

        // Probing is a network/adapter call and happens outside every store
        // transaction. An undecidable attachment is handed to the claim
        // transaction, which holds rather than treating it as a closed session.
        let probe = self.sessions.probe(&local).await;
        // Delivery to an existing session is the default and does not depend
        // on the startup policy: a live attached session receives fetch
        // notices without an attempt or a launch. Starting a session — or
        // resuming a saved one — is the opt-in and stays gated by
        // `startup_enabled` in the claim below.
        if let SessionProbe::Reachable(reference) = probe {
            return self
                .notify_live_session(&local, &reference, mailbox, now)
                .await;
        }
        if !policy.startup_enabled {
            // With launching off, a saved session that is not running leaves
            // the mail waiting. Live sessions in the workspace that hold no
            // mailbox are told once and choose whether to take it. An
            // uncertain probe may still be a running session, and an absent
            // binding may be parked on purpose, so neither is offered.
            if matches!(
                probe,
                SessionProbe::Resumable(_) | SessionProbe::ConfirmedUnavailable { .. }
            ) {
                self.offer_mailbox(&local, mailbox, now).await?;
            }
            return Ok(());
        }
        let Some(driver) = driver else {
            // Startup is enabled but this host has no authorized local Exec
            // target, so there is nothing the scheduler can launch. The
            // startup diagnostic reports that state once; each pass stays
            // quiet so a notifying scheduler never floods the log.
            return Ok(());
        };
        match self
            .host
            .claim_work_with_session(mailbox, driver.target(), probe, now)
            .await?
        {
            ClaimOutcome::Claimed { attempt } => {
                self.notify_bound_session(&local, &attempt).await;
                self.supervise(driver, attempt.attempt_id.clone()).await
            }
            ClaimOutcome::NoWork => Ok(()),
            ClaimOutcome::Deferred {
                retry_due_ms,
                messages,
                detail,
            } => {
                tracing::warn!(
                    target: "ax::messaging",
                    mailbox = %mailbox.storage_id(),
                    retry_due_ms,
                    deferred = messages.len(),
                    detail,
                    "messaging processing preparation deferred"
                );
                Ok(())
            }
            ClaimOutcome::Held {
                reason,
                messages,
                detail,
            } => {
                tracing::warn!(
                    target: "ax::messaging",
                    mailbox = %mailbox.storage_id(),
                    ?reason,
                    held = messages.len(),
                    detail = detail.as_deref().unwrap_or_default(),
                    "messaging processing work held before launch"
                );
                Ok(())
            }
        }
    }

    /// Tell a live attached session about due pending or retry-wait messages
    /// without claiming work or launching anything: one notice per message,
    /// each deduped by its durable `notified_at_ms`. Retry-wait rows are
    /// included because plain fetch completes any active state, and the claim
    /// pass cannot run while the session stays reachable. A failed notice
    /// leaves the message unnotified so the next pass retries — delivery is
    /// at-least-once and a repeated notice always names the same message id.
    /// The outer timeout is a last-resort guard per notice; the launch delay
    /// cap is unaffected.
    async fn notify_live_session(
        &self,
        local: &super::local::LocalAgent,
        reference: &SessionReference,
        mailbox: MailboxKey,
        now: u64,
    ) -> Result<()> {
        let pending = self
            .host
            .unnotified_pending(mailbox, now, reference)
            .await?;
        if pending.is_empty() {
            return Ok(());
        }
        let timeout = self
            .config
            .notify_timeout_ms
            .map(Duration::from_millis)
            .unwrap_or(NOTIFY_TIMEOUT);
        let mut notified = Vec::new();
        for message_id in pending {
            match tokio::time::timeout(
                timeout,
                self.sessions.notify_pending(
                    local,
                    reference,
                    std::slice::from_ref(&message_id),
                    &message_id,
                    None,
                ),
            )
            .await
            {
                Ok(Ok(())) => notified.push(message_id),
                // A session served by its notice hook between turns takes
                // the notice from the next waiter; this is not a failure.
                Ok(Err(error)) if crate::messaging::harness::waiter_between_turns(&error) => {
                    tracing::debug!(
                        target: "ax::messaging",
                        message_id,
                        "messaging session notice waits for the session's next hook waiter"
                    )
                }
                Ok(Err(error)) => tracing::warn!(
                    target: "ax::messaging",
                    message_id,
                    // Alternate Display keeps a wrapped transport cause (a
                    // Windows pipe open error, for example) visible; a
                    // single-message Unix error renders identically.
                    reason = %format!("{error:#}"),
                    "messaging session notice failed; the next pass retries"
                ),
                Err(_) => tracing::warn!(
                    target: "ax::messaging",
                    message_id,
                    "messaging session notice timed out; the next pass retries"
                ),
            }
        }
        if !notified.is_empty() {
            self.host
                .mark_notified(mailbox, &notified, now, reference)
                .await?;
        }
        Ok(())
    }

    /// Offer a mailbox whose saved session is not running to the live
    /// sessions in its workspace. The channel acts only on a message newer
    /// than the last one it considered, so a pass without new mail runs no
    /// discovery. Best effort: a failure is logged. The offer never changes a
    /// processing record and never marks pickup.
    async fn offer_mailbox(
        &self,
        local: &super::local::LocalAgent,
        mailbox: MailboxKey,
        now: u64,
    ) -> Result<()> {
        let Some(newest) = self.host.newest_unnotified(mailbox, now).await? else {
            return Ok(());
        };
        let timeout = self
            .config
            .notify_timeout_ms
            .map(Duration::from_millis)
            .unwrap_or(NOTIFY_TIMEOUT);
        match tokio::time::timeout(
            timeout,
            self.sessions.offer_mailbox(local, &newest, timeout),
        )
        .await
        {
            Ok(Ok(offered)) if !offered.is_empty() => tracing::info!(
                target: "ax::messaging",
                mailbox = %mailbox.storage_id(),
                sessions = offered.len(),
                "messaging mailbox offered to live sessions without a mailbox"
            ),
            Ok(Ok(_)) => {}
            Ok(Err(error)) => tracing::warn!(
                target: "ax::messaging",
                mailbox = %mailbox.storage_id(),
                reason = %format!("{error:#}"),
                "messaging mailbox offer failed"
            ),
            Err(_) => tracing::warn!(
                target: "ax::messaging",
                mailbox = %mailbox.storage_id(),
                "messaging mailbox offer timed out"
            ),
        }
        Ok(())
    }

    /// Send at most one fetch notice per assigned message for a freshly claimed
    /// attempt. Best effort: a failure never changes the attempt, delays
    /// submission for at most the notification budget, and never marks pickup.
    /// The channel receives this budget so its delivery-side refresh derives a
    /// deadline and skips its retry when the remainder cannot fit the retry's
    /// own bounds (the binding is saved first). The outer timeout is a
    /// last-resort guard. The launch delay cap is unaffected.
    async fn notify_bound_session(&self, local: &super::local::LocalAgent, attempt: &Attempt) {
        if !matches!(attempt.session, SessionIntent::Resume(_)) {
            return;
        }
        let timeout = self
            .config
            .notify_timeout_ms
            .map(Duration::from_millis)
            .unwrap_or(NOTIFY_TIMEOUT);
        match tokio::time::timeout(
            timeout,
            self.sessions.notify_within(local, attempt, timeout),
        )
        .await
        {
            Ok(Ok(())) => {}
            Ok(Err(error)) => tracing::warn!(
                target: "ax::messaging",
                attempt_id = %attempt.attempt_id,
                // Alternate Display keeps a wrapped transport cause (a Windows
                // pipe open error, for example) visible; a single-message
                // Unix error renders identically.
                reason = %format!("{error:#}"),
                "messaging session notification remained uncertain; the launch continues"
            ),
            Err(_) => tracing::warn!(
                target: "ax::messaging",
                attempt_id = %attempt.attempt_id,
                "messaging session notification timed out; the launch continues"
            ),
        }
    }

    /// Record adapter evidence for an observed terminal attempt, then settle.
    /// Evidence is requested only after `record_execution` has stored the
    /// terminal outcome, so a missing-session classification always follows an
    /// observed terminal state. Under a resume policy a succeeded run first
    /// captures the created or resumed session from bounded output evidence;
    /// a failed run asks the adapter to classify it.
    ///
    /// Under the fresh policy nothing is captured: a launched session never
    /// becomes the mailbox's session, so the next mail launches another one
    /// instead of resuming or notifying it, and a binding the user made with
    /// `ax agent setup` stays as it was. The policy that counts is the one the
    /// attempt was claimed under ([`Attempt::capture_session`]).
    async fn settle(&self, driver: &ExecutionDriver, attempt: &Attempt) -> Result<()> {
        let succeeded = attempt
            .outcome
            .terminal
            .as_ref()
            .is_some_and(|terminal| terminal.state == JobStateV1::Succeeded);
        let failed = attempt
            .outcome
            .terminal
            .as_ref()
            .is_some_and(|terminal| terminal.state == JobStateV1::Failed);
        let capture_due =
            attempt.outcome.state == AttemptState::Terminal && succeeded && attempt.capture_session;
        let evidence_due = attempt.outcome.state == AttemptState::Terminal
            && failed
            && attempt.last_harness_failure.is_none();
        if (capture_due || evidence_due)
            && let Some(local) = self
                .host
                .store()
                .get::<LocalAgent>(&hex::encode(attempt.mailbox.agent.0))
                .await?
        {
            let output = self.terminal_output(driver, attempt).await;
            if evidence_due {
                if let Some(evidence) = self
                    .sessions
                    .failure_evidence(&local, attempt, &output, self.host.now())
                    .await
                {
                    self.host
                        .record_harness_failure(
                            &attempt.attempt_id,
                            evidence.class,
                            evidence.detail,
                            self.host.now(),
                        )
                        .await?;
                }
            } else if capture_due
                && let Some(reference) = self
                    .sessions
                    .capture_session(&local, attempt, &output, self.host.now())
                    .await
            {
                tracing::info!(
                    target: "ax::messaging",
                    attempt_id = %attempt.attempt_id,
                    harness = %reference.harness,
                    session_id = %reference.session_id,
                    "messaging session binding captured from a succeeded run"
                );
            }
        }
        self.host
            .settle_attempt(&attempt.attempt_id, self.host.now())
            .await?;
        Ok(())
    }

    /// Read a bounded head and tail of the retained Exec output. Errors leave
    /// empty evidence: an unavailable output page never changes processing
    /// state or invents a failure classification.
    async fn terminal_output(&self, driver: &ExecutionDriver, attempt: &Attempt) -> TerminalOutput {
        let Some(job) = attempt.exec.job.as_ref() else {
            return TerminalOutput::default();
        };
        let tail_cursor = attempt
            .outcome
            .terminal
            .as_ref()
            .map(|terminal| terminal.output_cursor.saturating_sub(EVIDENCE_TAIL_CHUNKS))
            .unwrap_or(0);
        let mut chunks: BTreeMap<u64, OutputChunkV1> = BTreeMap::new();
        let mut truncated = false;
        let mut cursors = vec![0];
        if tail_cursor != 0 {
            cursors.push(tail_cursor);
        }
        for cursor in cursors {
            match driver.output(job, cursor, EVIDENCE_PAGE_BYTES).await {
                Ok(page) => {
                    truncated |= page.truncated || !page.eof;
                    for chunk in page.chunks {
                        chunks.entry(chunk.sequence).or_insert(chunk);
                    }
                }
                Err(error) => {
                    tracing::debug!(
                        target: "ax::messaging",
                        attempt_id = %attempt.attempt_id,
                        %error,
                        "messaging terminal output evidence is unavailable"
                    );
                }
            }
        }
        let mut stdout = StreamBuffer::default();
        let mut stderr = StreamBuffer::default();
        for chunk in chunks.into_values() {
            match chunk.stream {
                OutputStreamV1::Stdout => stdout.push(&chunk.bytes),
                OutputStreamV1::Stderr => stderr.push(&chunk.bytes),
            }
        }
        TerminalOutput {
            stdout: stdout.finish(),
            stderr: stderr.finish(),
            truncated,
        }
    }

    /// Drive one attempt until it is settled or must be held. Every external
    /// call happens outside the host operation lock; every durable change goes
    /// through a host method.
    async fn supervise(&self, driver: &ExecutionDriver, attempt_id: String) -> Result<()> {
        // Failure codes already reported for this supervised run. A backend
        // fault repeats on every observation attempt, so one line per code
        // tells the operator the cause without a line per tick.
        let mut reported: BTreeSet<String> = BTreeSet::new();
        loop {
            let now = self.host.now();
            let Some(attempt) = self.host.attempt_record(&attempt_id).await? else {
                return Ok(());
            };
            let request_id = attempt.exec.request_id.clone();
            match attempt.outcome.state {
                AttemptState::Terminal => {
                    // Settlement holds per-message evidence; adapter failure
                    // evidence is recorded first, after the terminal outcome.
                    self.settle(driver, &attempt).await?;
                    return Ok(());
                }
                AttemptState::AdmissionFailed | AttemptState::ReconciliationRequired => {
                    // Settlement holds per-message evidence and, for an
                    // unresolved reconciliation, keeps the mailbox claimed.
                    self.host.settle_attempt(&attempt_id, now).await?;
                    return Ok(());
                }
                AttemptState::Prepared => {
                    if self.host.cancel_requested(&attempt_id).await? {
                        // Record the cancellation intent on the driver so a
                        // delayed submit is refused, then stop the batch.
                        let _ = driver
                            .cancel(&request_id, self.config.cancel_grace_ms)
                            .await;
                        self.host
                            .abandon_cancelled_attempt(&attempt_id, now)
                            .await?;
                        return Ok(());
                    }
                    match self.host.mark_submission_issued(&attempt_id, now).await? {
                        IssueOutcome::Aborted { .. } => return Ok(()),
                        IssueOutcome::Issued { request } => {
                            match driver.submit_exact(*request).await {
                                Ok(submission) => {
                                    self.host.record_execution(&submission.record, now).await?;
                                }
                                Err(error) => {
                                    if !self.handle_error(driver, &attempt_id, error).await? {
                                        return Ok(());
                                    }
                                    self.pause().await;
                                    continue;
                                }
                            }
                        }
                    }
                }
                AttemptState::SubmissionUnconfirmed => {
                    // The potentially-issued boundary is durable; reconcile
                    // the exact request, never a replacement.
                    match driver.recover_exact(&request_id).await {
                        Ok(recovery) => {
                            self.host.record_execution(&recovery.record, now).await?;
                        }
                        Err(ExecutionError::UnknownRequest(_)) => {
                            // The previous process never reached the external
                            // call (the driver writes its record first), so the
                            // exact request is still safe to submit.
                            match driver.submit_exact(attempt.launch_request.clone()).await {
                                Ok(submission) => {
                                    self.host.record_execution(&submission.record, now).await?;
                                }
                                Err(error) => {
                                    if !self.handle_error(driver, &attempt_id, error).await? {
                                        return Ok(());
                                    }
                                }
                            }
                        }
                        Err(error) => {
                            if !self.handle_error(driver, &attempt_id, error).await? {
                                return Ok(());
                            }
                            self.pause().await;
                            continue;
                        }
                    }
                }
                AttemptState::Running => {
                    // A sender cancel that leaves no live member, or an owner
                    // cancel-run, cancels the shared job once. Observation is
                    // still required to confirm it.
                    if self.host.cancel_requested(&attempt_id).await?
                        || self
                            .host
                            .cancellation_should_cancel_run(&attempt_id)
                            .await?
                    {
                        let _ = driver
                            .cancel(&request_id, self.config.cancel_grace_ms)
                            .await;
                    }
                    match driver.follow(&request_id, self.config.follow_wait_ms).await {
                        Ok(observation) => {
                            self.host.record_execution(&observation.record, now).await?;
                        }
                        Err(ExecutionError::Backend(failure)) => {
                            // Observation failed; the job is never replaced.
                            // Fail closed, but a persistent fault such as an
                            // unavailable audit sink must be visible to the
                            // operator. Bounded: each failure code is reported
                            // once per supervised run.
                            if reported.insert(failure.code.clone()) {
                                self.report_observation_failure(&attempt_id, &failure);
                            }
                            self.pause().await;
                            continue;
                        }
                        Err(error) => {
                            if !self.handle_error(driver, &attempt_id, error).await? {
                                return Ok(());
                            }
                            self.pause().await;
                            continue;
                        }
                    }
                }
            }

            let Some(updated) = self.host.attempt_record(&attempt_id).await? else {
                return Ok(());
            };
            match updated.outcome.state {
                AttemptState::Terminal => {
                    self.settle(driver, &updated).await?;
                    return Ok(());
                }
                AttemptState::AdmissionFailed | AttemptState::ReconciliationRequired => {
                    self.host
                        .settle_attempt(&attempt_id, self.host.now())
                        .await?;
                    return Ok(());
                }
                AttemptState::Prepared
                | AttemptState::SubmissionUnconfirmed
                | AttemptState::Running => {}
            }
        }
    }

    /// Apply a driver error to durable state. Returns true when supervision
    /// should continue with the same attempt.
    async fn handle_error(
        &self,
        driver: &ExecutionDriver,
        attempt_id: &str,
        error: ExecutionError,
    ) -> Result<bool> {
        let now = self.host.now();
        match &error {
            ExecutionError::AdmissionFailed(_)
            | ExecutionError::ReconciliationRequired { .. }
            | ExecutionError::SubmissionUnconfirmed(_)
            | ExecutionError::Backend(_) => {
                let request_id = self
                    .host
                    .attempt_record(attempt_id)
                    .await?
                    .map(|attempt| attempt.exec.request_id)
                    .ok_or_else(|| anyhow!("attempt {attempt_id} disappeared"))?;
                if let Ok(record) = driver.attempt(&request_id).await {
                    self.host.record_execution(&record, now).await?;
                }
                match error {
                    ExecutionError::AdmissionFailed(_)
                    | ExecutionError::ReconciliationRequired { .. } => {
                        self.host.settle_attempt(attempt_id, now).await?;
                        Ok(false)
                    }
                    ExecutionError::SubmissionUnconfirmed(_) => Ok(true),
                    ExecutionError::Backend(failure) => {
                        self.host
                            .record_not_launched(attempt_id, &failure, now)
                            .await?;
                        Ok(true)
                    }
                    _ => unreachable!("matched above"),
                }
            }
            ExecutionError::Cancelled { .. } => {
                self.host.abandon_cancelled_attempt(attempt_id, now).await?;
                Ok(false)
            }
            ExecutionError::Invalid(message) => {
                self.host
                    .hold_preparation_failure(
                        attempt_id,
                        ExecFailureSummary {
                            code: "invalid_launch_plan".into(),
                            message: message.clone(),
                            retryable: false,
                            at_ms: now,
                        },
                        now,
                    )
                    .await?;
                Ok(false)
            }
            ExecutionError::RequestConflict { .. } | ExecutionError::Store(_) => {
                self.host
                    .hold_preparation_failure(
                        attempt_id,
                        ExecFailureSummary {
                            code: "execution_record_conflict".into(),
                            message: error.to_string(),
                            retryable: false,
                            at_ms: now,
                        },
                        now,
                    )
                    .await?;
                Ok(false)
            }
            ExecutionError::UnknownRequest(_) => Err(anyhow!(
                "unexpected unknown execution request while supervising {attempt_id}"
            )),
        }
    }

    async fn pause(&self) {
        tokio::time::sleep(Duration::from_millis(self.config.tick_ms.max(10))).await;
    }

    /// Report a failed backend observation without changing supervision state.
    ///
    /// The attempt is retained and the same job is observed again, so only the
    /// operator-visible cause is added: the failure code and a bounded form of
    /// the backend message (which can carry arbitrary job output).
    fn report_observation_failure(
        &self,
        attempt_id: &str,
        failure: &crate::messaging::execution::BackendFailure,
    ) {
        let diagnostic =
            super::sessions::bounded_diagnostic(format!("{}: {}", failure.code, failure.message));
        tracing::warn!(
            target: "ax::messaging",
            attempt_id = %attempt_id,
            code = %failure.code,
            reason = %diagnostic,
            "messaging execution observation failed; the run stays supervised"
        );
    }
}

/// Bounded stream buffer for terminal evidence: keeps the first
/// [`EVIDENCE_HEAD_BYTES`] and the most recent [`EVIDENCE_TAIL_BYTES`]. The
/// head carries harness session initialization and early diagnostics; the tail
/// carries a final error without retaining the whole output.
#[derive(Default)]
struct StreamBuffer {
    head: Vec<u8>,
    tail: Vec<u8>,
}

impl StreamBuffer {
    fn push(&mut self, bytes: &[u8]) {
        let mut rest = bytes;
        if self.head.len() < EVIDENCE_HEAD_BYTES {
            let take = (EVIDENCE_HEAD_BYTES - self.head.len()).min(rest.len());
            self.head.extend_from_slice(&rest[..take]);
            rest = &rest[take..];
        }
        if rest.is_empty() {
            return;
        }
        self.tail.extend_from_slice(rest);
        if self.tail.len() > EVIDENCE_TAIL_BYTES {
            let excess = self.tail.len() - EVIDENCE_TAIL_BYTES;
            self.tail.drain(..excess);
        }
    }

    /// First [`EVIDENCE_HEAD_BYTES`] followed by the retained tail. When the
    /// total exceeds the bound, the gap between them is elided.
    fn finish(mut self) -> Vec<u8> {
        self.head.extend_from_slice(&self.tail);
        self.head
    }
}

/// A started scheduler, or the concrete reason automatic processing is
/// blocked. Ordinary messaging keeps running in either case.
pub struct ProcessingHandle {
    /// Reason automatic processing did not start, if blocked.
    pub blocked: Option<String>,
    /// The scheduler runs without an authorized local Exec target, so
    /// live-session notification works while every launch is skipped. Only
    /// the unix host and broker read it; the Windows host reports launch
    /// availability through the local status surface instead.
    #[cfg(unix)]
    pub launch_blocked: Option<String>,
    shutdown: watch::Sender<bool>,
    task: Option<tokio::task::JoinHandle<()>>,
}

impl ProcessingHandle {
    /// A handle whose scheduler performs no work. Used when the messaging
    /// host is unavailable.
    pub(crate) fn blocked(reason: impl Into<String>) -> Self {
        let (shutdown, _) = watch::channel(false);
        Self {
            blocked: Some(reason.into()),
            #[cfg(unix)]
            launch_blocked: None,
            shutdown,
            task: None,
        }
    }

    /// Stop and join the automatic processing task.
    pub async fn shutdown(mut self) {
        let _ = self.shutdown.send(true);
        if let Some(task) = self.task.take() {
            // run selects this shutdown against scans and joins its children.
            // Do not detach an owner of the local Exec ledger on a timeout.
            let _ = task.await;
        }
    }

    /// Wait until the scheduler task stops. The completed handle is taken so
    /// a later await cannot observe it twice. A blocked handle has no task
    /// and never completes; the broker's recover arm awaits this in its main
    /// select.
    pub async fn stopped(&mut self) -> &'static str {
        match self.task.as_mut() {
            Some(task) => {
                let _ = task.await;
                self.task.take();
            }
            None => std::future::pending::<()>().await,
        }
        "messaging processing scheduler"
    }
}

#[cfg(all(unix, feature = "test-support"))]
impl ProcessingHandle {
    /// Test-only: the scheduler task's abort handle, so the broker recovery
    /// tests can stop the loop the way a panic would.
    pub fn abort_handle(&self) -> Option<tokio::task::AbortHandle> {
        self.task
            .as_ref()
            .map(tokio::task::JoinHandle::abort_handle)
    }
}

/// Compose the production scheduler for one daemon. The driver reuses the
/// qualified local Exec target composition; no admission evidence is fabricated
/// here. A missing messaging host reports blocked. A missing target still
/// starts the scheduler: delivery to live attached sessions is the default
/// path and never depends on Exec, so only launching is skipped, and the
/// handle reports that state once for the daemon log.
pub fn start(
    host: Option<V1MessagingHost>,
    target: Option<&LocalTargetHandle>,
    sessions: Option<super::sessions::SessionBindings>,
    config: ProcessingConfig,
) -> ProcessingHandle {
    let host = match host {
        Some(host) => host,
        None => return ProcessingHandle::blocked("messaging v1 host is not configured"),
    };
    #[cfg(any(unix, windows))]
    {
        let driver = target.map(|target| {
            Arc::new(ExecutionDriver::new(
                target.backend.clone(),
                host.store().execution_store(),
                target.caller.clone(),
                target.target.clone(),
                Arc::new(aster_exec::unix_millis),
            ))
        });
        let launch_blocked = target.is_none().then(|| {
            "this host has no local execution target; automatic session launching is unavailable"
                .to_string()
        });
        let sessions = sessions.map_or_else(
            || Arc::new(super::sessions::NoSessionChannel) as Arc<dyn SessionChannel>,
            |bindings| bindings.0,
        );
        let status = host.clone();
        let scheduler = match ProcessingScheduler::new(host, driver, sessions, config) {
            Ok(scheduler) => scheduler,
            Err(error) => return ProcessingHandle::blocked(error.to_string()),
        };
        // Owner-facing status only: `processing show` and `enable` report it
        // so an enabled mailbox on a host that cannot launch is visible.
        status.set_launch_availability(match &launch_blocked {
            Some(reason) => super::local::LaunchAvailability::Blocked {
                reason: reason.clone(),
            },
            None => super::local::LaunchAvailability::Available,
        });
        let (shutdown, receiver) = watch::channel(false);
        let task = tokio::spawn(async move {
            scheduler.run(receiver).await;
        });
        ProcessingHandle {
            blocked: None,
            #[cfg(unix)]
            launch_blocked,
            shutdown,
            task: Some(task),
        }
    }
    #[cfg(not(any(unix, windows)))]
    {
        let _ = (target, sessions, config);
        let _ = host;
        ProcessingHandle::blocked(
            "automatic messaging processing requires a native Exec supervision backend, which is unavailable on this platform",
        )
    }
}
