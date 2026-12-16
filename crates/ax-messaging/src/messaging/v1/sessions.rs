//! Proposed local session channel for supervised processing.
//!
//! The scheduler probes and notifies through this boundary instead of calling
//! a harness adapter directly. The production implementation is
//! `crate::messaging::harness::Harnesses`, which reads the private binding
//! files and speaks the Claude socket or Codex app-server protocol. A channel
//! is optional: `NoSessionChannel` behaves as a mailbox with no saved
//! session, which is an initial launch under `ResumePrevious` and a held setup
//! diagnostic under `ResumeOnly`.
//!
//! Probing and notification happen outside every store transaction and never
//! mark pickup. An uncertain probe holds work rather than treating the session
//! as closed. The production channel composes the built-in adapter registry in
//! [`super::adapters`] for reconciliation, session capture and structured
//! failure evidence; the trait stays free of provider-specific details.

use anyhow::Result;
use async_trait::async_trait;

use super::local::LocalAgent;
use super::records::{Attempt, HarnessFailureEvidence, SessionReference};

/// Maximum bytes retained in an in-memory probe diagnostic.
const MAX_DIAGNOSTIC_BYTES: usize = 1024;

/// Observation of a mailbox's persisted attachment, produced outside any
/// store transaction and consumed by the claim transaction.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum SessionProbe {
    /// No session binding is persisted for this mailbox.
    NotAttached,
    /// A persisted binding answered with the expected session identity, so the
    /// one-shot fetch notice can be delivered live.
    Reachable(SessionReference),
    /// No live endpoint answered, but the adapter independently verified the
    /// saved session still exists in its own store and can be resumed. Treated
    /// like [`Self::Reachable`] for session resolution, but there is no live
    /// notification channel.
    Resumable(SessionReference),
    /// The adapter gave definite evidence the saved session no longer exists.
    /// Only this result permits a fresh fallback under `ResumePrevious`.
    ConfirmedUnavailable { detail: String },
    /// Availability could not be established, or the adapter reported a login,
    /// permission or configuration problem. Work is held, never treated as a
    /// closed session.
    Uncertain { detail: String },
}

/// Bounded terminal output retained for adapter evidence.
///
/// The scheduler reads at most two bounded Exec output pages (the head and the
/// tail of a terminal run) and hands them to the session channel. Message
/// bodies, credentials and full output copies never enter a store record.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct TerminalOutput {
    pub stdout: Vec<u8>,
    pub stderr: Vec<u8>,
    /// True when the scanned window did not include every retained byte.
    pub truncated: bool,
}

impl SessionProbe {
    pub(crate) fn unavailable(error: impl std::fmt::Display) -> Self {
        Self::Uncertain {
            detail: bounded_diagnostic(error),
        }
    }

    pub(crate) fn confirmed_unavailable(detail: impl std::fmt::Display) -> Self {
        Self::ConfirmedUnavailable {
            detail: bounded_diagnostic(detail),
        }
    }
}

/// Bound and flatten an adapter diagnostic before it reaches a log line.
pub(crate) fn bounded_diagnostic(value: impl std::fmt::Display) -> String {
    let mut text: String = value
        .to_string()
        .chars()
        .flat_map(char::escape_default)
        .collect();
    if text.len() > MAX_DIAGNOSTIC_BYTES {
        let mut cut = MAX_DIAGNOSTIC_BYTES;
        while !text.is_char_boundary(cut) {
            cut -= 1;
        }
        text.truncate(cut);
    }
    text
}

/// The daemon's session bindings shared with the processing scheduler.
pub struct SessionBindings(pub(super) std::sync::Arc<dyn SessionChannel>);

/// Session probing, one-shot notification and terminal adapter evidence for the
/// processing scheduler.
///
/// Implementations must be safe to call without the host operation lock.
/// `notify` sends a fetch notice only; no return value marks pickup, and a
/// failure never changes durable processing state. `capture_session` and
/// `failure_evidence` are only called after the scheduler durably observed the
/// terminal Exec outcome, and before settlement.
#[async_trait]
pub(crate) trait SessionChannel: Send + Sync {
    /// Probe the mailbox's persisted attachment. Must return
    /// [`SessionProbe::Uncertain`] whenever availability cannot be decided.
    ///
    /// This is not purely an observation: when the ambient reconciliation
    /// finds nothing and the binding carries discovery context coverage (or a
    /// Codex stored endpoint identity was replaced by a restarted daemon), the
    /// claim path may run bounded discovery and durably rewrite the live
    /// transport before returning [`SessionProbe::Reachable`]. A non-match
    /// leaves the observation and the binding unchanged.
    async fn probe(&self, local: &LocalAgent) -> SessionProbe;

    /// Send at most one fetch notice per assigned message for a freshly claimed
    /// attempt. Best effort: an error leaves delivery and processing untouched.
    async fn notify(&self, local: &LocalAgent, attempt: &Attempt) -> Result<()>;

    /// [`Self::notify`] bounded by the caller's notification budget. The
    /// production channel reserves part of the budget for the durable save and
    /// the single delivery retry and derives its refresh-discovery deadline
    /// from the remainder; the default implementation keeps today's behavior
    /// for channels without a refresh path.
    async fn notify_within(
        &self,
        local: &LocalAgent,
        attempt: &Attempt,
        budget: std::time::Duration,
    ) -> Result<()> {
        let _ = budget;
        self.notify(local, attempt).await
    }

    /// Send at most one fetch notice per message to a live attached session,
    /// without claiming work or launching anything. `reference` is the
    /// attachment the probe observed; `label` names the notice for the
    /// receiver — the message id for one-message notices. `attempt` is `None`
    /// here: no attempt exists yet, so the rendered fetch command must not
    /// carry `--attempt` (the CLI rejects a message ID as an attempt
    /// selector). Best effort: an error leaves every named message unnotified
    /// so the next pass retries. The default delivers nothing; channels
    /// without a live notification target keep it.
    async fn notify_pending(
        &self,
        _local: &LocalAgent,
        _reference: &SessionReference,
        _message_ids: &[String],
        _label: &str,
        _attempt: Option<&str>,
    ) -> Result<()> {
        Ok(())
    }

    /// Offer a mailbox whose saved session is not running to the live
    /// sessions of the same harness in its workspace that hold no mailbox.
    /// The scheduler calls this only while launching is off and the probe
    /// reported the saved session resumable or confirmed unavailable.
    /// `newest` is the newest due message no session was told about; a
    /// channel looks for sessions at most once per newer message and tells
    /// each session at most once per saved session. Returns the session IDs
    /// that received the offer. The offer carries no message content, marks
    /// no pickup and changes no processing state. The default offers nothing.
    async fn offer_mailbox(
        &self,
        _local: &LocalAgent,
        _newest: &str,
        _budget: std::time::Duration,
    ) -> Result<Vec<String>> {
        Ok(Vec::new())
    }

    /// Bind the session a durably succeeded run created or resumed. Returns the
    /// reference only when the capture was recorded; a conflict with another
    /// reachable attachment is reported as a diagnostic and never overwrites
    /// it. The default adapter cannot capture a session.
    async fn capture_session(
        &self,
        _local: &LocalAgent,
        _attempt: &Attempt,
        _output: &TerminalOutput,
        _now: u64,
    ) -> Option<SessionReference> {
        None
    }

    /// Structured adapter evidence about a terminal failed attempt, if the
    /// adapter can classify it from the retained terminal outcome and bounded
    /// output. Called only after the terminal outcome has been durably
    /// observed, and before settlement. The default reports no evidence.
    async fn failure_evidence(
        &self,
        _local: &LocalAgent,
        _attempt: &Attempt,
        _output: &TerminalOutput,
        _now: u64,
    ) -> Option<HarnessFailureEvidence> {
        None
    }
}

/// The channel used when no local harness adapter is composed. It reports no
/// saved session; `ResumeOnly` mailboxes stay held with a setup diagnostic.
/// Production composition is unix-only; tests keep the shape on every host.
#[derive(Debug, Default)]
pub(crate) struct NoSessionChannel;

#[async_trait]
impl SessionChannel for NoSessionChannel {
    async fn probe(&self, _local: &LocalAgent) -> SessionProbe {
        SessionProbe::NotAttached
    }

    async fn notify(&self, _local: &LocalAgent, _attempt: &Attempt) -> Result<()> {
        Ok(())
    }
}
