//! Attempt settlement, retry accounting and owner-visible diagnostics.

use super::super::events::EventPayload;
use super::super::host::{V1MessagingHost, principal_scope};
use super::super::message::Destination;
use super::super::records::{
    Attempt, AttemptState, ExecFailureSummary, FetchAttribution, FinishedReason,
    HarnessFailureClass, HeldReason, JobStatusSummary, MailboxPolicy, MailboxRun, Processing,
    ProcessingState, ProcessingStop, ReconciliationReason, Record, ResumePolicy, SessionFallback,
    TerminalDisposition, held_detail,
};
use super::super::store::Transaction;
use super::{SettleOutcome, event};
use anyhow::{Result, anyhow};
use aster_exec_client::JobStateV1;
use sha2::{Digest, Sha256};

impl V1MessagingHost {
    /// Settle a terminal, admission-failed or reconciliation-required attempt:
    /// apply the completion and retry policy to every assigned message and
    /// release the mailbox generation unless reconciliation is still required.
    /// Idempotent; a crash between the driver transition and this call is
    /// recoverable.
    pub(crate) async fn settle_attempt(&self, attempt_id: &str, now: u64) -> Result<SettleOutcome> {
        let _guard = self.operation_guard().await;
        let Some(attempt) = self.store().get::<Attempt>(attempt_id).await? else {
            return Err(anyhow!("attempt {attempt_id} is missing"));
        };
        let Some(mut run) = self
            .store()
            .get::<MailboxRun>(&attempt.mailbox.storage_id())
            .await?
        else {
            return Err(anyhow!("mailbox run for attempt {attempt_id} is missing"));
        };
        if run.current_attempt.as_deref() != Some(attempt_id) {
            return Ok(SettleOutcome::AlreadySettled);
        }
        if !matches!(
            attempt.outcome.state,
            AttemptState::Terminal
                | AttemptState::AdmissionFailed
                | AttemptState::ReconciliationRequired
        ) {
            return Err(anyhow!(
                "attempt {attempt_id} has no terminal outcome to settle"
            ));
        }
        let policy = self
            .store()
            .get::<MailboxPolicy>(&attempt.mailbox.storage_id())
            .await?;
        let retry = policy
            .as_ref()
            .map(|policy| policy.retry)
            .unwrap_or_default();
        let verdict = harness_verdict(&attempt, policy.as_ref());
        let scope = principal_scope(Destination::Mailbox {
            node: attempt.mailbox.node,
            agent: attempt.mailbox.agent,
        });
        let reconciliation = attempt.outcome.reconciliation;
        let mut transaction = Transaction::new();
        let mut settled = Vec::new();
        for message_id in &attempt.messages {
            settled.push(message_id.clone());
            let Some(mut processing) = self.store().get::<Processing>(message_id).await? else {
                continue;
            };
            if !matches!(
                processing.state,
                ProcessingState::Reserved | ProcessingState::Running
            ) || processing.current_attempt.as_deref() != Some(attempt_id)
            {
                // A terminal disposition, an interactive pickup, cancellation
                // or an earlier settle already decided this message; the
                // attempt cannot overwrite it. Release only this attempt's
                // stale ownership so stop-processing and later claims do not
                // treat a decided member as unfinished.
                if processing.current_attempt.as_deref() == Some(attempt_id) {
                    processing.current_attempt = None;
                    processing.validate()?;
                    transaction.put(&processing)?;
                }
                continue;
            }
            let attributed = self
                .store()
                .get::<FetchAttribution>(&FetchAttribution::storage_key(attempt_id, message_id))
                .await?
                .is_some();
            let stopped = self
                .store()
                .get::<ProcessingStop>(message_id)
                .await?
                .is_some();
            let terminal = match self.store().get::<TerminalDisposition>(message_id).await? {
                Some(terminal) => self
                    .store()
                    .get::<super::super::records::Disposition>(&terminal.disposition_id)
                    .await?
                    .map(|disposition| disposition.kind),
                None => None,
            };
            let decision = settle_decision(
                &attempt,
                &processing,
                &retry,
                SettleFacts {
                    attributed,
                    stopped,
                    terminal_disposition: terminal,
                    harness: verdict,
                },
                now,
            );
            let Decision::State {
                state,
                held_reason,
                terminal_reason,
                next_due_ms,
            } = decision
            else {
                continue;
            };
            processing.state = state;
            processing.held_reason = held_reason;
            processing.held_detail = held_reason
                .and_then(|reason| held_detail(&settle_hold_detail(reason, &attempt, &retry)));
            processing.terminal_reason = terminal_reason;
            processing.next_due_ms = next_due_ms;
            if matches!(state, ProcessingState::Pending | ProcessingState::RetryWait) {
                processing.current_attempt = None;
            }
            processing.validate()?;
            transaction.put(&processing)?;
            transaction.event(event(
                scope,
                message_id,
                Some(attempt_id),
                EventPayload::ProcessingChanged { state, next_due_ms },
                now,
            ))?;
        }
        // Retry guidance names the most recent attempt that genuinely failed.
        // A claim that was aborted before launch is not a failed attempt.
        if attempt.outcome.state == AttemptState::Terminal
            && attempt
                .outcome
                .terminal
                .as_ref()
                .is_some_and(|terminal| terminal.state == JobStateV1::Failed)
        {
            run.last_failed_attempt = Some(attempt.attempt_id.clone());
        }
        // Adapter evidence confirmed the resumed session is gone. The next
        // claim must launch fresh with the configured preamble instead of
        // resuming the same session; a new request ID is issued by that claim
        // (an existing Exec request is never rewritten with new resume
        // arguments).
        if verdict == HarnessVerdict::Retry
            && reconciliation.is_none()
            && let Some(session) = attempt.session.resumed()
        {
            run.session_fallback = Some(SessionFallback {
                session: session.clone(),
                failed_attempt: attempt.attempt_id.clone(),
            });
        }
        if reconciliation.is_none() {
            run.current_attempt = None;
            run.validate()?;
            transaction.put(&run)?;
        }
        transaction.event(event(
            scope,
            &attempt.messages[0],
            Some(attempt_id),
            EventPayload::MailboxRunChanged {
                generation: run.generation,
                attempt_id: run.current_attempt.clone(),
            },
            now,
        ))?;
        self.store().commit(transaction).await?;
        self.signal_processing();
        Ok(SettleOutcome::Settled {
            state: attempt.outcome.state,
            messages: settled,
        })
    }
}

/// One message's settled processing transition, retained for diagnostics.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Decision {
    State {
        state: ProcessingState,
        held_reason: Option<HeldReason>,
        terminal_reason: Option<FinishedReason>,
        next_due_ms: Option<u64>,
    },
    Leave,
}

/// Per-member facts gathered once per settlement.
struct SettleFacts {
    attributed: bool,
    stopped: bool,
    terminal_disposition: Option<super::super::records::DispositionKind>,
    harness: HarnessVerdict,
}

fn settle_decision(
    attempt: &Attempt,
    processing: &Processing,
    retry: &super::super::records::RetryLimits,
    facts: SettleFacts,
    now: u64,
) -> Decision {
    if attempt.outcome.state == AttemptState::ReconciliationRequired {
        // Neither a stop nor a disposition may pretend an unresolved job was
        // confirmed terminal; the evidence stays held and visible.
        return hold(HeldReason::ReconciliationRequired);
    }
    if let Some(kind) = facts.terminal_disposition {
        // A recipient final/no-action/cleared disposition wins over every
        // later failure or cancellation for this message only; other batch
        // members are decided separately below. Progress never suppresses a
        // retry, so it falls through to the run outcome if it ever appears
        // here.
        let reason = match kind {
            super::super::records::DispositionKind::Final => Some(FinishedReason::FinalReply),
            super::super::records::DispositionKind::NoAction => Some(FinishedReason::NoAction),
            super::super::records::DispositionKind::Cleared => Some(FinishedReason::Cleared),
            super::super::records::DispositionKind::Progress => None,
        };
        if let Some(reason) = reason {
            return Decision::State {
                state: ProcessingState::Finished,
                held_reason: None,
                terminal_reason: Some(reason),
                next_due_ms: None,
            };
        }
    }
    if facts.stopped {
        return Decision::State {
            state: ProcessingState::Stopped,
            held_reason: None,
            terminal_reason: Some(FinishedReason::ExplicitCancel),
            next_due_ms: None,
        };
    }
    match facts.harness {
        HarnessVerdict::Retry => return retry_or_hold(processing, retry, now),
        HarnessVerdict::Hold(reason) => return hold(reason),
        HarnessVerdict::None => {}
    }
    match attempt.outcome.state {
        AttemptState::Terminal => {
            let Some(terminal) = attempt.outcome.terminal.as_ref() else {
                return hold(HeldReason::ReconciliationRequired);
            };
            match terminal.state {
                JobStateV1::Succeeded => {
                    if facts.attributed {
                        Decision::State {
                            state: ProcessingState::Finished,
                            held_reason: None,
                            terminal_reason: Some(FinishedReason::FetchedRun),
                            next_due_ms: None,
                        }
                    } else {
                        hold(HeldReason::IncompleteHandoff)
                    }
                }
                JobStateV1::Cancelled => Decision::State {
                    state: ProcessingState::Stopped,
                    held_reason: None,
                    terminal_reason: Some(FinishedReason::ExplicitCancel),
                    next_due_ms: None,
                },
                JobStateV1::TimedOut => retry_or_hold(processing, retry, now),
                JobStateV1::Failed => match terminal_class(terminal) {
                    FailureClass::Retryable => retry_or_hold(processing, retry, now),
                    FailureClass::Held => hold(HeldReason::FailureClass),
                },
                // A lost outcome is never terminal in the driver; treat any
                // unexpected state as evidence to hold.
                _ => hold(HeldReason::ReconciliationRequired),
            }
        }
        AttemptState::AdmissionFailed => {
            let retryable = attempt
                .outcome
                .failure
                .as_ref()
                .map(failure_class)
                .map(|class| class == FailureClass::Retryable)
                .unwrap_or(false);
            if retryable {
                retry_or_hold(processing, retry, now)
            } else {
                hold(HeldReason::FailureClass)
            }
        }
        AttemptState::ReconciliationRequired => hold(HeldReason::ReconciliationRequired),
        AttemptState::Prepared | AttemptState::SubmissionUnconfirmed | AttemptState::Running => {
            Decision::Leave
        }
    }
}

pub(super) fn retry_or_hold(
    processing: &Processing,
    retry: &super::super::records::RetryLimits,
    now: u64,
) -> Decision {
    if processing.attempt_count >= retry.max_attempts {
        return hold(HeldReason::AttemptsExhausted);
    }
    let due = now.saturating_add(sampled_delay_ms(
        retry,
        processing.attempt_count,
        &processing.message_id,
    ));
    if budget_expired(processing, retry, now, due) {
        return hold(HeldReason::RetryBudgetExhausted);
    }
    Decision::State {
        state: ProcessingState::RetryWait,
        held_reason: None,
        terminal_reason: None,
        next_due_ms: Some(due),
    }
}

pub(super) fn hold(reason: HeldReason) -> Decision {
    Decision::State {
        state: ProcessingState::Held,
        held_reason: Some(reason),
        terminal_reason: None,
        next_due_ms: None,
    }
}

/// The local reason line for a hold decided at settlement. It names the
/// attempt and its Exec job, states only what the attempt record shows, and
/// is bounded by the caller. Like every held detail it is local status only
/// and never part of the peer-visible processing summary.
fn settle_hold_detail(
    reason: HeldReason,
    attempt: &Attempt,
    retry: &super::super::records::RetryLimits,
) -> String {
    let harness = attempt.harness_id().unwrap_or("harness");
    let label = match &attempt.exec.job {
        Some(job) => format!("attempt {}, Exec job {}", attempt.attempt_id, job.job_id),
        None => format!("attempt {}, no Exec job", attempt.attempt_id),
    };
    let outcome = attempt_outcome_text(attempt);
    match reason {
        HeldReason::IncompleteHandoff => format!(
            "the launched {harness} session ended without fetching this message ({label}); \
             likely cause: the session was not permitted to run `ax messages fetch` ({})",
            fetch_permission_hint(harness)
        ),
        HeldReason::ReconciliationRequired => match attempt.outcome.reconciliation {
            Some(ReconciliationReason::LostOutcome) => format!(
                "the outcome of {label} was lost and cannot be confirmed; \
                 ax does not start a replacement beside a run that may still be active"
            ),
            Some(ReconciliationReason::HorizonExpired) => format!(
                "{label} passed its reservation horizon without a confirmed outcome; \
                 ax does not start a replacement beside a run that may still be active"
            ),
            None => format!(
                "{label} has no confirmed outcome ({outcome}); \
                 ax does not start a replacement beside a run that may still be active"
            ),
        },
        HeldReason::FailureClass => match &attempt.last_harness_failure {
            Some(evidence) => format!(
                "{harness} reported a {} failure for {label}: {}",
                wire_name(&evidence.class),
                evidence.detail
            ),
            None => format!("{label} {outcome}; this failure is not retried automatically"),
        },
        HeldReason::SessionSetupRequired => {
            let session = attempt
                .session
                .resumed()
                .map(|reference| reference.session_id.as_str())
                .unwrap_or("being resumed");
            format!(
                "{harness} reported that the saved session {session} is missing ({label}) and \
                 the mailbox is resume-only; repeat setup from the intended session"
            )
        }
        HeldReason::AttemptsExhausted => format!(
            "all {} processing attempts are spent; the last was {label}, which {outcome}",
            retry.max_attempts
        ),
        HeldReason::RetryBudgetExhausted => {
            format!("the retry time budget expired after {label}, which {outcome}")
        }
        // Settlement does not produce the claim-time reasons; name the
        // attempt rather than leave the hold unexplained.
        HeldReason::PreparationFailed
        | HeldReason::ReplyChainLimit
        | HeldReason::SenderNotAllowed
        | HeldReason::SessionUnavailable
        | HeldReason::AdapterUnavailable => format!("held after {label}, which {outcome}"),
    }
}

/// What the attempt record shows about how the attempt ended.
fn attempt_outcome_text(attempt: &Attempt) -> String {
    match attempt.outcome.state {
        AttemptState::Terminal => match attempt.outcome.terminal.as_deref() {
            Some(terminal) => {
                let mut text = match terminal.state {
                    JobStateV1::Succeeded => "succeeded".to_owned(),
                    JobStateV1::Failed => "failed".to_owned(),
                    JobStateV1::Cancelled => "was cancelled".to_owned(),
                    JobStateV1::TimedOut => "timed out".to_owned(),
                    JobStateV1::Lost => "was lost".to_owned(),
                    other => format!("ended {}", wire_name(&other)),
                };
                if let Some(code) = terminal.exit_code {
                    text.push_str(&format!(" with exit code {code}"));
                } else if let Some(signal) = terminal.signal {
                    text.push_str(&format!(" by signal {signal}"));
                }
                if let Some(reason) = &terminal.reason_code {
                    text.push_str(&format!(" ({reason})"));
                }
                text
            }
            None => "ended without a recorded job status".into(),
        },
        AttemptState::AdmissionFailed => match &attempt.outcome.failure {
            Some(failure) => format!("was not admitted: {}: {}", failure.code, failure.message),
            None => "was not admitted".into(),
        },
        AttemptState::ReconciliationRequired => "has no confirmed outcome".into(),
        AttemptState::Prepared | AttemptState::SubmissionUnconfirmed | AttemptState::Running => {
            "has not finished".into()
        }
    }
}

/// Where a launched session's permission to run ax is granted, per harness.
fn fetch_permission_hint(harness: &str) -> &'static str {
    match harness {
        "claude" | "claude-code" => {
            "check the Claude allow rules in the workspace's .claude/settings.local.json"
        }
        "codex" => {
            "check the workspace's .codex/rules/ax.rules and that Codex trusts the workspace"
        }
        _ => "check that the harness lets the session run ax",
    }
}

/// A record enum's wire spelling, the same name status output shows.
fn wire_name<T: serde::Serialize>(value: &T) -> String {
    serde_json::to_value(value)
        .ok()
        .and_then(|value| value.as_str().map(str::to_owned))
        .unwrap_or_else(|| "unknown".into())
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum FailureClass {
    Retryable,
    Held,
}

/// How structured adapter evidence about a terminal failed attempt changes
/// settlement. A confirmed missing session is the only class that starts a
/// replacement attempt, and it does so as a fresh fallback under the resume
/// policy, never by rewriting the failed attempt's Exec request.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum HarnessVerdict {
    None,
    Retry,
    Hold(HeldReason),
}

fn harness_verdict(attempt: &Attempt, policy: Option<&MailboxPolicy>) -> HarnessVerdict {
    let Some(evidence) = &attempt.last_harness_failure else {
        return HarnessVerdict::None;
    };
    match evidence.class {
        HarnessFailureClass::Login
        | HarnessFailureClass::Permission
        | HarnessFailureClass::InvalidConfiguration
        | HarnessFailureClass::MissingExecutable => HarnessVerdict::Hold(HeldReason::FailureClass),
        HarnessFailureClass::MissingSession => {
            // A missing saved session permits a fresh fallback only when the
            // attempt intended to resume one and the policy allows it. A fresh
            // launch reporting a missing session is unexpected evidence and is
            // held rather than retried.
            let resume = policy
                .map(|policy| policy.resume)
                .unwrap_or(ResumePolicy::ResumeOnly);
            // A policy changed to fresh after the resume was claimed retries
            // too: the next claim starts a new session.
            match (attempt.session.resumed(), resume) {
                (Some(_), ResumePolicy::ResumePrevious | ResumePolicy::Fresh) => {
                    HarnessVerdict::Retry
                }
                (Some(_), ResumePolicy::ResumeOnly) => {
                    HarnessVerdict::Hold(HeldReason::SessionSetupRequired)
                }
                (None, _) => HarnessVerdict::Hold(HeldReason::FailureClass),
            }
        }
    }
}

/// Exec status evidence. A known non-zero exit or signal is a retry
/// candidate regardless of how the platform stamped it: Windows leaves
/// `reason_code` empty on a nonzero exit, while the Unix supervisors stamp
/// the exit itself ([`aster_exec::contract::REASON_NONZERO_EXIT`], and
/// [`aster_exec::contract::REASON_NORMAL_EXIT`] for a normal exit). Those
/// exit-shaped classifications stay retryable; any other `reason_code` is
/// a recognized supervision classification (`deadline`,
/// `lifetime_helper_lost`, ...) and is held. Exit codes alone are never
/// interpreted as login or configuration meanings; adapter evidence
/// carries those classes.
pub(super) fn terminal_class(status: &JobStatusSummary) -> FailureClass {
    let exited = status.exit_code.is_some() || status.signal.is_some();
    match status.reason_code.as_deref() {
        None
        | Some(aster_exec::contract::REASON_NONZERO_EXIT)
        | Some(aster_exec::contract::REASON_NORMAL_EXIT)
            if exited =>
        {
            FailureClass::Retryable
        }
        _ => FailureClass::Held,
    }
}

/// Pre-launch Exec evidence (`ExecErrorCodeV1` serialized as snake case).
/// Recognized authentication, permission, invalid-configuration and missing
/// executable classes are held; unrecognized evidence remains eligible for the
/// configured retry budget.
pub(super) fn failure_class(failure: &ExecFailureSummary) -> FailureClass {
    match failure.code.as_str() {
        // Login/authentication and permission.
        "unauthenticated" | "permission_denied" | "policy_unavailable" => FailureClass::Held,
        // Invalid local configuration or missing executable.
        "invalid_argument"
        | "profile_unavailable"
        | "unsupported_operation"
        | "executable_not_found"
        | "cwd_invalid" => FailureClass::Held,
        // An exact request conflict is not launch evidence; hold rather than
        // submit a replacement under a new identity.
        "request_conflict" | "job_not_found" | "output_expired" => FailureClass::Held,
        _ => FailureClass::Retryable,
    }
}

/// The elapsed budget prevents new attempts; a running job is never killed by
/// it. `due` is included so a retry that could only start after the budget is
/// held immediately with evidence.
pub(super) fn budget_expired(
    processing: &Processing,
    retry: &super::super::records::RetryLimits,
    now: u64,
    due: u64,
) -> bool {
    let Some(start) = processing.first_submitted_ms else {
        return false;
    };
    let end = start.saturating_add(retry.elapsed_budget_ms);
    now >= end || due >= end
}

/// 0-20% jitter sampled from the message identity and attempt number. The
/// selected due time is persisted, so a restart never resamples it. A hash
/// avoids adding a random-number dependency; its only purpose is to spread
/// retries, not to be unpredictable.
fn sampled_delay_ms(
    retry: &super::super::records::RetryLimits,
    attempt_count: u32,
    message_id: &str,
) -> u64 {
    let base = retry.base_delay_ms(attempt_count);
    if base == 0 || retry.max_jitter_percent == 0 {
        return base;
    }
    let mut hasher = Sha256::new();
    hasher.update(message_id.as_bytes());
    hasher.update(attempt_count.to_le_bytes());
    let digest = hasher.finalize();
    let sample = u64::from_le_bytes(digest[..8].try_into().expect("eight digest bytes"));
    let percent = sample % (u64::from(retry.max_jitter_percent) + 1);
    base.saturating_add(base.saturating_mul(percent) / 100)
}
