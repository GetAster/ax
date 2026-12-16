//! Execution observations, cancellation and recovery.

use super::super::events::EventPayload;
use super::super::host::{V1MessagingHost, principal_scope};
use super::super::message::Destination;
use super::super::records::{
    Attempt, AttemptOutcome, AttemptState, ExecFailureSummary, FinishedReason, HarnessFailureClass,
    HarnessFailureEvidence, HeldReason, JobStatusSummary, MailboxRun, Processing, ProcessingState,
    ProcessingStop, ReconciliationReason, Record, held_detail,
};
use super::super::store::Transaction;
use super::event;
use crate::messaging::execution::{AttemptRecord, AttemptState as DriverState, BackendFailure};
use anyhow::{Result, anyhow, ensure};
use aster_exec_client::{JobStateV1, JobStatusV1};

impl V1MessagingHost {
    /// Retain the driver's attempt state on the v1 attempt record. This never
    /// changes the driver's job and never replaces an immutable launch field.
    pub(crate) async fn record_execution(&self, record: &AttemptRecord, now: u64) -> Result<()> {
        let _guard = self.operation_guard().await;
        let attempt_id = &record.request.request_id;
        let Some(mut attempt) = self.store().get::<Attempt>(attempt_id).await? else {
            return Err(anyhow!("attempt {attempt_id} is missing"));
        };
        if matches!(
            attempt.outcome.state,
            AttemptState::Terminal
                | AttemptState::AdmissionFailed
                | AttemptState::ReconciliationRequired
        ) {
            // A settled or held attempt is never regressed by a late
            // observation of the same record.
            return Ok(());
        }
        let outcome = match record.state {
            DriverState::Prepared => AttemptOutcome {
                state: AttemptState::Prepared,
                terminal: None,
                failure: record.last_failure.as_ref().map(failure_summary),
                reconciliation: None,
            },
            DriverState::SubmissionUnconfirmed => AttemptOutcome {
                state: AttemptState::SubmissionUnconfirmed,
                terminal: None,
                failure: record.last_failure.as_ref().map(failure_summary),
                reconciliation: None,
            },
            DriverState::Accepted => AttemptOutcome {
                state: AttemptState::Running,
                terminal: None,
                failure: record.last_failure.as_ref().map(failure_summary),
                reconciliation: None,
            },
            DriverState::Terminal => {
                let status = record.last_status.as_ref().ok_or_else(|| {
                    anyhow!("terminal execution record {attempt_id} has no status snapshot")
                })?;
                AttemptOutcome {
                    state: AttemptState::Terminal,
                    terminal: Some(Box::new(status_summary(status))),
                    failure: None,
                    reconciliation: None,
                }
            }
            DriverState::AdmissionFailed => AttemptOutcome {
                state: AttemptState::AdmissionFailed,
                terminal: None,
                failure: Some(
                    record
                        .last_failure
                        .as_ref()
                        .map(failure_summary)
                        .unwrap_or_else(|| ExecFailureSummary {
                            code: "admission_failed".into(),
                            message: "Exec confirmed admission failed before launch".into(),
                            retryable: false,
                            at_ms: now,
                        }),
                ),
                reconciliation: None,
            },
            DriverState::ReconciliationRequired { reason } => AttemptOutcome {
                state: AttemptState::ReconciliationRequired,
                terminal: None,
                failure: record.last_failure.as_ref().map(failure_summary),
                reconciliation: Some(match reason {
                    crate::messaging::execution::ReconciliationReason::LostOutcome => {
                        ReconciliationReason::LostOutcome
                    }
                    crate::messaging::execution::ReconciliationReason::HorizonExpired => {
                        ReconciliationReason::HorizonExpired
                    }
                }),
            },
        };
        attempt.outcome = outcome;
        attempt.exec.job = match (&attempt.exec.job, &record.job) {
            (Some(known), Some(job)) => {
                ensure!(
                    known == job,
                    "execution driver replaced a retained job reference"
                );
                Some(known.clone())
            }
            (_, job) => job.clone(),
        };
        attempt.last_failure = record.last_failure.as_ref().map(failure_summary);
        attempt.validate()?;
        let scope = principal_scope(Destination::Mailbox {
            node: attempt.mailbox.node,
            agent: attempt.mailbox.agent,
        });
        let mut transaction = Transaction::new();
        transaction.put(&attempt)?;
        transaction.event(event(
            scope,
            &attempt.messages[0],
            Some(attempt_id),
            EventPayload::AttemptChanged {
                state: attempt.outcome.state,
                job_id: attempt.exec.job.as_ref().map(|job| job.job_id.clone()),
            },
            now,
        ))?;
        self.store().commit(transaction).await?;
        self.signal_processing();
        Ok(())
    }

    /// A definitive pre-launch backend failure: keep the attempt prepared for
    /// an exact retry and refund the charge it could not have used.
    pub(crate) async fn record_not_launched(
        &self,
        attempt_id: &str,
        failure: &BackendFailure,
        now: u64,
    ) -> Result<()> {
        let _guard = self.operation_guard().await;
        let Some(mut attempt) = self.store().get::<Attempt>(attempt_id).await? else {
            return Err(anyhow!("attempt {attempt_id} is missing"));
        };
        if matches!(
            attempt.outcome.state,
            AttemptState::Terminal
                | AttemptState::AdmissionFailed
                | AttemptState::ReconciliationRequired
        ) {
            return Ok(());
        }
        let refund = attempt.submission_counted;
        attempt.submission_counted = false;
        attempt.outcome = AttemptOutcome {
            state: AttemptState::Prepared,
            terminal: None,
            failure: Some(launch_failure_summary(failure, now)),
            reconciliation: None,
        };
        attempt.last_failure = Some(launch_failure_summary(failure, now));
        attempt.validate()?;
        let mut transaction = Transaction::new();
        transaction.put(&attempt)?;
        if refund {
            let scope = principal_scope(Destination::Mailbox {
                node: attempt.mailbox.node,
                agent: attempt.mailbox.agent,
            });
            for message_id in &attempt.messages {
                if let Some(mut processing) = self.store().get::<Processing>(message_id).await? {
                    processing.attempt_count = processing.attempt_count.saturating_sub(1);
                    processing.validate()?;
                    transaction.put(&processing)?;
                    transaction.event(event(
                        scope,
                        message_id,
                        Some(attempt_id),
                        EventPayload::ProcessingChanged {
                            state: processing.state,
                            next_due_ms: None,
                        },
                        now,
                    ))?;
                }
            }
        }
        self.store().commit(transaction).await?;
        self.signal_processing();
        Ok(())
    }

    /// Retain structured adapter evidence about a terminal failed attempt.
    ///
    /// The terminal outcome must already be durably observed: a confirmed
    /// missing session is never inferred from a pre-terminal state or a guessed
    /// exit code. Settlement consumes this evidence; a login, permission,
    /// invalid-configuration or missing-executable class holds, while a
    /// confirmed missing session schedules one fresh fallback attempt under
    /// `ResumePrevious` with a new Exec request.
    ///
    /// Producer: the built-in adapter classifier in [`super::super::adapters`], through
    /// the session channel, after the scheduler durably observed a terminal
    /// failed outcome and scanned the bounded Exec output. An unknown harness
    /// or an unrecognized failure reports no evidence and keeps the generic
    /// `failure_class` path.
    pub(crate) async fn record_harness_failure(
        &self,
        attempt_id: &str,
        class: HarnessFailureClass,
        detail: String,
        now: u64,
    ) -> Result<()> {
        ensure!(now > 0, "harness evidence clock returned a zero timestamp");
        let _guard = self.operation_guard().await;
        let Some(mut attempt) = self.store().get::<Attempt>(attempt_id).await? else {
            return Err(anyhow!("attempt {attempt_id} is missing"));
        };
        let evidence = HarnessFailureEvidence {
            class,
            detail,
            at_ms: now,
        };
        evidence.validate()?;
        ensure!(
            attempt.outcome.state == AttemptState::Terminal,
            "harness failure evidence requires an observed terminal attempt"
        );
        ensure!(
            attempt
                .outcome
                .terminal
                .as_ref()
                .is_some_and(|terminal| terminal.state == JobStateV1::Failed),
            "harness failure evidence requires a failed job outcome"
        );
        if let Some(existing) = &attempt.last_harness_failure {
            ensure!(
                existing.class == evidence.class && existing.detail == evidence.detail,
                "attempt {attempt_id} already has different harness failure evidence"
            );
            return Ok(());
        }
        attempt.last_harness_failure = Some(evidence);
        attempt.validate()?;
        let mut transaction = Transaction::new();
        transaction.put(&attempt)?;
        self.store().commit(transaction).await?;
        self.signal_processing();
        Ok(())
    }

    /// A launch plan or configuration failure. The attempt is closed without a
    /// job, the batch is held without a charge, and the mailbox is released.
    pub(crate) async fn hold_preparation_failure(
        &self,
        attempt_id: &str,
        failure: ExecFailureSummary,
        now: u64,
    ) -> Result<()> {
        let _guard = self.operation_guard().await;
        let Some(mut attempt) = self.store().get::<Attempt>(attempt_id).await? else {
            return Err(anyhow!("attempt {attempt_id} is missing"));
        };
        if matches!(
            attempt.outcome.state,
            AttemptState::Terminal
                | AttemptState::AdmissionFailed
                | AttemptState::ReconciliationRequired
        ) {
            return Ok(());
        }
        let refund = attempt.submission_counted;
        let detail = held_detail(&format!("{}: {}", failure.code, failure.message));
        attempt.submission_counted = false;
        attempt.outcome = AttemptOutcome {
            state: AttemptState::AdmissionFailed,
            terminal: None,
            failure: Some(failure.clone()),
            reconciliation: None,
        };
        attempt.last_failure = Some(failure);
        attempt.validate()?;
        let scope = principal_scope(Destination::Mailbox {
            node: attempt.mailbox.node,
            agent: attempt.mailbox.agent,
        });
        let mut transaction = Transaction::new();
        transaction.put(&attempt)?;
        for message_id in &attempt.messages {
            if let Some(mut processing) = self.store().get::<Processing>(message_id).await? {
                let owned = processing.current_attempt.as_deref() == Some(attempt_id)
                    && matches!(
                        processing.state,
                        ProcessingState::Reserved | ProcessingState::Running
                    );
                if owned {
                    if refund {
                        processing.attempt_count = processing.attempt_count.saturating_sub(1);
                    }
                    processing.state = ProcessingState::Held;
                    processing.held_reason = Some(HeldReason::PreparationFailed);
                    processing.held_detail = detail.clone();
                    processing.next_due_ms = None;
                    processing.terminal_reason = None;
                    processing.validate()?;
                    transaction.put(&processing)?;
                    transaction.event(event(
                        scope,
                        message_id,
                        Some(attempt_id),
                        EventPayload::ProcessingChanged {
                            state: ProcessingState::Held,
                            next_due_ms: None,
                        },
                        now,
                    ))?;
                } else if processing.current_attempt.as_deref() == Some(attempt_id) {
                    // A concurrent terminal disposition or cancellation already
                    // decided this member; holding the batch never overwrites
                    // it. Release the stale attempt reference only.
                    processing.current_attempt = None;
                    processing.validate()?;
                    transaction.put(&processing)?;
                }
            }
        }
        if let Some(mut run) = self
            .store()
            .get::<MailboxRun>(&attempt.mailbox.storage_id())
            .await?
            && run.current_attempt.as_deref() == Some(attempt_id)
        {
            run.current_attempt = None;
            run.validate()?;
            transaction.put(&run)?;
            transaction.event(event(
                scope,
                &attempt.messages[0],
                Some(attempt_id),
                EventPayload::MailboxRunChanged {
                    generation: run.generation,
                    attempt_id: None,
                },
                now,
            ))?;
        }
        self.store().commit(transaction).await?;
        self.signal_processing();
        Ok(())
    }

    /// True when stop-processing requested explicit cancellation of this
    /// supervised run. The runtime asks before each observation; a timer never
    /// substitutes for the job's terminal confirmation.
    pub(crate) async fn cancel_requested(&self, attempt_id: &str) -> Result<bool> {
        let Some(attempt) = self.store().get::<Attempt>(attempt_id).await? else {
            return Ok(false);
        };
        if !attempt.outcome.state.is_active() {
            return Ok(false);
        }
        for message_id in &attempt.messages {
            if let Some(stop) = self.store().get::<ProcessingStop>(message_id).await?
                && stop.cancel_run
                && stop.attempt_id.as_deref() == Some(attempt_id)
            {
                return Ok(true);
            }
        }
        Ok(false)
    }

    /// True when every assigned message is no longer live and at least one was
    /// explicitly cancelled. Sender cancellation of the only remaining live
    /// member then cancels the shared job; a batch with other live members is
    /// left running.
    pub(crate) async fn cancellation_should_cancel_run(&self, attempt_id: &str) -> Result<bool> {
        let Some(attempt) = self.store().get::<Attempt>(attempt_id).await? else {
            return Ok(false);
        };
        if !attempt.outcome.state.is_active() {
            return Ok(false);
        }
        let mut exhausted = true;
        let mut cancelled = false;
        for message_id in &attempt.messages {
            let Some(processing) = self.store().get::<Processing>(message_id).await? else {
                continue;
            };
            if matches!(
                processing.state,
                ProcessingState::Reserved | ProcessingState::Running
            ) {
                exhausted = false;
            }
            if processing.state == ProcessingState::Stopped
                && processing.terminal_reason == Some(FinishedReason::ExplicitCancel)
            {
                cancelled = true;
            }
        }
        Ok(exhausted && cancelled)
    }

    /// Abandon an attempt that stop-processing cancelled before any job was
    /// confirmed. The driver's cancellation record already refuses a delayed
    /// submit. Every assigned message the stop covered becomes explicitly
    /// cancelled; the mailbox generation is released.
    pub(crate) async fn abandon_cancelled_attempt(&self, attempt_id: &str, now: u64) -> Result<()> {
        let _guard = self.operation_guard().await;
        let Some(mut attempt) = self.store().get::<Attempt>(attempt_id).await? else {
            return Ok(());
        };
        if attempt.exec.job.is_some() {
            // A known job is observed and cancelled, never abandoned.
            return Ok(());
        }
        if matches!(
            attempt.outcome.state,
            AttemptState::Terminal
                | AttemptState::AdmissionFailed
                | AttemptState::ReconciliationRequired
        ) {
            return Ok(());
        }
        let refund = attempt.submission_counted;
        attempt.submission_counted = false;
        attempt.outcome = AttemptOutcome {
            state: AttemptState::AdmissionFailed,
            terminal: None,
            failure: Some(ExecFailureSummary {
                code: "cancelled_before_submission".into(),
                message: "stop-processing cancelled this attempt before a job was confirmed".into(),
                retryable: false,
                at_ms: now,
            }),
            reconciliation: None,
        };
        attempt.last_failure = attempt.outcome.failure.clone();
        attempt.validate()?;
        let scope = principal_scope(Destination::Mailbox {
            node: attempt.mailbox.node,
            agent: attempt.mailbox.agent,
        });
        let mut transaction = Transaction::new();
        transaction.put(&attempt)?;
        for message_id in &attempt.messages {
            if let Some(mut processing) = self.store().get::<Processing>(message_id).await? {
                let owned = processing.current_attempt.as_deref() == Some(attempt_id)
                    && matches!(
                        processing.state,
                        ProcessingState::Reserved | ProcessingState::Running
                    );
                if !owned {
                    // A terminal disposition or an earlier decision already
                    // settled this member. Cancellation never rewrites it;
                    // only a stale ownership reference is released.
                    if processing.current_attempt.as_deref() == Some(attempt_id) {
                        processing.current_attempt = None;
                        processing.validate()?;
                        transaction.put(&processing)?;
                    }
                    continue;
                }
                if refund {
                    processing.attempt_count = processing.attempt_count.saturating_sub(1);
                }
                processing.state = ProcessingState::Stopped;
                processing.terminal_reason = Some(FinishedReason::ExplicitCancel);
                processing.next_due_ms = None;
                processing.held_reason = None;
                processing.held_detail = None;
                processing.current_attempt = None;
                processing.validate()?;
                transaction.put(&processing)?;
                transaction.event(event(
                    scope,
                    message_id,
                    Some(attempt_id),
                    EventPayload::ProcessingChanged {
                        state: ProcessingState::Stopped,
                        next_due_ms: None,
                    },
                    now,
                ))?;
            }
        }
        if let Some(mut run) = self
            .store()
            .get::<MailboxRun>(&attempt.mailbox.storage_id())
            .await?
            && run.current_attempt.as_deref() == Some(attempt_id)
        {
            run.current_attempt = None;
            run.validate()?;
            transaction.put(&run)?;
            transaction.event(event(
                scope,
                &attempt.messages[0],
                Some(attempt_id),
                EventPayload::MailboxRunChanged {
                    generation: run.generation,
                    attempt_id: None,
                },
                now,
            ))?;
        }
        self.store().commit(transaction).await?;
        self.signal_processing();
        Ok(())
    }

    /// Repair a processing record that names an attempt no retained run owns.
    /// This is evidence to hold, not a reason to launch a replacement.
    pub(crate) async fn hold_orphaned_processing(
        &self,
        processing: &Processing,
        now: u64,
    ) -> Result<()> {
        let _guard = self.operation_guard().await;
        let Some(mut current) = self
            .store()
            .get::<Processing>(&processing.message_id)
            .await?
        else {
            return Ok(());
        };
        if !matches!(
            current.state,
            ProcessingState::Reserved | ProcessingState::Running
        ) {
            return Ok(());
        }
        current.state = ProcessingState::Held;
        current.held_reason = Some(HeldReason::ReconciliationRequired);
        current.held_detail = held_detail(&match current.current_attempt.as_deref() {
            Some(attempt) => format!(
                "the message names attempt {attempt}, which no retained mailbox run owns; \
                 ax does not start a replacement it cannot reconcile"
            ),
            None => "the message was assigned to a run that is no longer retained; \
                     ax does not start a replacement it cannot reconcile"
                .into(),
        });
        current.next_due_ms = None;
        current.terminal_reason = None;
        current.validate()?;
        let scope = principal_scope(current.recipient);
        let mut transaction = Transaction::new();
        transaction.put(&current)?;
        transaction.event(event(
            scope,
            &current.message_id,
            current.current_attempt.as_deref(),
            EventPayload::ProcessingChanged {
                state: ProcessingState::Held,
                next_due_ms: None,
            },
            now,
        ))?;
        self.store().commit(transaction).await?;
        self.signal_processing();
        Ok(())
    }
}

pub(super) fn status_summary(status: &JobStatusV1) -> JobStatusSummary {
    JobStatusSummary {
        job: status.job.clone(),
        state: status.state,
        caller_id: status.caller_id.clone(),
        resolved_target: status.resolved_target.clone(),
        execution_identity: status.execution_identity.clone(),
        accepted_at_ms: status.accepted_at_ms,
        started_at_ms: status.started_at_ms,
        finished_at_ms: status.finished_at_ms,
        exit_code: status.exit_code,
        signal: status.signal,
        reason_code: status.reason_code.clone(),
        output_cursor: status.output_cursor,
    }
}

fn failure_summary(failure: &crate::messaging::execution::FailureRecord) -> ExecFailureSummary {
    ExecFailureSummary {
        code: failure.code.clone(),
        message: failure.message.clone(),
        retryable: failure.retryable,
        at_ms: failure.at_ms,
    }
}

fn launch_failure_summary(failure: &BackendFailure, at_ms: u64) -> ExecFailureSummary {
    ExecFailureSummary {
        code: failure.code.clone(),
        message: failure.message.clone(),
        retryable: failure.retryable,
        at_ms,
    }
}
