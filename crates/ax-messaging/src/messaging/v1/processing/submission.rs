//! Recheck a prepared attempt and record submission before the driver can issue it.

use anyhow::{Result, anyhow};

use super::super::events::EventPayload;
use super::super::host::{V1MessagingHost, message_of, principal_scope};
use super::super::message::Destination;
use super::super::records::{
    Attempt, AttemptOutcome, AttemptState, ExecFailureSummary, MailboxPolicy, MailboxRun,
    Processing, ProcessingState, ProcessingStop, Record, ResumePolicy, TerminalDisposition,
};
use super::super::store::Transaction;
use super::{IssueOutcome, event, sender_allowed};

enum SubmissionCheck {
    Ready(Vec<Processing>),
    Abort(&'static str),
}

impl V1MessagingHost {
    /// Move a prepared attempt across the durable potentially-issued boundary
    /// and charge each message exactly once. Rechecks policy, cancellation and
    /// terminal dispositions; a change before this transaction suppresses the
    /// launch and releases the batch without a charge.
    pub(crate) async fn mark_submission_issued(
        &self,
        attempt_id: &str,
        now: u64,
    ) -> Result<IssueOutcome> {
        let _guard = self.operation_guard().await;
        let Some(attempt) = self.store().get::<Attempt>(attempt_id).await? else {
            return Err(anyhow!("attempt {attempt_id} is missing"));
        };
        if attempt.outcome.state != AttemptState::Prepared {
            return Ok(IssueOutcome::Aborted {
                reason: format!(
                    "attempt {attempt_id} is {:?}, not prepared",
                    attempt.outcome.state
                ),
            });
        }
        match self.check_submission(&attempt, attempt_id).await? {
            SubmissionCheck::Ready(processing) => {
                self.commit_submission(attempt, attempt_id, processing, now)
                    .await
            }
            SubmissionCheck::Abort(reason) => self.abort_claim(attempt, reason, now).await,
        }
    }

    async fn check_submission(
        &self,
        attempt: &Attempt,
        attempt_id: &str,
    ) -> Result<SubmissionCheck> {
        let Some(policy) = self
            .store()
            .get::<MailboxPolicy>(&attempt.mailbox.storage_id())
            .await?
        else {
            return Ok(SubmissionCheck::Abort(
                "the mailbox policy was removed before submission",
            ));
        };
        if !policy.startup_enabled {
            return Ok(SubmissionCheck::Abort(
                "automatic processing was disabled before submission",
            ));
        }
        // A policy change between claim and submission applies here too: a
        // frozen fresh launch must not start after the mailbox became
        // resume-only, and a frozen resume must still match the configured
        // harness.
        if attempt.session.resumed().is_none() && policy.resume == ResumePolicy::ResumeOnly {
            return Ok(SubmissionCheck::Abort(
                "the mailbox became resume-only before submission",
            ));
        }
        if let Some(reference) = attempt.session.resumed()
            && reference.harness != policy.harness.harness
        {
            return Ok(SubmissionCheck::Abort(
                "the mailbox harness changed before submission",
            ));
        }
        // Recipient identity and launch workspace are rechecked at the same
        // race boundary: a removed or moved agent must not launch under the
        // frozen plan.
        let Some(current_agent) = self.local_agent_record(attempt.mailbox.agent).await? else {
            return Ok(SubmissionCheck::Abort(
                "the mailbox agent was removed before submission",
            ));
        };
        if std::path::Path::new(&attempt.launch_request.cwd) != current_agent.workspace {
            return Ok(SubmissionCheck::Abort(
                "the mailbox workspace changed before submission",
            ));
        }
        let mut processing = Vec::with_capacity(attempt.messages.len());
        for message_id in &attempt.messages {
            let Some(record) = self.store().get::<Processing>(message_id).await? else {
                return Ok(SubmissionCheck::Abort(
                    "assigned processing record disappeared",
                ));
            };
            if record.current_attempt.as_deref() != Some(attempt_id)
                || !matches!(
                    record.state,
                    ProcessingState::Reserved | ProcessingState::Running
                )
            {
                return Ok(SubmissionCheck::Abort(
                    "an assigned message left the reserved state before submission",
                ));
            }
            if self
                .store()
                .get::<TerminalDisposition>(message_id)
                .await?
                .is_some()
            {
                return Ok(SubmissionCheck::Abort(
                    "a terminal disposition arrived before submission",
                ));
            }
            if self
                .store()
                .get::<ProcessingStop>(message_id)
                .await?
                .is_some()
            {
                return Ok(SubmissionCheck::Abort(
                    "processing was stopped before submission",
                ));
            }
            if let Some(entry) = self.entry(message_id).await? {
                let message = message_of(&entry)?;
                if !sender_allowed(&policy, &message) {
                    return Ok(SubmissionCheck::Abort(
                        "the mailbox policy no longer admits an assigned sender",
                    ));
                }
            }
            processing.push(record);
        }

        Ok(SubmissionCheck::Ready(processing))
    }

    async fn commit_submission(
        &self,
        mut attempt: Attempt,
        attempt_id: &str,
        processing: Vec<Processing>,
        now: u64,
    ) -> Result<IssueOutcome> {
        let scope = principal_scope(Destination::Mailbox {
            node: attempt.mailbox.node,
            agent: attempt.mailbox.agent,
        });
        // A recovery may have reset the driver record to Prepared after this
        // attempt was already charged; resubmitting the same exact request
        // never consumes a second attempt, but the policy and disposition
        // rechecks above still apply.
        let charge = !attempt.submission_counted;
        let mut transaction = Transaction::new();
        if charge {
            for mut record in processing {
                record.attempt_count = record
                    .attempt_count
                    .checked_add(1)
                    .ok_or_else(|| anyhow!("processing attempt count exhausted"))?;
                record.first_submitted_ms = Some(record.first_submitted_ms.unwrap_or(now));
                record.next_due_ms = None;
                record.validate()?;
                transaction.put(&record)?;
            }
        }
        attempt.submission_counted = true;
        attempt.outcome = AttemptOutcome {
            state: AttemptState::SubmissionUnconfirmed,
            terminal: None,
            failure: None,
            reconciliation: None,
        };
        attempt.validate()?;
        transaction.put(&attempt)?;
        transaction.event(event(
            scope,
            &attempt.messages[0],
            Some(attempt_id),
            EventPayload::AttemptChanged {
                state: AttemptState::SubmissionUnconfirmed,
                job_id: None,
            },
            now,
        ))?;
        self.store().commit(transaction).await?;
        self.signal_processing();
        Ok(IssueOutcome::Issued {
            request: Box::new(attempt.launch_request),
        })
    }

    /// Release a claim that may not be submitted. Assigned messages return to
    /// pending work unless a concurrent terminal disposition or cancellation
    /// already decided them; the attempt is retained with a diagnostic and no
    /// job.
    async fn abort_claim(
        &self,
        mut attempt: Attempt,
        reason: &str,
        now: u64,
    ) -> Result<IssueOutcome> {
        let refund = attempt.submission_counted;
        attempt.submission_counted = false;
        attempt.outcome = AttemptOutcome {
            state: AttemptState::AdmissionFailed,
            terminal: None,
            failure: Some(ExecFailureSummary {
                code: "claim_aborted".into(),
                message: reason.to_owned(),
                retryable: true,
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
                if refund {
                    processing.attempt_count = processing.attempt_count.saturating_sub(1);
                }
                if matches!(
                    processing.state,
                    ProcessingState::Reserved | ProcessingState::Running
                ) && processing.current_attempt.as_deref() == Some(&attempt.attempt_id)
                {
                    processing.state = ProcessingState::Pending;
                    processing.current_attempt = None;
                    processing.next_due_ms = None;
                    processing.held_reason = None;
                    processing.held_detail = None;
                    processing.terminal_reason = None;
                    processing.validate()?;
                    transaction.put(&processing)?;
                    transaction.event(event(
                        scope,
                        message_id,
                        None,
                        EventPayload::ProcessingChanged {
                            state: ProcessingState::Pending,
                            next_due_ms: None,
                        },
                        now,
                    ))?;
                }
            }
        }
        if let Some(mut run) = self
            .store()
            .get::<MailboxRun>(&attempt.mailbox.storage_id())
            .await?
            && run.current_attempt.as_deref() == Some(&attempt.attempt_id)
        {
            run.current_attempt = None;
            run.validate()?;
            transaction.put(&run)?;
        }
        self.store().commit(transaction).await?;
        self.signal_processing();
        Ok(IssueOutcome::Aborted {
            reason: reason.to_owned(),
        })
    }
}
