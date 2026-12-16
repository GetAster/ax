//! Prepare and reserve one supervised batch under the host operation lock.

mod eligibility;
mod session;

use anyhow::{Result, anyhow, ensure};

use super::super::adapters::AdapterFailureClass;
use super::super::events::{EventPayload, PrincipalScope};
use super::super::host::{V1MessagingHost, principal_scope};
use super::super::message::Destination;
use super::super::records::{
    Attempt, AttemptOutcome, AttemptState, HeldReason, MailboxKey, MailboxPolicy, MailboxRun,
    Processing, ProcessingState, RECORD_SCHEMA_VERSION, Record, ResumePolicy, held_detail,
};
use super::super::sessions::SessionProbe;
use super::super::store::Transaction;
use super::ClaimOutcome;
use super::event;
use super::launch::launch_request;
use super::owner::harness_name;
use super::settle::{Decision, retry_or_hold};
use eligibility::DueWork;
use session::resolve_session;

impl V1MessagingHost {
    /// Claim with a session observation gathered outside any store
    /// transaction. The probe is consumed under the operation lock together
    /// with the current policy and mailbox run; a new attempt freezes the
    /// resolved session intent, including a fresh-fallback preamble.
    pub(crate) async fn claim_work_with_session(
        &self,
        mailbox: MailboxKey,
        target: &str,
        probe: SessionProbe,
        now: u64,
    ) -> Result<ClaimOutcome> {
        ensure!(now > 0, "claim clock returned a zero timestamp");
        ensure!(
            mailbox.node == self.node(),
            "mailbox belongs to another node"
        );
        let _guard = self.operation_guard().await;

        let Some(agent) = self.local_agent_record(mailbox.agent).await? else {
            return Ok(ClaimOutcome::NoWork);
        };
        let mut run = match self.mailbox_run(mailbox).await? {
            Some(run) => run,
            None => MailboxRun {
                schema_version: RECORD_SCHEMA_VERSION,
                mailbox,
                generation: 0,
                current_attempt: None,
                attachment_revision: 0,
                last_failed_attempt: None,
                session_fallback: None,
            },
        };
        if run.current_attempt.is_some() {
            // One supervised run owns a mailbox until it is reconciled.
            return Ok(ClaimOutcome::NoWork);
        }
        let Some(policy) = self
            .store()
            .get::<MailboxPolicy>(&mailbox.storage_id())
            .await?
        else {
            return Ok(ClaimOutcome::NoWork);
        };
        if !policy.startup_enabled {
            return Ok(ClaimOutcome::NoWork);
        }

        let adapters = self.adapters();
        let DueWork { eligible, holds } = self
            .select_due_work(mailbox, &policy, &adapters, &harness_name(&agent), now)
            .await?;
        if eligible.is_empty() {
            if holds.is_empty() {
                return Ok(ClaimOutcome::NoWork);
            }
            let reason = holds[0].1;
            let detail = Some(holds[0].2.clone());
            let messages = self.commit_holds(holds, now).await?;
            return Ok(ClaimOutcome::Held {
                reason,
                messages,
                detail,
            });
        }

        // Only a confirmed unavailable saved session permits a fresh fallback,
        // and only under `ResumePrevious`. The earlier probe is applied under
        // the operation lock together with the current policy and run.
        let (session, consumed_fallback) = match resolve_session(
            &policy,
            &probe,
            run.session_fallback.as_ref(),
            run.last_failed_attempt.as_deref(),
        ) {
            Ok(resolved) => resolved,
            Err((reason, detail)) => {
                let held = self
                    .hold_preparation(eligible, reason, now, Some(&detail))
                    .await?;
                return Ok(ClaimOutcome::Held {
                    reason,
                    messages: held,
                    detail: Some(detail),
                });
            }
        };

        let batch_ids: Vec<String> = eligible
            .iter()
            .map(|processing| processing.message_id.clone())
            .collect();
        // A capability change on upgrade holds incompatible work rather than
        // launching a different way than the policy expects.
        if let Err(error) = adapters.intent_supported(&policy.harness.harness, &session) {
            let detail = error.to_string();
            let held = self
                .hold_preparation(eligible, HeldReason::PreparationFailed, now, Some(&detail))
                .await?;
            return Ok(ClaimOutcome::Held {
                reason: HeldReason::PreparationFailed,
                messages: held,
                detail: Some(detail),
            });
        }
        let launch_request =
            match launch_request(&adapters, &policy, &agent, target, &batch_ids, &session).await {
                Ok(request) => request,
                Err(error) if error.classification == AdapterFailureClass::Transient => {
                    let detail = format!("{}: {}", error.code, error.diagnostic);
                    return self
                        .defer_preparation(eligible, &policy.retry, now, detail)
                        .await;
                }
                Err(error) => {
                    let detail = format!("{}: {}", error.code, error.diagnostic);
                    let held = self
                        .hold_preparation(
                            eligible,
                            HeldReason::PreparationFailed,
                            now,
                            Some(&detail),
                        )
                        .await?;
                    return Ok(ClaimOutcome::Held {
                        reason: HeldReason::PreparationFailed,
                        messages: held,
                        detail: Some(detail),
                    });
                }
            };
        let attempt_id = launch_request.request_id.clone();
        let generation = run
            .generation
            .checked_add(1)
            .ok_or_else(|| anyhow!("mailbox generation exhausted"))?;
        let attempt = Attempt {
            schema_version: RECORD_SCHEMA_VERSION,
            attempt_id: attempt_id.clone(),
            mailbox,
            generation,
            messages: batch_ids,
            policy_revision: policy.revision,
            harness: policy.harness.harness.clone(),
            adapter_version: adapters
                .adapter_version(&policy.harness.harness, &policy.harness.adapter_version),
            exec: super::super::records::ExecReference {
                request_id: attempt_id.clone(),
                job: None,
            },
            launch_request,
            reservation_horizon_ms: None,
            submission_counted: false,
            session,
            capture_session: policy.resume != ResumePolicy::Fresh,
            outcome: AttemptOutcome {
                state: AttemptState::Prepared,
                terminal: None,
                failure: None,
                reconciliation: None,
            },
            last_failure: None,
            last_harness_failure: None,
        };
        attempt.validate()?;
        run.generation = generation;
        run.current_attempt = Some(attempt_id.clone());
        if consumed_fallback {
            run.session_fallback = None;
        }
        run.validate()?;

        self.reserve_batch(&attempt, &run, DueWork { eligible, holds }, now)
            .await?;
        Ok(ClaimOutcome::Claimed {
            attempt: Box::new(attempt),
        })
    }

    async fn reserve_batch(
        &self,
        attempt: &Attempt,
        run: &MailboxRun,
        work: DueWork,
        now: u64,
    ) -> Result<()> {
        let scope = principal_scope(Destination::Mailbox {
            node: attempt.mailbox.node,
            agent: attempt.mailbox.agent,
        });
        let attempt_id = &attempt.attempt_id;
        let mut transaction = Transaction::new();
        for mut processing in work.eligible {
            processing.state = ProcessingState::Reserved;
            processing.current_attempt = Some(attempt_id.clone());
            processing.next_due_ms = None;
            processing.held_reason = None;
            processing.held_detail = None;
            processing.terminal_reason = None;
            processing.validate()?;
            transaction.put(&processing)?;
            transaction.event(event(
                scope,
                &processing.message_id,
                Some(attempt_id),
                EventPayload::ProcessingChanged {
                    state: ProcessingState::Reserved,
                    next_due_ms: None,
                },
                now,
            ))?;
        }
        for (processing, reason, detail) in work.holds {
            stage_hold(
                &mut transaction,
                processing,
                scope,
                reason,
                Some(&detail),
                now,
            )?;
        }
        transaction.put(attempt)?;
        transaction.put(run)?;
        transaction.event(event(
            scope,
            &attempt.messages[0],
            Some(attempt_id),
            EventPayload::AttemptChanged {
                state: AttemptState::Prepared,
                job_id: None,
            },
            now,
        ))?;
        transaction.event(event(
            scope,
            &attempt.messages[0],
            Some(attempt_id),
            EventPayload::MailboxRunChanged {
                generation: attempt.generation,
                attempt_id: Some(attempt_id.clone()),
            },
            now,
        ))?;
        self.store().commit(transaction).await?;
        self.signal_processing();
        Ok(())
    }

    async fn commit_holds(
        &self,
        holds: Vec<(Processing, HeldReason, String)>,
        now: u64,
    ) -> Result<Vec<String>> {
        let mut transaction = Transaction::new();
        let mut messages = Vec::new();
        for (processing, reason, detail) in holds {
            messages.push(processing.message_id.clone());
            let scope = principal_scope(processing.recipient);
            stage_hold(
                &mut transaction,
                processing,
                scope,
                reason,
                Some(&detail),
                now,
            )?;
        }
        self.store().commit(transaction).await?;
        self.signal_processing();
        Ok(messages)
    }

    async fn hold_preparation(
        &self,
        eligible: Vec<Processing>,
        reason: HeldReason,
        now: u64,
        detail: Option<&str>,
    ) -> Result<Vec<String>> {
        if let Some(detail) = detail {
            tracing::warn!(
                target: "ax::messaging",
                ?reason,
                detail,
                "messaging processing preparation held"
            );
        }
        let mut transaction = Transaction::new();
        let mut messages = Vec::new();
        for processing in eligible {
            messages.push(processing.message_id.clone());
            let scope = principal_scope(processing.recipient);
            stage_hold(&mut transaction, processing, scope, reason, detail, now)?;
        }
        self.store().commit(transaction).await?;
        self.signal_processing();
        Ok(messages)
    }

    /// A transient hook planning failure is not a held outcome. The batch
    /// returns to retry wait after the configured delay without charging an
    /// attempt, because nothing was submitted. A batch whose retry budget is
    /// spent is held with the same durable reason as any other exhausted work.
    async fn defer_preparation(
        &self,
        eligible: Vec<Processing>,
        retry: &super::super::records::RetryLimits,
        now: u64,
        detail: String,
    ) -> Result<ClaimOutcome> {
        tracing::warn!(
            target: "ax::messaging",
            detail,
            "messaging processing preparation deferred after a transient adapter failure"
        );
        let mut transaction = Transaction::new();
        let mut deferred = Vec::new();
        let mut held = Vec::new();
        let mut held_reason = None;
        let mut retry_due_ms = u64::MAX;
        for mut processing in eligible {
            let scope = principal_scope(processing.recipient);
            let decision = retry_or_hold(&processing, retry, now);
            let Decision::State {
                state,
                held_reason: reason,
                terminal_reason,
                next_due_ms,
            } = decision
            else {
                continue;
            };
            processing.state = state;
            processing.current_attempt = None;
            processing.held_reason = reason;
            processing.held_detail = reason.and_then(|_| held_detail(&detail));
            processing.terminal_reason = terminal_reason;
            processing.next_due_ms = next_due_ms;
            processing.validate()?;
            transaction.put(&processing)?;
            match state {
                ProcessingState::RetryWait => {
                    retry_due_ms = retry_due_ms.min(next_due_ms.unwrap_or(now));
                    deferred.push(processing.message_id.clone());
                }
                _ => {
                    held_reason.get_or_insert(reason.unwrap_or(HeldReason::PreparationFailed));
                    held.push(processing.message_id.clone());
                }
            }
            transaction.event(event(
                scope,
                &processing.message_id,
                None,
                EventPayload::ProcessingChanged { state, next_due_ms },
                now,
            ))?;
        }
        self.store().commit(transaction).await?;
        self.signal_processing();
        if !deferred.is_empty() {
            return Ok(ClaimOutcome::Deferred {
                retry_due_ms,
                messages: deferred,
                detail,
            });
        }
        Ok(ClaimOutcome::Held {
            reason: held_reason.unwrap_or(HeldReason::PreparationFailed),
            messages: held,
            detail: Some(detail),
        })
    }
}

fn stage_hold(
    transaction: &mut Transaction,
    mut processing: Processing,
    scope: PrincipalScope,
    reason: HeldReason,
    detail: Option<&str>,
    now: u64,
) -> Result<()> {
    processing.state = ProcessingState::Held;
    processing.current_attempt = None;
    processing.next_due_ms = None;
    processing.held_reason = Some(reason);
    processing.held_detail = detail.and_then(held_detail);
    processing.terminal_reason = None;
    processing.validate()?;
    transaction.put(&processing)?;
    transaction.event(event(
        scope,
        &processing.message_id,
        None,
        EventPayload::ProcessingChanged {
            state: ProcessingState::Held,
            next_due_ms: None,
        },
        now,
    ))?;
    Ok(())
}
