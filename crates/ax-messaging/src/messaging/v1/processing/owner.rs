//! Owner-authorized processing policy, stop and clear operations.

use super::super::adapters;
use super::super::events::{EventDraft, EventPayload};
use super::super::host::{V1MessagingHost, into_v1, principal_scope};
use super::super::local::{
    ClearReceipt, LocalAgent, LocalOwnerOperation, LocalOwnerPayload, LocalOwnerRequest,
    ProcessingPolicyView, StopProcessingResult,
};
use super::super::message::Destination;
use super::super::payloads::DispositionPayload;
use super::super::records::{
    Attempt, Disposition, DispositionKind, FinishedReason, HarnessConfiguration, HeldReason,
    MailboxKey, MailboxPolicy, Processing, ProcessingState, ProcessingStop, RECORD_SCHEMA_VERSION,
    Record, TerminalDisposition,
};
use super::super::rpc::V1Result;
use super::super::signing::Signed;
use super::super::store::Transaction;
use super::launch::{adapter_launcher, launch_executable};
use super::{DEFAULT_ADAPTER_VERSION, DUE_SCAN_LIMIT, event};
use anyhow::{Context, Result, anyhow, ensure};
use std::collections::BTreeSet;

impl V1MessagingHost {
    /// Proposed local interface: read the effective automatic processing
    /// policy for one mailbox. The request must be signed by the trusted root.
    pub async fn processing_policy(
        &self,
        request: LocalOwnerRequest,
    ) -> V1Result<ProcessingPolicyView> {
        self.processing_policy_inner(request).await.map_err(into_v1)
    }

    async fn processing_policy_inner(
        &self,
        request: LocalOwnerRequest,
    ) -> Result<ProcessingPolicyView> {
        let payload = self.owner_payload(&request)?;
        match payload.operation {
            LocalOwnerOperation::ProcessingStatus { mailbox } => {
                let _guard = self.operation_guard().await;
                self.policy_view(mailbox).await
            }
            LocalOwnerOperation::SetProcessing { .. } => {
                self.set_processing_policy_inner(request).await
            }
            LocalOwnerOperation::StopProcessing { .. }
            | LocalOwnerOperation::ClearMailbox { .. } => {
                Err(anyhow!("owner request is not a policy request"))
            }
        }
    }

    async fn set_processing_policy_inner(
        &self,
        request: LocalOwnerRequest,
    ) -> Result<ProcessingPolicyView> {
        let payload = self.owner_payload(&request)?;
        let LocalOwnerOperation::SetProcessing {
            mailbox,
            enabled,
            expected_revision,
            retry,
            executable,
            allowed_senders,
            session,
            model,
        } = payload.operation
        else {
            return Err(anyhow!("owner request is not a policy update"));
        };
        let _guard = self.operation_guard().await;
        let agent = self
            .local_agent_record(mailbox.agent)
            .await?
            .ok_or_else(|| anyhow!("mailbox is not a local agent"))?;
        let mut policy = match self
            .store()
            .get::<MailboxPolicy>(&mailbox.storage_id())
            .await?
        {
            Some(policy) => policy,
            None => MailboxPolicy::default_for(mailbox, harness_for(&agent)),
        };
        // Replay protection: the request was signed against the revision the
        // owner last read. An unstored policy reads as its default revision,
        // so the first change is signed against that.
        ensure!(
            policy.revision == expected_revision,
            "the processing policy changed after this request was signed (signed against revision {expected_revision}, now {}); run the command again",
            policy.revision
        );
        // The owner selected this mailbox; keep its launch identity bound to
        // the current local registration.
        policy.harness.harness = harness_name(&agent);
        policy.harness.workspace = Some(agent.workspace.display().to_string());
        // An empty executable or model clears the stored one.
        match executable {
            Some(executable) if executable.is_empty() => policy.harness.executable = None,
            Some(executable) => {
                // A built-in plan names its CLI by program name; the configured
                // executable replaces that name. A hook's own plan names its
                // launch executable, so there is nothing for this to replace.
                ensure!(
                    adapters::builtin(&policy.harness.harness).is_some(),
                    "--executable applies only to the built-in claude and codex harnesses, not {}; an executable-hook adapter names the program it launches in its own registration",
                    policy.harness.harness
                );
                policy.harness.executable = Some(executable);
            }
            None => {}
        }
        if let Some(model) = model {
            policy.harness.model = (!model.is_empty()).then_some(model);
        }
        if let Some(session) = session {
            policy.resume = session;
        }
        if let Some(retry) = retry {
            policy.retry = retry;
        }
        // The owner operation carries the workspace selection's allowlist; an
        // omitted list preserves the stored policy and an explicit empty list
        // admits nobody. Automatic processing is default-deny.
        if let Some(allowed_senders) = allowed_senders {
            policy.allowed_senders = allowed_senders;
        }
        policy.startup_enabled = enabled;
        // Validate the requested policy against the locally installed adapter.
        // An unsupported resume-only or launch-once policy is rejected here,
        // never silently downgraded to another harness.
        self.adapters().policy_supported(
            &policy.harness.harness,
            policy.resume,
            policy.startup_enabled,
        )?;
        if policy.startup_enabled && policy.harness.model.is_some() {
            self.adapters().model_supported(&policy.harness.harness)?;
        }
        if let Some(existing) = self
            .store()
            .get::<MailboxPolicy>(&mailbox.storage_id())
            .await?
            && policy == existing
        {
            return self.policy_view(mailbox).await;
        }
        policy.revision = policy
            .revision
            .checked_add(1)
            .ok_or_else(|| anyhow!("policy revision exhausted"))?;
        policy.validate()?;
        let scope = principal_scope(Destination::Mailbox {
            node: mailbox.node,
            agent: mailbox.agent,
        });
        let now = self.now();
        ensure!(now > 0, "clock returned a zero timestamp");
        let mut transaction = Transaction::new();
        transaction.put(&policy)?;
        transaction.event(EventDraft {
            event_id: ulid::Ulid::new().to_string(),
            principal: scope,
            message_id: None,
            attempt_id: None,
            created_at_ms: now,
            payload: EventPayload::MailboxPolicyChanged {
                revision: policy.revision,
            },
        })?;
        self.store().commit(transaction).await?;
        // A policy change may clear a hold's cause — an allowlisted sender,
        // a supported resume mode, an adjusted retry budget — so re-queue
        // held rows for a fresh claim evaluation.
        self.release_held_inner(&MailboxKey {
            node: mailbox.node,
            agent: mailbox.agent,
        })
        .await?;
        self.signal_processing();
        Ok(policy_view(
            mailbox,
            &agent,
            &policy,
            self.launch_availability(),
        ))
    }

    /// Proposed local interface: stop-processing. Suppresses further automatic
    /// attempts for every active message in the mailbox. With `cancel_run`, the
    /// active supervised job is cancelled as a whole and every assigned
    /// message is reported; cancellation stays pending until Exec confirms a
    /// terminal outcome.
    pub async fn stop_processing(
        &self,
        request: LocalOwnerRequest,
    ) -> V1Result<StopProcessingResult> {
        self.stop_processing_inner(request).await.map_err(into_v1)
    }

    async fn stop_processing_inner(
        &self,
        request: LocalOwnerRequest,
    ) -> Result<StopProcessingResult> {
        let payload = self.owner_payload(&request)?;
        let (mailbox, cancel_run) = match payload.operation {
            LocalOwnerOperation::StopProcessing {
                mailbox,
                cancel_run,
            } => (mailbox, cancel_run),
            _ => return Err(anyhow!("owner request is not a stop-processing request")),
        };
        let _guard = self.operation_guard().await;
        self.local_agent_record(mailbox.agent)
            .await?
            .ok_or_else(|| anyhow!("mailbox is not a local agent"))?;
        let run = self.mailbox_run(mailbox).await?;
        let active_attempt = run.as_ref().and_then(|run| run.current_attempt.clone());
        let now = self.now();
        ensure!(now > 0, "clock returned a zero timestamp");
        let scope = principal_scope(Destination::Mailbox {
            node: mailbox.node,
            agent: mailbox.agent,
        });
        let mut transaction = Transaction::new();
        let mut affected = BTreeSet::new();
        let mut processing_records = Vec::new();
        for processing in self.store().list::<Processing>().await? {
            if processing.recipient
                != (Destination::Mailbox {
                    node: mailbox.node,
                    agent: mailbox.agent,
                })
            {
                continue;
            }
            if processing.state.is_active() || processing.current_attempt == active_attempt {
                processing_records.push(processing);
            }
        }
        for mut processing in processing_records {
            affected.insert(processing.message_id.clone());
            let in_active_attempt =
                active_attempt.is_some() && processing.current_attempt == active_attempt;
            let stop = ProcessingStop {
                schema_version: RECORD_SCHEMA_VERSION,
                message_id: processing.message_id.clone(),
                mailbox,
                attempt_id: if in_active_attempt && cancel_run {
                    active_attempt.clone()
                } else {
                    None
                },
                cancel_run: in_active_attempt && cancel_run,
                requested_at_ms: now,
            };
            stop.validate()?;
            transaction.put(&stop)?;
            if !in_active_attempt && processing.state.is_active() {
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
                    &processing.message_id,
                    None,
                    EventPayload::ProcessingChanged {
                        state: ProcessingState::Stopped,
                        next_due_ms: None,
                    },
                    now,
                ))?;
            }
        }
        if let Some(attempt_id) = &active_attempt
            && let Some(attempt) = self.store().get::<Attempt>(attempt_id).await?
        {
            for message_id in &attempt.messages {
                affected.insert(message_id.clone());
            }
        }
        self.store().commit(transaction).await?;
        self.signal_processing();
        let cancellation_pending = if cancel_run {
            match &active_attempt {
                Some(attempt_id) => self
                    .store()
                    .get::<Attempt>(attempt_id)
                    .await?
                    .is_some_and(|attempt| attempt.outcome.state.is_active()),
                None => false,
            }
        } else {
            false
        };
        Ok(StopProcessingResult {
            mailbox,
            affected_messages: affected.into_iter().collect(),
            attempt_id: active_attempt,
            cancellation_pending,
        })
    }

    /// The fixed reason every cleared disposition carries. The surface is
    /// deliberate: the owner clears a mailbox, and no free-text flag exists.
    pub(crate) const CLEARED_REASON: &str = "owner cleared the mailbox";

    /// Owner-authorized clear of one mailbox: every queued unfetched message
    /// commits a recipient-signed `Cleared` terminal disposition under one
    /// operation ULID, and the receiver-local processing state becomes
    /// terminal so no future notice fires. The sweep is point-in-time: later
    /// arrivals queue normally, and a repeat finds nothing pending.
    ///
    /// The host signs as the mailbox with the mailbox's own key (the caller
    /// supplies it; the runtime loads it from the account's agent-keys
    /// directory), so each record re-authenticates under
    /// `recipient.recipient_key()` exactly like a reply disposition. The
    /// owner's root-signed request is what authorizes acting for the mailbox.
    pub(crate) async fn clear_mailbox(
        &self,
        request: LocalOwnerRequest,
        key: &ed25519_dalek::SigningKey,
    ) -> V1Result<ClearReceipt> {
        self.clear_mailbox_inner(request, key)
            .await
            .map_err(into_v1)
    }

    async fn clear_mailbox_inner(
        &self,
        request: LocalOwnerRequest,
        key: &ed25519_dalek::SigningKey,
    ) -> Result<ClearReceipt> {
        let payload = self.owner_payload(&request)?;
        let LocalOwnerOperation::ClearMailbox { mailbox } = payload.operation else {
            return Err(anyhow!("owner request is not a clear-mailbox request"));
        };
        ensure!(
            super::super::signing::public_key(key) == mailbox.agent,
            "clear signing key does not match the mailbox"
        );
        let _guard = self.operation_guard().await;
        self.local_agent_record(mailbox.agent)
            .await?
            .ok_or_else(|| anyhow!("mailbox is not a local agent"))?;
        let destination = Destination::Mailbox {
            node: mailbox.node,
            agent: mailbox.agent,
        };
        // The sweep predicate: accepted at this host (the processing row
        // exists), never fetched, no terminal disposition, not cancelled.
        // Held rows are unfetched queued mail and are cleared too; a message
        // that is fetched, finished or stopped is out of scope.
        let mut pending = Vec::new();
        for processing in self.store().list::<Processing>().await? {
            if processing.recipient != destination {
                continue;
            }
            if !processing.state.is_active() || processing.fetched_at_ms.is_some() {
                continue;
            }
            if self
                .store()
                .get::<TerminalDisposition>(&processing.message_id)
                .await?
                .is_some()
            {
                continue;
            }
            pending.push(processing);
        }
        let operation_id = ulid::Ulid::new().to_string();
        if pending.is_empty() {
            // Clearing an empty or already-cleared mailbox is a no-op.
            return Ok(ClearReceipt {
                operation_id,
                cleared: Vec::new(),
            });
        }
        let now = self.now();
        ensure!(now > 0, "clock returned a zero timestamp");
        let scope = principal_scope(destination);
        let mut transaction = Transaction::new();
        let mut cleared = Vec::new();
        for mut processing in pending {
            let payload = DispositionPayload {
                message_id: processing.message_id.clone(),
                operation_id: operation_id.clone(),
                recipient: destination,
                kind: DispositionKind::Cleared,
                reason: Some(Self::CLEARED_REASON.into()),
                reply: None,
            };
            // `Signed::sign` validates the payload and refuses a key that is
            // not the mailbox's recipient key, so a host can never commit a
            // disposition the record's own validation would reject.
            let signed = Signed::sign(&payload, key).context("cleared disposition signing")?;
            let record = Disposition {
                schema_version: RECORD_SCHEMA_VERSION,
                message_id: processing.message_id.clone(),
                operation_id: operation_id.clone(),
                recipient: destination,
                kind: DispositionKind::Cleared,
                reason: Some(Self::CLEARED_REASON.into()),
                reply: None,
                signed: Some(signed),
            };
            transaction.put(&record)?;
            transaction.put(&TerminalDisposition {
                schema_version: RECORD_SCHEMA_VERSION,
                message_id: processing.message_id.clone(),
                disposition_id: record.storage_id(),
            })?;
            processing.state = ProcessingState::Finished;
            processing.terminal_reason = Some(FinishedReason::Cleared);
            processing.next_due_ms = None;
            processing.held_reason = None;
            processing.held_detail = None;
            processing.validate()?;
            transaction.put(&processing)?;
            transaction.event(event(
                scope,
                &processing.message_id,
                None,
                EventPayload::DispositionRecorded {
                    kind: DispositionKind::Cleared,
                    operation_id: operation_id.clone(),
                },
                now,
            ))?;
            transaction.event(event(
                scope,
                &processing.message_id,
                None,
                EventPayload::ProcessingChanged {
                    state: ProcessingState::Finished,
                    next_due_ms: None,
                },
                now,
            ))?;
            cleared.push(processing.message_id);
        }
        self.store().commit(transaction).await?;
        // The cleared rows left the due-work set; the scheduler re-reads it.
        self.signal_processing();
        Ok(ClearReceipt {
            operation_id,
            cleared,
        })
    }

    fn owner_payload(&self, request: &LocalOwnerRequest) -> Result<LocalOwnerPayload> {
        let payload = request.authenticate()?;
        ensure!(
            payload.root == self.root(),
            "owner operation was signed by another root"
        );
        ensure!(
            payload.node == self.node(),
            "owner operation targets another node"
        );
        Ok(payload)
    }

    pub(super) async fn local_agent_record(
        &self,
        agent: crate::messaging::keys::PublicKey,
    ) -> Result<Option<LocalAgent>> {
        let Some(record) = self
            .store()
            .get::<LocalAgent>(&hex::encode(agent.0))
            .await?
        else {
            return Ok(None);
        };
        if !record.active || record.root != self.root() || record.node != self.node() {
            return Ok(None);
        }
        Ok(Some(record))
    }

    async fn policy_view(&self, mailbox: MailboxKey) -> Result<ProcessingPolicyView> {
        let agent = self
            .local_agent_record(mailbox.agent)
            .await?
            .ok_or_else(|| anyhow!("mailbox is not a local agent"))?;
        let policy = match self
            .store()
            .get::<MailboxPolicy>(&mailbox.storage_id())
            .await?
        {
            Some(policy) => policy,
            None => MailboxPolicy::default_for(mailbox, harness_for(&agent)),
        };
        Ok(policy_view(
            mailbox,
            &agent,
            &policy,
            self.launch_availability(),
        ))
    }

    /// Release re-evaluable Held processing rows for one mailbox back to
    /// pending work. Cause-clear signals call this — an owner policy change or
    /// a fresh session attachment — because held rows never re-enter the due
    /// query on their own. The next claim pass re-evaluates every hold
    /// condition, so a row whose cause still holds is simply re-held, never
    /// submitted against a state the claim would reject.
    ///
    /// Deliberate holds are skipped: `ReconciliationRequired` is evidence of
    /// an unresolved job (a replacement must not launch beside it) and
    /// `IncompleteHandoff` records a run that finished without fetching the
    /// message (the message is not retried). Neither is a claim-pass
    /// condition, so neither is released here; each leaves the held state
    /// only when its own evidence changes.
    pub(crate) async fn release_held(&self, mailbox: &MailboxKey) -> Result<usize> {
        let _guard = self.operation_guard().await;
        self.release_held_inner(mailbox).await
    }

    /// Lock-held form for callers already inside the operation critical
    /// section (policy and move commits).
    pub(crate) async fn release_held_inner(&self, mailbox: &MailboxKey) -> Result<usize> {
        let held = self
            .store()
            .held_processing_for(*mailbox, DUE_SCAN_LIMIT)
            .await?;
        let now = self.now();
        ensure!(now > 0, "clock returned a zero timestamp");
        let mut transaction = Transaction::new();
        let mut released = 0;
        for mut processing in held {
            if processing.state != ProcessingState::Held {
                continue;
            }
            if matches!(
                processing.held_reason,
                Some(HeldReason::ReconciliationRequired | HeldReason::IncompleteHandoff)
            ) {
                continue;
            }
            let scope = principal_scope(processing.recipient);
            processing.state = ProcessingState::Pending;
            processing.current_attempt = None;
            processing.next_due_ms = None;
            processing.held_reason = None;
            processing.held_detail = None;
            processing.validate()?;
            transaction.put(&processing)?;
            transaction.event(event(
                scope,
                &processing.message_id,
                None,
                EventPayload::ProcessingChanged {
                    state: ProcessingState::Pending,
                    next_due_ms: None,
                },
                now,
            ))?;
            released += 1;
        }
        if released == 0 {
            return Ok(0);
        }
        self.store().commit(transaction).await?;
        self.signal_processing();
        Ok(released)
    }
}

pub(super) fn harness_name(agent: &LocalAgent) -> String {
    if agent.harness.is_empty() {
        "manual".into()
    } else {
        agent.harness.clone()
    }
}

pub(crate) fn harness_for(agent: &LocalAgent) -> HarnessConfiguration {
    HarnessConfiguration {
        harness: harness_name(agent),
        adapter_version: DEFAULT_ADAPTER_VERSION.into(),
        executable: None,
        model: None,
        arguments: Vec::new(),
        workspace: Some(agent.workspace.display().to_string()),
    }
}

fn policy_view(
    mailbox: MailboxKey,
    agent: &LocalAgent,
    policy: &MailboxPolicy,
    launch: Option<super::super::local::LaunchAvailability>,
) -> ProcessingPolicyView {
    ProcessingPolicyView {
        mailbox,
        agent: agent.name.clone(),
        workspace: agent.workspace.clone(),
        enabled: policy.startup_enabled,
        revision: policy.revision,
        harness: policy.harness.clone(),
        retry: policy.retry,
        delay_schedule_ms: policy.retry.delay_schedule_ms(),
        allowed_senders: policy.allowed_senders.clone(),
        launch,
        launch_executable: launch_executable(policy, agent)
            .or_else(|| adapter_launcher(policy, agent)),
        session: Some(policy.resume),
    }
}
