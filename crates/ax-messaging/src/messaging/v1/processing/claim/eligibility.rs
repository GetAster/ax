//! Select the due work that can enter a new supervised attempt.

use anyhow::Result;

use crate::messaging::v1::{
    adapters::AdapterRegistry,
    host::{V1MessagingHost, message_of},
    message::Message,
    records::{Direction, HeldReason, MailboxKey, MailboxPolicy, Processing, TerminalDisposition},
    store::DuePageFilter,
};

use super::super::{
    DUE_SCAN_LIMIT, MAX_AUTOMATIC_REPLY_DEPTH, MAX_PROCESSING_BATCH, sender_allowed,
    settle::budget_expired,
};

pub(super) struct DueWork {
    pub(super) eligible: Vec<Processing>,
    pub(super) holds: Vec<(Processing, HeldReason, String)>,
}

impl V1MessagingHost {
    /// Filter and order the due page while the caller holds the host operation lock.
    pub(super) async fn select_due_work(
        &self,
        mailbox: MailboxKey,
        policy: &MailboxPolicy,
        adapters: &AdapterRegistry,
        harness: &str,
        now: u64,
    ) -> Result<DueWork> {
        let due = self
            .store()
            .due_processing_for(mailbox, now, DUE_SCAN_LIMIT, DuePageFilter::All)
            .await?;
        let mut eligible = Vec::new();
        // Every claim-pass hold carries its local reason line.
        let mut holds: Vec<(Processing, HeldReason, String)> = Vec::new();
        for mut processing in due {
            let Some(entry) = self.entry(&processing.message_id).await? else {
                holds.push((
                    processing,
                    HeldReason::PreparationFailed,
                    "the message is not retained on this host, so no launch can be prepared".into(),
                ));
                continue;
            };
            if entry.direction != Direction::Incoming {
                continue;
            }
            let message = message_of(&entry)?;
            if message.destination != processing.recipient {
                holds.push((
                    processing,
                    HeldReason::PreparationFailed,
                    "the retained message names a different destination than this mailbox".into(),
                ));
                continue;
            }
            if self
                .store()
                .get::<TerminalDisposition>(&processing.message_id)
                .await?
                .is_some()
            {
                // A terminal disposition already suppresses the next attempt;
                // the processing record itself should already be finished.
                continue;
            }
            if let Err(error) = adapters.availability(harness) {
                // Only a locally registered adapter can process this mailbox.
                // Never substitute another harness or a generic command.
                holds.push((processing, HeldReason::AdapterUnavailable, error.diagnostic));
                continue;
            }
            if !sender_allowed(policy, &message) {
                holds.push((
                    processing,
                    HeldReason::SenderNotAllowed,
                    "the mailbox's allowed senders do not include this message's author; \
                     add the author to allowed_senders and rerun `ax admin processing enable`"
                        .into(),
                ));
                continue;
            }
            if processing.attempt_count >= policy.retry.max_attempts {
                let detail = format!(
                    "all {} processing attempts for this message are spent; \
                     it is not launched again automatically",
                    policy.retry.max_attempts
                );
                holds.push((processing, HeldReason::AttemptsExhausted, detail));
                continue;
            }
            if budget_expired(&processing, &policy.retry, now, now) {
                holds.push((
                    processing,
                    HeldReason::RetryBudgetExhausted,
                    "the retry time budget for this message expired before another attempt \
                     could start"
                        .into(),
                ));
                continue;
            }
            if self.automatic_depth(&message).await?.is_none() {
                holds.push((
                    processing,
                    HeldReason::ReplyChainLimit,
                    format!(
                        "the automatic reply chain is longer than {MAX_AUTOMATIC_REPLY_DEPTH} \
                         replies, or an earlier message in it is not retained here"
                    ),
                ));
                continue;
            }
            processing.held_reason = None;
            processing.held_detail = None;
            eligible.push(processing);
        }

        eligible.sort_by(|left, right| {
            left.first_eligible_ms
                .cmp(&right.first_eligible_ms)
                .then_with(|| left.message_id.cmp(&right.message_id))
        });
        eligible.truncate(MAX_PROCESSING_BATCH);

        Ok(DueWork { eligible, holds })
    }

    /// Reply depth from the initiating message, or `None` when the chain
    /// exceeds the automatic limit or a parent is not retained. A missing
    /// parent is held rather than guessed.
    async fn automatic_depth(&self, message: &Message) -> Result<Option<u32>> {
        let mut depth = 0u32;
        let mut current = message.clone();
        loop {
            let Some(parent) = current.parent_id.clone() else {
                return Ok(Some(depth));
            };
            depth = depth.saturating_add(1);
            if depth > MAX_AUTOMATIC_REPLY_DEPTH {
                return Ok(None);
            }
            let Some(entry) = self.entry(&parent).await? else {
                return Ok(None);
            };
            current = message_of(&entry)?;
            if current.conversation_id != message.conversation_id {
                return Ok(None);
            }
        }
    }
}
