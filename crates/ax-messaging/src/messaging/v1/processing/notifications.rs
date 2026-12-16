//! Mailbox discovery and durable notification tracking.

use super::super::host::V1MessagingHost;
use super::super::local::LocalAgent;
use super::super::message::Destination;
use super::super::records::{
    Attempt, MailboxKey, MailboxRun, Processing, ProcessingState, Record, SessionReference,
};
use super::super::store::{DuePageFilter, Transaction};
use super::DUE_SCAN_LIMIT;
use crate::messaging::keys::PublicKey;
use anyhow::Result;
use std::collections::BTreeSet;

impl V1MessagingHost {
    /// Mailboxes with an owned generation, or with due pending/retry-wait work
    /// for an active local registration. The startup flag does not gate
    /// discovery: a mailbox with a live attached session must be told about
    /// new mail even while launching is disabled — the claim path applies the
    /// policy where launches are decided. Discovery walks the active local
    /// registrations rather than stored policies, because a registered
    /// mailbox without a stored policy (the default until the owner enables
    /// processing) still delivers fetch notices to a live session; walking
    /// policies alone would strand its mail silently. Each probe is one
    /// indexed existence query: a pass is bounded by the registration set,
    /// never by retained messages.
    pub(crate) async fn due_mailboxes(&self, now: u64) -> Result<Vec<MailboxKey>> {
        let mut mailboxes = BTreeSet::new();
        for run in self.store().active_runs().await? {
            mailboxes.insert(run.mailbox);
        }
        for local in self.store().list::<LocalAgent>().await? {
            if !local.active || local.node != self.node() {
                continue;
            }
            let mailbox = MailboxKey {
                node: local.node,
                agent: local.agent,
            };
            if self
                .store()
                .due_processing_for(mailbox, now, 1, DuePageFilter::All)
                .await?
                .is_empty()
            {
                continue;
            }
            mailboxes.insert(mailbox);
        }
        Ok(mailboxes.into_iter().collect())
    }

    /// Load the retained record that serializes a mailbox’s automatic work.
    pub async fn mailbox_run(&self, mailbox: MailboxKey) -> Result<Option<MailboxRun>> {
        self.store().get::<MailboxRun>(&mailbox.storage_id()).await
    }

    /// Look up one automatic attempt by its exact identifier.
    pub async fn attempt_record(&self, attempt_id: &str) -> Result<Option<Attempt>> {
        self.store().get::<Attempt>(attempt_id).await
    }

    /// Due pending or retry-wait messages for a mailbox that the given live
    /// session has not yet been told about. Rows notified to a different
    /// session still appear, so a replacement session is told again about mail
    /// its predecessor received a notice for; rows notified to this session
    /// never appear, so the notice branch stays bounded and quiet between
    /// deliveries. The exclusion is in the SQL, not a post-filter, so notified
    /// rows cannot fill the bounded due page and hide newer unnotified work. A
    /// retry-wait message is included: plain fetch completes any active state,
    /// so the live session can pick it up the same way, and leaving it out
    /// would starve it while the session stays reachable (the notice branch
    /// returns before the claim pass runs).
    pub(crate) async fn unnotified_pending(
        &self,
        mailbox: MailboxKey,
        now: u64,
        session: &SessionReference,
    ) -> Result<Vec<String>> {
        let mut messages = Vec::new();
        for processing in self
            .store()
            .due_processing_for(
                mailbox,
                now,
                DUE_SCAN_LIMIT,
                DuePageFilter::UnnotifiedFor(session.clone()),
            )
            .await?
        {
            if processing.state == ProcessingState::Pending
                || processing.state == ProcessingState::RetryWait
            {
                messages.push(processing.message_id);
            }
        }
        Ok(messages)
    }

    /// The newest due pending or retry-wait message that no session was told
    /// about, if any. Message IDs are ULIDs, so the greatest ID is the most
    /// recent. The mailbox offer compares it with the last message it acted
    /// on, so only arriving mail can start another offer pass.
    pub(crate) async fn newest_unnotified(
        &self,
        mailbox: MailboxKey,
        now: u64,
    ) -> Result<Option<String>> {
        Ok(self
            .store()
            .due_processing_for(mailbox, now, DUE_SCAN_LIMIT, DuePageFilter::Unnotified)
            .await?
            .into_iter()
            .map(|processing| processing.message_id)
            .max())
    }

    /// Waiting messages a fresh attachment has not been told about yet,
    /// resolved from the attach result's harness/session fields. Setup prints
    /// these ids so the just-attached session can fetch them before the next
    /// notice round; the same bounded unnotified page the live-session notice
    /// uses keeps the report consistent with what the daemon is about to
    /// deliver. Harness-agnostic: built-in Claude and Codex attachments both
    /// flow through it.
    pub(crate) async fn attach_pending_ids(
        &self,
        agent: PublicKey,
        harness: &str,
        session_id: &str,
        workspace: &str,
        now: u64,
    ) -> Result<Vec<String>> {
        let reference = SessionReference {
            harness: harness.to_owned(),
            session_id: session_id.to_owned(),
            workspace: workspace.to_owned(),
        };
        self.unnotified_pending(
            MailboxKey {
                node: self.node(),
                agent,
            },
            now,
            &reference,
        )
        .await
    }

    /// Record that the given live session received fetch notices for these
    /// messages. Written only after the notices were delivered: a crash
    /// between delivery and this commit repeats a notice that names the same
    /// message id, which the receiver tolerates. A message that left `Pending`
    /// or `RetryWait` meanwhile is left untouched. No event is emitted — a
    /// notice is not a processing transition.
    pub(crate) async fn mark_notified(
        &self,
        mailbox: MailboxKey,
        message_ids: &[String],
        now: u64,
        session: &SessionReference,
    ) -> Result<()> {
        let _guard = self.operation_guard().await;
        let mut transaction = Transaction::new();
        let mut marked = false;
        for message_id in message_ids {
            let Some(mut processing) = self.store().get::<Processing>(message_id).await? else {
                continue;
            };
            let notifiable = processing.state == ProcessingState::Pending
                || processing.state == ProcessingState::RetryWait;
            if processing.recipient
                != (Destination::Mailbox {
                    node: mailbox.node,
                    agent: mailbox.agent,
                })
                || !notifiable
            {
                continue;
            }
            processing.notified_at_ms = Some(now);
            processing.notified_session = Some(session.storage_key());
            processing.validate()?;
            transaction.put(&processing)?;
            marked = true;
        }
        if marked {
            self.store().commit(transaction).await?;
        }
        Ok(())
    }
}
