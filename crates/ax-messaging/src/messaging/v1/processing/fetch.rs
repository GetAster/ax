//! Attempt-scoped pickup and delivery attribution.

use super::super::events::EventPayload;
use super::super::host::{V1MessagingHost, into_v1, message_of, principal_scope};
use super::super::local::LocalFetchRequest;
use super::super::message::Destination;
use super::super::records::{
    Attempt, FetchAttribution, MailboxRun, ProcessingState, RECORD_SCHEMA_VERSION, Record,
};
use super::super::rpc::{FetchedMessage, V1Result};
use super::super::store::Transaction;
use super::event;
use anyhow::{Result, anyhow, ensure};

impl V1MessagingHost {
    /// Proposed local interface: recipient pickup attributed to a supervised
    /// attempt. The message must belong to the named active attempt and its
    /// mailbox generation. The first pickup receipt is written only once;
    /// later retries record attribution without rewriting it. Attributed
    /// pickup does not finish processing: the attempt keeps ownership until
    /// its process outcome or a final/no-action disposition decides the
    /// message.
    pub(crate) async fn fetch_attempt_local(
        &self,
        request: LocalFetchRequest,
        attempt_id: &str,
    ) -> V1Result<FetchedMessage> {
        self.fetch_attempt_local_inner(request, attempt_id)
            .await
            .map_err(into_v1)
    }

    async fn fetch_attempt_local_inner(
        &self,
        request: LocalFetchRequest,
        attempt_id: &str,
    ) -> Result<FetchedMessage> {
        let payload = request.authenticate()?;
        let _guard = self.operation_guard().await;
        let attempt = self
            .store()
            .get::<Attempt>(attempt_id)
            .await?
            .ok_or_else(|| anyhow!("unknown supervised attempt"))?;
        let run = self
            .store()
            .get::<MailboxRun>(&attempt.mailbox.storage_id())
            .await?
            .ok_or_else(|| anyhow!("supervised attempt has no mailbox run"))?;
        ensure!(
            run.current_attempt.as_deref() == Some(attempt_id),
            "attempt {attempt_id} is not the mailbox's active run"
        );
        ensure!(
            run.generation == attempt.generation,
            "attempt {attempt_id} does not belong to the current mailbox generation"
        );
        ensure!(
            attempt.messages.iter().any(|id| id == &payload.message_id),
            "message does not belong to the active attempt"
        );
        ensure!(
            attempt.outcome.state.is_active(),
            "attempt {attempt_id} is no longer active"
        );
        let entry = self
            .entry(&payload.message_id)
            .await?
            .ok_or_else(|| anyhow!("unknown message"))?;
        let original = message_of(&entry)?;
        ensure!(
            entry.direction == super::super::records::Direction::Incoming
                && payload.recipient == original.destination
                && payload.target_node == self.node(),
            "local fetch does not bind the retained message and receiving node"
        );
        ensure!(
            original.destination
                == (Destination::Mailbox {
                    node: attempt.mailbox.node,
                    agent: attempt.mailbox.agent,
                }),
            "message does not belong to the attempt mailbox"
        );
        if let Destination::Mailbox { agent, .. } = original.destination {
            self.local_agent_record(agent)
                .await?
                .ok_or_else(|| anyhow!("unknown local agent"))?;
        }
        let mut processing = self.processing(&payload.message_id).await?;
        ensure!(
            processing.state != ProcessingState::Stopped,
            "message cancelled"
        );
        let now = self.now();
        ensure!(now > 0, "clock returned a zero timestamp");
        let scope = principal_scope(original.destination);
        let attribution = FetchAttribution {
            schema_version: RECORD_SCHEMA_VERSION,
            attempt_id: attempt_id.to_owned(),
            message_id: payload.message_id.clone(),
            mailbox: attempt.mailbox,
            generation: attempt.generation,
            fetched_at_ms: now,
        };
        let mut transaction = Transaction::new();
        transaction.put(&attribution)?;
        if !processing.is_delivered() {
            // Pickup is delivery evidence, not a processing outcome. The
            // supervised attempt keeps ownership of the message and
            // settlement decides from the real process outcome; the
            // attempt-scoped attribution is what ties this pickup to that
            // process.
            processing.fetched_at_ms = Some(now);
            processing.validate()?;
            transaction.put(&processing)?;
            transaction.event(event(
                scope,
                &original.id,
                Some(attempt_id),
                EventPayload::MessageFetched,
                now,
            ))?;
        }
        self.store().commit(transaction).await?;
        self.signal_processing();
        let status = self.fetch_status(&entry).await?;
        Ok(FetchedMessage {
            message: entry.envelope.clone(),
            status,
        })
    }

    async fn fetch_status(
        &self,
        entry: &super::super::records::ConversationEntry,
    ) -> Result<super::super::rpc::MessageStatus> {
        self.status_of(entry).await
    }
}
