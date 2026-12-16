//! Recipient pickup and durable fetch attribution.

use super::*;

impl V1MessagingHost {
    /// Remote pickup over the peer RPC contract is refused until the peer
    /// contract can carry a recipient-signed request. An authenticated peer is
    /// admitted to the transport, not to the mailbox: its request only repeats
    /// facts the originating sender already knows. Local pickup
    /// ([`Self::fetch_local`]) remains the only operation that records
    /// delivery; setup notices and socket writes never call it either.
    pub(crate) async fn fetch(
        &self,
        peer: PublicKey,
        request: FetchRequest,
    ) -> V1Result<FetchedMessage> {
        self.fetch_inner(peer, request).await.map_err(into_v1)
    }

    async fn fetch_inner(&self, _peer: PublicKey, request: FetchRequest) -> Result<FetchedMessage> {
        request.validate().map_err(V1Error::rejected)?;
        Err(V1Error::rejected(Self::REMOTE_FETCH_UNAVAILABLE).into())
    }

    /// Proposed local interface: agent-key-signed pickup over the local socket.
    /// The payload names the exact retained destination and the receiving node;
    /// the signature is verified against that recipient key before any state
    /// change. This is the only pickup authority: the peer RPC path refuses
    /// requests that cannot carry the recipient's signature.
    pub(crate) async fn fetch_local(&self, request: LocalFetchRequest) -> V1Result<FetchedMessage> {
        self.fetch_local_inner(request).await.map_err(into_v1)
    }

    async fn fetch_local_inner(&self, request: LocalFetchRequest) -> Result<FetchedMessage> {
        let payload = request.authenticate().map_err(V1Error::rejected)?;
        let _guard = self.0.operation.lock().await;
        let entry = self
            .entry(&payload.message_id)
            .await
            .map_err(V1Error::rejected)?
            .ok_or_else(|| V1Error::UnknownMessage {
                message_id: payload.message_id.clone(),
            })?;
        let original = message_of(&entry).map_err(V1Error::rejected)?;
        ensure!(
            entry.direction == Direction::Incoming
                && payload.recipient == original.destination
                && payload.target_node == self.0.node,
            "local fetch does not bind the retained message and receiving node"
        );
        if let Destination::Mailbox { agent, .. } = original.destination {
            self.local_agent(agent)
                .await
                .map_err(|error| anyhow!("{error}"))?;
        }
        self.pickup_locked(&entry).await
    }

    /// Commit recipient pickup for one already-bound incoming entry. The caller
    /// holds the operation lock and has checked the recipient binding.
    async fn pickup_locked(&self, entry: &ConversationEntry) -> Result<FetchedMessage> {
        let original = message_of(entry)?;
        let mut processing = self.processing(&original.id).await?;
        if processing.state == ProcessingState::Stopped {
            return Err(V1Error::rejected(anyhow!("message cancelled")).into());
        }
        // A cleared message answers the cleared terminal outcome, never the
        // text: clearing is not a pickup, and a fetch must not record one.
        if processing.terminal_reason == Some(FinishedReason::Cleared) {
            return Err(V1Error::rejected(anyhow!(Self::FETCH_CLEARED)).into());
        }
        // A first interactive fetch records the durable pickup receipt and
        // finishes processing with the fetched-run reason. A repeated fetch,
        // or a fetch after a terminal disposition, returns the retained
        // message without rewriting state or appending events.
        let fresh = processing.state.is_active();
        if fresh {
            let now = self.now();
            ensure!(now > 0, "clock returned a zero timestamp");
            processing.fetched_at_ms.get_or_insert(now);
            processing.state = ProcessingState::Finished;
            processing.terminal_reason = Some(FinishedReason::FetchedRun);
            processing.next_due_ms = None;
            processing.held_reason = None;
            processing.held_detail = None;
            let scope = principal_scope(original.destination);
            let mut transaction = Transaction::new();
            transaction.put(&processing).map_err(V1Error::rejected)?;
            transaction
                .event(self.event(scope, &original.id, EventPayload::MessageFetched, now))
                .map_err(V1Error::rejected)?;
            transaction
                .event(self.event(
                    scope,
                    &original.id,
                    EventPayload::ProcessingChanged {
                        state: ProcessingState::Finished,
                        next_due_ms: None,
                    },
                    now,
                ))
                .map_err(V1Error::rejected)?;
            self.0
                .store
                .commit(transaction)
                .await
                .map_err(V1Error::rejected)?;
            self.signal_processing();
        }
        let status = self.status_of(entry).await.map_err(V1Error::rejected)?;
        Ok(FetchedMessage {
            message: entry.envelope.clone(),
            status,
        })
    }
}
