//! Cancellation transitions and retained cancellation records.

use super::*;

impl V1MessagingHost {
    /// Cancel transport delivery and further automatic processing. A repeated
    /// cancel is idempotent. A cancel that arrives before the message is
    /// retained so a delayed submission cannot revive it; a fetched or
    /// terminal message is rejected.
    pub(crate) async fn cancel(
        &self,
        peer: PublicKey,
        request: CancelRequest,
    ) -> V1Result<CancelResult> {
        self.cancel_inner(peer, request).await.map_err(into_v1)
    }

    async fn cancel_inner(&self, peer: PublicKey, request: CancelRequest) -> Result<CancelResult> {
        let claimed: CancelPayload = serde_json::from_slice(request.request.payload_bytes())
            .map_err(|error| V1Error::rejected(anyhow!("cancel payload: {error}")))?;
        let verified = request
            .request
            .authenticate(claimed.actor.key())
            .map_err(V1Error::rejected)?;
        let payload = verified.payload();
        let _guard = self.0.operation.lock().await;
        let Some(entry) = self
            .entry(&payload.message_id)
            .await
            .map_err(V1Error::rejected)?
        else {
            return self.pending_cancellation_locked(peer, payload).await;
        };
        let original = message_of(&entry).map_err(V1Error::rejected)?;
        ensure!(
            entry.direction == Direction::Incoming
                && payload.conversation_id == original.conversation_id
                && payload.actor == original.author
                && payload.origin_node == original.origin_node
                && payload.origin_node == peer
                && payload.destination == original.destination
                && payload.target_node == self.0.node,
            "cancel request does not bind the retained message and transport caller"
        );

        let mut processing = self
            .processing(&payload.message_id)
            .await
            .map_err(V1Error::rejected)?;
        // Pickup is a delivery fact and cannot be cancelled, whether or not
        // processing was later stopped for another reason.
        if processing.is_delivered() {
            return Err(V1Error::rejected(anyhow!(Self::CANCEL_ALREADY_DELIVERED)).into());
        }
        if processing.state == ProcessingState::Stopped {
            return Ok(CancelResult {
                message_id: payload.message_id.clone(),
                accepted: false,
                state: TransportState::Cancelled,
            });
        }
        // The cancellation record is the stopped processing state; the
        // scheduler reconciles any active attempt before it may launch again.
        processing.state = ProcessingState::Stopped;
        processing.terminal_reason = Some(FinishedReason::ExplicitCancel);
        processing.next_due_ms = None;
        processing.held_reason = None;
        processing.held_detail = None;
        let now = self.now();
        ensure!(now > 0, "clock returned a zero timestamp");
        let scope = principal_scope(original.destination);
        let mut transaction = Transaction::new();
        transaction.put(&processing).map_err(V1Error::rejected)?;
        transaction
            .event(self.event(
                scope,
                &payload.message_id,
                EventPayload::MessageCancelled {
                    reason: payload.reason.clone(),
                },
                now,
            ))
            .map_err(V1Error::rejected)?;
        transaction
            .event(self.event(
                scope,
                &payload.message_id,
                EventPayload::ProcessingChanged {
                    state: ProcessingState::Stopped,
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
        // A sender cancel may leave a supervised run without a live member;
        // the scheduler reconciles that from durable state.
        self.signal_processing();
        Ok(CancelResult {
            message_id: payload.message_id.clone(),
            accepted: true,
            state: TransportState::Cancelled,
        })
    }

    /// Retain an authenticated cancellation for a message this host has not
    /// accepted. The delayed submission that might follow is refused by the
    /// acceptance path, so it cannot revive cancelled work; repeating the
    /// identical cancellation is idempotent. The caller holds the operation
    /// lock, and the signature plus origin-node transport binding are the
    /// authority (there is no retained message to compare against yet).
    async fn pending_cancellation_locked(
        &self,
        peer: PublicKey,
        payload: &CancelPayload,
    ) -> Result<CancelResult> {
        ensure!(
            payload.origin_node == peer && payload.target_node == self.0.node,
            "cancel request does not bind the receiving node and transport caller"
        );
        if let Some(existing) = self
            .0
            .store
            .get::<PendingCancellation>(&payload.message_id)
            .await?
        {
            ensure!(
                existing.conversation_id == payload.conversation_id
                    && existing.author == payload.actor
                    && existing.origin_node == payload.origin_node
                    && existing.destination == payload.destination
                    && existing.target_node == payload.target_node,
                "cancellation conflicts with the retained cancellation record"
            );
            return Ok(CancelResult {
                message_id: payload.message_id.clone(),
                accepted: false,
                state: TransportState::Cancelled,
            });
        }
        let now = self.now();
        ensure!(now > 0, "clock returned a zero timestamp");
        let pending = PendingCancellation {
            schema_version: RECORD_SCHEMA_VERSION,
            message_id: payload.message_id.clone(),
            conversation_id: payload.conversation_id.clone(),
            author: payload.actor,
            origin_node: payload.origin_node,
            destination: payload.destination,
            target_node: payload.target_node,
            created_at_ms: now,
        };
        pending.validate().map_err(V1Error::rejected)?;
        let mut transaction = Transaction::new();
        transaction.create(&pending).map_err(V1Error::rejected)?;
        self.0
            .store
            .commit(transaction)
            .await
            .map_err(V1Error::rejected)?;
        Ok(CancelResult {
            message_id: payload.message_id.clone(),
            accepted: true,
            state: TransportState::Cancelled,
        })
    }

    /// The destination's definitive refusal of a cancellation for a message it
    /// already delivered. The exact text is shared with the sender's cancel
    /// client so this outcome is never collapsed into a retryable failure.
    pub(crate) const CANCEL_ALREADY_DELIVERED: &str = "message is already fetched or terminal";

    /// The destination's permanent refusal of a new envelope addressed to a
    /// mailbox whose registration was removed. The exact text is shared with
    /// the sender's send client so a terminal refusal is never collapsed into
    /// a retryable transport failure: `register_agent` refuses to revive a
    /// tombstone, so retrying the same envelope cannot change the answer.
    pub const SEND_MAILBOX_UNAVAILABLE: &str = "destination mailbox is not an active local agent";

    /// The concrete missing contract for peer pickup: the v1 `FetchRequest`
    /// carries no recipient signature, so transport admission alone cannot
    /// prove mailbox authority. Kept as one constant so the refusal names the
    /// same contract everywhere it surfaces.
    pub(crate) const REMOTE_FETCH_UNAVAILABLE: &str = "remote fetch is unavailable: the v1 peer contract has no recipient-signed fetch request binding the message ID, conversation ID, destination and receiving node; transport admission does not prove possession of the destination's recipient key, so only the local recipient-signed fetch records pickup";

    /// The answer a fetch of a cleared message gets: the cleared terminal
    /// outcome, never the message text. Clearing is never a pickup.
    pub(crate) const FETCH_CLEARED: &str = "message was cleared before pickup";

    /// Proposed local interface: cancel an outgoing message, or a message
    /// this node received from its own origin. A cancellation committed before
    /// any possible submission is terminal; after that point the destination's
    /// acceptance is unknown, so the request is retained and reported as
    /// pending rather than claiming delivery stopped. Cancelling an incoming
    /// message that originated on another node needs the peer control channel
    /// and is rejected rather than silently dropped.
    pub(crate) async fn cancel_local(
        &self,
        request: Signed<CancelPayload>,
    ) -> V1Result<LocalStatus> {
        self.cancel_local_inner(request).await.map_err(into_v1)
    }

    async fn cancel_local_inner(&self, request: Signed<CancelPayload>) -> Result<LocalStatus> {
        let claimed: CancelPayload = serde_json::from_slice(request.payload_bytes())
            .map_err(|error| V1Error::rejected(anyhow!("cancel payload: {error}")))?;
        let verified = request
            .authenticate(claimed.actor.key())
            .map_err(V1Error::rejected)?;
        let payload = verified.payload().clone();
        payload.validate().map_err(V1Error::rejected)?;
        let entry =
            self.entry(&payload.message_id)
                .await?
                .ok_or_else(|| V1Error::UnknownMessage {
                    message_id: payload.message_id.clone(),
                })?;
        let message = message_of(&entry)?;
        ensure!(
            payload.conversation_id == message.conversation_id
                && payload.actor == message.author
                && payload.origin_node == message.origin_node
                && payload.destination == message.destination,
            "cancel does not bind the retained message"
        );
        match entry.direction {
            Direction::Incoming => {
                ensure!(
                    payload.target_node == self.0.node,
                    "cancel targets another receiving node"
                );
                ensure!(
                    message.origin_node == self.0.node,
                    "a message can be cancelled only on its origin node"
                );
                self.cancel_inner(self.0.node, CancelRequest { request })
                    .await?;
            }
            Direction::Outgoing => {
                match message.author {
                    Author::Root(root) => {
                        ensure!(root == self.0.root, "owner identity is not trusted")
                    }
                    Author::Agent(agent) => {
                        self.local_agent(agent)
                            .await
                            .map_err(|error| anyhow!("{error}"))?;
                    }
                }
                let _guard = self.0.operation.lock().await;
                let mut outgoing = self
                    .0
                    .store
                    .get::<OutgoingState>(&payload.message_id)
                    .await?
                    .ok_or_else(|| anyhow!("outgoing state is missing"))?;
                // Cancellation competes with forwarding. Before any
                // submission the cancellation completes locally and terminally.
                // Once a submission may have crossed the RPC boundary — or the
                // destination reported durable acceptance — the cancellation
                // is retained as pending instead of claiming delivery was
                // stopped: a forwarded receipt is durable acceptance that a
                // pre-pickup cancellation can still retract, a repeated cancel
                // is idempotent, and an expired window still discloses
                // uncertain acceptance. The forwarder dials the destination to
                // deliver the retained request, so cancelling an accepted
                // message is never a silent no-op.
                if matches!(
                    outgoing.state,
                    OutgoingStateKind::Cancelled | OutgoingStateKind::CancelPending
                ) {
                    drop(_guard);
                    return self.local_status_inner(&payload.message_id).await;
                }
                let now = self.now();
                ensure!(now > 0, "clock returned a zero timestamp");
                let terminal = match outgoing.state {
                    OutgoingStateKind::Retained => {
                        outgoing.state = OutgoingStateKind::Cancelled;
                        // A row returned to `Retained` by an update-required
                        // refusal still carries that obstacle; the terminal
                        // record must not (the validator rejects it, and the
                        // obstacle no longer describes anything). The
                        // Submitting/Unaccepted/Forwarded arm below needs no
                        // clear: begin_submission already dropped it, and an
                        // accepted row never carries it.
                        outgoing.blocked = None;
                        true
                    }
                    OutgoingStateKind::Submitting
                    | OutgoingStateKind::Unaccepted
                    | OutgoingStateKind::Forwarded => {
                        outgoing.state = OutgoingStateKind::CancelPending;
                        // The cancellation's delivery window starts now, not
                        // at the message's retention anchor: an accepted
                        // message cancelled near or after its payload window
                        // still gets a fresh window to deliver the
                        // cancellation instead of settling as unaccepted on
                        // the first failed attempt.
                        outgoing.cancel_pending_at_ms = Some(now);
                        false
                    }
                    OutgoingStateKind::Cancelled | OutgoingStateKind::CancelPending => {
                        unreachable!("handled above")
                    }
                };
                outgoing.cancel = Some(request);
                outgoing.updated_at_ms = now;
                let scope = author_scope(&message);
                let mut transaction = Transaction::new();
                transaction.put(&outgoing).map_err(V1Error::rejected)?;
                if terminal {
                    transaction
                        .event(self.event(
                            scope,
                            &payload.message_id,
                            EventPayload::MessageCancelled {
                                reason: payload.reason.clone(),
                            },
                            now,
                        ))
                        .map_err(V1Error::rejected)?;
                }
                self.0
                    .store
                    .commit(transaction)
                    .await
                    .map_err(V1Error::rejected)?;
                // The forwarder re-reads the record under the host lock before
                // every send, so this hint only shortens the skip.
                self.signal_forwarding();
            }
        }
        self.local_status_inner(&payload.message_id).await
    }
}
