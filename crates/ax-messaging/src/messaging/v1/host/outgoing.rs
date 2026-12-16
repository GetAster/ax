//! Retained outgoing messages, forwarding and retry transitions.

use super::*;

impl V1MessagingHost {
    /// The exact signed envelope to submit, after durably recording that a
    /// submission may now leave this node.
    ///
    /// The transition to `Submitting` commits before the caller reaches the
    /// network. From that point on the sender cannot claim the message is
    /// still local: a lost receipt may hide durable acceptance. A retry reuses
    /// the same envelope, which the destination accepts idempotently, so a
    /// successful retry reconciles the uncertainty.
    ///
    /// The check runs under the host operation lock, which is the same lock a
    /// local cancellation takes, so a cancellation or expiry committed before
    /// this call is observed and yields `None`. The lock is not held across
    /// the network send; if a cancellation commits while the send is in flight
    /// and the destination still accepts, the receipt transition records the
    /// acceptance and keeps the cancellation request (see
    /// [`Self::mark_forwarded`]).
    pub(crate) async fn begin_submission(
        &self,
        id: &str,
        now: u64,
    ) -> V1Result<Option<Signed<Message>>> {
        self.begin_submission_inner(id, now).await.map_err(into_v1)
    }

    async fn begin_submission_inner(&self, id: &str, now: u64) -> Result<Option<Signed<Message>>> {
        ensure!(now > 0, "clock returned a zero timestamp");
        let _guard = self.0.operation.lock().await;
        let Some(mut outgoing) = self.0.store.get::<OutgoingState>(id).await? else {
            return Ok(None);
        };
        match outgoing.state {
            OutgoingStateKind::Retained => {
                let Some(entry) = self.entry(id).await? else {
                    return Ok(None);
                };
                outgoing.state = OutgoingStateKind::Submitting;
                outgoing.blocked = None;
                outgoing.updated_at_ms = now;
                outgoing.validate().map_err(V1Error::rejected)?;
                let mut transaction = Transaction::new();
                transaction.put(&outgoing).map_err(V1Error::rejected)?;
                self.0
                    .store
                    .commit(transaction)
                    .await
                    .map_err(V1Error::rejected)?;
                Ok(Some(entry.envelope))
            }
            OutgoingStateKind::Submitting => Ok(self.entry(id).await?.map(|entry| entry.envelope)),
            OutgoingStateKind::Forwarded
            | OutgoingStateKind::Unaccepted
            | OutgoingStateKind::Cancelled
            | OutgoingStateKind::CancelPending => Ok(None),
        }
    }

    /// Commit durable acceptance by the destination host.
    ///
    /// Returns `false` without changing anything when the record is already
    /// forwarded. `Submitting` records accept the receipt that reconciles
    /// their uncertainty, and an `Unaccepted` record may still become
    /// `Forwarded`: a send started inside the window can be accepted after it
    /// expired. A receipt that arrives after the author's cancellation
    /// committed also wins: durable destination acceptance cannot be
    /// retracted, the owner status must show it, and the cancellation request
    /// stays on the record.
    pub(crate) async fn mark_forwarded(
        &self,
        id: &str,
        receipt: SendReceipt,
        now: u64,
    ) -> V1Result<bool> {
        self.mark_forwarded_inner(id, receipt, now)
            .await
            .map_err(into_v1)
    }

    async fn mark_forwarded_inner(&self, id: &str, receipt: SendReceipt, now: u64) -> Result<bool> {
        ensure!(now > 0, "clock returned a zero timestamp");
        ensure!(
            receipt.message_id == id,
            "forwarding receipt names another message"
        );
        let _guard = self.0.operation.lock().await;
        let Some(mut outgoing) = self.0.store.get::<OutgoingState>(id).await? else {
            return Ok(false);
        };
        match outgoing.state {
            OutgoingStateKind::Retained
            | OutgoingStateKind::Submitting
            | OutgoingStateKind::Unaccepted => {}
            OutgoingStateKind::Forwarded => return Ok(false),
            OutgoingStateKind::Cancelled | OutgoingStateKind::CancelPending => {
                // The receipt is the destination's durable acceptance and is
                // not retracted by the author's local cancellation; the status
                // must show acceptance. The cancellation request stays on the
                // record, so the cancel audit is preserved against a delayed
                // submit.
                tracing::warn!(
                    target: "ax::messaging",
                    message_id = %id,
                    state = ?receipt.state,
                    "destination accepted a message after its cancellation committed"
                );
            }
        }
        outgoing.state = OutgoingStateKind::Forwarded;
        outgoing.receipt = Some(receipt);
        outgoing.blocked = None;
        outgoing.updated_at_ms = now;
        outgoing.validate().map_err(V1Error::rejected)?;
        let mut transaction = Transaction::new();
        transaction.put(&outgoing).map_err(V1Error::rejected)?;
        self.0
            .store
            .commit(transaction)
            .await
            .map_err(V1Error::rejected)?;
        Ok(true)
    }

    /// Commit the terminal expiry of the forwarding window. The signed
    /// envelope and every other retained record stay; only the sender-side
    /// state becomes `Unaccepted`. A row whose submission may have crossed the
    /// boundary expires the same way: expiry never claims non-delivery. A
    /// cancellation that was never acknowledged expires with its signed
    /// request retained on the record.
    pub(crate) async fn mark_unaccepted(&self, id: &str, now: u64) -> V1Result<bool> {
        self.mark_unaccepted_inner(id, now).await.map_err(into_v1)
    }

    async fn mark_unaccepted_inner(&self, id: &str, now: u64) -> Result<bool> {
        ensure!(now > 0, "clock returned a zero timestamp");
        let _guard = self.0.operation.lock().await;
        let Some(mut outgoing) = self.0.store.get::<OutgoingState>(id).await? else {
            return Ok(false);
        };
        if !matches!(
            outgoing.state,
            OutgoingStateKind::Retained
                | OutgoingStateKind::Submitting
                | OutgoingStateKind::CancelPending
        ) {
            return Ok(false);
        }
        let entry = self
            .entry(id)
            .await?
            .ok_or_else(|| anyhow!("outgoing message entry is missing"))?;
        let message = message_of(&entry)?;
        ensure!(
            now >= forwarding_deadline(outgoing.retained_at_ms, &message),
            "forwarding window has not expired"
        );
        outgoing.state = OutgoingStateKind::Unaccepted;
        outgoing.blocked = None;
        outgoing.updated_at_ms = now;
        outgoing.validate().map_err(V1Error::rejected)?;
        let mut transaction = Transaction::new();
        transaction.put(&outgoing).map_err(V1Error::rejected)?;
        self.0
            .store
            .commit(transaction)
            .await
            .map_err(V1Error::rejected)?;
        Ok(true)
    }

    /// Commit the destination's acknowledgement that a pending cancellation
    /// was applied. Only a `CancelPending` row changes; a receipt or a local
    /// expiry that already settled the row wins. The signed request stays on
    /// the terminal record as the cancel audit.
    pub(crate) async fn mark_cancel_confirmed(&self, id: &str, now: u64) -> V1Result<bool> {
        self.mark_cancel_confirmed_inner(id, now)
            .await
            .map_err(into_v1)
    }

    async fn mark_cancel_confirmed_inner(&self, id: &str, now: u64) -> Result<bool> {
        ensure!(now > 0, "clock returned a zero timestamp");
        let _guard = self.0.operation.lock().await;
        let Some(mut outgoing) = self.0.store.get::<OutgoingState>(id).await? else {
            return Ok(false);
        };
        if outgoing.state != OutgoingStateKind::CancelPending {
            return Ok(false);
        }
        outgoing.state = OutgoingStateKind::Cancelled;
        outgoing.updated_at_ms = now;
        outgoing.validate().map_err(V1Error::rejected)?;
        let mut transaction = Transaction::new();
        transaction.put(&outgoing).map_err(V1Error::rejected)?;
        if let Some(entry) = self.entry(id).await?
            && let Ok(message) = message_of(&entry)
        {
            let reason = outgoing
                .cancel
                .as_ref()
                .and_then(|signed| {
                    serde_json::from_slice::<CancelPayload>(signed.payload_bytes()).ok()
                })
                .and_then(|payload| payload.reason);
            transaction
                .event(self.event(
                    author_scope(&message),
                    id,
                    EventPayload::MessageCancelled { reason },
                    now,
                ))
                .map_err(V1Error::rejected)?;
        }
        self.0
            .store
            .commit(transaction)
            .await
            .map_err(V1Error::rejected)?;
        Ok(true)
    }

    /// Settle a `CancelPending` row the destination refused because the
    /// message was already delivered. Durable acceptance cannot be retracted,
    /// so the row becomes `Forwarded` with the destination's fetched transport
    /// state; the signed cancellation stays as the audit and the refusal is
    /// recorded as a bounded terminal reason. The row is never reported
    /// `Cancelled` for a fetched message.
    pub(crate) async fn mark_cancel_refused_delivered(&self, id: &str, now: u64) -> V1Result<bool> {
        self.mark_cancel_refused_delivered_inner(id, now)
            .await
            .map_err(into_v1)
    }

    async fn mark_cancel_refused_delivered_inner(&self, id: &str, now: u64) -> Result<bool> {
        ensure!(now > 0, "clock returned a zero timestamp");
        let _guard = self.0.operation.lock().await;
        let Some(mut outgoing) = self.0.store.get::<OutgoingState>(id).await? else {
            return Ok(false);
        };
        if outgoing.state != OutgoingStateKind::CancelPending {
            return Ok(false);
        }
        outgoing.state = OutgoingStateKind::Forwarded;
        outgoing.receipt = Some(SendReceipt {
            message_id: id.to_owned(),
            state: TransportState::Fetched,
        });
        outgoing.blocked = None;
        outgoing.terminal_reason = Some(crate::messaging::v1::sessions::bounded_diagnostic(
            "the destination reports the message is already fetched or terminal; the cancellation was not applied",
        ));
        outgoing.updated_at_ms = now;
        outgoing.validate().map_err(V1Error::rejected)?;
        let mut transaction = Transaction::new();
        transaction.put(&outgoing).map_err(V1Error::rejected)?;
        self.0
            .store
            .commit(transaction)
            .await
            .map_err(V1Error::rejected)?;
        Ok(true)
    }

    /// Settle a `CancelPending` row whose retained envelope is missing or
    /// unreadable. The message can neither be forwarded nor cancelled, its
    /// acceptance is unknown, and the sender's transfer responsibility ends
    /// here: the row becomes `Unaccepted` with the signed request and a
    /// bounded diagnostic retained instead of parking forever.
    pub(crate) async fn mark_cancel_unsettled(
        &self,
        id: &str,
        reason: &str,
        now: u64,
    ) -> V1Result<bool> {
        self.mark_cancel_unsettled_inner(id, reason, now)
            .await
            .map_err(into_v1)
    }

    async fn mark_cancel_unsettled_inner(&self, id: &str, reason: &str, now: u64) -> Result<bool> {
        ensure!(now > 0, "clock returned a zero timestamp");
        let _guard = self.0.operation.lock().await;
        let Some(mut outgoing) = self.0.store.get::<OutgoingState>(id).await? else {
            return Ok(false);
        };
        if outgoing.state != OutgoingStateKind::CancelPending {
            return Ok(false);
        }
        outgoing.state = OutgoingStateKind::Unaccepted;
        outgoing.blocked = None;
        outgoing.terminal_reason = Some(crate::messaging::v1::sessions::bounded_diagnostic(reason));
        outgoing.updated_at_ms = now;
        outgoing.validate().map_err(V1Error::rejected)?;
        let mut transaction = Transaction::new();
        transaction.put(&outgoing).map_err(V1Error::rejected)?;
        self.0
            .store
            .commit(transaction)
            .await
            .map_err(V1Error::rejected)?;
        Ok(true)
    }

    /// Reconcile a submission the destination definitively refused before
    /// touching its store. A `Submitting` row returns to `Retained` with the
    /// typed obstacle, so a later attempt can proceed; a `CancelPending` row
    /// becomes terminal `Cancelled`, because the refusal proves the envelope
    /// was never accepted, and the retained cancellation request is complete.
    pub(crate) async fn mark_not_submitted(
        &self,
        id: &str,
        blocked: ForwardingBlocked,
        now: u64,
    ) -> V1Result<bool> {
        self.mark_not_submitted_inner(id, blocked, now)
            .await
            .map_err(into_v1)
    }

    async fn mark_not_submitted_inner(
        &self,
        id: &str,
        blocked: ForwardingBlocked,
        now: u64,
    ) -> Result<bool> {
        ensure!(now > 0, "clock returned a zero timestamp");
        let _guard = self.0.operation.lock().await;
        let Some(mut outgoing) = self.0.store.get::<OutgoingState>(id).await? else {
            return Ok(false);
        };
        match outgoing.state {
            OutgoingStateKind::Submitting => {
                outgoing.state = OutgoingStateKind::Retained;
                outgoing.blocked = Some(blocked);
            }
            OutgoingStateKind::CancelPending => {
                // The destination rejected the submission before accepting
                // anything, so the author's cancellation is now confirmed.
                outgoing.state = OutgoingStateKind::Cancelled;
                outgoing.blocked = None;
            }
            OutgoingStateKind::Retained
            | OutgoingStateKind::Forwarded
            | OutgoingStateKind::Unaccepted
            | OutgoingStateKind::Cancelled => return Ok(false),
        }
        outgoing.updated_at_ms = now;
        outgoing.validate().map_err(V1Error::rejected)?;
        let mut transaction = Transaction::new();
        transaction.put(&outgoing).map_err(V1Error::rejected)?;
        self.0
            .store
            .commit(transaction)
            .await
            .map_err(V1Error::rejected)?;
        Ok(true)
    }

    /// Settle a submission the destination permanently refused before touching
    /// its store. A `Submitting` row becomes terminal `Unaccepted` with the
    /// destination's bounded reason recorded, because retrying the same
    /// envelope cannot change the answer; an `Unaccepted` row that expired
    /// while the refusal was in flight records the same reason. A
    /// `CancelPending` row becomes terminal `Cancelled`: the refusal proves the
    /// envelope was never accepted, so the retained cancellation is complete.
    pub(crate) async fn mark_send_refused(
        &self,
        id: &str,
        reason: &str,
        now: u64,
    ) -> V1Result<bool> {
        self.mark_send_refused_inner(id, reason, now)
            .await
            .map_err(into_v1)
    }

    async fn mark_send_refused_inner(&self, id: &str, reason: &str, now: u64) -> Result<bool> {
        ensure!(now > 0, "clock returned a zero timestamp");
        let _guard = self.0.operation.lock().await;
        let Some(mut outgoing) = self.0.store.get::<OutgoingState>(id).await? else {
            return Ok(false);
        };
        match outgoing.state {
            OutgoingStateKind::Submitting | OutgoingStateKind::Unaccepted => {
                outgoing.state = OutgoingStateKind::Unaccepted;
            }
            OutgoingStateKind::CancelPending => {
                outgoing.state = OutgoingStateKind::Cancelled;
            }
            OutgoingStateKind::Retained
            | OutgoingStateKind::Forwarded
            | OutgoingStateKind::Cancelled => return Ok(false),
        }
        outgoing.blocked = None;
        outgoing.terminal_reason = Some(crate::messaging::v1::sessions::bounded_diagnostic(reason));
        outgoing.updated_at_ms = now;
        outgoing.validate().map_err(V1Error::rejected)?;
        let mut transaction = Transaction::new();
        transaction.put(&outgoing).map_err(V1Error::rejected)?;
        self.0
            .store
            .commit(transaction)
            .await
            .map_err(V1Error::rejected)?;
        Ok(true)
    }

    /// Record a typed forwarding obstacle on a still-queued message. An
    /// identical obstacle is idempotent and commits nothing, so a backoff
    /// retry does not rewrite the record every pass.
    pub(crate) async fn mark_forward_blocked(
        &self,
        id: &str,
        blocked: ForwardingBlocked,
        now: u64,
    ) -> V1Result<bool> {
        self.mark_forward_blocked_inner(id, blocked, now)
            .await
            .map_err(into_v1)
    }

    async fn mark_forward_blocked_inner(
        &self,
        id: &str,
        blocked: ForwardingBlocked,
        now: u64,
    ) -> Result<bool> {
        ensure!(now > 0, "clock returned a zero timestamp");
        let _guard = self.0.operation.lock().await;
        let Some(mut outgoing) = self.0.store.get::<OutgoingState>(id).await? else {
            return Ok(false);
        };
        if outgoing.state != OutgoingStateKind::Retained
            || outgoing.blocked.as_ref() == Some(&blocked)
        {
            return Ok(false);
        }
        outgoing.blocked = Some(blocked);
        outgoing.updated_at_ms = now;
        outgoing.validate().map_err(V1Error::rejected)?;
        let mut transaction = Transaction::new();
        transaction.put(&outgoing).map_err(V1Error::rejected)?;
        self.0
            .store
            .commit(transaction)
            .await
            .map_err(V1Error::rejected)?;
        Ok(true)
    }

    /// Proposed local interface: re-attempt a retained message. Local
    /// acceptance is already complete for incoming entries; a retained
    /// outgoing message is queued for the sender-side forwarder.
    pub(crate) async fn retry_local(&self, id: &str) -> V1Result<LocalRetryResult> {
        self.retry_local_inner(id).await.map_err(into_v1)
    }

    async fn retry_local_inner(&self, id: &str) -> Result<LocalRetryResult> {
        let status = self.local_status_inner(id).await?;
        let outcome = match status.direction {
            LocalDirection::Incoming => LocalRetryOutcome::LocalDelivery,
            LocalDirection::Outgoing => {
                // An `Unaccepted` row is the one dead end retry must not
                // misdescribe. A row without a retained cancellation is
                // re-armed for a fresh forwarding window: the destination's
                // acceptance is idempotent on the exact envelope, so the
                // re-send reconciles a lost receipt rather than duplicating.
                // A row whose cancellation was never acknowledged is not
                // re-sent against that intent.
                if status.state == LocalState::Unaccepted {
                    let rearmed = self.rearm_unaccepted(id).await?;
                    if !rearmed {
                        return Ok(LocalRetryResult {
                            status,
                            outcome: LocalRetryOutcome::CancellationRetained,
                        });
                    }
                    return Ok(LocalRetryResult {
                        status: self.local_status_inner(id).await?,
                        outcome: LocalRetryOutcome::ForwardingDeferred,
                    });
                }
                // A queued outgoing message has no work to re-run here; waking
                // the forwarder makes the operator's retry observable without
                // duplicating the peer transfer on the local path.
                self.signal_forwarding();
                LocalRetryOutcome::ForwardingDeferred
            }
        };
        Ok(LocalRetryResult { status, outcome })
    }

    /// Re-arm an `Unaccepted` outgoing row: the retained envelope returns to
    /// `Retained` with a fresh forwarding window, so the forwarder re-sends
    /// the exact envelope. Returns `false` without changing anything when the
    /// row carries an unacknowledged author cancellation — re-sending against
    /// a recorded cancellation intent would be wrong — or when the row is no
    /// longer `Unaccepted`.
    async fn rearm_unaccepted(&self, id: &str) -> Result<bool> {
        let _guard = self.0.operation.lock().await;
        let Some(mut outgoing) = self.0.store.get::<OutgoingState>(id).await? else {
            return Ok(false);
        };
        if outgoing.state != OutgoingStateKind::Unaccepted || outgoing.cancel.is_some() {
            return Ok(false);
        }
        let now = self.now();
        ensure!(now > 0, "clock returned a zero timestamp");
        outgoing.state = OutgoingStateKind::Retained;
        outgoing.retained_at_ms = now;
        outgoing.updated_at_ms = now;
        outgoing.blocked = None;
        outgoing.validate().map_err(V1Error::rejected)?;
        let mut transaction = Transaction::new();
        transaction.put(&outgoing).map_err(V1Error::rejected)?;
        self.0
            .store
            .commit(transaction)
            .await
            .map_err(V1Error::rejected)?;
        // The forwarder re-reads the record under the host lock before every
        // send, so this hint only shortens the skip.
        self.signal_forwarding();
        Ok(true)
    }
}
