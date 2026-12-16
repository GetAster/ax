//! Replies and their signed disposition observations.

use super::*;

impl V1MessagingHost {
    /// Commit one recipient-signed disposition and its optional exact reply.
    /// The disposition, terminal reference, retained operation result, reply
    /// conversation entry, processing transition and events are one
    /// transaction, so a failure writes none of them. A reply whose destination
    /// is this same node is accepted locally in that transaction; a remote
    /// reply is retained for the sender-side forwarder.
    pub(crate) async fn reply(
        &self,
        peer: PublicKey,
        request: ReplyRequest,
    ) -> V1Result<ReplyResult> {
        self.reply_inner(hex::encode(peer.0), request)
            .await
            .map_err(into_v1)
    }

    /// Proposed local interface: commit a reply from the selected recipient.
    /// The signed disposition remains the recipient authority; the local
    /// account only chooses which retained operation result scope is used.
    pub(crate) async fn reply_local(&self, request: ReplyRequest) -> V1Result<ReplyResult> {
        let claimed: DispositionPayload =
            serde_json::from_slice(request.disposition.payload_bytes())
                .map_err(|error| V1Error::rejected(anyhow!("disposition payload: {error}")))?;
        self.reply_inner(hex::encode(claimed.recipient.recipient_key().0), request)
            .await
            .map_err(into_v1)
    }

    async fn reply_inner(&self, caller: String, request: ReplyRequest) -> Result<ReplyResult> {
        let claimed: DispositionPayload =
            serde_json::from_slice(request.disposition.payload_bytes())
                .map_err(|error| V1Error::rejected(anyhow!("disposition payload: {error}")))?;
        let verified = request
            .disposition
            .authenticate(claimed.recipient.recipient_key())
            .map_err(V1Error::rejected)?;
        let disposition = verified.payload().clone();
        self.check_disposition_shape(&disposition)?;

        let request_digest = hex::encode(Sha256::digest(
            serde_json::to_vec(&request).map_err(V1Error::rejected)?,
        ));
        let _guard = self.0.operation.lock().await;

        let entry = self
            .entry(&disposition.message_id)
            .await
            .map_err(V1Error::rejected)?
            .ok_or_else(|| V1Error::UnknownMessage {
                message_id: disposition.message_id.clone(),
            })?;
        let original = message_of(&entry).map_err(V1Error::rejected)?;
        ensure!(
            entry.direction == Direction::Incoming && disposition.recipient == original.destination,
            "disposition does not bind the retained message recipient"
        );

        // Exact operation retries return the retained result; a reused
        // operation ID with changed arguments fails.
        let operation_key = OperationResult::storage_key(&caller, &disposition.operation_id);
        if let Some(retained) = self
            .0
            .store
            .get::<OperationResult>(&operation_key)
            .await
            .map_err(V1Error::rejected)?
        {
            ensure!(
                retained.request_digest == request_digest,
                "operation {} was reused with different arguments",
                disposition.operation_id
            );
            return Ok(serde_json::from_value(retained.result)?);
        }

        // A terminal disposition is written at most once. An identical repeat
        // under a new operation ID returns the original terminal result; a
        // conflicting terminal is rejected. Progress entries remain
        // append-only and never reopen a terminal message.
        let terminal = self
            .0
            .store
            .get::<TerminalDisposition>(&disposition.message_id)
            .await
            .map_err(V1Error::rejected)?;
        let mut processing = self
            .processing(&disposition.message_id)
            .await
            .map_err(V1Error::rejected)?;
        if let Some(terminal) = &terminal {
            let retained = self
                .0
                .store
                .get::<Disposition>(&terminal.disposition_id)
                .await
                .map_err(V1Error::rejected)?
                .ok_or_else(|| V1Error::rejected(anyhow!("terminal disposition is missing")))?;
            if matches!(
                disposition.kind,
                DispositionKind::Final | DispositionKind::NoAction
            ) {
                ensure!(
                    same_terminal(&disposition, &retained),
                    "message already has a different terminal disposition"
                );
                return self.terminal_result(&caller, &retained).await;
            }
        } else {
            // Pickup is required before any disposition, including no-action.
            // The pickup receipt is independent of processing, so an
            // attributed supervised run may still be running. A stopped
            // message never accepts a new terminal disposition.
            let fetched = processing.state != ProcessingState::Stopped && processing.is_delivered();
            if !fetched {
                return Err(V1Error::PickupRequired {
                    message_id: disposition.message_id.clone(),
                    fetch_command: format!("ax messages fetch {}", disposition.message_id),
                }
                .into());
            }
        }

        let result = ReplyResult {
            message_id: disposition.message_id.clone(),
            operation_id: disposition.operation_id.clone(),
            disposition: disposition.kind,
            reply_id: disposition
                .reply
                .as_ref()
                .map(|reply| reply.message_id.clone()),
        };

        // A disposition that names a reply reference must carry exactly that
        // signed reply; a no-action observation never carries a reply body.
        ensure!(
            disposition.reply.is_some() == request.reply.is_some(),
            "disposition reply reference and signed reply disagree"
        );
        // Validate and retain the exact reply envelope before staging writes.
        let reply = match &request.reply {
            Some(envelope) => {
                let message = self
                    .check_reply(&original, &disposition, envelope)
                    .map_err(V1Error::rejected)?;
                Some((envelope.clone(), message))
            }
            None => None,
        };

        let now = self.now();
        ensure!(now > 0, "clock returned a zero timestamp");
        let scope = principal_scope(original.destination);
        let record = Disposition {
            schema_version: RECORD_SCHEMA_VERSION,
            message_id: disposition.message_id.clone(),
            operation_id: disposition.operation_id.clone(),
            recipient: disposition.recipient,
            kind: disposition.kind,
            reason: disposition.reason.clone(),
            reply: disposition.reply.clone(),
            // Retain the exact bytes this transaction authenticated so the
            // original author can receive the signed observation later.
            signed: Some(request.disposition.clone()),
        };
        let mut transaction = Transaction::new();
        transaction.put(&record).map_err(V1Error::rejected)?;
        if terminal.is_none()
            && matches!(
                disposition.kind,
                DispositionKind::Final | DispositionKind::NoAction
            )
        {
            transaction
                .put(&TerminalDisposition {
                    schema_version: RECORD_SCHEMA_VERSION,
                    message_id: disposition.message_id.clone(),
                    disposition_id: record.storage_id(),
                })
                .map_err(V1Error::rejected)?;
            processing.state = ProcessingState::Finished;
            processing.terminal_reason = Some(match disposition.kind {
                DispositionKind::Final => FinishedReason::FinalReply,
                DispositionKind::NoAction => FinishedReason::NoAction,
                DispositionKind::Progress => unreachable!("progress is not terminal"),
                DispositionKind::Cleared => {
                    unreachable!("cleared is committed by the host sweep, never the reply path")
                }
            });
            processing.next_due_ms = None;
            processing.held_reason = None;
            processing.held_detail = None;
            transaction.put(&processing).map_err(V1Error::rejected)?;
        }
        transaction
            .put(&OperationResult {
                schema_version: RECORD_SCHEMA_VERSION,
                caller: caller.clone(),
                operation_id: disposition.operation_id.clone(),
                request_digest: request_digest.clone(),
                result: serde_json::to_value(&result).map_err(V1Error::rejected)?,
                completed_at_ms: now,
            })
            .map_err(V1Error::rejected)?;
        transaction
            .event(self.event(
                scope,
                &disposition.message_id,
                EventPayload::DispositionRecorded {
                    kind: disposition.kind,
                    operation_id: disposition.operation_id.clone(),
                },
                now,
            ))
            .map_err(V1Error::rejected)?;
        transaction
            .event(self.event(
                scope,
                &disposition.message_id,
                EventPayload::OperationResultStored {
                    request_digest: request_digest.clone(),
                },
                now,
            ))
            .map_err(V1Error::rejected)?;
        if matches!(
            disposition.kind,
            DispositionKind::Final | DispositionKind::NoAction
        ) {
            transaction
                .event(self.event(
                    scope,
                    &disposition.message_id,
                    EventPayload::ProcessingChanged {
                        state: ProcessingState::Finished,
                        next_due_ms: None,
                    },
                    now,
                ))
                .map_err(V1Error::rejected)?;
        }
        if let Some((envelope, message)) = reply {
            // Same-node replies are accepted locally in this same transaction.
            // A remote reply is retained with its sender-side state; the
            // sender-side forwarder owns the outgoing route and schedule.
            if message.destination.node() == self.0.node {
                // The same active-mailbox rule as ordinary acceptance: a reply
                // to a removed local mailbox would be retained unreachable.
                if let Destination::Mailbox { agent, .. } = message.destination {
                    self.local_agent(agent).await.map_err(V1Error::rejected)?;
                }
                let reply_scope = principal_scope(message.destination);
                transaction
                    .create(&ConversationEntry {
                        schema_version: RECORD_SCHEMA_VERSION,
                        message_id: message.id.clone(),
                        conversation_id: message.conversation_id.clone(),
                        envelope,
                        direction: Direction::Incoming,
                        participants: participants(&message),
                        retained_at_ms: now,
                    })
                    .map_err(V1Error::rejected)?;
                transaction
                    .create(&Processing {
                        schema_version: RECORD_SCHEMA_VERSION,
                        message_id: message.id.clone(),
                        recipient: message.destination,
                        state: ProcessingState::Pending,
                        current_attempt: None,
                        first_eligible_ms: now,
                        fetched_at_ms: None,
                        notified_at_ms: None,
                        notified_session: None,
                        held_detail: None,
                        attempt_count: 0,
                        first_submitted_ms: None,
                        next_due_ms: None,
                        held_reason: None,
                        terminal_reason: None,
                    })
                    .map_err(V1Error::rejected)?;
                transaction
                    .event(self.event(
                        reply_scope,
                        &message.id,
                        EventPayload::MessageAccepted {
                            conversation_id: message.conversation_id.clone(),
                        },
                        now,
                    ))
                    .map_err(V1Error::rejected)?;
                transaction
                    .event(self.event(
                        reply_scope,
                        &message.id,
                        EventPayload::ProcessingChanged {
                            state: ProcessingState::Pending,
                            next_due_ms: None,
                        },
                        now,
                    ))
                    .map_err(V1Error::rejected)?;
            } else {
                let reply_scope = author_scope(&message);
                transaction
                    .create(&ConversationEntry {
                        schema_version: RECORD_SCHEMA_VERSION,
                        message_id: message.id.clone(),
                        conversation_id: message.conversation_id.clone(),
                        envelope,
                        direction: Direction::Outgoing,
                        participants: participants(&message),
                        retained_at_ms: now,
                    })
                    .map_err(V1Error::rejected)?;
                transaction
                    .create(&OutgoingState {
                        schema_version: RECORD_SCHEMA_VERSION,
                        message_id: message.id.clone(),
                        state: OutgoingStateKind::Retained,
                        cancel: None,
                        cancel_pending_at_ms: None,
                        receipt: None,
                        blocked: None,
                        observed: None,
                        terminal_reason: None,
                        retained_at_ms: now,
                        updated_at_ms: now,
                    })
                    .map_err(V1Error::rejected)?;
                transaction
                    .event(self.event(
                        reply_scope,
                        &message.id,
                        EventPayload::MessageAccepted {
                            conversation_id: message.conversation_id.clone(),
                        },
                        now,
                    ))
                    .map_err(V1Error::rejected)?;
            }
        }
        self.0
            .store
            .commit(transaction)
            .await
            .map_err(V1Error::rejected)?;
        // A terminal disposition suppresses later attempts; a same-node reply
        // is new work. Both are durable before the hint.
        self.signal_processing();
        Ok(result)
    }

    /// Record a terminal recipient observation relayed by the destination
    /// host: the sender-side relay of a recipient's terminal disposition.
    ///
    /// The signed payload is authenticated under the retained outgoing
    /// envelope's destination recipient key before anything is stored; the
    /// payload must name this message and this destination, and only a
    /// terminal kind is relayed in this version. The record must already be
    /// `Forwarded` (destination acceptance) and is never moved back. A repeat
    /// of the identical observation is idempotent; a different observation
    /// conflicts because the receiver writes one terminal disposition per
    /// message.
    ///
    /// This method writes no event, no inbox row, no processing transition and
    /// no forwarding obstacle, and it never re-signals the processing or
    /// forwarding schedulers. Observation traffic does not restart transfer
    /// responsibility.
    pub(crate) async fn apply_disposition_observation(
        &self,
        message_id: &str,
        signed: Signed<DispositionPayload>,
    ) -> V1Result<bool> {
        self.apply_disposition_observation_inner(message_id, signed)
            .await
            .map_err(into_v1)
    }

    async fn apply_disposition_observation_inner(
        &self,
        message_id: &str,
        signed: Signed<DispositionPayload>,
    ) -> Result<bool> {
        let claimed: DispositionPayload = serde_json::from_slice(signed.payload_bytes())
            .map_err(|error| V1Error::rejected(anyhow!("observed disposition payload: {error}")))?;
        ensure!(
            claimed.message_id == message_id,
            "observed disposition names another message"
        );
        ensure!(
            matches!(
                claimed.kind,
                DispositionKind::Final | DispositionKind::NoAction | DispositionKind::Cleared
            ),
            "only terminal dispositions are relayed in this version"
        );
        let now = self.now();
        ensure!(now > 0, "clock returned a zero timestamp");
        let _guard = self.0.operation.lock().await;
        let Some(mut outgoing) = self.0.store.get::<OutgoingState>(message_id).await? else {
            return Ok(false);
        };
        ensure!(
            outgoing.state == OutgoingStateKind::Forwarded,
            "an observation requires a message accepted by the destination host"
        );
        let entry = self
            .entry(message_id)
            .await?
            .ok_or_else(|| anyhow!("outgoing message entry is missing"))?;
        ensure!(
            entry.direction == Direction::Outgoing,
            "an observation applies only to an outgoing message"
        );
        let message = message_of(&entry)?;
        ensure!(
            claimed.recipient == message.destination,
            "observation does not bind the retained destination"
        );
        // Verification happens before any state change: the recipient key is
        // the retained destination's key, never the payload's claimed one.
        let verified = signed.authenticate(message.destination.recipient_key())?;
        let payload = verified.payload();
        let observed = DispositionView {
            operation_id: payload.operation_id.clone(),
            kind: payload.kind,
            reason: payload.reason.clone(),
            reply: payload.reply.clone(),
        };
        if let Some(existing) = &outgoing.observed {
            ensure!(
                existing == &observed,
                "a different receiver observation is already recorded"
            );
            return Ok(false);
        }
        outgoing.observed = Some(observed);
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

    /// Serve this receiver's terminal, recipient-signed dispositions for the
    /// calling node's own messages. Proposed observation exchange.
    ///
    /// An entry is served only when the message is retained as incoming and
    /// its signed `origin_node` is the authenticated caller. Everything else
    /// is omitted, so an enrolled same-root peer cannot learn whether another
    /// node's message exists here. A retained, authorized message with no
    /// terminal disposition is reported as explicitly `Pending`; a terminal
    /// disposition row written before signed retention existed has no
    /// serveable bytes and is omitted.
    pub(crate) async fn disposition_observation(
        &self,
        peer: PublicKey,
        request: DispositionObservationRequest,
    ) -> V1Result<DispositionObservationResponse> {
        self.disposition_observation_inner(peer, request)
            .await
            .map_err(into_v1)
    }

    async fn disposition_observation_inner(
        &self,
        peer: PublicKey,
        request: DispositionObservationRequest,
    ) -> Result<DispositionObservationResponse> {
        request.validate().map_err(V1Error::rejected)?;
        let mut entries = std::collections::BTreeMap::new();
        for message_id in &request.message_ids {
            let Some(entry) = self.entry(message_id).await? else {
                continue;
            };
            if entry.direction != Direction::Incoming {
                continue;
            }
            let message = message_of(&entry)?;
            if message.origin_node != peer {
                // The plan requires original-author proof. An enrolled peer
                // asking about a message it did not author gets no entry at
                // all, not an "unknown" report.
                continue;
            }
            let Some(terminal) = self.0.store.get::<TerminalDisposition>(message_id).await? else {
                entries.insert(message_id.clone(), DispositionObservationEntry::Pending);
                continue;
            };
            let Some(record) = self
                .0
                .store
                .get::<Disposition>(&terminal.disposition_id)
                .await?
            else {
                return Err(anyhow!("terminal disposition is missing"));
            };
            ensure!(
                record.message_id == *message_id
                    && matches!(
                        record.kind,
                        DispositionKind::Final
                            | DispositionKind::NoAction
                            | DispositionKind::Cleared
                    ),
                "terminal disposition disagrees with its message"
            );
            let Some(signed) = record.signed.clone() else {
                // Pre-4d rows carry no signed bytes and are never serveable.
                tracing::warn!(
                    target: "ax::messaging",
                    message_id = %message_id,
                    "retained terminal disposition has no signed bytes; not serving it"
                );
                continue;
            };
            // Defence in depth: the record validator already re-verifies this,
            // but a served value must never be trusted because it was loaded.
            let verified = signed
                .authenticate(record.recipient.recipient_key())
                .map_err(V1Error::rejected)?;
            ensure!(
                verified.payload().message_id == *message_id,
                "retained disposition names another message"
            );
            entries.insert(
                message_id.clone(),
                DispositionObservationEntry::Observed { signed },
            );
        }
        Ok(DispositionObservationResponse { entries })
    }

    /// The reply must be the selected recipient's own message, addressed to
    /// the original reply destination and bound to the original conversation
    /// as a direct reply.
    fn check_reply(
        &self,
        original: &Message,
        disposition: &DispositionPayload,
        envelope: &Signed<Message>,
    ) -> Result<Message> {
        let claimed: Message = serde_json::from_slice(envelope.payload_bytes())
            .context("reply payload is not a v1 message")?;
        let verified = envelope.authenticate(claimed.author.key())?;
        let reply = verified.payload();
        let expected_author = match original.destination {
            Destination::Owner { root, .. } => Author::Root(root),
            Destination::Mailbox { agent, .. } => Author::Agent(agent),
        };
        ensure!(
            reply.author == expected_author,
            "reply is not authored by the selected recipient"
        );
        ensure!(
            reply.origin_node == self.0.node,
            "reply must originate at the receiving node"
        );
        ensure!(
            reply.destination == original.reply_destination,
            "reply destination differs from the original reply binding"
        );
        ensure!(
            reply.conversation_id == original.conversation_id,
            "reply belongs to another conversation"
        );
        ensure!(
            reply.parent_id.as_deref() == Some(original.id.as_str()),
            "reply must name the original message as its parent"
        );
        // The v1 message carries no depth field, so an automatic reply-chain
        // limit can only be derived from the parent edges; none is enforced.
        ensure!(
            reply.reply_destination
                == (match reply.author {
                    Author::Root(root) => Destination::Owner {
                        root,
                        node: reply.origin_node,
                    },
                    Author::Agent(agent) => Destination::Mailbox {
                        node: reply.origin_node,
                        agent,
                    },
                }),
            "reply must bind its own reply destination"
        );
        let expected = ReplyReference {
            message_id: reply.id.clone(),
            digest: reply_digest(envelope)?,
        };
        match (&disposition.kind, &disposition.reply) {
            (DispositionKind::Progress | DispositionKind::Final, Some(reference)) => ensure!(
                reference == &expected,
                "disposition reply reference does not match the signed reply"
            ),
            (DispositionKind::Progress, None) => {}
            (DispositionKind::Final, None) | (DispositionKind::NoAction, Some(_)) => {
                return Err(anyhow!("disposition kind and reply reference disagree"));
            }
            (DispositionKind::NoAction, None) => {}
            // The reply path never carries a cleared disposition; the host
            // sweep commits those itself.
            (DispositionKind::Cleared, Some(_)) => {
                return Err(anyhow!("cleared disposition cannot carry a reply"));
            }
            (DispositionKind::Cleared, None) => {}
        }
        Ok(verified.payload().clone())
    }

    fn check_disposition_shape(&self, disposition: &DispositionPayload) -> V1Result<()> {
        disposition.validate().map_err(V1Error::rejected)
    }

    /// Return the retained result for an already-terminal disposition.
    ///
    /// The exact result row is addressed by the current request's caller scope
    /// and the terminal disposition's operation ID, so a terminal repeat costs
    /// one record read rather than a scan of every retained operation result.
    /// The stored result is only returned when it describes this disposition;
    /// otherwise the same value is reconstructed from the retained terminal
    /// record.
    async fn terminal_result(&self, caller: &str, retained: &Disposition) -> Result<ReplyResult> {
        let expected_reply = retained
            .reply
            .as_ref()
            .map(|reply| reply.message_id.clone());
        let key = OperationResult::storage_key(caller, &retained.operation_id);
        if let Some(candidate) = self
            .0
            .store
            .get::<OperationResult>(&key)
            .await
            .map_err(V1Error::rejected)?
        {
            let stored: ReplyResult = serde_json::from_value(candidate.result)?;
            if stored.message_id == retained.message_id
                && stored.disposition == retained.kind
                && stored.reply_id == expected_reply
            {
                return Ok(stored);
            }
        }
        Ok(ReplyResult {
            message_id: retained.message_id.clone(),
            operation_id: retained.operation_id.clone(),
            disposition: retained.kind,
            reply_id: expected_reply,
        })
    }
}
