//! Durable enqueue and peer acceptance of signed envelopes.

use super::*;

impl V1MessagingHost {
    /// Durably retain one outgoing v1 message.
    ///
    /// The signed message is the authority. A root author must be this host's
    /// trusted root; an agent author must have an active local registration.
    /// A destination on this same node is delivered through the ordinary
    /// acceptance transaction and becomes fetchable immediately. A remote
    /// destination is retained, and its commit wakes the sender-side
    /// forwarder; this method itself never performs a peer transfer.
    pub(crate) async fn enqueue(&self, envelope: Signed<Message>) -> V1Result<LocalStatus> {
        self.enqueue_inner(envelope).await.map_err(into_v1)
    }

    async fn enqueue_inner(&self, envelope: Signed<Message>) -> Result<LocalStatus> {
        let claimed: Message = serde_json::from_slice(envelope.payload_bytes())
            .map_err(|error| anyhow!("message payload: {error}"))?;
        let verified = envelope.authenticate(claimed.author.key())?;
        let message = verified.payload().clone();
        message.validate()?;
        ensure!(
            message.origin_node == self.0.node,
            "message must originate at this node"
        );
        match message.author {
            Author::Root(root) => {
                ensure!(root == self.0.root, "owner author is not the trusted root")
            }
            Author::Agent(agent) => {
                self.local_agent(agent)
                    .await
                    .map_err(|error| anyhow!("{error}"))?;
            }
        }
        if message.destination.node() == self.0.node {
            // Same-node delivery is a local acceptance, not peer forwarding.
            // The acceptance path owns every check, in order: an exact replay
            // keeps its retained status and a pre-delivery cancellation wins
            // even when the mailbox was since removed. A duplicate mailbox
            // lookup here would report the wrong reason first.
            self.accept_inner(
                self.0.node,
                SendRequest {
                    capabilities: super::super::Capabilities::v1(),
                    envelope,
                },
            )
            .await?;
            return self.local_status_inner(&message.id).await;
        }
        let _guard = self.0.operation.lock().await;
        if let Some(existing) = self.entry(&message.id).await? {
            ensure!(
                existing.direction == Direction::Outgoing && existing.envelope == envelope,
                "message ID conflicts with immutable retained state"
            );
            return self.local_status_inner(&message.id).await;
        }
        let now = self.now();
        ensure!(now > 0, "clock returned a zero timestamp");
        let entry = ConversationEntry {
            schema_version: RECORD_SCHEMA_VERSION,
            message_id: message.id.clone(),
            conversation_id: message.conversation_id.clone(),
            envelope,
            direction: Direction::Outgoing,
            participants: participants(&message),
            retained_at_ms: now,
        };
        let outgoing = OutgoingState {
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
        };
        let scope = author_scope(&message);
        let mut transaction = Transaction::new();
        transaction.create(&entry).map_err(V1Error::rejected)?;
        transaction.create(&outgoing).map_err(V1Error::rejected)?;
        transaction
            .event(self.event(
                scope,
                &message.id,
                EventPayload::MessageAccepted {
                    conversation_id: message.conversation_id.clone(),
                },
                now,
            ))
            .map_err(V1Error::rejected)?;
        self.0
            .store
            .commit(transaction)
            .await
            .map_err(V1Error::rejected)?;
        // The committed outgoing entry is the forwarder's work. The hint only
        // wakes it; a crash before the hint is covered by the bounded tick and
        // the startup scan.
        self.signal_forwarding();
        self.local_status_inner(&message.id).await
    }

    /// Accept one signed v1 message. The caller supplies the sender's
    /// advertised capability set; an incomplete set fails with the typed
    /// update-required error before anything is written.
    pub async fn accept(&self, peer: PublicKey, request: SendRequest) -> V1Result<SendReceipt> {
        self.accept_inner(peer, request).await.map_err(into_v1)
    }

    async fn accept_inner(&self, peer: PublicKey, request: SendRequest) -> Result<SendReceipt> {
        if let Err(required) = require_peer_v1(Some(&request.capabilities)) {
            return Err(V1Error::update_required(required).into());
        }
        let SendRequest {
            capabilities: _,
            envelope,
        } = request;
        let claimed: Message = serde_json::from_slice(envelope.payload_bytes())
            .map_err(|error| V1Error::rejected(anyhow!("message payload: {error}")))?;
        let verified = envelope
            .authenticate(claimed.author.key())
            .map_err(V1Error::rejected)?;
        let message = verified.payload();
        self.check_transport(peer, message)
            .map_err(V1Error::rejected)?;
        // Verification is CPU-only and must not serialize other host
        // operations; the operation lock covers the retained-state checks and
        // the commit below.
        let _guard = self.0.operation.lock().await;

        // A cancellation that arrived before this submission is retained and
        // refuses the delayed envelope: it must not revive cancelled work.
        if let Some(pending) = self
            .0
            .store
            .get::<PendingCancellation>(&message.id)
            .await
            .map_err(V1Error::rejected)?
        {
            ensure!(
                pending.conversation_id == message.conversation_id
                    && pending.author == message.author
                    && pending.origin_node == message.origin_node
                    && pending.destination == message.destination
                    && pending.target_node == self.0.node,
                "message ID conflicts with a retained cancellation record"
            );
            return Err(V1Error::rejected(anyhow!("message was cancelled before delivery")).into());
        }

        // A repeated send is idempotent only for the exact signed envelope.
        if let Some(existing) = self.entry(&message.id).await.map_err(V1Error::rejected)? {
            ensure!(
                existing.direction == Direction::Incoming,
                "message ID conflicts with a retained outgoing message"
            );
            ensure!(
                existing.envelope == envelope,
                "message ID conflicts with immutable payload"
            );
            let processing = self
                .processing(&message.id)
                .await
                .map_err(V1Error::rejected)?;
            return Ok(SendReceipt {
                message_id: message.id.clone(),
                state: transport_state(&processing),
            });
        }

        // Only a new message needs a reachable mailbox. A retained replay
        // above already owns its receipt, and a tombstone owns its refusal.
        self.check_mailbox(message)
            .await
            .map_err(V1Error::rejected)?;
        self.check_retained_envelope_quota(message)
            .await
            .map_err(V1Error::rejected)?;

        let now = self.now();
        ensure!(now > 0, "clock returned a zero timestamp");
        let entry = ConversationEntry {
            schema_version: RECORD_SCHEMA_VERSION,
            message_id: message.id.clone(),
            conversation_id: message.conversation_id.clone(),
            envelope,
            direction: Direction::Incoming,
            participants: participants(message),
            retained_at_ms: now,
        };
        let processing = Processing {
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
        };
        let scope = principal_scope(message.destination);
        let mut transaction = Transaction::new();
        transaction.create(&entry).map_err(V1Error::rejected)?;
        transaction.create(&processing).map_err(V1Error::rejected)?;
        transaction
            .event(self.event(
                scope,
                &message.id,
                EventPayload::MessageAccepted {
                    conversation_id: message.conversation_id.clone(),
                },
                now,
            ))
            .map_err(V1Error::rejected)?;
        transaction
            .event(self.event(
                scope,
                &message.id,
                EventPayload::ProcessingChanged {
                    state: ProcessingState::Pending,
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
        // The processing scheduler re-reads durable work after this hint; the
        // committed event is not itself authoritative.
        self.signal_processing();
        // Acceptance commits local state only; the sender-side PeerForwarder
        // owns the remote transfer of a retained outgoing entry.
        Ok(SendReceipt {
            message_id: message.id.clone(),
            state: TransportState::HostAccepted,
        })
    }

    /// Transport-binding checks that need no store read. They run before any
    /// retained state is inspected so a peer cannot use the acceptance path as
    /// an existence oracle.
    fn check_transport(&self, peer: PublicKey, message: &Message) -> Result<()> {
        ensure!(
            message.destination.node() == self.0.node,
            "message destination node is not this host"
        );
        if let Destination::Owner { root, .. } = message.destination {
            ensure!(root == self.0.root, "owner destination names another root");
        }
        if let Author::Root(root) = message.author {
            ensure!(root == self.0.root, "owner author is not the trusted root");
        }
        // The authenticated transport caller is the origin node. Same-root
        // enrollment vouches for that node's agents; the per-agent
        // registration proof binds directory descriptors, not this message
        // submission.
        ensure!(
            message.origin_node == peer,
            "message origin node differs from the authenticated transport caller"
        );
        Ok(())
    }

    /// A mailbox that is not an active local agent can never be read here.
    /// Retaining the envelope would report destination acceptance for a
    /// message no inbox or fetch can reach, so refuse it the same way the
    /// same-node enqueue path does. Runs last: an exact replay of an
    /// already-accepted envelope owns the outcome even if the mailbox was
    /// removed after it.
    ///
    /// The two absences are not the same answer. A tombstone is permanent:
    /// `register_agent` never revives it, so the sender settles the envelope.
    /// A missing record is transient: a restore, an upgrade reset or a stale
    /// sender view can precede a later `register_agent`, so the sender keeps
    /// the envelope queued. A store read failure likewise stays transient.
    async fn check_mailbox(&self, message: &Message) -> Result<()> {
        let Destination::Mailbox { agent, .. } = message.destination else {
            return Ok(());
        };
        let record = self
            .0
            .store
            .get::<LocalAgent>(&hex::encode(agent.0))
            .await?;
        match record {
            Some(record) if record.active => Ok(()),
            Some(_) => Err(anyhow!("{}", Self::SEND_MAILBOX_UNAVAILABLE)),
            None => Err(anyhow!("{}", Self::UNKNOWN_LOCAL_AGENT)),
        }
    }

    /// Refuse a new envelope when the destination mailbox already holds its
    /// retained-envelope bound. Refusal is the admission choice: retention
    /// never discards mail this host already accepted, so a full mailbox
    /// applies backpressure to the sender until older mail becomes terminal
    /// and ages out. An exact replay of an accepted envelope is answered above
    /// this check and stays idempotent at the bound.
    async fn check_retained_envelope_quota(&self, message: &Message) -> Result<()> {
        let retained = self.0.store.retained_envelopes(message.destination).await?;
        ensure!(
            retained < MAX_RETAINED_ENVELOPES_PER_MAILBOX as u64,
            "mailbox {} already holds {retained} retained envelopes, the maximum of \
             {MAX_RETAINED_ENVELOPES_PER_MAILBOX}; fetch or finish older mail before more \
             can be accepted",
            destination_label(message.destination),
        );
        Ok(())
    }
}
