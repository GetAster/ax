//! Peer and local views of retained message state.

use super::*;

impl V1MessagingHost {
    /// Return the four independent status facts for one accepted message.
    /// Only the original author at the original origin node may observe it.
    pub(crate) async fn status(
        &self,
        peer: PublicKey,
        request: StatusRequest,
    ) -> V1Result<MessageStatus> {
        self.status_inner(peer, request).await.map_err(into_v1)
    }

    async fn status_inner(&self, peer: PublicKey, request: StatusRequest) -> Result<MessageStatus> {
        let claimed: StatusPayload = serde_json::from_slice(request.request.payload_bytes())
            .map_err(|error| V1Error::rejected(anyhow!("status payload: {error}")))?;
        let verified = request
            .request
            .authenticate(claimed.author.key())
            .map_err(V1Error::rejected)?;
        let payload = verified.payload();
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
                && payload.conversation_id == original.conversation_id
                && payload.author == original.author
                && payload.origin_node == original.origin_node
                && payload.origin_node == peer
                && payload.target_node == self.0.node,
            "status request does not bind the retained message and transport caller"
        );
        self.status_of(&entry).await
    }

    /// Proposed local interface: one local status view for a retained message.
    /// The local Unix socket account is the caller authority; peer-facing
    /// status still requires a signed [`StatusPayload`] and transport admission.
    /// In-process callers (the CLI adapter and integration tests) use this
    /// view; it never crosses the peer wire contract.
    pub(crate) async fn local_status(&self, id: &str) -> V1Result<LocalStatus> {
        self.local_status_inner(id).await.map_err(into_v1)
    }

    pub(super) async fn local_status_inner(&self, id: &str) -> Result<LocalStatus> {
        let entry = self
            .entry(id)
            .await?
            .ok_or_else(|| V1Error::UnknownMessage {
                message_id: id.to_owned(),
            })?;
        let message = message_of(&entry)?;
        let (
            direction,
            state,
            accepted_at_ms,
            receipt,
            blocked,
            processing,
            held_detail,
            notice,
            disposition,
            terminal_reason,
        ) = match entry.direction {
            Direction::Incoming => {
                let processing = self.processing(id).await?;
                // Delivery is independent of processing; the processing
                // summary below still shows a run that continues or waits
                // to retry. A cleared message is terminal without a pickup,
                // so it must never read as fetched ("delivered").
                let state = if processing.terminal_reason == Some(FinishedReason::Cleared) {
                    LocalState::Cleared
                } else if processing.is_delivered() {
                    LocalState::Fetched
                } else if processing.state == ProcessingState::Stopped {
                    LocalState::Cancelled
                } else {
                    LocalState::HostAccepted
                };
                let status = self.status_with_processing(&entry, &processing).await?;
                (
                    LocalDirection::Incoming,
                    state,
                    processing.first_eligible_ms,
                    None,
                    None,
                    Some(status.processing),
                    processing
                        .held_detail
                        .clone()
                        .filter(|_| processing.held_reason.is_some()),
                    processing.notified_at_ms.map(|notified_at_ms| {
                        let session = processing.notified_session.as_deref().and_then(|key| {
                            serde_json::from_str::<super::super::records::SessionReference>(key)
                                .ok()
                        });
                        super::super::local::NoticeView {
                            notified_at_ms,
                            harness: session.as_ref().map(|session| session.harness.clone()),
                            session_id: session.map(|session| session.session_id),
                        }
                    }),
                    status.disposition,
                    None,
                )
            }
            Direction::Outgoing => {
                let outgoing = self.0.store.get::<OutgoingState>(id).await?;
                let state = match outgoing.as_ref().map(|row| row.state) {
                    Some(OutgoingStateKind::Cancelled) => LocalState::Cancelled,
                    Some(OutgoingStateKind::CancelPending) => LocalState::CancellationPending,
                    Some(OutgoingStateKind::Forwarded) => LocalState::Forwarded,
                    Some(OutgoingStateKind::Submitting) => LocalState::Submitting,
                    Some(OutgoingStateKind::Unaccepted) => LocalState::Unaccepted,
                    Some(OutgoingStateKind::Retained) | None => LocalState::Retained,
                };
                (
                    LocalDirection::Outgoing,
                    state,
                    outgoing.as_ref().map(|row| row.retained_at_ms).unwrap_or(0),
                    outgoing.as_ref().and_then(|row| row.receipt.clone()),
                    outgoing.as_ref().and_then(|row| row.blocked.clone()),
                    None,
                    None,
                    None,
                    outgoing.as_ref().and_then(|row| row.observed.clone()),
                    outgoing
                        .as_ref()
                        .and_then(|row| row.terminal_reason.clone()),
                )
            }
        };
        Ok(LocalStatus {
            message_id: message.id,
            conversation_id: message.conversation_id,
            author: message.author,
            origin_node: message.origin_node,
            destination: message.destination,
            direction,
            state,
            accepted_at_ms,
            forward_until: message.forward_until,
            receipt,
            blocked,
            processing,
            held_detail,
            notice,
            disposition,
            terminal_reason,
        })
    }

    /// Proposed local interface: one principal-scoped page of the durable
    /// event log. The plan's watch contract is `watch(after_cursor, scope)`;
    /// this is its local form. The scope is exactly one principal — the local
    /// owner, or one active local mailbox — so a cursor can never expose
    /// another principal's events, including a remote mailbox's directory
    /// changes. `id` only filters within that scope.
    ///
    /// The retention boundary is read before the page, so an event committed
    /// between the two reads is still returned. An absent `after_cursor`
    /// starts at the current position (tail); a cursor behind the retained
    /// boundary is reported as a gap and the page resumes at the boundary
    /// rather than silently skipping or pretending continuity.
    pub(crate) async fn watch_local(
        &self,
        id: Option<&str>,
        agent: Option<PublicKey>,
        after_cursor: Option<u64>,
    ) -> V1Result<LocalWatchPage> {
        self.watch_local_inner(id, agent, after_cursor)
            .await
            .map_err(into_v1)
    }

    async fn watch_local_inner(
        &self,
        id: Option<&str>,
        agent: Option<PublicKey>,
        after_cursor: Option<u64>,
    ) -> Result<LocalWatchPage> {
        let scope = match agent {
            Some(agent) => {
                // Only an active local registration names a local mailbox
                // scope; a removed or foreign agent key is rejected the same
                // way `inbox_local` rejects it.
                self.local_agent(agent)
                    .await
                    .map_err(|error| anyhow!("{error}"))?;
                PrincipalScope::Mailbox {
                    node: self.0.node,
                    agent,
                }
            }
            None => PrincipalScope::Owner { root: self.0.root },
        };
        if let Some(id) = id {
            // Filtering an unknown message would tail forever with no
            // explanation; report it exactly as local status does.
            if self.entry(id).await?.is_none() {
                return Err(V1Error::UnknownMessage {
                    message_id: id.to_owned(),
                }
                .into());
            }
        }
        let before = self.0.store.event_retention().await?;
        // A cursor beyond the last assigned sequence is already caught up;
        // clamp it to the head so the store's signed cursor range is never
        // exceeded. A cursor behind retention keeps its own value for the
        // explicit gap report.
        let requested = after_cursor
            .map(|cursor| cursor.min(before.latest_sequence))
            .unwrap_or(before.latest_sequence);
        let from = requested.max(before.minimum_retained_cursor);
        let page = self
            .0
            .store
            .events_after(from, MAX_EVENT_PAGE, Some(scope))
            .await?;
        // A prune can commit between the boundary read and the page read. The
        // page then begins above the new boundary; re-read it so that lag is
        // still reported as a gap instead of looking like contiguous history.
        let after = self.0.store.event_retention().await?;
        let minimum_retained_cursor = before
            .minimum_retained_cursor
            .max(after.minimum_retained_cursor);
        let latest_sequence = before.latest_sequence.max(after.latest_sequence);
        let gap = requested < minimum_retained_cursor;
        let next_cursor = page
            .last()
            .map(|event| event.sequence)
            .unwrap_or(from)
            .max(minimum_retained_cursor);
        // `latest_sequence` is store-global while the page is principal-scoped,
        // so it cannot say whether this scope has more events: only a full page
        // can. Comparing with the head here would make a scope with no events
        // above the boundary spin instead of waiting.
        let more = page.len() == MAX_EVENT_PAGE;
        let events = match id {
            Some(id) => page
                .into_iter()
                .filter(|event| event.message_id.as_deref() == Some(id))
                .collect(),
            None => page,
        };
        Ok(LocalWatchPage {
            events,
            next_cursor,
            minimum_retained_cursor,
            latest_sequence,
            gap,
            more,
        })
    }

    /// Proposed local interface: the selected agent's retained inbox. Reading
    /// an inbox never marks pickup; only a signed fetch does.
    pub(crate) async fn inbox_local(&self, agent: PublicKey) -> V1Result<Vec<FetchedMessage>> {
        self.inbox_local_inner(agent).await.map_err(into_v1)
    }

    async fn inbox_local_inner(&self, agent: PublicKey) -> Result<Vec<FetchedMessage>> {
        self.local_agent(agent)
            .await
            .map_err(|error| anyhow!("{error}"))?;
        let mut result = Vec::new();
        for entry in self.0.store.list::<ConversationEntry>().await? {
            if entry.direction != Direction::Incoming {
                continue;
            }
            let message = message_of(&entry)?;
            if message.destination
                != (Destination::Mailbox {
                    node: self.0.node,
                    agent,
                })
            {
                continue;
            }
            let status = self.status_of(&entry).await?;
            result.push(FetchedMessage {
                message: entry.envelope.clone(),
                status,
            });
        }
        Ok(result)
    }

    /// Proposed local interface: every retained message authored by one local
    /// principal, plus owner-destined mail for the trusted root.
    pub(crate) async fn local_messages(&self, author: Author) -> V1Result<Vec<LocalStatus>> {
        self.local_messages_inner(author).await.map_err(into_v1)
    }

    async fn local_messages_inner(&self, author: Author) -> Result<Vec<LocalStatus>> {
        match author {
            Author::Root(root) => ensure!(root == self.0.root, "owner identity is not trusted"),
            Author::Agent(agent) => {
                self.local_agent(agent)
                    .await
                    .map_err(|error| anyhow!("{error}"))?;
            }
        }
        let mut result = Vec::new();
        for entry in self.0.store.list::<ConversationEntry>().await? {
            let message = message_of(&entry)?;
            let owner_mail = author == Author::Root(self.0.root)
                && message.destination
                    == Destination::Owner {
                        root: self.0.root,
                        node: self.0.node,
                    };
            if message.author == author || owner_mail {
                result.push(self.local_status_inner(&message.id).await?);
            }
        }
        Ok(result)
    }

    pub(crate) async fn status_of(&self, entry: &ConversationEntry) -> Result<MessageStatus> {
        let message = message_of(entry)?;
        let processing = self.processing(&message.id).await?;
        self.status_with_processing(entry, &processing).await
    }

    async fn status_with_processing(
        &self,
        entry: &ConversationEntry,
        processing: &Processing,
    ) -> Result<MessageStatus> {
        let message = message_of(entry)?;
        let attempt = match &processing.current_attempt {
            Some(id) => self
                .0
                .store
                .get::<Attempt>(id)
                .await?
                .map(|attempt| AttemptSummary {
                    attempt_id: attempt.attempt_id,
                    state: attempt.outcome.state,
                }),
            None => None,
        };
        let disposition = match self.0.store.get::<TerminalDisposition>(&message.id).await? {
            Some(terminal) => self
                .0
                .store
                .get::<Disposition>(&terminal.disposition_id)
                .await?
                .map(|record| DispositionView {
                    operation_id: record.operation_id,
                    kind: record.kind,
                    reason: record.reason,
                    reply: record.reply,
                }),
            None => None,
        };
        Ok(MessageStatus {
            message_id: message.id,
            transport: transport_state(processing),
            processing: ProcessingSummary {
                state: processing.state,
                terminal_reason: processing.terminal_reason,
                held_reason: processing.held_reason,
                attempt_count: processing.attempt_count,
                next_due_ms: processing.next_due_ms,
            },
            attempt,
            disposition,
        })
    }
}
