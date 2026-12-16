//! Local socket request dispatch. Durable transitions remain in the host.

use super::*;

struct AttachOptions {
    attachment: Option<Attachment>,
    codex_thread: Option<String>,
    session: Option<String>,
    takeover: bool,
    discovery: Option<crate::messaging::harness::DiscoveryContext>,
}

impl LocalRuntime {
    pub(crate) async fn handle(&self, request: LocalRequest) -> Result<Value> {
        match request {
            LocalRequest::Identity => self.handle_identity(),
            LocalRequest::Register {
                agent,
                name,
                workspace,
                harness,
            } => self.handle_register(agent, name, workspace, harness).await,
            LocalRequest::Registrations => self.handle_registrations().await,
            LocalRequest::RecordLauncher {
                agent,
                workspace,
                launcher,
            } => {
                self.handle_record_launcher(agent, workspace, launcher)
                    .await
            }
            LocalRequest::CheckRegistration { agent, workspace } => {
                self.handle_check_registration(agent, workspace).await
            }
            LocalRequest::MoveAgent {
                agent,
                from,
                to,
                takeover,
                session,
            } => {
                self.handle_move_agent(agent, from, to, takeover, session)
                    .await
            }
            LocalRequest::RemoveAgent { agent, workspace } => {
                self.handle_remove_agent(agent, workspace).await
            }
            LocalRequest::StoredAttachment { agent, workspace } => {
                self.handle_stored_attachment(agent, workspace).await
            }
            LocalRequest::Attach {
                agent,
                workspace,
                attachment,
                codex_thread,
                session,
                takeover,
                discovery,
            } => {
                self.handle_attach(
                    agent,
                    workspace,
                    AttachOptions {
                        attachment,
                        codex_thread,
                        session,
                        takeover,
                        discovery,
                    },
                )
                .await
            }
            LocalRequest::Resolve { name } => self.handle_resolve(name).await,
            LocalRequest::RemoteMailbox { node, name } => {
                self.handle_remote_mailbox(node, name).await
            }
            LocalRequest::MailboxName { node, agent } => {
                self.handle_mailbox_name(node, agent).await
            }
            LocalRequest::Enqueue { envelope } => self.handle_enqueue(envelope).await,
            LocalRequest::Fetch { request } => self.handle_fetch(request).await,
            LocalRequest::FetchAttempt {
                request,
                attempt_id,
            } => self.handle_fetch_attempt(request, attempt_id).await,
            LocalRequest::ProcessingPolicy { request } => {
                self.handle_processing_policy(request).await
            }
            LocalRequest::StopProcessing { request } => self.handle_stop_processing(request).await,
            LocalRequest::ClearMailbox { request } => self.handle_clear_mailbox(request).await,
            LocalRequest::Reply { request } => self.handle_reply(request).await,
            LocalRequest::Inbox { agent, workspace } => self.handle_inbox(agent, workspace).await,
            LocalRequest::Status { id } => self.handle_status(id).await,
            LocalRequest::Watch {
                id,
                agent,
                after_cursor,
            } => self.handle_watch(id, agent, after_cursor).await,
            LocalRequest::List { author } => self.handle_list(author).await,
            LocalRequest::Cancel { request } => self.handle_cancel(request).await,
            LocalRequest::Retry { id } => self.handle_retry(id).await,
            LocalRequest::Discover => self.handle_discover().await,
            LocalRequest::SessionWait {
                socket,
                session_id,
                workspace,
                claude_config_dir,
                waiter,
            } => {
                self.handle_session_wait(socket, session_id, workspace, claude_config_dir, waiter)
                    .await
            }
            LocalRequest::SessionWaitDone { waiter, ack } => {
                self.handle_session_wait_done(waiter, ack)
            }
            LocalRequest::SessionMailboxes {
                socket,
                session_id,
                workspace,
                claude_config_dir,
            } => {
                self.handle_session_mailboxes(socket, session_id, workspace, claude_config_dir)
                    .await
            }
        }
    }

    fn handle_identity(&self) -> Result<Value> {
        Ok(serde_json::to_value(LocalIdentity {
            root: self.host.root(),
            node: self.host.node(),
            now_ms: crate::messaging::routing::now_ms(),
            peer_transport: self.link.is_some(),
        })?)
    }

    async fn handle_register(
        &self,
        agent: PublicKey,
        name: String,
        workspace: PathBuf,
        harness: String,
    ) -> Result<Value> {
        let local = v1(self
            .host
            .register_agent(agent, name, workspace, harness)
            .await)?;
        self.publish_local_mailbox(agent).await?;
        Ok(serde_json::to_value(local)?)
    }

    async fn handle_registrations(&self) -> Result<Value> {
        Ok(serde_json::to_value(v1(self.host.agents().await)?)?)
    }

    async fn handle_record_launcher(
        &self,
        agent: PublicKey,
        workspace: PathBuf,
        launcher: PathBuf,
    ) -> Result<Value> {
        Ok(serde_json::to_value(v1(self
            .host
            .record_launcher(agent, workspace, launcher)
            .await)?)?)
    }

    async fn handle_check_registration(
        &self,
        agent: PublicKey,
        workspace: PathBuf,
    ) -> Result<Value> {
        let local = v1(self.host.local_agent(agent).await)?;
        local.validate_workspace(&workspace)?;
        Ok(serde_json::to_value(local)?)
    }

    async fn handle_move_agent(
        &self,
        agent: PublicKey,
        from: PathBuf,
        to: PathBuf,
        takeover: bool,
        session: Option<String>,
    ) -> Result<Value> {
        let same_workspace = from == to;
        // The reachability decision and the detach are one atomic
        // bindings-lock acquisition: a concurrent attach between them
        // must not bind a live session that this move then detaches
        // without a conflict check. The host operation lock is taken
        // inside `move_agent` while this guard is held; no host path
        // acquires a harness binding, so the lock order is acyclic.
        let bindings = self.harnesses.bindings_guard().await;
        if !same_workspace && !takeover {
            let current = v1(self.host.local_agent(agent).await)?;
            let stored = self
                .harnesses
                .stored_attachment_locked(&current)
                .await
                .map_err(|error| Error::new(ErrorKind::Failure, format!("{error:#}")))?;
            match stored {
                // The same session may move its own mailbox. The id
                // comes from the caller's harness environment, which
                // only Claude and Codex export; a hook-adapter mailbox
                // therefore requires `--takeover` to move across
                // workspaces unless its adapter confirms the session
                // missing (fail-closed).
                crate::messaging::harness::StoredAttachment::Reachable(target)
                    if session.as_deref() != Some(target.session_id.as_str()) =>
                {
                    let conflict = SessionConflict {
                        agent: current.name,
                        harness: target.harness,
                        session_id: target.session_id,
                        requested_harness: current.harness,
                        requested_session_id: session.unwrap_or_default(),
                    };
                    return Err(Error::usage(format!(
                        "agent `{}` is attached to {} session {}, which is still reachable; moving it would detach that session. Repeat the move with `--takeover` to replace it.",
                        crate::messaging::harness::visible(&conflict.agent),
                        crate::messaging::harness::visible(&conflict.harness),
                        crate::messaging::harness::visible(&conflict.session_id),
                    ))
                    .with_details(conflict.details()));
                }
                // Deleting a record that cannot be interpreted is not
                // silent: the owner must say so explicitly.
                crate::messaging::harness::StoredAttachment::Unreadable {
                    harness,
                    session_id,
                } => {
                    let conflict = SessionConflict {
                        agent: current.name,
                        harness,
                        session_id,
                        requested_harness: current.harness,
                        requested_session_id: session.unwrap_or_default(),
                    };
                    return Err(Error::usage(format!(
                        "agent `{}` has an unreadable stored {} session record; moving it would delete that record. Repeat the move with `--takeover` to proceed.",
                        crate::messaging::harness::visible(&conflict.agent),
                        crate::messaging::harness::visible(&conflict.harness),
                    ))
                    .with_details(conflict.details()));
                }
                _ => {}
            }
        }
        let local = v1(self.host.move_agent(agent, &from, to).await)?;
        if !same_workspace {
            self.harnesses
                .detach_locked(agent)
                .map_err(|error| Error::new(ErrorKind::Failure, error.to_string()))?;
        }
        drop(bindings);
        Ok(serde_json::to_value(local)?)
    }

    async fn handle_remove_agent(&self, agent: PublicKey, workspace: PathBuf) -> Result<Value> {
        // Commit both durable facts first: the local tombstone and the
        // public directory removal. Both host calls are idempotent for
        // a retained identity and workspace, so a repeated request
        // resumes a removal interrupted after either one. Harness and
        // selection cleanup follow, and the CLI keeps its move/remove
        // journal until the whole operation succeeds.
        let local = v1(self.host.remove_agent(agent, &workspace).await)?;
        // The terminal directory marker carries no name or details, so
        // it cannot outlive a later identity or be resurrected.
        let _ = v1(self.host.remove_local_descriptor(agent, &self.grant).await)?;
        self.harnesses
            .detach(agent)
            .await
            .map_err(|error| Error::new(ErrorKind::Failure, error.to_string()))?;
        Ok(serde_json::to_value(local)?)
    }

    async fn handle_stored_attachment(
        &self,
        agent: PublicKey,
        workspace: PathBuf,
    ) -> Result<Value> {
        let local = v1(self.host.local_agent(agent).await)?;
        local.validate_workspace(&workspace)?;
        let stored = self
            .harnesses
            .stored_attachment(&local)
            .await
            .map_err(|error| Error::new(ErrorKind::Failure, format!("{error:#}")))?;
        Ok(serde_json::to_value(stored)?)
    }

    async fn handle_attach(
        &self,
        agent: PublicKey,
        workspace: PathBuf,
        options: AttachOptions,
    ) -> Result<Value> {
        let AttachOptions {
            attachment,
            codex_thread,
            session,
            takeover,
            discovery,
        } = options;
        // The conflict probe, the mailbox transition and the binding
        // save are one bindings-lock critical section. The host
        // operation lock is taken inside the transition, matching the
        // move path's order, and the mailbox is re-read under this
        // guard so the harness decision is not made from a stale
        // snapshot.
        let bindings = self.harnesses.bindings_guard().await;
        let mut local = v1(self.host.local_agent(agent).await)?;
        local.validate_workspace(&workspace)?;
        // A built-in attach names the concrete harness it targets. A
        // hook `session` request is opaque and keeps the mailbox's own
        // adapter; an all-None request is a status read.
        let requested = if session.is_some() {
            None
        } else if codex_thread.is_some() {
            Some("codex")
        } else if attachment.is_some() {
            Some("claude")
        } else {
            None
        };
        let mut transitioned = false;
        // Mailboxes whose reachable record already owns the
        // requested session; `--takeover` releases them only after
        // this mailbox's own attach has succeeded.
        let mut session_owners: Vec<(PublicKey, String)> = Vec::new();
        if let Some(requested) = requested {
            // Validate the request before any stored-state probe: a
            // malformed attachment is never reported as a conflict,
            // and a malformed discovery context cannot wedge a
            // transition that would fail its later validation.
            if let Some(attachment) = &attachment {
                attachment.validate().map_err(attach_failure)?;
            }
            if let Some(discovery) = &discovery {
                discovery.validate().map_err(attach_failure)?;
            }
            let stored = canonical_harness(&local.harness);
            if self.harnesses.attach_harness_supported(requested) {
                if stored != requested && !local.harness.is_empty() && local.harness != "manual" {
                    return Err(attach_failure(anyhow::Error::new(HarnessMismatch {
                        agent: local.name.clone(),
                        stored_harness: local.harness.clone(),
                        requested_harness: requested.into(),
                    })));
                }
                let needs_transition = local.harness != requested;
                if needs_transition {
                    // The transition is durable. A target that cannot
                    // attach is rejected read-only first so an
                    // empty/`manual` mailbox is not wedged onto a
                    // concrete harness with no binding.
                    self.harnesses
                        .prevalidate_attach(
                            &local,
                            attachment.as_ref(),
                            codex_thread.as_deref(),
                            discovery.as_ref(),
                        )
                        .await
                        .map_err(attach_failure)?;
                }
                // `--takeover` governs a stored session under the
                // target harness; it skips the conflict probe (which a
                // corrupt record would otherwise turn into a fatal
                // read) just as the platform attach does.
                if !takeover {
                    let snapshot = LocalAgent {
                        harness: requested.into(),
                        ..local.clone()
                    };
                    let stored_attachment = self
                        .harnesses
                        .stored_v1_attachment_locked(&snapshot)
                        .await
                        .map_err(|error| Error::new(ErrorKind::Failure, format!("{error:#}")))?;
                    // The same precedence as the attach dispatch: a
                    // Codex thread wins over a stale Claude field.
                    let requested_session = codex_thread
                        .as_deref()
                        .or(attachment
                            .as_ref()
                            .map(|attachment| attachment.session_id.as_str()))
                        .unwrap_or_default();
                    attach_conflict(
                        &local.name,
                        requested,
                        requested_session,
                        &stored_attachment,
                        takeover,
                    )
                    .map_err(attach_failure)?;
                }
                // One live session belongs to one mailbox. A
                // different mailbox whose reachable record names
                // this session is its owner: without `--takeover`
                // that is a typed conflict, and `--takeover`
                // releases the owner's binding so a session never
                // ends up bound to two mailboxes at once.
                {
                    let requested_session = codex_thread
                        .as_deref()
                        .or(attachment
                            .as_ref()
                            .map(|attachment| attachment.session_id.as_str()))
                        .unwrap_or_default();
                    if !requested_session.is_empty() {
                        for other in self.host.active_agents().await? {
                            // Only a mailbox of the requested harness
                            // can record this session; skipping the
                            // rest keeps setup from asking every hook
                            // adapter about its own sessions.
                            if other.agent == agent
                                || canonical_harness(&other.harness) != canonical_harness(requested)
                            {
                                continue;
                            }
                            let owned = self
                                .harnesses
                                .stored_attachment_locked(&other)
                                .await
                                .map_err(|error| {
                                    Error::new(ErrorKind::Failure, format!("{error:#}"))
                                })?;
                            let target = match owned {
                                StoredAttachment::Reachable(target)
                                    if canonical_harness(&target.harness)
                                        == canonical_harness(requested)
                                        && target.session_id == requested_session =>
                                {
                                    target
                                }
                                _ => continue,
                            };
                            if !takeover {
                                return Err(attach_failure(anyhow::Error::new(SessionConflict {
                                    agent: other.name.clone(),
                                    harness: target.harness,
                                    session_id: target.session_id,
                                    requested_harness: requested.into(),
                                    requested_session_id: requested_session.to_owned(),
                                })));
                            }
                            // Release under the stored spelling, which
                            // is what names the binding file.
                            session_owners.push((other.agent, target.harness));
                        }
                    }
                }
                if needs_transition {
                    match self
                        .host
                        .register_agent(
                            local.agent,
                            local.name.clone(),
                            local.workspace.clone(),
                            requested.into(),
                        )
                        .await
                    {
                        Ok(updated) => local = updated,
                        Err(error) => {
                            // A concurrent registration can transition
                            // the mailbox between the decision and this
                            // transaction; keep the typed refusal.
                            let current = v1(self.host.local_agent(agent).await)?;
                            let stored = canonical_harness(&current.harness);
                            if stored != requested
                                && !current.harness.is_empty()
                                && current.harness != "manual"
                            {
                                return Err(attach_failure(anyhow::Error::new(HarnessMismatch {
                                    agent: current.name,
                                    stored_harness: current.harness,
                                    requested_harness: requested.into(),
                                })));
                            }
                            return Err(Error::new(ErrorKind::Failure, error.to_string()));
                        }
                    }
                    transitioned = true;
                }
            }
        }
        let mut attached = match self
            .harnesses
            .attach_locked(
                &local,
                attachment,
                codex_thread,
                session,
                takeover,
                discovery,
            )
            .await
            .map_err(attach_failure)
        {
            Ok(status) => {
                // The replacement is explicit: release each previous
                // owner's binding only once this mailbox is attached.
                for (owner, harness) in session_owners {
                    self.harnesses.remove_v1_binding(owner, &harness)?;
                }
                Ok(status)
            }
            Err(error) => Err(error),
        };
        drop(bindings);
        // A fresh attachment may clear a held row's cause — a
        // previously uncertain or missing session now answers — so
        // re-queue held rows for a fresh claim evaluation.
        if let Ok(status) = &mut attached {
            self.host
                .release_held(&MailboxKey {
                    node: self.host.node(),
                    agent,
                })
                .await?;
            // Setup reports the waiting messages this attachment has
            // not been told about yet, so the agent can fetch them
            // before the next notice round. A slow or failing read
            // omits the ids instead of failing setup.
            if let (Some(harness), Some(session_id)) =
                (status.harness.as_deref(), status.session_id.as_deref())
            {
                match self
                    .host
                    .attach_pending_ids(
                        agent,
                        harness,
                        session_id,
                        &local.workspace.to_string_lossy(),
                        self.host.now(),
                    )
                    .await
                {
                    Ok(ids) => status.pending_ids = ids,
                    Err(error) => tracing::warn!(
                        target: "ax::messaging",
                        agent = %hex::encode(agent.0),
                        %error,
                        "attach pending report unavailable"
                    ),
                }
            }
        }
        // The transition is durable even when the attach that followed
        // it failed; the public descriptor must not keep advertising
        // the retired harness.
        if transitioned {
            self.publish_local_mailbox(agent).await?;
        }
        Ok(serde_json::to_value(attached?)?)
    }

    async fn handle_resolve(&self, name: String) -> Result<Value> {
        Ok(serde_json::to_value(v1(self
            .host
            .agent_by_name(&name)
            .await)?)?)
    }

    async fn handle_remote_mailbox(&self, node: PublicKey, name: String) -> Result<Value> {
        Ok(serde_json::to_value(v1(resolve_remote_mailbox(
            &self.host,
            self.link.as_deref(),
            node,
            &name,
        )
        .await)?)?)
    }

    async fn handle_mailbox_name(&self, node: PublicKey, agent: PublicKey) -> Result<Value> {
        let published = match v1(self.host.directory_entry(node, agent).await)? {
            Some(super::super::directory::DirectorySelection::Current { descriptor, .. }) => {
                descriptor.details.map(|details| details.name)
            }
            _ => None,
        };
        let name = match published {
            Some(name) => Some(name),
            None if node == self.host.node() => self
                .host
                .local_agent(agent)
                .await
                .ok()
                .map(|local| local.name),
            None => None,
        };
        Ok(serde_json::to_value(name)?)
    }

    async fn handle_enqueue(&self, envelope: Signed<Message>) -> Result<Value> {
        Ok(serde_json::to_value(v1(self
            .host
            .enqueue(envelope)
            .await)?)?)
    }

    async fn handle_fetch(&self, request: LocalFetchRequest) -> Result<Value> {
        let fetched = v1(self.host.fetch_local(request).await)?;
        self.withdraw_fetched_notice(&fetched);
        Ok(serde_json::to_value(fetched)?)
    }

    async fn handle_fetch_attempt(
        &self,
        request: LocalFetchRequest,
        attempt_id: String,
    ) -> Result<Value> {
        let fetched = v1(self.host.fetch_attempt_local(request, &attempt_id).await)?;
        self.withdraw_fetched_notice(&fetched);
        Ok(serde_json::to_value(fetched)?)
    }

    async fn handle_processing_policy(&self, request: LocalOwnerRequest) -> Result<Value> {
        Ok(serde_json::to_value(v1(self
            .host
            .processing_policy(request)
            .await)?)?)
    }

    async fn handle_stop_processing(&self, request: LocalOwnerRequest) -> Result<Value> {
        Ok(serde_json::to_value(v1(self
            .host
            .stop_processing(request)
            .await)?)?)
    }

    async fn handle_clear_mailbox(&self, request: LocalOwnerRequest) -> Result<Value> {
        // The same owner authentication the processing controls use:
        // the request must carry the trusted root's signature, and
        // the host's own clear_mailbox checks root and node again.
        let payload = request
            .authenticate()
            .map_err(|error| Error::usage(format!("refused owner request: {error}")))?;
        let mailbox = match payload.operation {
            LocalOwnerOperation::ClearMailbox { mailbox } => mailbox,
            _ => return Err(Error::usage("owner request is not a clear-mailbox request")),
        };
        let key = self.mailbox_signing_key(mailbox.agent)?;
        let receipt: ClearReceipt = v1(self.host.clear_mailbox(request, &key).await)?;
        // Cleared mail is discarded; a still-queued fetch notice
        // would invite fetching it, so it is withdrawn like a
        // fetched message's notice.
        if !receipt.cleared.is_empty() {
            self.withdraw_clear_notices(mailbox.agent, &receipt.cleared);
        }
        Ok(serde_json::to_value(receipt)?)
    }

    async fn handle_reply(&self, request: ReplyRequest) -> Result<Value> {
        Ok(serde_json::to_value(v1(self
            .host
            .reply_local(request)
            .await)?)?)
    }

    async fn handle_inbox(&self, agent: PublicKey, workspace: PathBuf) -> Result<Value> {
        let local = v1(self.host.local_agent(agent).await)?;
        local.validate_workspace(&workspace)?;
        Ok(serde_json::to_value(v1(self
            .host
            .inbox_local(agent)
            .await)?)?)
    }

    async fn handle_status(&self, id: String) -> Result<Value> {
        Ok(serde_json::to_value(v1(self
            .host
            .local_status(&id)
            .await)?)?)
    }

    async fn handle_watch(
        &self,
        id: Option<String>,
        agent: Option<PublicKey>,
        after_cursor: Option<u64>,
    ) -> Result<Value> {
        Ok(serde_json::to_value(v1(self
            .host
            .watch_local(id.as_deref(), agent, after_cursor)
            .await)?)?)
    }

    async fn handle_list(&self, author: Author) -> Result<Value> {
        Ok(serde_json::to_value(v1(self
            .host
            .local_messages(author)
            .await)?)?)
    }

    async fn handle_cancel(&self, request: Signed<CancelPayload>) -> Result<Value> {
        Ok(serde_json::to_value(v1(self
            .host
            .cancel_local(request)
            .await)?)?)
    }

    async fn handle_retry(&self, id: String) -> Result<Value> {
        Ok(serde_json::to_value(v1(self.host.retry_local(&id).await)?)?)
    }

    async fn handle_discover(&self) -> Result<Value> {
        // One whole-operation budget covers the per-context listings,
        // the saved-attachment re-probes and the mailbox annotation;
        // reaching it publishes what was verified and names what was
        // not, instead of letting any one endpoint extend the call.
        let deadline =
            std::time::Instant::now() + crate::messaging::harness::DISCOVERY_OPERATION_CEILING;
        let discovery = self
            .harnesses
            .discover_until(deadline)
            .await
            .map_err(|error| Error::new(ErrorKind::Failure, error.to_string()))?;
        Ok(serde_json::to_value(v1(self
            .annotate(discovery, deadline)
            .await)?)?)
    }

    async fn handle_session_wait(
        &self,
        socket: PathBuf,
        session_id: String,
        workspace: PathBuf,
        claude_config_dir: Option<PathBuf>,
        waiter: u64,
    ) -> Result<Value> {
        let reply = self
            .session_wait(socket, session_id, workspace, claude_config_dir, waiter)
            .await?;
        Ok(serde_json::to_value(reply)?)
    }

    fn handle_session_wait_done(&self, waiter: u64, ack: Option<u64>) -> Result<Value> {
        #[cfg(unix)]
        self.harnesses.session_wait_done(waiter, ack);
        #[cfg(not(unix))]
        let _ = (waiter, ack);
        Ok(serde_json::json!({}))
    }

    async fn handle_session_mailboxes(
        &self,
        socket: PathBuf,
        session_id: String,
        workspace: PathBuf,
        claude_config_dir: Option<PathBuf>,
    ) -> Result<Value> {
        #[cfg(unix)]
        let names = {
            let mailboxes = self.workspace_claude_mailboxes(&workspace).await?;
            if mailboxes.is_empty() {
                Vec::new()
            } else {
                self.harnesses
                    .session_mailboxes(
                        &crate::messaging::harness::unix::HookSession {
                            socket,
                            session_id,
                            workspace,
                            claude_config_dir,
                        },
                        &mailboxes,
                    )
                    .await
            }
        };
        #[cfg(not(unix))]
        let names: Vec<String> = {
            let _ = (socket, session_id, workspace, claude_config_dir);
            Vec::new()
        };
        Ok(serde_json::to_value(names)?)
    }
}
