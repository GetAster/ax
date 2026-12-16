//! Signed mailbox directory publication, replication and resolution.

use super::*;

impl V1MessagingHost {
    async fn publish_descriptor_inner(
        &self,
        registration: Option<DirectoryRegistration>,
        signed: Signed<MailboxDescriptor>,
    ) -> Result<DirectoryChange> {
        let verified = signed
            .authenticate(self.0.node)
            .map_err(|error| anyhow!("directory descriptor: {error}"))?;
        let descriptor = verified.payload().clone();
        ensure!(
            !descriptor.removed,
            "publish_descriptor requires a present descriptor; use remove_descriptor"
        );
        let _guard = self.0.operation.lock().await;
        let key = DirectoryEntry::storage_key(self.0.node, Some(descriptor.mailbox));
        let existing = self.0.store.get::<DirectoryEntry>(&key).await?;
        let (registration_wire, registration_revision) = self.resolve_registration(
            self.0.node,
            descriptor.mailbox,
            registration,
            existing.as_ref(),
        )?;
        // A first publication has no retained entry yet. Admission still sees
        // the verified registration, so a descriptor can never precede it.
        let admission_entry = existing.clone().unwrap_or_else(|| DirectoryEntry {
            schema_version: RECORD_SCHEMA_VERSION,
            node: self.0.node,
            mailbox: Some(descriptor.mailbox),
            registration_revision: Some(registration_revision),
            descriptor_revision: None,
            change_sequence: None,
            signed_registration: Some(registration_wire.clone()),
            signed_descriptor: None,
            removed: false,
        });
        let admitted = admit_descriptor(&signed, self.0.node, Some(&admission_entry))
            .map_err(|rejection| anyhow!("descriptor rejected: {rejection}"))?;
        if !admitted.changed() {
            let entry = existing
                .as_ref()
                .ok_or_else(|| anyhow!("admitted replay has no retained directory entry"))?;
            return directory_change(entry, &descriptor, false);
        }
        // The first retained change for a mailbox carries its registration so
        // a replica paging from the beginning can admit it.
        let include_registration = existing
            .as_ref()
            .is_none_or(|entry| entry.change_sequence.is_none());
        self.commit_descriptor_change(
            &admitted,
            registration_wire,
            registration_revision,
            include_registration,
            &signed,
        )
        .await
    }

    async fn remove_descriptor_inner(
        &self,
        signed: Signed<MailboxDescriptor>,
    ) -> Result<DirectoryChange> {
        let verified = signed
            .authenticate(self.0.node)
            .map_err(|error| anyhow!("directory removal marker: {error}"))?;
        let descriptor = verified.payload().clone();
        ensure!(
            descriptor.removed,
            "remove_descriptor requires a terminal removal marker"
        );
        let _guard = self.0.operation.lock().await;
        let key = DirectoryEntry::storage_key(self.0.node, Some(descriptor.mailbox));
        let existing = self
            .0
            .store
            .get::<DirectoryEntry>(&key)
            .await?
            .ok_or_else(|| anyhow!("descriptor cannot precede its signed registration"))?;
        let (registration_wire, registration_revision) =
            self.resolve_registration(self.0.node, descriptor.mailbox, None, Some(&existing))?;
        let admitted = admit_descriptor(&signed, self.0.node, Some(&existing))
            .map_err(|rejection| anyhow!("removal rejected: {rejection}"))?;
        if !admitted.changed() {
            return directory_change(&existing, &descriptor, false);
        }
        let include_registration = existing.change_sequence.is_none();
        self.commit_descriptor_change(
            &admitted,
            registration_wire,
            registration_revision,
            include_registration,
            &signed,
        )
        .await
    }

    /// `mark_incomplete` records the owning node's incomplete-exchange marker
    /// in the same transaction as a committed page change. Page application
    /// sets it so partial state can never be mistaken for a completed
    /// exchange, even across a crash.
    async fn admit_descriptor_inner(
        &self,
        owning_node: PublicKey,
        change_sequence: u64,
        registration: Option<DirectoryRegistration>,
        signed: Signed<MailboxDescriptor>,
        mark_incomplete: bool,
    ) -> Result<DirectoryChange> {
        ensure!(
            owning_node != self.0.node,
            "replica admission cannot change this node's own directory"
        );
        let verified = signed
            .authenticate(owning_node)
            .map_err(|error| anyhow!("replicated descriptor: {error}"))?;
        let descriptor = verified.payload().clone();
        let _guard = self.0.operation.lock().await;
        let key = DirectoryEntry::storage_key(owning_node, Some(descriptor.mailbox));
        let existing = self.0.store.get::<DirectoryEntry>(&key).await?;
        let (registration_wire, registration_revision) = self.resolve_registration(
            owning_node,
            descriptor.mailbox,
            registration,
            existing.as_ref(),
        )?;
        // A first replicated change may carry its signed registration with the
        // descriptor. Admission verifies the registration first, so a
        // descriptor still cannot precede it.
        let admission_entry = existing.clone().unwrap_or_else(|| DirectoryEntry {
            schema_version: RECORD_SCHEMA_VERSION,
            node: owning_node,
            mailbox: Some(descriptor.mailbox),
            registration_revision: Some(registration_revision),
            descriptor_revision: None,
            change_sequence: None,
            signed_registration: Some(registration_wire.clone()),
            signed_descriptor: None,
            removed: false,
        });
        let admitted = admit_descriptor(&signed, owning_node, Some(&admission_entry))
            .map_err(|rejection| anyhow!("replicated descriptor rejected: {rejection}"))?;
        let cursor_key = DirectoryCursor::storage_key(owning_node, owning_node);
        let cursor = self.0.store.get::<DirectoryCursor>(&cursor_key).await?;
        if !admitted.changed() {
            let entry = existing
                .as_ref()
                .ok_or_else(|| anyhow!("admitted replay has no retained directory entry"))?;
            let applied = cursor
                .as_ref()
                .map(|cursor| cursor.last_applied_sequence)
                .unwrap_or(0);
            ensure!(
                entry.change_sequence == Some(change_sequence) && applied == change_sequence,
                "duplicate directory change does not match admitted replica state"
            );
            return directory_change(entry, &descriptor, false);
        }
        let next_cursor =
            match advance_cursor(cursor.as_ref(), owning_node, owning_node, change_sequence) {
                Ok(CursorAdvance::Advanced(cursor)) => cursor,
                Ok(CursorAdvance::Duplicate) => {
                    return Err(anyhow!(
                        "directory change conflicts with the replica cursor"
                    ));
                }
                Err(rejection) => return Err(cursor_error(rejection)),
            };

        let entry = directory_entry_for(
            &admitted,
            registration_wire,
            registration_revision,
            change_sequence,
            &signed,
        )?;
        let now = self.now();
        ensure!(now > 0, "clock returned a zero timestamp");
        let mut transaction = Transaction::new();
        transaction.put(&entry)?;
        transaction.put(&next_cursor)?;
        if mark_incomplete {
            // The marker rides the page-commit transaction: a crash after this
            // commit cannot leave partial directory state unmarked.
            transaction.put(&DirectoryIncomplete {
                schema_version: RECORD_SCHEMA_VERSION,
                node: owning_node,
            })?;
        }
        transaction.event(self.directory_event(&descriptor, change_sequence, now))?;
        transaction.event(EventDraft {
            event_id: ulid::Ulid::new().to_string(),
            principal: PrincipalScope::Local,
            message_id: None,
            attempt_id: None,
            created_at_ms: now,
            payload: EventPayload::DirectoryCursorAdvanced {
                last_applied_sequence: change_sequence,
            },
        })?;
        self.0.store.commit(transaction).await?;
        directory_change(&entry, &descriptor, true)
    }

    /// Read the admitted directory state for selection. This is read-only on a
    /// replica and never offers a removed or inconsistent entry as current.
    /// Local execution is a separate decision: a mailbox run still requires an
    /// active local registration and policy.
    pub(crate) async fn directory_entry(
        &self,
        node: PublicKey,
        mailbox: PublicKey,
    ) -> V1Result<Option<DirectorySelection>> {
        self.directory_entry_inner(node, mailbox)
            .await
            .map_err(into_v1)
    }

    async fn directory_entry_inner(
        &self,
        node: PublicKey,
        mailbox: PublicKey,
    ) -> Result<Option<DirectorySelection>> {
        let key = DirectoryEntry::storage_key(node, Some(mailbox));
        let Some(entry) = self.0.store.get::<DirectoryEntry>(&key).await? else {
            return Ok(None);
        };
        ensure!(
            entry.node == node && entry.mailbox == Some(mailbox),
            "directory entry identity does not match its key"
        );
        entry.validate()?;
        if entry.removed {
            let revision = entry
                .descriptor_revision
                .ok_or_else(|| anyhow!("removal marker is missing its revision"))?;
            return Ok(Some(DirectorySelection::Removed { revision }));
        }
        let wire = entry
            .signed_descriptor
            .as_deref()
            .ok_or_else(|| anyhow!("directory entry is missing its signed descriptor"))?;
        let signed: Signed<MailboxDescriptor> = serde_json::from_slice(wire)
            .map_err(|error| anyhow!("retained descriptor is malformed: {error}"))?;
        let verified = signed
            .authenticate(node)
            .map_err(|error| anyhow!("retained descriptor is invalid: {error}"))?;
        let descriptor = verified.payload();
        let change_sequence = entry
            .change_sequence
            .ok_or_else(|| anyhow!("directory entry is missing its change sequence"))?;
        ensure!(
            descriptor.node == node
                && descriptor.mailbox == mailbox
                && !descriptor.removed
                && entry.descriptor_revision == Some(descriptor.revision),
            "retained descriptor disagrees with the admitted directory state"
        );
        Ok(Some(DirectorySelection::Current {
            descriptor: descriptor.clone(),
            change_sequence,
        }))
    }

    /// Resolve one peer mailbox name in this node's replicated directory.
    ///
    /// Proposed local interface used by `ax admin send HOST/AGENT` and
    /// `ax send HOST/AGENT`. The name is matched exactly against the owning
    /// node's node-signed descriptor (`DescriptorDetails::name`); a local
    /// registration is never consulted for another node, and a removed entry
    /// is recovered only through its retained signed registration, so a name
    /// can never resolve to a guessed or local key. `NotReceived` separates
    /// "no directory state from this node has ever been replicated" from a
    /// replicated directory that simply has no such mailbox, so a resolution
    /// failure is never mistaken for a missing mailbox.
    pub(crate) async fn resolve_remote_mailbox(
        &self,
        node: PublicKey,
        name: &str,
    ) -> V1Result<RemoteMailbox> {
        self.resolve_remote_mailbox_inner(node, name)
            .await
            .map_err(into_v1)
    }

    async fn resolve_remote_mailbox_inner(
        &self,
        node: PublicKey,
        name: &str,
    ) -> Result<RemoteMailbox> {
        ensure!(
            node != self.0.node,
            "the local node resolves mailboxes through its own registration"
        );
        let entries: Vec<DirectoryEntry> = self
            .0
            .store
            .list::<DirectoryEntry>()
            .await?
            .into_iter()
            .filter(|entry| entry.node == node && entry.mailbox.is_some())
            .collect();
        let mut current = Vec::new();
        let mut removed = false;
        for entry in &entries {
            let mailbox = entry
                .mailbox
                .ok_or_else(|| anyhow!("directory entry has no mailbox"))?;
            // Reuse the same authentication and consistency checks selection
            // uses; a corrupt entry fails closed instead of being offered.
            match self.directory_entry_inner(node, mailbox).await? {
                Some(DirectorySelection::Current { descriptor, .. }) => {
                    if descriptor
                        .details
                        .as_ref()
                        .is_some_and(|details| details.name == name)
                    {
                        current.push(mailbox);
                    }
                }
                Some(DirectorySelection::Removed { .. }) => {
                    // A removal marker carries no details. Its retained signed
                    // registration still names the mailbox, and it was
                    // authenticated when admitted, so the name is recovered
                    // under the owning node key rather than guessed.
                    let wire = entry
                        .signed_registration
                        .as_deref()
                        .ok_or_else(|| anyhow!("removal marker is missing its registration"))?;
                    let registration = verify_registration(wire, node, mailbox, self.0.root)?;
                    if registration.name == name {
                        removed = true;
                    }
                }
                None => {}
            }
        }
        current.sort();
        current.dedup();
        match current.as_slice() {
            [] if removed => Ok(RemoteMailbox::Removed),
            [] => {
                let replicated = self.directory_cursor(node, node).await?.is_some();
                Ok(if replicated {
                    RemoteMailbox::Unknown
                } else {
                    RemoteMailbox::NotReceived
                })
            }
            [mailbox] => Ok(RemoteMailbox::Current { mailbox: *mailbox }),
            mailboxes => Ok(RemoteMailbox::Ambiguous {
                mailboxes: mailboxes.to_vec(),
            }),
        }
    }

    /// Publish this node's public descriptor for one active local mailbox.
    ///
    /// `ax agent setup` uses this path. The node signs the
    /// agent registration from the root-verified local registration grant and
    /// the retained local registration facts, then signs the descriptor; the
    /// [`Self::publish_descriptor_inner`] path does the admission and
    /// commit. A repeated identical publication is a no-op, and a mailbox that
    /// is already removed can never be published again.
    pub(crate) async fn publish_local_descriptor(
        &self,
        agent: PublicKey,
        grant: &RegistrationSigned<RegistrationGrant>,
    ) -> V1Result<DirectoryChange> {
        self.publish_local_descriptor_inner(agent, grant)
            .await
            .map_err(into_v1)
    }

    async fn publish_local_descriptor_inner(
        &self,
        agent: PublicKey,
        grant: &RegistrationSigned<RegistrationGrant>,
    ) -> Result<DirectoryChange> {
        let grant =
            verify_grant(grant, self.0.root, self.0.node).context("local registration grant")?;
        ensure!(
            grant.payload().status == RecordStatus::Active,
            "local registration grant is revoked"
        );
        let local = self.local_agent(agent).await?;
        let signer = self
            .0
            .signer
            .as_ref()
            .ok_or_else(|| anyhow!("directory signing key is unavailable"))?;
        // `DescriptorDetails::harness` is a stable public harness id. A local
        // registration without a harness (or with the historic "manual"
        // marker) publishes the explicit manual id.
        let harness = if local.harness.is_empty() || local.harness == "manual" {
            "manual".to_string()
        } else {
            local.harness.clone()
        };
        let details = DescriptorDetails {
            name: local.name.clone(),
            purpose: None,
            harness: harness.clone(),
            capabilities: self
                .0
                .adapters
                .directory_capabilities(&harness)
                .unwrap_or_default(),
        };

        let key = DirectoryEntry::storage_key(self.0.node, Some(agent));
        let existing = self.0.store.get::<DirectoryEntry>(&key).await?;
        if let Some(entry) = &existing {
            ensure!(
                !entry.removed,
                "mailbox removal is terminal; the registration cannot be republished"
            );
        }
        // A repeated setup publishes nothing when the public facts are
        // unchanged. This also keeps a workspace move (private state) from
        // churning the replica change sequence.
        if let Some(entry) = &existing
            && let Some(revision) = entry.descriptor_revision
        {
            let current = self.directory_entry_inner(self.0.node, agent).await?;
            if let Some(DirectorySelection::Current {
                descriptor,
                change_sequence,
            }) = current
                && descriptor.details.as_ref() == Some(&details)
            {
                return Ok(DirectoryChange {
                    node: self.0.node,
                    mailbox: agent,
                    revision,
                    change_sequence,
                    removed: false,
                    committed: false,
                });
            }
        }
        let revision = existing
            .as_ref()
            .and_then(|entry| entry.descriptor_revision)
            .unwrap_or(0)
            .checked_add(1)
            .ok_or_else(|| anyhow!("directory revision exhausted"))?;
        let registration = AgentRegistration {
            version: 1,
            root: grant.payload().root,
            grant_id: grant.payload().grant_id.clone(),
            node: self.0.node,
            agent,
            name: local.name,
            revision: local.revision,
            status: RecordStatus::Active,
        };
        let signed_registration =
            RegistrationSigned::sign(&registration, signer).context("local agent registration")?;
        let registration =
            DirectoryRegistration::from_wire(serde_json::to_vec(&signed_registration)?)?;
        let descriptor = MailboxDescriptor::present(self.0.node, agent, revision, details);
        let signed = Signed::sign(&descriptor, signer).context("local mailbox descriptor")?;
        self.publish_descriptor_inner(Some(registration), signed)
            .await
    }

    /// Publish this node's terminal removal marker for one local mailbox.
    ///
    /// Proposed local interface used by `ax agent remove`. A mailbox that was
    /// never published, or is already removed, commits nothing.
    pub(crate) async fn remove_local_descriptor(
        &self,
        agent: PublicKey,
        grant: &RegistrationSigned<RegistrationGrant>,
    ) -> V1Result<Option<DirectoryChange>> {
        self.remove_local_descriptor_inner(agent, grant)
            .await
            .map_err(into_v1)
    }

    async fn remove_local_descriptor_inner(
        &self,
        agent: PublicKey,
        grant: &RegistrationSigned<RegistrationGrant>,
    ) -> Result<Option<DirectoryChange>> {
        let grant =
            verify_grant(grant, self.0.root, self.0.node).context("local registration grant")?;
        ensure!(
            grant.payload().status == RecordStatus::Active,
            "local registration grant is revoked"
        );
        let key = DirectoryEntry::storage_key(self.0.node, Some(agent));
        let Some(entry) = self.0.store.get::<DirectoryEntry>(&key).await? else {
            return Ok(None);
        };
        if entry.removed {
            return Ok(None);
        }
        let revision = entry
            .descriptor_revision
            .ok_or_else(|| anyhow!("directory entry has no descriptor revision"))?
            .checked_add(1)
            .ok_or_else(|| anyhow!("directory revision exhausted"))?;
        let signer = self
            .0
            .signer
            .as_ref()
            .ok_or_else(|| anyhow!("directory signing key is unavailable"))?;
        let signed = Signed::sign(
            &MailboxDescriptor::removal(self.0.node, agent, revision),
            signer,
        )
        .context("local mailbox removal marker")?;
        self.remove_descriptor_inner(signed).await.map(Some)
    }

    /// Read one replica cursor by peer and owning node.
    pub(crate) async fn directory_cursor(
        &self,
        peer: PublicKey,
        owning_node: PublicKey,
    ) -> V1Result<Option<DirectoryCursor>> {
        self.0
            .store
            .get::<DirectoryCursor>(&DirectoryCursor::storage_key(peer, owning_node))
            .await
            .map_err(V1Error::rejected)
    }

    /// Rewind a replica cursor whose sequence is ahead of the owning node. The
    /// cursor is derived resume state, not directory content: zero makes the
    /// next pull ask for a complete signed snapshot, which records the owner's
    /// real sequence. Used only when the owning node reports that the cursor is
    /// ahead (an owner restored from an older backup), so a healthy cursor is
    /// never rewound.
    ///
    /// The reset rewinds only `last_applied_sequence`. The accepted snapshot
    /// generation is a high-water mark and is preserved: the anti-rollback
    /// invariant still applies to the replacement snapshot. If the restored
    /// owner's own generation is below that mark (the backup predates a
    /// snapshot this replica already accepted), the snapshot application
    /// refuses with a clear error and the pull is retried under the normal
    /// backoff — fail-closed, by owner decision, rather than accepting a
    /// rollback. Cursors are not deletable store records, so the reset is an
    /// overwrite.
    pub(crate) async fn reset_directory_cursor(&self, owning_node: PublicKey) -> V1Result<()> {
        self.reset_directory_cursor_inner(owning_node)
            .await
            .map_err(into_v1)
    }

    async fn reset_directory_cursor_inner(&self, owning_node: PublicKey) -> Result<()> {
        ensure!(
            owning_node != self.0.node,
            "replica application cannot change this node's own directory"
        );
        let _guard = self.0.operation.lock().await;
        let previous = self
            .0
            .store
            .get::<DirectoryCursor>(&DirectoryCursor::storage_key(owning_node, owning_node))
            .await?;
        let cursor = DirectoryCursor {
            schema_version: RECORD_SCHEMA_VERSION,
            peer: owning_node,
            owning_node,
            last_applied_sequence: 0,
            snapshot_generation: previous
                .map(|cursor| cursor.snapshot_generation)
                .unwrap_or(0),
        };
        cursor.validate()?;
        let mut transaction = Transaction::new();
        transaction.put(&cursor)?;
        // The rows this replica holds for the owner are now known to predate
        // the owner's restored state. Mark the cached directory incomplete in
        // the same transaction: an on-demand name resolution then resumes the
        // exchange instead of serving a possibly stale `Current` row while the
        // post-reset pull has not completed. A stale marker only costs one
        // resume, and every complete exchange clears it.
        transaction.put(&DirectoryIncomplete {
            schema_version: RECORD_SCHEMA_VERSION,
            node: owning_node,
        })?;
        self.0.store.commit(transaction).await?;
        Ok(())
    }

    /// Drop this replica's current mailbox rows for an owning node whose
    /// complete authenticated state is the empty directory. Mirrors the
    /// replacement half of [`Self::apply_directory_snapshot`]: non-removed
    /// mailbox entries disappear, while terminal removal markers are retained
    /// (a recovery never reverses a removal). Used after the one-shot cursor
    /// reset because a signed snapshot cannot represent an empty owner:
    /// [`super::super::exchange::DirectorySnapshotPayload::validate`] requires a
    /// nonzero generation, and peers reject a zero-generation snapshot.
    pub(crate) async fn prune_directory_rows(&self, owning_node: PublicKey) -> V1Result<()> {
        self.prune_directory_rows_inner(owning_node)
            .await
            .map_err(into_v1)
    }

    async fn prune_directory_rows_inner(&self, owning_node: PublicKey) -> Result<()> {
        ensure!(
            owning_node != self.0.node,
            "replica application cannot change this node's own directory"
        );
        let _guard = self.0.operation.lock().await;
        let local: Vec<DirectoryEntry> = self
            .0
            .store
            .list::<DirectoryEntry>()
            .await?
            .into_iter()
            .filter(|entry| entry.node == owning_node && entry.mailbox.is_some())
            .collect();
        let mut transaction = Transaction::new();
        let mut changed = false;
        for entry in &local {
            if entry.removed {
                continue;
            }
            transaction.delete::<DirectoryEntry>(&entry.storage_id())?;
            changed = true;
        }
        let incomplete = DirectoryIncomplete::storage_key(owning_node);
        if self
            .0
            .store
            .get::<DirectoryIncomplete>(&incomplete)
            .await?
            .is_some()
        {
            transaction.delete::<DirectoryIncomplete>(&incomplete)?;
            changed = true;
        }
        if changed {
            let now = self.now();
            ensure!(now > 0, "clock returned a zero timestamp");
            transaction.event(EventDraft {
                event_id: ulid::Ulid::new().to_string(),
                principal: PrincipalScope::Local,
                message_id: None,
                attempt_id: None,
                created_at_ms: now,
                payload: EventPayload::DirectoryCursorAdvanced {
                    last_applied_sequence: 0,
                },
            })?;
            self.0.store.commit(transaction).await?;
        }
        Ok(())
    }

    async fn directory_sequence_value(&self, node: PublicKey) -> Result<u64> {
        Ok(self
            .0
            .store
            .get::<DirectorySequence>(&DirectorySequence::storage_key(node))
            .await?
            .map(|sequence| sequence.last_sequence)
            .unwrap_or(0))
    }

    /// Serve this node's own committed directory state after `since_sequence`.
    ///
    /// Proposed peer exchange. A page is built from retained
    /// `DirectoryChanged` events and the exact signed descriptor bytes
    /// retained beside each change sequence, oldest first and bounded by
    /// [`super::super::exchange::MAX_DIRECTORY_PAGE_CHANGES`]. A zero cursor, a range
    /// that precedes retained history, or a missing change record returns a
    /// complete authenticated snapshot instead: an absent page is never
    /// interpreted as removal. Only the owning node serves its own rows;
    /// another node's directory is rejected because replica-to-replica relay
    /// is not implemented.
    pub(crate) async fn directory_page(
        &self,
        peer: PublicKey,
        owning_node: PublicKey,
        since_sequence: u64,
        limit: u32,
    ) -> V1Result<DirectoryPageResponse> {
        self.directory_page_inner(peer, owning_node, since_sequence, limit)
            .await
            .map_err(into_v1)
    }

    async fn directory_page_inner(
        &self,
        peer: PublicKey,
        owning_node: PublicKey,
        since_sequence: u64,
        limit: u32,
    ) -> Result<DirectoryPageResponse> {
        ensure!(
            owning_node == self.0.node,
            "directory pages are served only by the owning node; replica-to-replica relay is not implemented"
        );
        ensure!(
            peer != self.0.node,
            "a node does not page its own directory over a peer session"
        );
        let limit = super::super::exchange::DirectoryPageRequest {
            since_sequence,
            limit,
        }
        .clamped_limit();
        let last = self.directory_sequence_value(self.0.node).await?;
        ensure!(
            since_sequence <= last,
            "{}",
            super::super::exchange::DIRECTORY_PAGE_AHEAD_REASON
        );
        if since_sequence == 0 {
            if last == 0 {
                return Ok(empty_directory_page());
            }
            return self
                .directory_snapshot()
                .await
                .map(DirectoryPageResponse::Snapshot);
        }
        if since_sequence == last {
            return Ok(empty_directory_page());
        }
        let events = self
            .0
            .store
            .directory_changes_after(self.0.node, since_sequence, limit + 1)
            .await?;
        // Every served sequence must follow the replica's cursor and the one
        // before it. A missing or reordered event means retained history was
        // pruned or is inconsistent: recover with a snapshot instead of
        // silently skipping state.
        for (expected, event) in (since_sequence + 1..).zip(events.iter()) {
            match event.payload {
                EventPayload::DirectoryChanged {
                    node,
                    change_sequence,
                    ..
                } if node == self.0.node && change_sequence == expected => {}
                EventPayload::DirectoryChanged { .. } => {
                    return self
                        .directory_snapshot()
                        .await
                        .map(DirectoryPageResponse::Snapshot);
                }
                _ => return Err(anyhow!("store returned a non-directory event")),
            }
        }
        let mut changes = Vec::new();
        for event in events.iter().take(limit) {
            let EventPayload::DirectoryChanged {
                mailbox,
                change_sequence,
                revision,
                removed,
                ..
            } = event.payload
            else {
                return Err(anyhow!("store returned a non-directory event"));
            };
            let Some(record) = self
                .0
                .store
                .get::<DirectoryChangeRecord>(&DirectoryChangeRecord::storage_key(
                    self.0.node,
                    mailbox,
                    change_sequence,
                ))
                .await?
            else {
                return self
                    .directory_snapshot()
                    .await
                    .map(DirectoryPageResponse::Snapshot);
            };
            ensure!(
                record.node == self.0.node
                    && record.mailbox == mailbox
                    && record.change_sequence == change_sequence
                    && record.revision == revision
                    && record.removed == removed,
                "retained directory change disagrees with its event"
            );
            let signed_descriptor = serde_json::from_slice(&record.signed_descriptor)
                .context("retained directory change descriptor is malformed")?;
            changes.push(DirectoryPageChange {
                change_sequence,
                signed_descriptor,
                registration: record.registration,
            });
        }
        let more = events.len() > limit;
        if !more {
            let through = changes
                .last()
                .map(|change| change.change_sequence)
                .unwrap_or(since_sequence);
            if through != last {
                return self
                    .directory_snapshot()
                    .await
                    .map(DirectoryPageResponse::Snapshot);
            }
        }
        Ok(DirectoryPageResponse::Page(DirectoryPage { changes, more }))
    }

    /// Build and sign this node's complete public directory. The generation is
    /// the last committed change sequence, so no separate counter is needed.
    async fn directory_snapshot(&self) -> Result<Signed<DirectorySnapshotPayload>> {
        let signer = self
            .0
            .signer
            .as_ref()
            .ok_or_else(|| anyhow!("directory snapshot signing key is unavailable"))?;
        let generation = self.directory_sequence_value(self.0.node).await?;
        ensure!(
            generation > 0,
            "directory snapshot requires at least one committed change"
        );
        let entries = self
            .0
            .store
            .list::<DirectoryEntry>()
            .await?
            .into_iter()
            .filter(|entry| entry.node == self.0.node && entry.mailbox.is_some())
            .map(directory_snapshot_entry)
            .collect::<Result<Vec<_>>>()?;
        // Every replica enforces the same bound while parsing, so an owner
        // with more mailboxes must fail closed here instead of emitting a
        // snapshot every replica rejects. Incremental pages remain available.
        ensure!(
            entries.len() <= MAX_DIRECTORY_SNAPSHOT_ENTRIES,
            "directory snapshot exceeds {MAX_DIRECTORY_SNAPSHOT_ENTRIES} mailboxes; incremental pages remain available"
        );
        let payload = DirectorySnapshotPayload {
            version: DIRECTORY_SNAPSHOT_VERSION,
            node: self.0.node,
            generation,
            sequence: generation,
            entries,
        };
        Signed::sign(&payload, signer).context("directory snapshot")
    }

    /// Apply one served page or snapshot from `owning_node`.
    ///
    /// Proposed peer exchange. A page is applied one change per atomic
    /// admission, in order. Earlier changes stay committed; a gap, conflict or
    /// invalid signature stops the page there and later changes in it are not
    /// applied, so the caller can recover with a snapshot. Every committed
    /// change also records the owning node's incomplete-exchange marker in the
    /// same transaction, because a page may be one of several and a partial
    /// exchange must never look complete; a page that reports no more changes
    /// (or a complete snapshot) clears the marker. A snapshot replaces this
    /// replica's rows for the owning node and advances the cursor to its
    /// generation in one transaction; an equal-generation re-apply is
    /// idempotent. Removed mailboxes stay terminal through both paths, and a
    /// replica never writes the owning node's change sequence.
    pub(crate) async fn apply_directory_page(
        &self,
        owning_node: PublicKey,
        response: DirectoryPageResponse,
    ) -> V1Result<DirectoryApplyReport> {
        self.apply_directory_page_inner(owning_node, response)
            .await
            .map_err(into_v1)
    }

    async fn apply_directory_page_inner(
        &self,
        owning_node: PublicKey,
        response: DirectoryPageResponse,
    ) -> Result<DirectoryApplyReport> {
        ensure!(
            owning_node != self.0.node,
            "replica application cannot change this node's own directory"
        );
        response.validate()?;
        match response {
            DirectoryPageResponse::Page(page) => {
                let more = page.more;
                let mut applied_changes = 0u64;
                for change in page.changes {
                    let registration = page_registration(&change)?;
                    self.admit_descriptor_inner(
                        owning_node,
                        change.change_sequence,
                        registration,
                        change.signed_descriptor,
                        true,
                    )
                    .await?;
                    applied_changes += 1;
                }
                if !more {
                    // The replica is caught up with the owning node's retained
                    // history, so any earlier partial exchange is complete now.
                    self.clear_directory_incomplete(owning_node).await?;
                }
                let cursor = self
                    .0
                    .store
                    .get::<DirectoryCursor>(&DirectoryCursor::storage_key(owning_node, owning_node))
                    .await?;
                Ok(DirectoryApplyReport {
                    applied_changes,
                    last_applied_sequence: cursor
                        .as_ref()
                        .map(|cursor| cursor.last_applied_sequence)
                        .unwrap_or(0),
                    snapshot_generation: cursor
                        .as_ref()
                        .map(|cursor| cursor.snapshot_generation)
                        .unwrap_or(0),
                })
            }
            DirectoryPageResponse::Snapshot(signed) => {
                let report = self.apply_directory_snapshot(owning_node, signed).await?;
                // A snapshot is a complete directory state by itself.
                self.clear_directory_incomplete(owning_node).await?;
                Ok(report)
            }
        }
    }

    /// Whether a previous exchange with `owning_node` committed at least one
    /// page without reaching the end of that node's retained history. Any
    /// cached answer for the node may then be partial until an exchange
    /// resumes and completes.
    pub(crate) async fn directory_incomplete(&self, owning_node: PublicKey) -> V1Result<bool> {
        self.0
            .store
            .get::<DirectoryIncomplete>(&DirectoryIncomplete::storage_key(owning_node))
            .await
            .map(|marker| marker.is_some())
            .map_err(V1Error::rejected)
    }

    /// Clear the incomplete-exchange marker after a complete exchange or a
    /// complete snapshot. A stale marker is safe: it only costs one resume.
    async fn clear_directory_incomplete(&self, owning_node: PublicKey) -> Result<()> {
        let mut transaction = Transaction::new();
        transaction
            .delete::<DirectoryIncomplete>(&DirectoryIncomplete::storage_key(owning_node))?;
        self.0.store.commit(transaction).await?;
        Ok(())
    }

    async fn apply_directory_snapshot(
        &self,
        owning_node: PublicKey,
        signed: Signed<DirectorySnapshotPayload>,
    ) -> Result<DirectoryApplyReport> {
        let verified = signed
            .authenticate(owning_node)
            .map_err(|error| anyhow!("directory snapshot: {error}"))?;
        let payload = verified.payload();
        ensure!(
            payload.node == owning_node,
            "directory snapshot names another node"
        );
        let _guard = self.0.operation.lock().await;
        let cursor_key = DirectoryCursor::storage_key(owning_node, owning_node);
        let cursor = self.0.store.get::<DirectoryCursor>(&cursor_key).await?;
        if let Some(cursor) = &cursor {
            ensure!(
                cursor.peer == owning_node && cursor.owning_node == owning_node,
                "directory cursor identity mismatch"
            );
            // A snapshot is content-addressed by the sequence it covers, so a
            // late or replayed snapshot can never move the replica backwards.
            ensure!(
                payload.generation >= cursor.last_applied_sequence,
                "directory snapshot generation precedes the replica cursor"
            );
            ensure!(
                payload.generation >= cursor.snapshot_generation,
                "directory snapshot predates the applied snapshot generation"
            );
        }
        let mut incoming = Vec::with_capacity(payload.entries.len());
        let mut incoming_mailboxes = HashSet::with_capacity(payload.entries.len());
        for entry in &payload.entries {
            incoming.push(snapshot_directory_entry(entry, owning_node, self.0.root)?);
            incoming_mailboxes.insert(entry.mailbox);
        }
        let local: Vec<DirectoryEntry> = self
            .0
            .store
            .list::<DirectoryEntry>()
            .await?
            .into_iter()
            .filter(|entry| entry.node == owning_node && entry.mailbox.is_some())
            .collect();
        let existing: HashMap<PublicKey, DirectoryEntry> = local
            .iter()
            .filter_map(|entry| entry.mailbox.map(|mailbox| (mailbox, entry.clone())))
            .collect();
        for entry in &local {
            if !entry.removed {
                continue;
            }
            let mailbox = entry
                .mailbox
                .ok_or_else(|| anyhow!("removal marker has no mailbox"))?;
            let Some(replacement) = incoming
                .iter()
                .find(|incoming| incoming.mailbox == Some(mailbox))
            else {
                return Err(anyhow!(
                    "directory snapshot omits a removed mailbox; removal is terminal"
                ));
            };
            ensure!(
                *replacement == *entry,
                "directory snapshot would reverse a removed mailbox"
            );
        }
        let mut transaction = Transaction::new();
        let mut changed = false;
        for record in &incoming {
            let mailbox = record
                .mailbox
                .ok_or_else(|| anyhow!("snapshot entry has no mailbox"))?;
            if existing.get(&mailbox) != Some(record) {
                transaction.put(record)?;
                changed = true;
            }
        }
        for entry in &local {
            let Some(mailbox) = entry.mailbox else {
                continue;
            };
            if !entry.removed && !incoming_mailboxes.contains(&mailbox) {
                transaction.delete::<DirectoryEntry>(&entry.storage_id())?;
                changed = true;
            }
        }
        let next_cursor = DirectoryCursor {
            schema_version: RECORD_SCHEMA_VERSION,
            peer: owning_node,
            owning_node,
            last_applied_sequence: payload.generation,
            snapshot_generation: payload.generation,
        };
        if cursor.as_ref() != Some(&next_cursor) {
            transaction.put(&next_cursor)?;
            changed = true;
        }
        if changed {
            let now = self.now();
            ensure!(now > 0, "clock returned a zero timestamp");
            transaction.event(EventDraft {
                event_id: ulid::Ulid::new().to_string(),
                principal: PrincipalScope::Local,
                message_id: None,
                attempt_id: None,
                created_at_ms: now,
                payload: EventPayload::DirectoryCursorAdvanced {
                    last_applied_sequence: payload.generation,
                },
            })?;
            self.0.store.commit(transaction).await?;
        }
        Ok(DirectoryApplyReport {
            applied_changes: payload.entries.len() as u64,
            last_applied_sequence: payload.generation,
            snapshot_generation: payload.generation,
        })
    }

    /// Resolve and authenticate the registration retained (or supplied) for a
    /// mailbox. A newer registration revision may replace the retained one;
    /// an equal revision must be the exact same signed bytes.
    fn resolve_registration(
        &self,
        node: PublicKey,
        mailbox: PublicKey,
        supplied: Option<DirectoryRegistration>,
        existing: Option<&DirectoryEntry>,
    ) -> Result<(Vec<u8>, u64)> {
        let stored_wire = existing.and_then(|entry| entry.signed_registration.clone());
        let stored_revision = existing.and_then(|entry| entry.registration_revision);
        match (supplied, stored_wire) {
            (Some(supplied), stored_wire) => {
                let registration =
                    verify_registration(supplied.wire(), node, mailbox, self.0.root)?;
                if let (Some(stored_wire), Some(stored_revision)) = (stored_wire, stored_revision) {
                    ensure!(
                        registration.revision >= stored_revision,
                        "registration revision regressed"
                    );
                    if registration.revision == stored_revision {
                        ensure!(
                            supplied.wire() == stored_wire.as_slice(),
                            "equal registration revision conflict"
                        );
                    }
                }
                Ok((supplied.wire().to_vec(), registration.revision))
            }
            (None, Some(stored_wire)) => {
                let registration = verify_registration(&stored_wire, node, mailbox, self.0.root)?;
                ensure!(
                    Some(registration.revision) == stored_revision,
                    "retained registration revision disagrees with its signed payload"
                );
                Ok((stored_wire, registration.revision))
            }
            (None, None) => Err(anyhow!("descriptor cannot precede its signed registration")),
        }
    }

    /// Commit the owning node's entry, change sequence, retained change bytes
    /// and event together.
    async fn commit_descriptor_change(
        &self,
        admitted: &AdmittedDescriptor,
        registration_wire: Vec<u8>,
        registration_revision: u64,
        include_registration: bool,
        signed: &Signed<MailboxDescriptor>,
    ) -> Result<DirectoryChange> {
        let descriptor = admitted.descriptor();
        let next = self
            .directory_sequence_value(descriptor.node)
            .await?
            .checked_add(1)
            .ok_or_else(|| anyhow!("directory change sequence exhausted"))?;
        let entry = directory_entry_for(
            admitted,
            registration_wire.clone(),
            registration_revision,
            next,
            signed,
        )?;
        // The entry keeps only current state, so the exact signed bytes for
        // this sequence are retained beside it for peer replay.
        let change = DirectoryChangeRecord {
            schema_version: RECORD_SCHEMA_VERSION,
            node: descriptor.node,
            mailbox: descriptor.mailbox,
            change_sequence: next,
            revision: descriptor.revision,
            removed: descriptor.removed,
            signed_descriptor: serde_json::to_vec(signed)?,
            registration: include_registration.then_some(registration_wire),
        };
        let sequence = DirectorySequence {
            schema_version: RECORD_SCHEMA_VERSION,
            node: descriptor.node,
            last_sequence: next,
        };
        let now = self.now();
        ensure!(now > 0, "clock returned a zero timestamp");
        let mut transaction = Transaction::new();
        transaction.put(&entry)?;
        transaction.put(&change)?;
        transaction.put(&sequence)?;
        transaction.event(self.directory_event(descriptor, next, now))?;
        self.0.store.commit(transaction).await?;
        // A committed local directory change is an exchange trigger: the pull
        // scheduler wakes so connected peers observe it without waiting for
        // the bounded tick.
        self.signal_forwarding();
        directory_change(&entry, descriptor, true)
    }

    fn directory_event(
        &self,
        descriptor: &MailboxDescriptor,
        change_sequence: u64,
        now: u64,
    ) -> EventDraft {
        EventDraft {
            event_id: ulid::Ulid::new().to_string(),
            principal: PrincipalScope::Mailbox {
                node: descriptor.node,
                agent: descriptor.mailbox,
            },
            message_id: None,
            attempt_id: None,
            created_at_ms: now,
            payload: EventPayload::DirectoryChanged {
                node: descriptor.node,
                mailbox: descriptor.mailbox,
                revision: descriptor.revision,
                change_sequence,
                removed: descriptor.removed,
            },
        }
    }
}
