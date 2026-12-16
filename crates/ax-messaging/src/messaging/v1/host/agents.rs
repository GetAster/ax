//! Local agent registrations and workspace ownership.

use super::*;

impl V1MessagingHost {
    /// Register one local agent mailbox. The registration is node-local and
    /// unsigned; the v1 message contract binds authors through transport
    /// admission, and the existing registration grant still protects the local
    /// setup path. A repeated identical registration is idempotent; a removed
    /// agent cannot be revived.
    pub async fn register_agent(
        &self,
        agent: PublicKey,
        name: String,
        workspace: PathBuf,
        harness: String,
    ) -> V1Result<LocalAgent> {
        self.register_agent_inner(agent, name, workspace, harness)
            .await
            .map_err(into_v1)
    }

    async fn register_agent_inner(
        &self,
        agent: PublicKey,
        name: String,
        workspace: PathBuf,
        harness: String,
    ) -> Result<LocalAgent> {
        let _guard = self.0.operation.lock().await;
        ensure!(workspace.is_absolute(), "local workspace must be absolute");
        let candidate = LocalAgent {
            schema_version: RECORD_SCHEMA_VERSION,
            agent,
            root: self.0.root,
            node: self.0.node,
            name,
            workspace,
            harness,
            revision: 1,
            active: true,
            launcher: None,
        };
        candidate.validate()?;
        let records = self.0.store.list::<LocalAgent>().await?;
        for old in &records {
            if old.agent == agent {
                ensure!(
                    old.active,
                    "agent registration was removed; create a new identity"
                );
                ensure!(
                    old.name == candidate.name && old.workspace == candidate.workspace,
                    "conflicting local agent, name or workspace assignment"
                );
                let stored = crate::messaging::harness::canonical_harness(&old.harness);
                let requested = crate::messaging::harness::canonical_harness(&candidate.harness);
                ensure!(
                    stored.is_empty()
                        || stored == "manual"
                        || requested.is_empty()
                        || stored == requested,
                    "agent belongs to another harness"
                );
                // An empty or `manual` mailbox moves to the concrete harness
                // being registered, and the historic `claude-code` spelling is
                // rewritten to its canonical id.
                if !requested.is_empty() && old.harness != requested {
                    let mut updated = old.clone();
                    updated.harness = requested.to_owned();
                    updated.revision = updated
                        .revision
                        .checked_add(1)
                        .ok_or_else(|| anyhow!("agent revision exhausted"))?;
                    let mut transaction = Transaction::new();
                    transaction.put(&updated)?;
                    self.0.store.commit(transaction).await?;
                    return Ok(updated);
                }
                return Ok(old.clone());
            }
            if old.active && old.name == candidate.name {
                return Err(anyhow!("another agent already uses the name"));
            }
        }
        let mut transaction = Transaction::new();
        transaction.create(&candidate)?;
        self.0.store.commit(transaction).await?;
        Ok(candidate)
    }

    /// Record the harness launcher setup found for an active local agent in
    /// `workspace`. Repeating the same launcher changes nothing.
    pub(crate) async fn record_launcher(
        &self,
        agent: PublicKey,
        workspace: PathBuf,
        launcher: PathBuf,
    ) -> V1Result<LocalAgent> {
        self.record_launcher_inner(agent, workspace, launcher)
            .await
            .map_err(into_v1)
    }

    async fn record_launcher_inner(
        &self,
        agent: PublicKey,
        workspace: PathBuf,
        launcher: PathBuf,
    ) -> Result<LocalAgent> {
        let _guard = self.0.operation.lock().await;
        let mut record = self
            .0
            .store
            .get::<LocalAgent>(&hex::encode(agent.0))
            .await?
            .filter(|record| record.active)
            .ok_or_else(|| anyhow!("{}", Self::UNKNOWN_LOCAL_AGENT))?;
        ensure!(
            record.workspace == workspace,
            "agent belongs to another workspace"
        );
        if record.launcher.as_ref() == Some(&launcher) {
            return Ok(record);
        }
        record.launcher = Some(launcher);
        record.revision = record
            .revision
            .checked_add(1)
            .ok_or_else(|| anyhow!("agent revision exhausted"))?;
        record.validate()?;
        let mut transaction = Transaction::new();
        transaction.put(&record)?;
        self.0.store.commit(transaction).await?;
        Ok(record)
    }

    /// Every retained local registration, including removed tombstones.
    pub async fn agents(&self) -> V1Result<Vec<LocalAgent>> {
        self.0
            .store
            .list::<LocalAgent>()
            .await
            .map_err(V1Error::rejected)
    }

    pub(crate) async fn active_agents(&self) -> V1Result<Vec<LocalAgent>> {
        Ok(self
            .agents()
            .await?
            .into_iter()
            .filter(|agent| agent.active)
            .collect())
    }

    /// The answer for a mailbox with no local registration at all. It is not
    /// permanent: `register_agent` may create the identity later, and a
    /// destination store restored from older state or reset during an upgrade
    /// loses registrations it can regain. It is the long-standing
    /// `local_agent` text so an older sender sees exactly the transient answer
    /// it has always retried.
    pub(crate) const UNKNOWN_LOCAL_AGENT: &str = "unknown local agent";

    /// Load one active local agent. A removed registration is never usable.
    pub(crate) async fn local_agent(&self, agent: PublicKey) -> V1Result<LocalAgent> {
        let record = self
            .0
            .store
            .get::<LocalAgent>(&hex::encode(agent.0))
            .await
            .map_err(V1Error::rejected)?
            .ok_or_else(|| V1Error::rejected(anyhow!("{}", Self::UNKNOWN_LOCAL_AGENT)))?;
        ensure_v1(record.active, "agent registration was removed")?;
        Ok(record)
    }

    pub(crate) async fn agent_by_name(&self, name: &str) -> V1Result<LocalAgent> {
        self.active_agents()
            .await?
            .into_iter()
            .find(|agent| agent.name == name)
            .ok_or_else(|| V1Error::rejected(anyhow!("{}", Self::UNKNOWN_LOCAL_AGENT)))
    }

    /// Move an agent to another workspace without replacing its key or name.
    pub(crate) async fn move_agent(
        &self,
        agent: PublicKey,
        from: &Path,
        to: PathBuf,
    ) -> V1Result<LocalAgent> {
        self.move_agent_inner(agent, from, to)
            .await
            .map_err(into_v1)
    }

    async fn move_agent_inner(
        &self,
        agent: PublicKey,
        from: &Path,
        to: PathBuf,
    ) -> Result<LocalAgent> {
        let _guard = self.0.operation.lock().await;
        ensure!(to.is_absolute(), "local workspace must be absolute");
        let mut local = self.local_agent(agent).await?;
        ensure!(
            local.workspace == from || local.workspace == to,
            "agent workspace changed; inspect ax agent list before retrying"
        );
        let mut transaction = Transaction::new();
        let mut committed = false;
        if local.workspace != to {
            local.workspace = to.clone();
            local.revision = local
                .revision
                .checked_add(1)
                .ok_or_else(|| anyhow!("agent revision exhausted"))?;
            local.validate()?;
            transaction.put(&local)?;
            committed = true;
        }
        // The launch plan is snapshotted into the mailbox policy, and the
        // claim path launches from that snapshot, so the durable policy must
        // follow the agent record in the same transaction. A policy left
        // pointing at the old workspace freezes every claim in the old
        // directory and fails the submission recheck against the moved agent,
        // which loops without processing anything. The guard is the policy's
        // own stored workspace, not the agent's: a move performed before this
        // reconcile existed already left `local.workspace == to` while the
        // policy still names the old workspace, so repeating the same move is
        // the natural repair. There is no independent custom workspace to
        // preserve: the config path always snapshots the agent workspace. The
        // revision increases because a changed policy record must, and the new
        // plan is what it names.
        let mailbox = MailboxKey {
            node: self.0.node,
            agent: local.agent,
        };
        if let Some(mut policy) = self
            .0
            .store
            .get::<MailboxPolicy>(&mailbox.storage_id())
            .await?
        {
            let workspace = to.display().to_string();
            if policy.harness.workspace.as_deref() != Some(workspace.as_str()) {
                policy.harness.workspace = Some(workspace);
                policy.revision = policy
                    .revision
                    .checked_add(1)
                    .ok_or_else(|| anyhow!("policy revision exhausted"))?;
                policy.validate()?;
                let now = self.now();
                ensure!(now > 0, "clock returned a zero timestamp");
                transaction.put(&policy)?;
                // A bumped revision must have a cause in the event log: watch
                // consumers and `Attempt.policy_revision` name it, and the
                // owner policy writer announces the same event.
                transaction.event(EventDraft {
                    event_id: ulid::Ulid::new().to_string(),
                    principal: principal_scope(Destination::Mailbox {
                        node: mailbox.node,
                        agent: mailbox.agent,
                    }),
                    message_id: None,
                    attempt_id: None,
                    created_at_ms: now,
                    payload: EventPayload::MailboxPolicyChanged {
                        revision: policy.revision,
                    },
                })?;
                committed = true;
            }
        }
        if !committed {
            return Ok(local);
        }
        self.0.store.commit(transaction).await?;
        // A moved workspace, or a repaired policy snapshot, may clear a held
        // row's cause — a workspace mismatch, a stale harness binding — so
        // re-queue held rows for a fresh claim evaluation.
        self.release_held_inner(&MailboxKey {
            node: self.0.node,
            agent: local.agent,
        })
        .await?;
        // A moved workspace, or a repaired policy snapshot, must not be used
        // for a new claim until the scheduler re-reads the retained records.
        self.signal_processing();
        Ok(local)
    }

    /// Remove an agent registration while retaining its key and history. The
    /// tombstone prevents a later setup from reviving the same identity.
    ///
    /// Removal is resumable. `LocalRuntime` deactivates the registration, then
    /// publishes the public directory removal and detaches the harness; each
    /// later step can fail separately or be interrupted by daemon loss. A
    /// repeated request for the retained identity and workspace validates the
    /// tombstone and succeeds without another write, so the remaining steps
    /// can run. A different workspace is still rejected.
    pub(crate) async fn remove_agent(
        &self,
        agent: PublicKey,
        workspace: &Path,
    ) -> V1Result<LocalAgent> {
        self.remove_agent_inner(agent, workspace)
            .await
            .map_err(into_v1)
    }

    async fn remove_agent_inner(&self, agent: PublicKey, workspace: &Path) -> Result<LocalAgent> {
        let _guard = self.0.operation.lock().await;
        let mut local = self
            .0
            .store
            .get::<LocalAgent>(&hex::encode(agent.0))
            .await?
            .ok_or_else(|| anyhow!("unknown local agent"))?;
        ensure!(
            local.agent == agent,
            "local agent identity does not match its key"
        );
        ensure!(
            local.workspace == workspace,
            "agent workspace changed; inspect ax agent list before retrying"
        );
        if !local.active {
            // An earlier removal already committed the local tombstone but
            // stopped before its directory or harness cleanup. Repeating the
            // exact identity and workspace is an idempotent success.
            return Ok(local);
        }
        local.active = false;
        local.revision = local
            .revision
            .checked_add(1)
            .ok_or_else(|| anyhow!("agent revision exhausted"))?;
        let mut transaction = Transaction::new();
        transaction.put(&local)?;
        self.0.store.commit(transaction).await?;
        // A removed registration stops new claims; an existing run is still
        // reconciled and settled before its mailbox is released.
        self.signal_processing();
        Ok(local)
    }

    // ------------------------------------------------------------------
    // Directory. These are in-process host interfaces; the exchange RPC
    // method is exposed by the session-scoped service.
    // Authority is the descriptor signature itself: publication and removal
    // must be signed by this host's node key, and admission must be signed by
    // the owning node key supplied by the caller. Replica admission carries no
    // owner authority. Page and snapshot exchange is served only by the owning
    // node; forwarding and replica-to-replica relay are later work.
    // ------------------------------------------------------------------
}
