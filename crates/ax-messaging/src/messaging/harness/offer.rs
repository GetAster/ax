//! One-time offer of a mailbox whose session is not running.
//!
//! When a built-in Claude or Codex mailbox has waiting mail, launching is off
//! and its saved session is resumable or confirmed gone, the live sessions of
//! the same harness in the mailbox's workspace that hold no mailbox are told
//! once that the mailbox has mail waiting. A Claude session is told only when
//! a person started it in a terminal; headless runs, including sessions ax
//! launched, are never told. The notice names the setup command
//! and nothing about the mail: no body, sender, count or message ID. It marks
//! no pickup and leaves every processing record unchanged; the session decides
//! whether to run setup.
//!
//! Before any offer, the saved session itself is looked for at a new endpoint.
//! When it is live, the binding is re-bound and nobody is offered the mailbox.
//!
//! Candidates come from one configuration root: the one the binding recorded,
//! or the host's default root when it recorded none. A session named by
//! another mailbox's saved binding is never a candidate.
//!
//! One private record per mailbox and harness (`offers/{harness}-{agent}.json`
//! beside the bindings) holds the episode it belongs to (binding generation and
//! saved session ID), the newest message an offer pass acted on, and the
//! sessions told in this episode. A pass runs only for a message newer than
//! that one, so a scheduler tick without new mail runs no discovery. A session
//! is added to the record only after its notice was delivered, so a failed
//! delivery is tried again on the next arriving message, and a told session is
//! never told again in the same episode. A session whose notice hook is
//! between turns is the exception: the pass is not recorded as acted on, so
//! the next pass offers again once its next waiter runs. A new setup (new
//! generation or session) starts a fresh episode.

use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use anyhow::{Result, anyhow};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::messaging::keys::PublicKey;
use crate::messaging::v1::local::LocalAgent;

use super::refresh::{
    RefreshOrigin, RefreshOutcome, bounded_record_bytes, harness_root, same_root,
};
use super::shared::{Binding, Discovered, Harnesses, LiveTransport};
use super::{DiscoveryContext, SessionTarget, offer_notice, quote, shell_path};

/// Sessions one offer pass may tell.
pub(crate) const MAX_OFFER_CANDIDATES: usize = 8;
/// Sessions one episode's record may name. Once it is full, the episode
/// offers to nobody else.
pub(crate) const MAX_OFFERED_SESSIONS: usize = 16;
/// Part of the caller's budget kept for delivery and the record save after
/// discovery.
const OFFER_DELIVERY_RESERVE: Duration = Duration::from_secs(3);

/// The private offer record for one mailbox and harness.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct OfferRecord {
    /// Generation of the binding whose session is not running.
    pub(crate) generation: u64,
    /// Saved session ID of that binding.
    pub(crate) session_id: String,
    /// Newest message ID an offer pass acted on in this episode.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) last_message: Option<String>,
    /// Sessions that received the offer in this episode.
    #[serde(default)]
    pub(crate) notified: Vec<OfferedSession>,
}

/// One session that received the offer.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct OfferedSession {
    pub(crate) session_id: String,
    pub(crate) at_ms: u64,
}

/// Path of the private offer record for one mailbox and harness.
pub(crate) fn offer_record_path(v1_directory: &Path, agent: PublicKey, harness: &str) -> PathBuf {
    v1_directory
        .join("offers")
        .join(format!("{harness}-{}.json", hex::encode(agent.0)))
}

/// Read one offer record. A missing or unreadable record starts a fresh
/// episode; the worst case is one repeated offer on the next arriving message.
pub(crate) fn read_offer(path: &Path) -> Option<OfferRecord> {
    crate::files::read_bounded(path, 65536, true)
        .ok()
        .and_then(|bytes| serde_json::from_slice::<OfferRecord>(&bytes).ok())
}

fn save_offer(path: &Path, record: &OfferRecord) -> Result<()> {
    let parent = path
        .parent()
        .ok_or_else(|| anyhow!("offer record path has no parent"))?;
    crate::platform::private::private_dir(parent).map_err(|error| anyhow!("{error}"))?;
    // Session IDs are bounded at 4 KiB each, so a full list of very long IDs
    // can exceed the record bound; dropping the list then risks one repeat.
    let bytes = bounded_record_bytes(record, |record| record.notified.clear())?;
    crate::platform::private::save_private(path, &bytes).map_err(|error| anyhow!("{error}"))
}

/// Remove the offer record with its binding.
pub(crate) fn remove_offer(v1_directory: &Path, agent: PublicKey, harness: &str) {
    match std::fs::remove_file(offer_record_path(v1_directory, agent, harness)) {
        Ok(()) => {}
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        Err(error) => tracing::debug!(
            target: "ax::messaging",
            %error,
            "mailbox offer record was not removed"
        ),
    }
}

/// Stable notice ID for one offer: the same mailbox, episode and session
/// always produce the same ID, so a repeat after a lost record save carries
/// the ID the session already saw.
pub(crate) fn offer_notice_id(
    agent: PublicKey,
    generation: u64,
    saved_session: &str,
    candidate: &str,
) -> String {
    let digest = Sha256::digest(
        format!(
            "ax-offer:{}:{generation}:{saved_session}:{candidate}",
            hex::encode(agent.0)
        )
        .as_bytes(),
    );
    let mut bytes = [0u8; 16];
    bytes.copy_from_slice(&digest[..16]);
    uuid::Uuid::from_bytes(bytes).to_string()
}

impl<T: LiveTransport> Harnesses<T> {
    /// One offer pass for a mailbox whose saved session is not running.
    /// `newest` is the newest due message no session was told about; the
    /// pass runs only when it is newer than the record's last message.
    /// Returns the session IDs that received the offer.
    pub(super) async fn offer_within(
        &self,
        local: &LocalAgent,
        newest: &str,
        deadline: Instant,
    ) -> Result<Vec<String>> {
        // Only the Unix transport delivers offers; Windows keeps the
        // refusing default and is never asked to discover for one.
        if !cfg!(unix) {
            return Ok(Vec::new());
        }
        let harness = local.harness.as_str();
        if self.adapters.has_hook(harness) || !self.transport.builtin_harnesses().contains(&harness)
        {
            return Ok(Vec::new());
        }
        let binding = {
            let _lock = self.bindings.lock().await;
            self.v1_binding(local.agent, harness)?
        };
        let Some(binding) = binding else {
            return Ok(Vec::new());
        };
        if Path::new(&binding.reference.workspace) != local.workspace {
            return Ok(Vec::new());
        }
        let path = offer_record_path(&self.v1_directory, local.agent, harness);
        let mut record = match read_offer(&path) {
            Some(record)
                if record.generation == binding.generation
                    && record.session_id == binding.reference.session_id =>
            {
                record
            }
            _ => OfferRecord {
                generation: binding.generation,
                session_id: binding.reference.session_id.clone(),
                last_message: None,
                notified: Vec::new(),
            },
        };
        if record
            .last_message
            .as_deref()
            .is_some_and(|last| last >= newest)
        {
            return Ok(Vec::new());
        }
        let discovery_deadline = deadline
            .checked_sub(OFFER_DELIVERY_RESERVE)
            .unwrap_or_else(Instant::now);
        let target = SessionTarget {
            harness: binding.reference.harness.clone(),
            session_id: binding.reference.session_id.clone(),
            workspace: PathBuf::from(&binding.reference.workspace),
        };
        let (offered, deferred) = match self
            .refresh_live_target(
                &binding,
                &target,
                discovery_deadline,
                RefreshOrigin::ClaimReconcile,
            )
            .await
        {
            // The saved session is running at a new endpoint: it keeps the
            // mailbox, and the next pass delivers to it.
            RefreshOutcome::Replaced(live) => {
                self.rebind(local, &binding, live).await;
                (Vec::new(), false)
            }
            // The saved session may be running; offering it would hand its
            // mailbox to another session.
            RefreshOutcome::Ambiguous { .. } | RefreshOutcome::Inconclusive { .. } => {
                (Vec::new(), false)
            }
            RefreshOutcome::NoMatch { .. } => {
                self.offer_candidates(local, &binding, &mut record, &path, discovery_deadline)
                    .await
            }
        };
        // A candidate whose notice hook is between turns takes the offer from
        // its next waiter, so the pass is repeated for the same message.
        if !deferred {
            record.last_message = Some(newest.to_owned());
        }
        if let Err(error) = save_offer(&path, &record) {
            tracing::warn!(
                target: "ax::messaging",
                %error,
                "mailbox offer record could not be saved; the next arriving message may repeat the offer"
            );
        }
        Ok(offered)
    }

    /// Save a refreshed endpoint for the saved session, unless another
    /// operation replaced the binding while discovery ran.
    async fn rebind(&self, local: &LocalAgent, attempted: &Binding<T::Live>, live: T::Live) {
        let _lock = self.bindings.lock().await;
        let Some(current) = self
            .v1_binding(local.agent, &attempted.reference.harness)
            .ok()
            .flatten()
        else {
            return;
        };
        let unchanged = match (current.live.as_ref(), attempted.live.as_ref()) {
            (None, None) => true,
            (Some(current), Some(attempted)) => T::same_live(current, attempted),
            _ => false,
        };
        if current.reference != attempted.reference || !unchanged {
            return;
        }
        if let Err(error) = self.persist_refresh(&current, live) {
            tracing::warn!(
                target: "ax::messaging",
                harness = %attempted.reference.harness,
                %error,
                "the running saved session could not be re-bound"
            );
        }
    }

    /// Tell each new candidate once and record it after delivery. Also
    /// returns whether a candidate's notice hook was between turns.
    async fn offer_candidates(
        &self,
        local: &LocalAgent,
        binding: &Binding<T::Live>,
        record: &mut OfferRecord,
        path: &Path,
        deadline: Instant,
    ) -> (Vec<String>, bool) {
        let harness = binding.reference.harness.as_str();
        let Some(held) = self.sessions_held_elsewhere(local.agent, harness) else {
            return (Vec::new(), false);
        };
        let default = self.default_discovery_context();
        let context = self.offer_context(binding, harness, &default);
        let listings = self
            .list_harness(harness, vec![context], &default, &[], deadline, None)
            .await;
        let Some(workspace) = local.workspace.to_str() else {
            return (Vec::new(), false);
        };
        let mut candidates: Vec<Discovered<T::Candidate>> = Vec::new();
        for session in listings.sessions {
            let id = session.info.target.session_id.as_str();
            let skip = session.info.target.harness != harness
                || !T::offerable(&session.candidate)
                || id == binding.reference.session_id
                || held.iter().any(|held| held == id)
                || record.notified.iter().any(|told| told.session_id == id)
                || candidates
                    .iter()
                    .any(|candidate| candidate.info.target.session_id == id)
                || !session.info.target.workspace.to_str().is_some_and(|row| {
                    crate::messaging::v1::adapters::same_workspace(row, workspace)
                });
            if skip {
                continue;
            }
            candidates.push(session);
            if candidates.len() == MAX_OFFER_CANDIDATES {
                break;
            }
        }
        let Some(shell_workspace) = shell_path(&local.workspace) else {
            return (Vec::new(), false);
        };
        let text = offer_notice(&local.name, harness, &quote(&shell_workspace));
        let mut offered = Vec::new();
        let mut deferred = false;
        for candidate in candidates {
            if record.notified.len() >= MAX_OFFERED_SESSIONS {
                break;
            }
            let session_id = candidate.info.target.session_id.clone();
            let id = offer_notice_id(
                local.agent,
                binding.generation,
                &binding.reference.session_id,
                &session_id,
            );
            match self.transport.deliver_text(&candidate, &id, &text).await {
                Ok(()) => {
                    record.notified.push(OfferedSession {
                        session_id: session_id.clone(),
                        at_ms: crate::messaging::routing::now_ms(),
                    });
                    offered.push(session_id);
                    if let Err(error) = save_offer(path, record) {
                        tracing::warn!(
                            target: "ax::messaging",
                            %error,
                            "mailbox offer was delivered but could not be recorded; the next arriving message may repeat it"
                        );
                    }
                }
                Err(error) if crate::messaging::harness::waiter_between_turns(&error) => {
                    deferred = true;
                }
                Err(error) => tracing::warn!(
                    target: "ax::messaging",
                    harness,
                    reason = %format!("{error:#}"),
                    "mailbox offer could not be delivered; the next arriving message tries again"
                ),
            }
        }
        (offered, deferred)
    }

    /// The one context candidates come from: the root the binding recorded,
    /// or the default root when it recorded none or recorded the default.
    fn offer_context(
        &self,
        binding: &Binding<T::Live>,
        harness: &str,
        default: &DiscoveryContext,
    ) -> (DiscoveryContext, bool) {
        match Self::recorded_discovery_root(binding, harness) {
            Some(root)
                if !harness_root(default, harness)
                    .is_some_and(|default_root| same_root(default_root, &root)) =>
            {
                (
                    DiscoveryContext {
                        label: None,
                        claude_config_dir: (harness == "claude").then(|| root.clone()),
                        codex_home: (harness == "codex").then_some(root),
                    },
                    false,
                )
            }
            _ => (default.clone(), true),
        }
    }

    /// Session IDs of this harness that another mailbox's saved binding
    /// names. `None` when a saved binding could not be read: that binding may
    /// name any session, so no session is offered.
    fn sessions_held_elsewhere(&self, agent: PublicKey, harness: &str) -> Option<Vec<String>> {
        let (bindings, _, failures) = self.saved_v1_bindings();
        if failures > 0 {
            tracing::warn!(
                target: "ax::messaging",
                failures,
                "a saved session binding is unreadable; no mailbox offer is made"
            );
            return None;
        }
        Some(
            bindings
                .into_iter()
                .filter(|binding| binding.agent != agent && binding.reference.harness == harness)
                .map(|binding| binding.reference.session_id)
                .collect(),
        )
    }
}
