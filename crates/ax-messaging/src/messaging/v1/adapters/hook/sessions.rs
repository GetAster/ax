//! Private live-session bindings for executable-hook adapters.
//!
//! A hook adapter resolves its own sessions; ax stores only the opaque
//! reference the owner selected at setup (or the reference a successful run
//! reported through `reconcile_session`). The binding file lives under the
//! local private state directory and never enters a store record or a
//! synchronized directory entry.

use std::path::{Path, PathBuf};
use std::sync::Arc;

use anyhow::{Result, anyhow, bail, ensure};
use async_trait::async_trait;
use serde::{Deserialize, Serialize};

use crate::messaging::attachment::SessionConflict;
use crate::messaging::keys::PublicKey;
use crate::messaging::v1::local::LocalAgent;
use crate::messaging::v1::records::{
    Attempt, SessionIntent, SessionReference, validate_harness_id,
};
use crate::messaging::v1::sessions::{SessionChannel, SessionProbe, TerminalOutput};

use super::{
    AdapterError, HookAttachmentState, HookInspectResult, HookSession, HookSessionState,
    HookStaleNotice, MAX_HOOK_NOTICE_MESSAGE_IDS, hook_endpoint_is_absolute, session_reference,
    validate_session_id,
};
use crate::messaging::v1::adapters::registry::AdapterRegistry;
use crate::messaging::v1::records::MailboxKey;
use crate::messaging::v1::store::V1Store;

/// One saved hook session binding. The record is deliberately lenient (no
/// `deny_unknown_fields`): a file written by a newer binary must still parse
/// here, and the added fields below are optional for records written before
/// they existed.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct HookBinding {
    harness: String,
    session_id: String,
    workspace: PathBuf,
    attached_at_ms: u64,
    /// Binding era for the stale-notice dedupe key. Advanced by every fresh
    /// validated attach or capture; zero on records written before it existed.
    #[serde(default)]
    generation: u64,
    /// The endpoint the hook reported when this binding was (re)established.
    /// Absent means the hook does not report one, so no stale comparison is
    /// possible; it is never guessed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    socket: Option<PathBuf>,
}

impl HookBinding {
    fn validate(&self, harness: &str) -> Result<()> {
        validate_harness_id(&self.harness)?;
        ensure!(
            self.harness == harness,
            "hook binding names another harness"
        );
        validate_session_id(&self.session_id)?;
        ensure!(
            self.workspace.is_absolute(),
            "hook binding workspace must be absolute"
        );
        if let Some(socket) = &self.socket {
            ensure!(
                hook_endpoint_is_absolute(socket),
                "hook binding endpoint must be an absolute local path"
            );
        }
        Ok(())
    }

    fn reference(&self) -> SessionReference {
        SessionReference {
            harness: self.harness.clone(),
            session_id: self.session_id.clone(),
            workspace: self.workspace.display().to_string(),
        }
    }
}

/// Whether a saved hook session endpoint is *definitely* absent: the path no
/// longer exists or the connection is actively refused. A live-but-different
/// endpoint, a timeout, a permission failure or any other error is never
/// definite absence, so it can never produce a stale claim. The check is cheap
/// and local (no process spawn) and only runs when the saved endpoint differs
/// from the endpoint the hook reports.
async fn endpoint_is_definitely_absent(path: &Path) -> bool {
    #[cfg(unix)]
    {
        match tokio::time::timeout(
            std::time::Duration::from_millis(250),
            tokio::net::UnixStream::connect(path),
        )
        .await
        {
            Ok(Ok(_)) => false,
            Ok(Err(error)) => matches!(
                error.kind(),
                std::io::ErrorKind::NotFound | std::io::ErrorKind::ConnectionRefused
            ),
            Err(_) => false,
        }
    }
    #[cfg(windows)]
    {
        match tokio::net::windows::named_pipe::ClientOptions::new().open(path) {
            Ok(_) => false,
            Err(error) => error.kind() == std::io::ErrorKind::NotFound,
        }
    }
    #[cfg(not(any(unix, windows)))]
    {
        let _ = path;
        false
    }
}

/// Await one bounded step of the pending-message read. `None` means the read
/// did not finish inside [`PENDING_PAGE_BUDGET`], so the notice omits the ids
/// instead of delaying the hook's state check.
pub(crate) async fn within_pending_budget<T>(
    future: impl std::future::Future<Output = T>,
) -> Option<T> {
    tokio::time::timeout(PENDING_PAGE_BUDGET, future).await.ok()
}

/// Bounded wait for the mailbox's inbox page when a notice is being built.
/// The notice is a diagnostic; it never blocks the hook's state check, and an
/// unavailable or slow store simple omits the message ids.
const PENDING_PAGE_BUDGET: std::time::Duration = std::time::Duration::from_millis(250);

/// One bounded inbox page read: enough to list [`MAX_HOOK_NOTICE_MESSAGE_IDS`]
/// ids and detect that more are due.
const PENDING_PAGE_LIMIT: usize = MAX_HOOK_NOTICE_MESSAGE_IDS + 1;

/// Durable record of one emitted stale-binding notice. Lenient serde (no
/// `deny_unknown_fields`), bounded fields and a size-verified write, matching
/// the 15a stale-record discipline. The dedupe key is the binding generation,
/// the stored endpoint and the endpoint the hook observed.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct HookStaleRecord {
    pub(crate) agent: PublicKey,
    pub(crate) harness: String,
    pub(crate) session_id: String,
    pub(crate) workspace: String,
    pub(crate) generation: u64,
    pub(crate) stored_socket: PathBuf,
    pub(crate) observed_socket: PathBuf,
    pub(crate) first_seen_ms: u64,
    pub(crate) last_seen_ms: u64,
}

/// What a hook adapter reports about a saved session binding.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum SavedHookSession {
    /// The adapter reports the session reachable, or declares no inspection.
    Reachable,
    /// The adapter confirms the session does not exist.
    Missing,
    /// The adapter could not decide, failed or timed out; the diagnostic says
    /// why. Never treated as missing.
    Unknown(String),
}

/// Hook session bindings and the [`SessionChannel`] implementation the
/// scheduler uses for a mailbox whose harness is a registered hook. Production
/// composes this behind `Harnesses`; tests may use it directly.
pub(crate) struct HookSessions {
    directory: PathBuf,
    registry: Arc<AdapterRegistry>,
    /// The host's v1 store, when the composition has one, used only for the
    /// bounded pending-message read behind a stale-binding notice.
    inbox: Option<V1Store>,
}

impl HookSessions {
    pub(crate) fn open(state_directory: &Path, registry: Arc<AdapterRegistry>) -> Result<Self> {
        Ok(Self {
            directory: state_directory.join("sessions").join("hooks"),
            registry,
            inbox: None,
        })
    }

    /// Attach the host's v1 store so a stale-binding notice can list the
    /// mailbox's due messages from the existing bounded inbox page. A host
    /// composed without a store simply omits the ids.
    pub(crate) fn with_inbox(mut self, store: V1Store) -> Self {
        self.inbox = Some(store);
        self
    }

    fn file(&self, agent: [u8; 32], harness: &str) -> PathBuf {
        self.directory
            .join(format!("{harness}-{}.json", hex::encode(agent)))
    }

    fn binding(&self, agent: [u8; 32], harness: &str) -> Result<Option<HookBinding>> {
        let path = self.file(agent, harness);
        match std::fs::symlink_metadata(&path) {
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(error) => Err(error.into()),
            Ok(_) => {
                let bytes = crate::files::read_bounded(&path, 65536, true)
                    .map_err(|error| anyhow!("{error}"))?;
                let binding: HookBinding = serde_json::from_slice(&bytes)
                    .map_err(|error| anyhow!("hook session binding is invalid: {error}"))?;
                binding.validate(harness)?;
                Ok(Some(binding))
            }
        }
    }

    /// Save one validated binding. Every save is a new binding era: the
    /// generation advances so a stale-notice observation of the previous era
    /// can never suppress a notice about this one, and the recorded stale
    /// notice is cleared because the transport was re-established.
    pub(crate) fn save(
        &self,
        local: &LocalAgent,
        session: &SessionReference,
        socket: Option<PathBuf>,
    ) -> Result<()> {
        let generation = self
            .binding(local.agent.0, &session.harness)?
            .map_or(1, |previous| previous.generation.saturating_add(1));
        let binding = HookBinding {
            harness: session.harness.clone(),
            session_id: session.session_id.clone(),
            workspace: PathBuf::from(&session.workspace),
            attached_at_ms: crate::messaging::routing::now_ms(),
            generation,
            socket,
        };
        // The binding is validated as a whole before it can be written: an
        // endpoint a hook reported for a supervised capture or attach that is
        // not an absolute local path would otherwise make every later probe
        // and notice read the record as invalid and wedge the mailbox until
        // the private file was removed by hand.
        binding.validate(&session.harness)?;
        crate::platform::private::private_dir(&self.directory)
            .map_err(|error| anyhow!("{error}"))?;
        crate::platform::private::save_private(
            &self.file(local.agent.0, &session.harness),
            &crate::messaging::harness::refresh::bounded_record_bytes(&binding, |_| {})?,
        )
        .map_err(|error| anyhow!("{error}"))?;
        self.remove_notice(local.agent.0, &session.harness);
        Ok(())
    }

    fn remove(&self, agent: [u8; 32], harness: &str) -> Result<()> {
        self.remove_notice(agent, harness);
        match std::fs::remove_file(self.file(agent, harness)) {
            Ok(()) => Ok(()),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(error) => Err(error.into()),
        }
    }

    /// Path of the private notice-emission record for one mailbox and harness.
    pub(crate) fn notice_file(&self, agent: [u8; 32], harness: &str) -> PathBuf {
        self.directory
            .join("notices")
            .join(format!("{harness}-{}.json", hex::encode(agent)))
    }

    fn read_notice(&self, agent: [u8; 32], harness: &str) -> Option<HookStaleRecord> {
        crate::files::read_bounded(&self.notice_file(agent, harness), 65536, true)
            .ok()
            .and_then(|bytes| serde_json::from_slice::<HookStaleRecord>(&bytes).ok())
    }

    fn remove_notice(&self, agent: [u8; 32], harness: &str) {
        match std::fs::remove_file(self.notice_file(agent, harness)) {
            Ok(()) => {}
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(error) => tracing::debug!(
                target: "ax::messaging",
                %error,
                "hook stale-notice record was not removed"
            ),
        }
    }

    /// Persist one emitted notice durably. The record is bounded and
    /// size-verified; a repeated observation of the same state preserves the
    /// first-seen time.
    fn remember_notice(&self, mut record: HookStaleRecord) -> Result<()> {
        let pathway = self.notice_file(record.agent.0, &record.harness);
        let now = crate::messaging::routing::now_ms();
        record.first_seen_ms = match self.read_notice(record.agent.0, &record.harness) {
            Some(previous)
                if previous.generation == record.generation
                    && previous.stored_socket == record.stored_socket
                    && previous.observed_socket == record.observed_socket =>
            {
                previous.first_seen_ms
            }
            _ => now,
        };
        record.last_seen_ms = now;
        crate::platform::private::private_dir(pathway.parent().unwrap())
            .map_err(|error| anyhow!("{error}"))?;
        let bytes = crate::messaging::harness::refresh::bounded_record_bytes(&record, |_| {})?;
        crate::platform::private::save_private(&pathway, &bytes)
            .map_err(|error| anyhow!("{error}"))?;
        Ok(())
    }

    /// The mailbox's unnotified due messages from the existing bounded inbox
    /// page. The read is best effort and time-bounded: a missing store, a
    /// failed read or a slow store omits the ids instead of delaying the
    /// notice. Notified-but-unfetched rows are excluded in the query so a
    /// bounded page of already-noticed mail cannot hide newer unnotified work.
    async fn pending_page(&self, local: &LocalAgent) -> Option<(Vec<String>, u32, bool)> {
        let store = self.inbox.as_ref()?;
        let mailbox = MailboxKey {
            node: local.node,
            agent: local.agent,
        };
        let page = within_pending_budget(store.due_processing_for(
            mailbox,
            crate::messaging::routing::now_ms(),
            PENDING_PAGE_LIMIT,
            crate::messaging::v1::store::DuePageFilter::Unnotified,
        ))
        .await?
        .ok()?;
        let more = page.len() >= PENDING_PAGE_LIMIT;
        let ids = page
            .iter()
            .take(MAX_HOOK_NOTICE_MESSAGE_IDS)
            .map(|record| record.message_id.clone())
            .collect();
        let count = u32::try_from(page.len()).ok()?;
        Some((ids, count, more))
    }

    /// Build the bounded one-time notice for one stale observation.
    async fn stale_notice(
        &self,
        local: &LocalAgent,
        binding: &HookBinding,
        reference: &SessionReference,
        observed: &Path,
    ) -> HookStaleNotice {
        let workspace = crate::messaging::harness::shell_path(Path::new(&reference.workspace))
            .unwrap_or_else(|| reference.workspace.clone());
        let stored = binding
            .socket
            .as_deref()
            .map(|socket| socket.display().to_string())
            .unwrap_or_default();
        let pending = self
            .pending_page(local)
            .await
            .map(|(ids, count, more)| (ids, (count, more)));
        let (ids, pending) = match pending {
            Some((ids, pending)) => (ids, Some(pending)),
            None => (Vec::new(), None),
        };
        HookStaleNotice::new(
            &local.name,
            &binding.harness,
            &binding.session_id,
            &workspace,
            &stored,
            &observed.display().to_string(),
            ids,
            pending,
        )
    }

    /// One opportunistic stale-binding observation, computed from the host's
    /// own state rather than the 15a stale record: the binding's saved endpoint
    /// is definitely absent, the hook reports its own session live at a
    /// different endpoint, and this exact state has not been reported before.
    /// The notice rides the hook's next state check (one extra invocation) and
    /// is recorded only after a successful delivery, so a failed delivery is
    /// retried at the next state check instead of being suppressed forever;
    /// the opposite crash window can duplicate one notice, the benign
    /// direction for a visibility feature. Only a hook that declared the
    /// `stale_notice` capability is ever sent the field. It never mutates the
    /// binding: the remedy is an explicit setup re-attach.
    async fn observe_stale(
        &self,
        local: &LocalAgent,
        binding: &HookBinding,
        reference: &SessionReference,
        observed: &Path,
    ) {
        // The capability is the negotiation: an undeclared hook never receives
        // the optional request field, so its parser cannot be broken.
        let Some(capabilities) = self.registry.capabilities(&local.harness) else {
            return;
        };
        if !capabilities.stale_notice {
            return;
        }
        let Some(stored) = binding.socket.as_deref() else {
            return;
        };
        // A saved endpoint that is the live endpoint the hook reports is not
        // stale; a conflicting pair of observations is never a stale claim.
        if stored == observed {
            return;
        }
        if !endpoint_is_definitely_absent(stored).await {
            return;
        }
        let record = HookStaleRecord {
            agent: local.agent,
            harness: binding.harness.clone(),
            session_id: binding.session_id.clone(),
            workspace: reference.workspace.clone(),
            generation: binding.generation,
            stored_socket: stored.to_owned(),
            observed_socket: observed.to_owned(),
            first_seen_ms: 0,
            last_seen_ms: 0,
        };
        let already_reported = self
            .read_notice(local.agent.0, &binding.harness)
            .is_some_and(|previous| {
                previous.generation == record.generation
                    && previous.stored_socket == record.stored_socket
                    && previous.observed_socket == record.observed_socket
            });
        if already_reported {
            return;
        }
        let notice = self.stale_notice(local, binding, reference, observed).await;
        match self
            .registry
            .inspect_attachment_with_notice(&local.harness, local, reference, Some(notice))
            .await
        {
            Ok(_) => {
                // Record the emission only after the hook accepted the
                // notice-carrying request. A record written first would make
                // any failed delivery silently permanent.
                if let Err(error) = self.remember_notice(record) {
                    tracing::warn!(
                        target: "ax::messaging",
                        %error,
                        "hook stale-binding notice was delivered but could not be recorded; it may repeat"
                    );
                }
            }
            Err(error) => tracing::debug!(
                target: "ax::messaging",
                harness = %binding.harness,
                diagnostic = %error.diagnostic,
                "hook stale-binding notice could not be delivered; the next state check retries"
            ),
        }
    }

    /// Bind one owner-selected live session. The hook's own inspection decides
    /// whether the opaque reference is addressable; an unsupported inspection
    /// operation accepts the explicit local selection.
    pub(crate) async fn attach(
        &self,
        local: &LocalAgent,
        session_id: &str,
        takeover: bool,
    ) -> Result<SessionReference> {
        ensure!(
            self.registry.has_hook(&local.harness),
            "harness {} has no local executable adapter",
            local.harness
        );
        validate_session_id(session_id)?;
        let workspace = local
            .workspace
            .to_str()
            .ok_or_else(|| anyhow!("workspace is not UTF-8"))?;
        let reference = SessionReference {
            harness: local.harness.clone(),
            session_id: session_id.to_owned(),
            workspace: workspace.to_owned(),
        };
        reference
            .validate()
            .map_err(|error| anyhow!("invalid session reference: {error}"))?;
        if let Some(existing) = self.binding(local.agent.0, &local.harness)? {
            if existing.reference() == reference {
                // Re-attaching the same session is the documented stale-binding
                // remedy: the identity is preserved and the recorded endpoint
                // is refreshed from the hook's own state report, in a new
                // binding era. Only a successful reachable observation
                // re-records the binding, and an inspection that reports no
                // endpoint keeps the one already recorded: the hook cannot
                // deny an endpoint it did not observe.
                if let Ok(result) = self.inspect(local, &reference).await
                    && result.state == HookAttachmentState::Reachable
                {
                    self.save(local, &reference, result.socket.or(existing.socket))?;
                }
                return Ok(reference);
            }
            // As for a built-in endpoint, only a session the adapter confirms
            // missing is replaceable without `--takeover`; a reachable or
            // unknown one is not.
            if !takeover && !self.binding_is_missing(local, &existing).await {
                return Err(anyhow::Error::new(SessionConflict {
                    agent: local.name.clone(),
                    harness: existing.harness,
                    session_id: existing.session_id,
                    requested_harness: local.harness.clone(),
                    requested_session_id: reference.session_id,
                }));
            }
        }
        let socket = match self
            .registry
            .inspect_attachment(&local.harness, local, &reference)
            .await
        {
            Ok(result) => match result.state {
                HookAttachmentState::Reachable => result.socket,
                HookAttachmentState::Missing => {
                    return Err(anyhow!(
                        "the {} adapter reports that session {} does not exist",
                        local.harness,
                        session_id
                    ));
                }
                HookAttachmentState::Unknown => {
                    return Err(anyhow!(
                        "the {} adapter could not verify session {}; the attachment was not recorded",
                        local.harness,
                        session_id
                    ));
                }
            },
            Err(error) if error.unsupported => {
                // The registration declares no attachment inspection; the
                // owner's local selection is the only evidence available.
                None
            }
            Err(error) => return Err(anyhow!("{}", error.diagnostic)),
        };
        self.save(local, &reference, socket)?;
        Ok(reference)
    }

    /// The saved opaque session reference, when setup or a successful run
    /// recorded one. Reachability is not claimed here: `probe` observes it.
    pub(crate) fn status(&self, local: &LocalAgent) -> Result<Option<String>> {
        Ok(self
            .binding(local.agent.0, &local.harness)?
            .map(|binding| binding.session_id))
    }

    /// The saved session and what the adapter says about it, for the send and
    /// reply ownership guard, setup's conflict check and status. A hook that
    /// declares no attachment inspection cannot be asked, so its explicit
    /// local selection stands as reachable. A failed or timed-out inspection
    /// is unknown, never missing.
    pub(crate) async fn saved(
        &self,
        local: &LocalAgent,
    ) -> Result<Option<(String, SavedHookSession)>> {
        let Some(binding) = self.binding(local.agent.0, &local.harness)? else {
            return Ok(None);
        };
        let inspectable = self
            .registry
            .capabilities(&local.harness)
            .is_some_and(|capabilities| capabilities.attachment_inspection);
        let state = if !inspectable {
            SavedHookSession::Reachable
        } else {
            match self.inspect(local, &binding.reference()).await {
                Ok(result) => match result.state {
                    HookAttachmentState::Reachable => SavedHookSession::Reachable,
                    HookAttachmentState::Missing => SavedHookSession::Missing,
                    HookAttachmentState::Unknown => {
                        SavedHookSession::Unknown(result.diagnostic.unwrap_or_else(|| {
                            format!(
                                "the {} adapter could not decide whether session {} is reachable",
                                local.harness, binding.session_id
                            )
                        }))
                    }
                },
                Err(error) => SavedHookSession::Unknown(error.diagnostic),
            }
        };
        Ok(Some((binding.session_id, state)))
    }

    pub(crate) async fn inspect(
        &self,
        local: &LocalAgent,
        reference: &SessionReference,
    ) -> Result<HookInspectResult, AdapterError> {
        self.registry
            .inspect_attachment(&local.harness, local, reference)
            .await
    }

    pub(crate) async fn reconcile(
        &self,
        harness: &str,
        reference: Option<&SessionReference>,
        workspace: &Path,
        launch_request_id: Option<&str>,
    ) -> Result<HookSession, AdapterError> {
        let result = self
            .registry
            .reconcile_session(harness, reference, workspace, launch_request_id)
            .await?;
        match result.state {
            HookSessionState::Present => result.session.ok_or_else(|| {
                AdapterError::blocked(
                    "hook_protocol",
                    "a present reconciliation did not name its session",
                )
            }),
            HookSessionState::Missing => Err(AdapterError::blocked(
                "session_missing",
                result
                    .diagnostic
                    .unwrap_or_else(|| "the saved session no longer exists".into()),
            )),
            HookSessionState::Unknown => Err(AdapterError::uncertain(
                "session_unknown",
                result
                    .diagnostic
                    .unwrap_or_else(|| "the saved session could not be verified".into()),
            )),
        }
    }

    /// Whether the adapter still reports this binding's session as absent.
    /// Only definite absence may be replaced by a fallback capture; an
    /// uncertain inspection keeps the explicit attachment.
    async fn binding_is_missing(&self, local: &LocalAgent, binding: &HookBinding) -> bool {
        matches!(
            self.inspect(local, &binding.reference()).await,
            Ok(result) if result.state == HookAttachmentState::Missing
        )
    }
}

#[async_trait]
impl SessionChannel for HookSessions {
    async fn probe(&self, local: &LocalAgent) -> SessionProbe {
        let binding = match self.binding(local.agent.0, &local.harness) {
            Ok(binding) => binding,
            Err(error) => return SessionProbe::unavailable(error.to_string()),
        };
        let Some(binding) = binding else {
            return SessionProbe::NotAttached;
        };
        if binding.workspace != local.workspace {
            return SessionProbe::unavailable(
                "saved session belongs to a previous workspace; repeat setup",
            );
        }
        let reference = binding.reference();
        let Some(capabilities) = self.registry.capabilities(&local.harness) else {
            return SessionProbe::unavailable(format!(
                "harness {} has no local adapter; the message is retained",
                local.harness
            ));
        };
        if capabilities.attachment_inspection {
            return match self.inspect(local, &reference).await {
                Ok(result) => match result.state {
                    HookAttachmentState::Reachable => {
                        // The hook's own state report is the visibility signal
                        // for hook-adapter mailboxes: a saved endpoint that is
                        // definitely gone while the hook reports this session
                        // live elsewhere gets one bounded notice (host-local
                        // check; the 15a stale record is not consulted).
                        if let Some(observed) = result.socket.as_deref() {
                            self.observe_stale(local, &binding, &reference, observed)
                                .await;
                        }
                        SessionProbe::Reachable(reference)
                    }
                    HookAttachmentState::Missing => SessionProbe::confirmed_unavailable(format!(
                        "the {} adapter reports that session {} does not exist",
                        local.harness, reference.session_id
                    )),
                    HookAttachmentState::Unknown => SessionProbe::unavailable(format!(
                        "the {} adapter could not decide whether session {} is reachable",
                        local.harness, reference.session_id
                    )),
                },
                Err(error) if error.unsupported => SessionProbe::unavailable(error.diagnostic),
                Err(error) => SessionProbe::unavailable(error.diagnostic),
            };
        }
        // An explicit local attachment is authority for a live notification
        // target. A saved-only binding is resumable; anything else stays
        // uncertain rather than starting a second session.
        if capabilities.live_notification {
            SessionProbe::Reachable(reference)
        } else if capabilities.resume {
            SessionProbe::Resumable(reference)
        } else {
            SessionProbe::unavailable(format!(
                "the {} adapter declares neither live notification nor resume",
                local.harness
            ))
        }
    }

    async fn notify(&self, local: &LocalAgent, attempt: &Attempt) -> Result<()> {
        let SessionIntent::Resume(reference) = &attempt.session else {
            return Ok(());
        };
        let Some(binding) = self.binding(local.agent.0, &local.harness)? else {
            return Ok(());
        };
        ensure!(
            &binding.reference() == reference,
            "the persisted session attachment changed since the claim"
        );
        ensure!(
            binding.workspace == local.workspace,
            "saved session belongs to a previous workspace; repeat setup"
        );
        self.registry
            .notify(&local.harness, local, attempt, reference)
            .await
            .map_err(|error| anyhow!("{}", error.diagnostic))
    }

    async fn notify_pending(
        &self,
        local: &LocalAgent,
        reference: &SessionReference,
        message_ids: &[String],
        label: &str,
        attempt: Option<&str>,
    ) -> Result<()> {
        // Unlike the claim path, there is no launch plan to fall back on: a
        // detach between the probe and the notice must fail the notice so the
        // next pass re-probes and routes the message to the launch path.
        // Skipping here would durably mark an undelivered notice.
        let Some(binding) = self.binding(local.agent.0, &local.harness)? else {
            bail!("the persisted session attachment changed since the probe");
        };
        ensure!(
            &binding.reference() == reference,
            "the persisted session attachment changed since the probe"
        );
        ensure!(
            binding.workspace == local.workspace,
            "saved session belongs to a previous workspace; repeat setup"
        );
        self.registry
            .notify_pending(
                &local.harness,
                local,
                reference,
                message_ids,
                label,
                attempt,
            )
            .await
            .map_err(|error| anyhow!("{}", error.diagnostic))
    }

    async fn capture_session(
        &self,
        local: &LocalAgent,
        attempt: &Attempt,
        _output: &TerminalOutput,
        _now: u64,
    ) -> Option<SessionReference> {
        let existing = self.binding(local.agent.0, &local.harness).ok()?;
        if let Some(binding) = &existing {
            // A fresh fallback was launched because the adapter confirmed the
            // saved session missing; its succeeded run is now this mailbox's
            // session, so that specific binding must be replaced. Every other
            // attempt keeps an explicit attachment untouched.
            if !matches!(attempt.session, SessionIntent::FreshFallback(_))
                || !self.binding_is_missing(local, binding).await
            {
                return None;
            }
        }
        let workspace = Path::new(&attempt.launch_request.cwd);
        let session = self
            .reconcile(&local.harness, None, workspace, Some(&attempt.attempt_id))
            .await
            .ok()?;
        let reference = session_reference(&local.harness, &session).ok()?;
        let socket = session.socket.clone();
        if Path::new(&reference.workspace) != workspace {
            return None;
        }
        if let Some(previous) = existing {
            // Compare-and-replace against the binding inspected above: a
            // different binding (a newer owner attachment, which carries its
            // own `attached_at_ms` revision) is kept. A binding removed while
            // the run was active leaves the captured session unopposed.
            match self.binding(local.agent.0, &local.harness) {
                Ok(Some(current)) if current == previous => {}
                Ok(None) => {}
                _ => return None,
            }
        }
        self.save(local, &reference, socket).ok()?;
        Some(reference)
    }

    async fn failure_evidence(
        &self,
        _local: &LocalAgent,
        _attempt: &Attempt,
        _output: &TerminalOutput,
        _now: u64,
    ) -> Option<crate::messaging::v1::records::HarnessFailureEvidence> {
        // Exec supervision owns terminal failure classification. A hook that
        // needs session-specific interpretation reports it through
        // `reconcile_session`, which never rewrites a failed attempt.
        None
    }
}

impl HookSessions {
    /// Remove one hook binding (used when the mailbox is detached).
    pub(crate) fn detach_agent(&self, agent: [u8; 32], harness: &str) -> Result<()> {
        self.remove(agent, harness)
    }
}

impl std::fmt::Debug for HookSessions {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("HookSessions")
            .field("directory", &self.directory)
            .finish_non_exhaustive()
    }
}
