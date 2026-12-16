//! Windows session composition.
//!
//! Windows has no Unix-domain harness endpoint, but Claude Code 2.1.318
//! publishes a local named-pipe endpoint per running session. The same-account
//! discovery, attachment, probe and one-shot notification paths use that
//! pipe. When there is no live endpoint, the adapter's transcript store
//! determines whether the saved session is resumable.
//!
//! The platform-neutral orchestration (the v1 binding record, discovery
//! contexts, the conflict table, refresh and the session channel) lives in
//! [`super::shared`]; this module supplies the Windows transport: Claude's
//! named-pipe registry and one-shot pipe delivery.
//!
//! Codex keeps the named missing contract: Codex 0.166.0 does publish a
//! Windows build, but its app-server daemon endpoint is an AF_UNIX rendezvous
//! path served through `uds_windows`, and ax has neither a verified Windows
//! AF_UNIX client path nor an installed `codex.exe` to qualify one against.
//! Executable-hook adapters are fully supported on both harnesses, and a
//! supervised run can capture a built-in session id from its terminal output
//! for later store reconciliation.
//!
//! Probing, capture and failure classification never mark pickup. A session
//! binding is private local state; no part of it enters a store record.

use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use anyhow::{Result, anyhow, ensure};
use serde::{Deserialize, Serialize};

use crate::messaging::attachment::{Attachment, SessionStatus, definite_absence};
use crate::messaging::claude_windows::{ClaudeSessions, Endpoint, same_pipe, same_workspace};
use crate::messaging::v1::adapters::AdapterEnvironment;
use crate::messaging::v1::local::LocalAgent;
use crate::messaging::v1::records::SessionReference;
use crate::platform::principal::PlatformPrincipal;

use super::refresh::{LiveRefresh, STALE_REASON_NO_MATCH};
use super::shared::{
    Binding as SharedBinding, BuiltinAttach, ContextListing, DeliveryError, Discovered, LiveProbe,
    LiveTransport, Notice, PreparedLive,
};
use super::{DiscoveryContext, SessionInfo, SessionTarget, session_reference, within_deadline};

/// The concrete missing contract for a built-in Codex session on Windows.
/// Kept as one constant so setup, status and discovery report the same fact.
pub(crate) const CODEX_UNAVAILABLE: &str = "Codex session discovery and notification remain unavailable on Windows: Codex 0.166.0's app-server daemon endpoint is an AF_UNIX rendezvous path served through uds_windows, and ax has no verified Windows transport or installed codex.exe to qualify it against. Use a local executable adapter; supervised session capture still works.";

fn builtin(harness: &str) -> bool {
    matches!(harness, "claude" | "codex")
}

/// The Windows v1 binding record: the shared record over the flat live pipe
/// transport. The name is unchanged so the status path, the conflict probe and
/// setup's takeover check keep reading one record.
#[allow(dead_code)]
pub(super) type Binding = SharedBinding<LiveClaude>;

/// The Windows composition: the shared orchestration over [`WindowsTransport`].
pub(crate) type Harnesses = super::shared::Harnesses<WindowsTransport>;

/// A live interactive Claude attachment recorded by setup. A supervised
/// capture has no live endpoint and stores no variant. The peer token stays
/// inside this private binding; the `Attachment` debug form redacts it.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct LiveClaude {
    pub(super) attachment: Attachment,
    pub(super) endpoint: Endpoint,
    /// Present after a delivery-side transport refresh; older records parse
    /// without it.
    #[serde(default)]
    pub(super) live_refresh: Option<LiveRefresh>,
}

impl LiveClaude {
    /// The endpoint path this live transport currently names.
    fn socket(&self) -> &Path {
        &self.attachment.socket
    }

    /// Provenance of the most recent delivery-side refresh, if any.
    fn refresh(&self) -> Option<&LiveRefresh> {
        self.live_refresh.as_ref()
    }
}

/// One validated Windows discovery row: the named-pipe evidence a live record
/// is built from.
pub(crate) struct WindowsCandidate {
    attachment: Attachment,
    endpoint: Endpoint,
}

/// The Windows transport behind the shared [`super::shared::Harnesses`]:
/// Claude's named-pipe session discovery and one-shot delivery, plus the named
/// Codex missing contract.
pub(crate) struct WindowsTransport {
    pub(super) claude: ClaudeSessions,
    principal: PlatformPrincipal,
}

impl WindowsTransport {
    /// The caller's configuration-root session source, when one is named.
    /// The daemon's ambient `self.claude` scans its own default root, so a
    /// session running under an alternate `CLAUDE_CONFIG_DIR` would not be
    /// listed there.
    fn context_sessions(
        &self,
        discovery: Option<&DiscoveryContext>,
    ) -> Result<Option<ClaudeSessions>> {
        match discovery.and_then(|context| context.claude_config_dir.clone()) {
            Some(root) => Ok(Some(ClaudeSessions::for_context(
                root,
                self.principal.clone(),
            )?)),
            None => Ok(None),
        }
    }
}

#[async_trait::async_trait]
impl LiveTransport for WindowsTransport {
    type Live = LiveClaude;
    type Candidate = WindowsCandidate;
    type Validated = Attachment;

    fn new(environment: &AdapterEnvironment, principal: &PlatformPrincipal) -> Result<Self> {
        ensure!(
            principal.windows_sid().is_some(),
            "local harness state requires a Windows account principal"
        );
        Ok(Self {
            claude: ClaudeSessions::new(environment.claude_config_dir.clone(), principal.clone())?,
            principal: principal.clone(),
        })
    }

    fn builtin_harnesses(&self) -> &'static [&'static str] {
        &["claude"]
    }

    fn attach_supported(&self, harness: &str) -> bool {
        harness == "claude"
    }

    fn unsupported_attach_error(&self, _harness: &str) -> anyhow::Error {
        // Only Codex can reach this refusal on Windows: it keeps its named
        // missing contract.
        anyhow!(CODEX_UNAVAILABLE)
    }

    fn discovery_diagnostics(&self) -> Vec<String> {
        vec![format!("Codex: {CODEX_UNAVAILABLE}")]
    }

    fn refresh_unsupported_diagnostic(&self, harness: &str) -> String {
        format!(
            "the {} harness has no qualified Windows live endpoint; the saved session cannot be re-verified",
            crate::messaging::harness::visible(harness)
        )
    }

    fn socket(live: &Self::Live) -> &Path {
        live.socket()
    }

    fn refresh(live: &Self::Live) -> Option<&LiveRefresh> {
        live.refresh()
    }

    fn trim_advisory(live: &mut Self::Live) {
        if let Some(refresh) = live.live_refresh.as_mut() {
            refresh.diagnostics.clear();
            refresh.uninspected.clear();
            refresh.uninspected_remainder = None;
        }
    }

    fn validate_live(live: &Self::Live, harness: &str, reference: &SessionReference) -> Result<()> {
        ensure!(
            harness == "claude" && live.attachment.session_id == reference.session_id,
            "live Claude attachment differs from the saved session"
        );
        ensure!(
            live.attachment.token.is_some(),
            "live Claude attachment has no peer token"
        );
        Ok(())
    }

    /// Full live-transport equality, including the peer token and endpoint
    /// identity. A race guard that compared only the pipe path would let a
    /// same-name setup replacement be overwritten by a stale discovery
    /// snapshot.
    fn same_live(left: &Self::Live, right: &Self::Live) -> bool {
        left.attachment.socket == right.attachment.socket
            && left.attachment.session_id == right.attachment.session_id
            && left.attachment.token == right.attachment.token
            && left.endpoint == right.endpoint
    }

    async fn list_context(
        &self,
        harness: &str,
        context: &DiscoveryContext,
        ambient: bool,
        _only_session: Option<&str>,
        limit: Duration,
        listing: &mut ContextListing<Self::Candidate>,
    ) -> Result<()> {
        if harness != "claude" {
            // Only Claude has a live endpoint on Windows; the Codex contract
            // is reported by `discovery_diagnostics`.
            return Ok(());
        }
        let sessions = if ambient {
            None
        } else {
            match context.claude_config_dir.clone() {
                Some(root) => Some(ClaudeSessions::for_context(root, self.principal.clone())?),
                None => return Ok(()),
            }
        };
        let sessions = sessions.as_ref().unwrap_or(&self.claude);
        let mut raw = crate::messaging::claude_windows::ClaudeListing::default();
        // Self-bound just inside the shared context bound. `discover_into`
        // streams into this private buffer, so a timeout still lets us copy the
        // rows validated before the deadline into the shared caller-owned
        // buffer before returning the error; a cancelled future could not hand
        // them back afterwards. Unix rows stream directly into that buffer.
        // The margin must exceed a plausible scheduler poll delay between the
        // inner deadline and the shared outer timeout, or a loaded host could
        // let the outer timeout fire first and drop the validated rows.
        let bound = limit.saturating_sub(Duration::from_millis(100));
        let outcome =
            within_deadline(Instant::now() + bound, sessions.discover_into(&mut raw)).await;
        // Rows are returned unlabelled and diagnostics unprefixed; the shared
        // loop labels every row and decorates every diagnostic after this call
        // returns, including the partial rows copied before a deadline.
        for row in raw.sessions {
            listing.sessions.push(Discovered {
                info: row.info,
                candidate: WindowsCandidate {
                    attachment: row.attachment,
                    endpoint: row.endpoint,
                },
                context_root: context.claude_config_dir.clone(),
            });
        }
        listing.diagnostics.extend(raw.diagnostics);
        match outcome {
            Some(Ok(())) => Ok(()),
            Some(Err(error)) => Err(error),
            None if limit < super::DISCOVERY_CONTEXT_TIMEOUT => {
                Err(anyhow!("discovery stopped at the operation ceiling"))
            }
            None => Err(anyhow!("discovery timed out")),
        }
    }

    fn target_matches(row: &SessionInfo, target: &SessionTarget) -> bool {
        row.target.harness == target.harness
            && row.target.session_id == target.session_id
            && same_workspace(&row.target.workspace, &target.workspace)
    }

    fn same_endpoint(left: &Self::Candidate, right: &Self::Candidate) -> bool {
        same_pipe(&left.attachment.socket, &right.attachment.socket)
    }

    fn make_live(
        _target: &SessionTarget,
        candidate: Self::Candidate,
        refresh: LiveRefresh,
    ) -> Self::Live {
        LiveClaude {
            // The resumed process rotates its peer token; the refreshed
            // attachment uses only the token the current registry and key
            // files publish, never the dead process's token.
            attachment: candidate.attachment,
            endpoint: candidate.endpoint,
            live_refresh: Some(refresh),
        }
    }

    fn display_workspace(path: &Path) -> PathBuf {
        super::shell_path(path)
            .map(PathBuf::from)
            .unwrap_or_else(|| path.to_owned())
    }

    fn target_requires_workspace_match() -> bool {
        // An annotation target must belong to the mailbox's current workspace:
        // a record that predates a move must not label the old session with the
        // moved mailbox. Unix keeps reporting the stored record.
        true
    }

    fn capture_treats_unreadable_as_absent() -> bool {
        // Restored pre-unification Windows tolerance: capture reads the stored
        // record best-effort, so one corrupt record cannot wedge every later
        // capture. The ambient probe still reports it as unavailable.
        true
    }

    async fn probe_live(&self, live: &Self::Live) -> LiveProbe {
        LiveProbe {
            probe: self
                .claude
                .probe_attachment(&live.attachment, &live.endpoint)
                .await,
            // Claude's pipe name is process-scoped: a same-name identity change
            // is a different or reused process and stays held, never reconciled.
            replaced_identity: false,
        }
    }

    /// Windows reports the recorded state, never a live probe: status is a
    /// cheap record read. Reachability is probed by claim/session operations.
    async fn status(&self, harnesses: &Harnesses, local: &LocalAgent) -> Result<SessionStatus> {
        if harnesses.adapters.has_hook(&local.harness) {
            let session_id = harnesses.hooks.status(local)?;
            return Ok(SessionStatus {
                pending_ids: Vec::new(),
                status: if session_id.is_some() {
                    "attached".into()
                } else {
                    "detached".into()
                },
                harness: Some(local.harness.clone()),
                session_id,
                diagnostics: Vec::new(),
            });
        }
        if builtin(&local.harness) {
            let binding = harnesses.v1_binding(local.agent, &local.harness)?;
            let (status, session_id) = match &binding {
                None if local.harness == "codex" => {
                    // Codex has no attachable endpoint on Windows: report the
                    // platform contract instead of implying setup was skipped.
                    ("unsupported".to_owned(), None)
                }
                None => ("none".to_owned(), None),
                Some(binding) => {
                    // Cheap read of the recorded state. Reachability is probed
                    // by claim/session operations, never by status.
                    let status =
                        if std::path::Path::new(&binding.reference.workspace) != local.workspace {
                            "unavailable"
                        } else if binding.live.is_some() {
                            "attached"
                        } else {
                            "captured"
                        };
                    (
                        status.to_owned(),
                        Some(binding.reference.session_id.clone()),
                    )
                }
            };
            return Ok(SessionStatus {
                pending_ids: Vec::new(),
                status,
                harness: Some(local.harness.clone()),
                session_id,
                diagnostics: harnesses.refresh_context_visibility(local.agent, &local.harness),
            });
        }
        Ok(SessionStatus {
            pending_ids: Vec::new(),
            status: "none".into(),
            harness: Some(local.harness.clone()),
            session_id: None,
            diagnostics: Vec::new(),
        })
    }

    /// Resolve the attach target through the caller's configuration root and
    /// validate the registry row. Read-only; the pipe connection stays in
    /// [`Self::prepare_attach`], after the shared conflict probe.
    async fn validate_attach(
        &self,
        _local: &LocalAgent,
        request: BuiltinAttach<'_>,
        discovery: Option<&DiscoveryContext>,
    ) -> Result<Self::Validated> {
        let attachment = request
            .attachment
            .expect("a Claude attach request carries an attachment");
        let sessions = self.context_sessions(discovery)?;
        sessions
            .as_ref()
            .unwrap_or(&self.claude)
            .resolve_attachment(attachment)
    }

    async fn prepare_attach(
        &self,
        local: &LocalAgent,
        _request: BuiltinAttach<'_>,
        validated: Self::Validated,
        discovery: Option<&DiscoveryContext>,
    ) -> Result<PreparedLive<Self::Live>> {
        let sessions = self.context_sessions(discovery)?;
        let (_, endpoint) = sessions
            .as_ref()
            .unwrap_or(&self.claude)
            .connect(&validated, None)
            .await?;
        Ok(PreparedLive {
            reference: session_reference("claude", &validated.session_id, &local.workspace)?,
            live: LiveClaude {
                attachment: validated,
                endpoint,
                live_refresh: None,
            },
            discovery: discovery.cloned(),
        })
    }

    /// Read-only validation of an attach target before a mailbox-harness
    /// transition commits. Only Claude is attachable here; the resolution is
    /// the same registry lookup the attach performs and writes nothing.
    async fn prevalidate_attach(
        &self,
        _local: &LocalAgent,
        claude: Option<&Attachment>,
        codex: Option<&str>,
        discovery: Option<&DiscoveryContext>,
    ) -> Result<()> {
        if codex.is_some() {
            // The handler never transitions for an unsupported attach.
            return Ok(());
        }
        if let Some(attachment) = claude {
            let sessions = self.context_sessions(discovery)?;
            sessions
                .as_ref()
                .unwrap_or(&self.claude)
                .resolve_attachment(attachment)?;
        }
        Ok(())
    }

    /// Deliver a fetch notice through the recorded live pipe. Only a
    /// definitely missing pipe is refreshable; a present pipe whose identity
    /// changed stays fatal, because Claude's pipe name is process-scoped and a
    /// same-name change is a different process.
    async fn deliver(
        &self,
        live: &Self::Live,
        local: &LocalAgent,
        notice: Notice<'_>,
    ) -> std::result::Result<(), DeliveryError> {
        self.claude
            .send_notice(
                &live.attachment,
                &live.endpoint,
                notice.attempt_id,
                &local.name,
                notice.messages,
            )
            .await
            .map_err(|error| {
                if definite_absence(&error) {
                    DeliveryError::Stale {
                        reason: STALE_REASON_NO_MATCH,
                        error,
                    }
                } else {
                    DeliveryError::Fatal(error)
                }
            })
    }
}

impl super::shared::Harnesses<WindowsTransport> {}
