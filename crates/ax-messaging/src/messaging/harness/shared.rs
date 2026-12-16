//! Platform-neutral harness orchestration.
//!
//! Both platforms persist the same v1 binding record, probe it the same way,
//! apply the same attach conflict table, run the same bounded per-context
//! discovery, refresh a stale live transport through the same rules, and
//! reconcile the same claim/notice state. This module holds that one body.
//! `LiveTransport` is the small platform seam: the two implementations
//! (`unix.rs`, `windows.rs`) supply the persisted live record, the discovery
//! row validator, the live-endpoint probe and the delivery write, and
//! `Harnesses` composes them with the shared record, discovery, conflict and
//! refresh logic.
//!
//! Compile-time selection: exactly one transport implementation exists per
//! binary (`#[cfg(unix)]` or `#[cfg(windows)]`), so `Harnesses` is generic
//! with static dispatch rather than `dyn`. The persisted record is the
//! transport's associated `Live` type, which keeps each platform's serde shape
//! byte-identical to before the unification.
//!
//! Two trait carve-outs are deliberate:
//!
//! * `status` receives the composed `Harnesses` so each platform keeps its
//!   exact status policy: Unix probes the saved endpoint; Windows reads the
//!   recorded state without probing. Sharing one status body would change
//!   Windows behaviour, which is a later package's decision.
//! * `legacy_detach_paths` exists only for the two known legacy filenames
//!   Unix detach still unlinks; the Windows default returns an empty list.
//!   It receives the sessions directory because the native record path is
//!   derived from it.
//!
//! The discovery context listing is written into a caller-owned
//! `ContextListing` buffer (rather than returned), because a context that
//! times out mid-listing must keep the rows it validated before the deadline;
//! that behaviour is pinned by the per-platform tests.

use anyhow::{Result, anyhow, ensure};
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Instant;
use tokio::sync::Mutex;

use crate::messaging::attachment::{Attachment, AttachmentProbe, SessionStatus};
use crate::messaging::keys::PublicKey;
use crate::messaging::v1::adapters::hook::SavedHookSession;
use crate::messaging::v1::adapters::{
    self, Adapter, AdapterEnvironment, AdapterRegistry, HookSessions, SessionReconciliation,
};
use crate::messaging::v1::local::LocalAgent;
use crate::messaging::v1::records::{
    Attempt, HarnessFailureEvidence, SessionIntent, SessionReference,
};
use crate::messaging::v1::sessions::{SessionChannel, SessionProbe, TerminalOutput};
use crate::platform::principal::PlatformPrincipal;

use super::refresh::{
    CLAIM_RECONCILE_CEILING, ContextListingStatus, LiveRefresh, REFRESH_RETRY_MARGIN,
    RefreshOrigin, STALE_REASON_AMBIGUOUS, STALE_REASON_INCONCLUSIVE,
    STALE_REASON_SELECTION_CONFLICT, StaleBinding, StaleObservation, bounded_label,
    bounded_record_bytes, durable_diagnostics, harness_not_running, held_detail, retry_budget,
    uninspected_visibility,
};
use super::{
    DISCOVERY_CONTEXT_TIMEOUT, DiscoveryContext, SessionDiscovery, SessionInfo, SessionTarget,
    StoredAttachment, remaining, session_reference, visible, within_deadline,
};

/// How long a status read (`ax agent list`) waits for a hook adapter's
/// attachment inspection before it reports the session as unknown.
#[cfg_attr(not(unix), allow(dead_code))]
const HOOK_STATUS_BUDGET: std::time::Duration = std::time::Duration::from_secs(3);

/// `Some(true)` for a live saved endpoint, `Some(false)` for a verified dead
/// one, and `None` when the operation ceiling stopped the probe.
pub(super) fn extract_alive(probe: Option<AttachmentProbe>) -> Option<bool> {
    probe.map(|probe| matches!(probe, AttachmentProbe::Alive))
}

/// Bound on saved-binding read diagnostics.
pub(super) const MAX_BINDING_DIAGNOSTICS: usize = 5;

/// Copy at most [`MAX_BINDING_DIAGNOSTICS`] saved-record diagnostics and report
/// the remainder from the source's full failure count. Sources cap their own
/// detail list, so trimming here cannot infer how many records failed.
pub(super) fn append_saved_diagnostics(
    out: &mut Vec<String>,
    entries: &mut Vec<String>,
    failed: usize,
) {
    out.extend(entries.drain(..).take(MAX_BINDING_DIAGNOSTICS));
    if failed > MAX_BINDING_DIAGNOSTICS {
        out.push(format!(
            "{} more saved-session record(s) could not be read or were invalid",
            failed - MAX_BINDING_DIAGNOSTICS
        ));
    }
}

/// Private v1 session binding keyed by agent and harness id. It records the
/// saved session reference, the mailbox generation current when a supervised
/// run captured it (zero for a setup attachment) and, when setup recorded one,
/// a live interactive endpoint. `L` is the platform's persisted live record;
/// both platforms keep their pre-unification serde shape.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Binding<L> {
    pub(super) agent: PublicKey,
    pub(super) reference: SessionReference,
    pub(super) generation: u64,
    pub(super) captured_at_ms: u64,
    // `Option` fields are absent-when-missing without `#[serde(default)]`;
    // omitting it avoids serde's generic `Default` bound on `L` (serde issue
    // #26925), which an associated platform record need not implement.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(super) live: Option<L>,
    /// Configuration context recorded by setup. Older records parse without
    /// it and are still surfaced by the saved-attachment merge.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(super) discovery: Option<DiscoveryContext>,
}

/// One listed candidate row: the harness listing metadata plus the
/// platform-validated endpoint evidence behind it.
pub(crate) struct Discovered<C> {
    pub(super) info: SessionInfo,
    pub(super) candidate: C,
    /// Resolved configuration root of the context that produced this row;
    /// provenance is recorded by root so it survives registration removal.
    pub(super) context_root: Option<PathBuf>,
}

/// One configuration context's tolerant listing result: valid sessions plus
/// the diagnostics attributed to that context.
pub(crate) struct ContextListing<C> {
    pub(super) sessions: Vec<Discovered<C>>,
    pub(super) diagnostics: Vec<String>,
}

impl<C> Default for ContextListing<C> {
    fn default() -> Self {
        Self {
            sessions: Vec::new(),
            diagnostics: Vec::new(),
        }
    }
}

/// One bounded multi-context listing pass. `incomplete` reports that at least
/// one context did not produce a listing, so a no-match conclusion from these
/// rows is inconclusive rather than a verified absence.
pub(super) struct ContextListings<C> {
    pub(super) sessions: Vec<Discovered<C>>,
    pub(super) diagnostics: Vec<String>,
    pub(super) contexts: Vec<ContextListingStatus>,
    pub(super) incomplete: bool,
}

impl<C> Default for ContextListings<C> {
    fn default() -> Self {
        Self {
            sessions: Vec::new(),
            diagnostics: Vec::new(),
            contexts: Vec::new(),
            incomplete: false,
        }
    }
}

impl<C> ContextListings<C> {
    /// Raw labels of the contexts that did not answer. The list is empty when
    /// every listed context answered; each record sink applies its own bound
    /// and derives the omitted count.
    pub(super) fn uninspected(&self) -> Vec<String> {
        self.contexts
            .iter()
            .filter(|context| !context.answered)
            .map(|context| context.label.clone())
            .collect()
    }

    /// Whether the root named by the binding produced a listing. A recorded
    /// root that is not part of the pass at all did not answer either.
    pub(super) fn recorded_root_answered(&self, recorded: &Path) -> bool {
        super::refresh::recorded_root_answered(&self.contexts, recorded)
    }
}

/// One live-endpoint inspection. `replaced_identity` names the exact
/// probe-time signature that the claim gate may reconcile: the stored
/// service-stable endpoint was replaced by a restarted daemon at its
/// service-stable path. Only the platform whose endpoint identity permits it
/// sets this; every other uncertain observation keeps the held behavior.
pub(crate) struct LiveProbe {
    pub(super) probe: AttachmentProbe,
    pub(super) replaced_identity: bool,
}

/// The completed result of one attach request after platform pre-probe
/// validation, ready for the shared save.
pub(crate) struct PreparedLive<L> {
    pub(super) reference: SessionReference,
    pub(super) live: L,
    pub(super) discovery: Option<DiscoveryContext>,
}

/// One built-in attach request as the shared core sees it. Exactly one of the
/// two forms is present; `thread` wins, mirroring the attach dispatch.
#[derive(Clone, Copy)]
pub(crate) struct BuiltinAttach<'a> {
    pub(super) attachment: Option<&'a Attachment>,
    pub(super) thread: Option<&'a str>,
}

impl BuiltinAttach<'_> {
    /// The concrete built-in harness this request targets.
    pub(super) fn harness(&self) -> Option<&'static str> {
        if self.thread.is_some() {
            Some("codex")
        } else if self.attachment.is_some() {
            Some("claude")
        } else {
            None
        }
    }

    /// The session id the caller asked to attach, for the conflict probe.
    pub(super) fn requested_session_id(&self) -> Option<&str> {
        self.thread.or_else(|| {
            self.attachment
                .map(|attachment| attachment.session_id.as_str())
        })
    }
}

/// Why one delivery attempt failed. A connection-level failure to the stored
/// endpoint is the only refreshable case; everything else keeps the existing
/// uncertain-notification behavior.
pub(crate) enum DeliveryError {
    /// The stored live endpoint is gone (path removed, connection refused) or,
    /// where the platform's endpoint identity permits it, a present endpoint
    /// whose identity was replaced. `reason` is the stale reason recorded when
    /// a refresh cannot find a replacement. Bounded discovery runs outside the
    /// bindings lock.
    Stale {
        reason: &'static str,
        error: anyhow::Error,
    },
    /// Any other failure, reported unchanged.
    Fatal(anyhow::Error),
}

impl DeliveryError {
    pub(super) fn into_anyhow(self) -> anyhow::Error {
        match self {
            Self::Stale { error, .. } => error,
            Self::Fatal(error) => error,
        }
    }
}

impl From<anyhow::Error> for DeliveryError {
    fn from(error: anyhow::Error) -> Self {
        Self::Fatal(error)
    }
}

/// Why one notice attempt did not reach the live endpoint.
pub(super) enum NoticeFailure<L> {
    Stale(StaleNotice<L>),
    Fatal(anyhow::Error),
}

/// The observation behind one refreshable notice failure.
pub(super) struct StaleNotice<L> {
    pub(super) binding: Box<Binding<L>>,
    pub(super) target: SessionTarget,
    /// Stale reason recorded when the refresh cannot find a replacement.
    pub(super) reason: &'static str,
    pub(super) error: anyhow::Error,
}

impl<L> From<anyhow::Error> for NoticeFailure<L> {
    fn from(error: anyhow::Error) -> Self {
        Self::Fatal(error)
    }
}

/// A fetch-notice payload: the message ids and the label the recipient echoes
/// back when fetching them. The claim path builds one from an attempt; the
/// no-launch pending-notice path builds one from a live probe, so the
/// transport delivers notices without ever needing an Attempt.
#[derive(Clone, Copy)]
pub(crate) struct Notice<'a> {
    /// `Some` on the claim path (pickup attribution for that attempt);
    /// `None` on the no-launch pending-notice path, which has no attempt.
    pub(super) attempt_id: Option<&'a str>,
    pub(super) messages: &'a [String],
}

/// Result of the cheap persisted-attachment probe. A binding whose ambient
/// reconciliation found nothing but which carries discovery context coverage
/// is handed to the caller so context discovery can run outside the bindings
/// lock.
pub(super) enum ProbeOutcome<L> {
    Resolved(SessionProbe),
    Reconcile {
        binding: Box<Binding<L>>,
        reference: SessionReference,
        ambient: SessionProbe,
        target: SessionTarget,
    },
}

/// The platform seam: everything the shared orchestration needs to know about
/// one operating system's harness transport.
#[async_trait::async_trait]
pub(crate) trait LiveTransport: Send + Sync + Sized + 'static {
    /// The persisted live record (Unix: tagged `LiveBinding::{Claude,Codex}`;
    /// Windows: flat `LiveClaude`).
    type Live: Clone + std::fmt::Debug + Send + Sync + Serialize + DeserializeOwned + 'static;
    /// One validated discovery row, ready to become `Live`.
    type Candidate: Send + Sync;
    /// One attach request after pre-probe validation.
    type Validated: Send;

    // construction / capability policy
    fn new(environment: &AdapterEnvironment, principal: &PlatformPrincipal) -> Result<Self>;
    fn builtin_harnesses(&self) -> &'static [&'static str];
    fn attach_supported(&self, harness: &str) -> bool;
    fn unsupported_attach_error(&self, harness: &str) -> anyhow::Error;
    fn discovery_diagnostics(&self) -> Vec<String>;
    fn refresh_unsupported_diagnostic(&self, harness: &str) -> String;

    // persisted live record
    fn socket(live: &Self::Live) -> &Path;
    fn refresh(live: &Self::Live) -> Option<&LiveRefresh>;
    fn trim_advisory(live: &mut Self::Live);
    fn validate_live(live: &Self::Live, harness: &str, reference: &SessionReference) -> Result<()>;
    fn same_live(left: &Self::Live, right: &Self::Live) -> bool;

    // discovery
    /// The per-context listing seam. The argument list is fixed by the data
    /// one listing needs (context, narrowing, the shared context bound and the
    /// caller-owned partial-row buffer).
    ///
    /// Rows are returned unlabelled and diagnostics unprefixed: the shared
    /// loop owns the context label (`refresh::row_label`) and the `{prefix}:`
    /// diagnostic decoration, and applies both after this call returns —
    /// including on the error path, so rows validated before a deadline
    /// survive cancellation.
    ///
    /// `limit` is the same bound the shared loop applies around this call.
    /// A transport whose listing machinery streams into a private buffer (the
    /// Windows pipe listing) self-bounds with it so it can copy the rows
    /// validated before the deadline into `listing` before returning an error;
    /// the shared loop's outer timeout is then only a backstop.
    async fn list_context(
        &self,
        harness: &str,
        context: &DiscoveryContext,
        ambient: bool,
        only_session: Option<&str>,
        limit: std::time::Duration,
        listing: &mut ContextListing<Self::Candidate>,
    ) -> Result<()>;
    fn target_matches(row: &SessionInfo, target: &SessionTarget) -> bool;
    fn same_endpoint(left: &Self::Candidate, right: &Self::Candidate) -> bool;
    fn make_live(
        target: &SessionTarget,
        candidate: Self::Candidate,
        refresh: LiveRefresh,
    ) -> Self::Live;
    /// Display form of a saved workspace path. It receives the STORED record
    /// path, never the caller's workspace: [`Harnesses::target`] passes the
    /// record's saved workspace and Windows strips the verbatim `\\?\` prefix
    /// there. Unix returns the path unchanged.
    fn display_workspace(path: &Path) -> PathBuf;
    /// Whether [`Harnesses::target`] reports only a saved target whose workspace
    /// equals the mailbox's current workspace. Unix reports whatever the stored
    /// record names; Windows requires the match (a record from before a move
    /// must not annotate the moved mailbox).
    fn target_requires_workspace_match() -> bool {
        false
    }
    /// Whether capture treats an unreadable v1 record as absent instead of
    /// failing the capture. Windows preserves its pre-unification tolerance: a
    /// corrupt record is skipped for the capture decision, so a deliberate
    /// fresh launch overwrites it and later captures are not wedged on it.
    /// Unix keeps the record fail-closed.
    fn capture_treats_unreadable_as_absent() -> bool {
        false
    }

    // probing / status policy
    async fn probe_live(&self, live: &Self::Live) -> LiveProbe;
    async fn status(
        &self,
        harnesses: &Harnesses<Self>,
        local: &LocalAgent,
    ) -> Result<SessionStatus>;

    // attach
    async fn validate_attach(
        &self,
        local: &LocalAgent,
        request: BuiltinAttach<'_>,
        discovery: Option<&DiscoveryContext>,
    ) -> Result<Self::Validated>;
    async fn prepare_attach(
        &self,
        local: &LocalAgent,
        request: BuiltinAttach<'_>,
        validated: Self::Validated,
        discovery: Option<&DiscoveryContext>,
    ) -> Result<PreparedLive<Self::Live>>;
    async fn prevalidate_attach(
        &self,
        local: &LocalAgent,
        claude: Option<&Attachment>,
        codex: Option<&str>,
        discovery: Option<&DiscoveryContext>,
    ) -> Result<()>;

    // delivery
    async fn deliver(
        &self,
        live: &Self::Live,
        local: &LocalAgent,
        notice: Notice<'_>,
    ) -> std::result::Result<(), DeliveryError>;

    /// Remove a still-queued fetch notice for `message_id` from the recorded
    /// live transport. Only a transport that holds notices in a queue the
    /// session drains later has anything to remove; the default removes
    /// nothing.
    async fn withdraw_notice(&self, live: &Self::Live, message_id: &str) -> Result<()> {
        let _ = (live, message_id);
        Ok(())
    }

    /// Whether the mailbox offer may tell this discovered session. A
    /// transport without that evidence offers to nobody.
    fn offerable(candidate: &Self::Candidate) -> bool {
        let _ = candidate;
        false
    }

    /// Write one fixed ax notice to a discovered live session that the
    /// mailbox offer selected. `id` is the stable notice ID a repeat reuses.
    /// Never a pickup receipt. A transport without this path refuses, so the
    /// offer records nothing for that session.
    async fn deliver_text(
        &self,
        session: &Discovered<Self::Candidate>,
        id: &str,
        text: &str,
    ) -> Result<()> {
        let _ = (session, id, text);
        Err(anyhow!(
            "this platform cannot deliver a notice to a session without a mailbox"
        ))
    }

    /// The known pre-reset record paths this platform's detach unlinks without
    /// parsing them. `directory` is the sessions directory.
    fn legacy_detach_paths(&self, directory: &Path, agent: PublicKey) -> Vec<PathBuf> {
        let _ = (directory, agent);
        Vec::new()
    }
}

/// Same-account harness discovery, attachment state and the v1 session
/// channel for one platform transport. The private binding files are the only
/// session authority; the processing scheduler never reads them directly.
pub(crate) struct Harnesses<T: LiveTransport> {
    pub(super) transport: T,
    /// Sessions directory (`<state>/sessions`).
    pub(super) directory: PathBuf,
    /// Private v1 binding directory (`<state>/sessions/v1`).
    pub(super) v1_directory: PathBuf,
    /// Messaging state directory; the owner-registered discovery contexts file
    /// lives here and is re-read on every discovery so registrations apply
    /// without restarting the host.
    pub(super) state_directory: PathBuf,
    pub(super) environment: AdapterEnvironment,
    /// Account the local endpoint admits. A platform principal so a Windows
    /// SID is never interpreted as a numeric UID.
    pub(super) principal: PlatformPrincipal,
    pub(super) bindings: Mutex<()>,
    pub(super) adapters: Arc<AdapterRegistry>,
    pub(super) hooks: Arc<HookSessions>,
}

impl<T: LiveTransport> Harnesses<T> {
    /// Compose the built-in store with the host's local adapter registry so
    /// hook mailboxes and built-in mailboxes share one session channel.
    pub(crate) fn with_adapter_registry(
        state_directory: &Path,
        principal: PlatformPrincipal,
        adapters: Arc<AdapterRegistry>,
        inbox: Option<crate::messaging::v1::store::V1Store>,
    ) -> Result<Self> {
        Self::with_environment_and_adapters(
            state_directory,
            principal,
            AdapterEnvironment::from_env(),
            adapters,
            inbox,
        )
    }

    pub(crate) fn with_environment_and_adapters(
        state_directory: &Path,
        principal: PlatformPrincipal,
        environment: AdapterEnvironment,
        adapters: Arc<AdapterRegistry>,
        inbox: Option<crate::messaging::v1::store::V1Store>,
    ) -> Result<Self> {
        let directory = state_directory.join("sessions");
        let mut hooks = HookSessions::open(state_directory, adapters.clone())?;
        if let Some(inbox) = inbox {
            hooks = hooks.with_inbox(inbox);
        }
        let hooks = Arc::new(hooks);
        let transport = T::new(&environment, &principal)?;
        Ok(Self {
            transport,
            v1_directory: directory.join("v1"),
            directory,
            state_directory: state_directory.to_owned(),
            environment,
            principal,
            bindings: Mutex::new(()),
            adapters,
            hooks,
        })
    }

    /// The common part of one binding record's validation. The platform
    /// validates its own live record through [`LiveTransport::validate_live`].
    pub(super) fn validate_binding(
        binding: &Binding<T::Live>,
        agent: PublicKey,
        harness: &str,
    ) -> Result<()> {
        ensure!(
            binding.agent == agent && binding.reference.harness == harness,
            "invalid private v1 session binding"
        );
        binding.reference.validate()?;
        if let Some(discovery) = &binding.discovery {
            discovery.validate()?;
        }
        if let Some(live) = &binding.live {
            T::validate_live(live, harness, &binding.reference)?;
        }
        Ok(())
    }

    pub(super) fn v1_file(&self, agent: PublicKey, harness: &str) -> PathBuf {
        self.v1_directory
            .join(format!("{harness}-{}.json", hex::encode(agent.0)))
    }

    pub(super) fn v1_binding(
        &self,
        agent: PublicKey,
        harness: &str,
    ) -> Result<Option<Binding<T::Live>>> {
        ensure!(
            self.adapters.has_adapter(harness),
            "unsupported harness binding"
        );
        let path = self.v1_file(agent, harness);
        match std::fs::symlink_metadata(&path) {
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(e) => Err(e.into()),
            Ok(_) => {
                let binding: Binding<T::Live> = serde_json::from_slice(
                    &crate::files::read_bounded(&path, 65536, true).map_err(|e| anyhow!("{e}"))?,
                )?;
                Self::validate_binding(&binding, agent, harness)?;
                Ok(Some(binding))
            }
        }
    }

    pub(super) fn save_v1_binding(&self, binding: &Binding<T::Live>) -> Result<()> {
        Self::validate_binding(binding, binding.agent, &binding.reference.harness)?;
        crate::platform::private::private_dir(&self.v1_directory).map_err(|e| anyhow!("{e}"))?;
        crate::platform::private::save_private(
            &self.v1_file(binding.agent, &binding.reference.harness),
            &self.bounded_binding_bytes(binding)?,
        )
        .map_err(|e| anyhow!("{e}"))?;
        // Clear the stale record only if the saved live transport actually
        // differs from the endpoint the record names. A capture save that
        // preserves the dead transport must not erase the observation.
        self.clear_stale_if_healed(binding);
        Ok(())
    }

    /// The v1 binding serializer: a binding whose refresh diagnostics pushed it
    /// over the cap keeps its trust-relevant fields and drops the advisory
    /// diagnostics.
    fn bounded_binding_bytes(&self, binding: &Binding<T::Live>) -> Result<Vec<u8>> {
        bounded_record_bytes(binding, |binding| {
            if let Some(live) = binding.live.as_mut() {
                T::trim_advisory(live);
            }
        })
    }

    pub(crate) fn remove_v1_binding(&self, agent: PublicKey, harness: &str) -> Result<()> {
        let path = self.v1_file(agent, harness);
        match std::fs::remove_file(path) {
            Ok(()) => {}
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(error) => return Err(error.into()),
        }
        self.remove_stale(agent, harness);
        super::offer::remove_offer(&self.v1_directory, agent, harness);
        Ok(())
    }

    pub(super) fn remove_all_v1_bindings(&self, agent: PublicKey) -> Result<()> {
        for harness in ["claude", "codex"] {
            self.remove_v1_binding(agent, harness)?;
        }
        Ok(())
    }

    /// Generation for a fresh validated attach. A setup re-attach advances the
    /// binding era so the stale-record dedupe key (generation, endpoint,
    /// reason) distinguishes it from a previous attachment of the same session
    /// at the same service-stable path.
    pub(super) fn next_binding_generation(&self, agent: PublicKey, harness: &str) -> u64 {
        self.v1_binding(agent, harness)
            .ok()
            .flatten()
            .map_or(1, |binding| binding.generation.saturating_add(1))
    }

    /// The host's default context: the ambient environment captured at
    /// construction, exactly as discovery behaved before contexts existed.
    pub(super) fn default_discovery_context(&self) -> DiscoveryContext {
        DiscoveryContext {
            label: None,
            claude_config_dir: self.environment.claude_config_dir.clone(),
            codex_home: self.environment.codex_home.clone(),
        }
    }

    /// Every readable v1 binding, for context enumeration and the reachable
    /// saved-attachment merge. Per-file failures are bounded diagnostics; the
    /// total failure count is returned so the caller can report the remainder.
    pub(super) fn saved_v1_bindings(&self) -> (Vec<Binding<T::Live>>, Vec<String>, usize) {
        let mut bindings = Vec::new();
        let mut diagnostics = Vec::new();
        let mut failures = 0usize;
        let entries = match std::fs::read_dir(&self.v1_directory) {
            Ok(entries) => entries,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                return (bindings, diagnostics, failures);
            }
            Err(error) => {
                diagnostics.push(format!(
                    "saved session bindings could not be listed: {error}"
                ));
                return (bindings, diagnostics, failures + 1);
            }
        };
        for entry in entries {
            let Ok(entry) = entry else {
                continue;
            };
            let path = entry.path();
            let Some(name) = path.file_name().and_then(|name| name.to_str()) else {
                continue;
            };
            let Some(stem) = name.strip_suffix(".json") else {
                continue;
            };
            let Some((harness, key)) = stem.rsplit_once('-') else {
                continue;
            };
            let agent = match hex::decode(key)
                .ok()
                .and_then(|bytes| <[u8; 32]>::try_from(bytes).ok())
            {
                Some(bytes) => PublicKey(bytes),
                None => continue,
            };
            let parsed: Result<Binding<T::Live>> = crate::files::read_bounded(&path, 65536, true)
                .map_err(|error| anyhow!("{error}"))
                .and_then(|bytes| {
                    serde_json::from_slice(&bytes).map_err(|error| anyhow!("{error}"))
                })
                .and_then(|binding: Binding<T::Live>| {
                    Self::validate_binding(&binding, agent, harness)?;
                    Ok(binding)
                });
            match parsed {
                Ok(binding) => bindings.push(binding),
                Err(error) => {
                    failures += 1;
                    if diagnostics.len() < MAX_BINDING_DIAGNOSTICS {
                        diagnostics.push(format!("saved session binding {name}: {error}"));
                    }
                }
            }
        }
        (bindings, diagnostics, failures)
    }

    /// One deterministic context list for one harness: the default context
    /// first, then every distinct configuration root recorded by setup or
    /// registered by the owner. Only the harness's own root participates: two
    /// contexts that differ only in the other harness's root would probe the
    /// same sessions twice.
    pub(super) fn harness_contexts(
        &self,
        default: &DiscoveryContext,
        bindings: &[Binding<T::Live>],
        registered: &[crate::messaging::contexts::RegisteredContext],
        harness: &str,
        extra: &[DiscoveryContext],
    ) -> Vec<(DiscoveryContext, bool)> {
        let default_root = super::refresh::harness_root_key(default, harness);
        let mut configured: std::collections::BTreeMap<PathBuf, DiscoveryContext> =
            std::collections::BTreeMap::new();
        let mut add = |context: &DiscoveryContext| {
            let Some(root) = super::refresh::harness_root_key(context, harness) else {
                return;
            };
            if Some(&root) == default_root.as_ref() {
                return;
            };
            match configured.get(&root) {
                None => {
                    configured.insert(root, context.clone());
                }
                // An owner-registered label replaces the root-derived display
                // name a binding without a label would otherwise produce.
                Some(existing) if existing.label.is_none() => {
                    configured.insert(root, context.clone());
                }
                Some(_) => {}
            }
        };
        for binding in bindings {
            if let Some(context) = binding.discovery.as_ref() {
                add(context);
            }
        }
        for context in registered {
            add(&context.context());
        }
        for context in extra {
            add(context);
        }
        let mut contexts = vec![(default.clone(), true)];
        contexts.extend(configured.into_values().map(|context| (context, false)));
        contexts
    }

    /// Every registered discovery context that passes the same-account checks,
    /// plus bounded diagnostics for the ones that do not. Re-read per call so
    /// an owner registration applies without restarting the host.
    pub(super) fn registered_discovery_contexts(
        &self,
    ) -> (
        Vec<crate::messaging::contexts::RegisteredContext>,
        Vec<String>,
    ) {
        let (registered, mut diagnostics) =
            match crate::messaging::contexts::load(&self.state_directory) {
                Ok(contexts) => (contexts, Vec::new()),
                Err(error) => (Vec::new(), vec![format!("discovery contexts: {error:#}")]),
            };
        // A root that fails the same-account checks is dropped with its context
        // label; it can never point discovery at another account's state.
        let mut valid = Vec::new();
        for context in registered {
            match crate::messaging::contexts::validate_context(&context, &self.principal) {
                Ok(()) => valid.push(context),
                Err(error) => diagnostics.push(format!("{error:#}")),
            }
        }
        (valid, diagnostics)
    }

    /// The harness root a previous refresh recorded. Provenance stores the
    /// resolved root, so it remains usable after `ax agent contexts remove`.
    fn prior_refresh_context(binding: &Binding<T::Live>) -> Option<DiscoveryContext> {
        let harness = binding.reference.harness.as_str();
        let root = T::refresh(binding.live.as_ref()?)?.context.as_ref()?;
        if !root.is_absolute() {
            return None;
        }
        Some(DiscoveryContext {
            label: None,
            claude_config_dir: (harness == "claude").then(|| root.clone()),
            codex_home: (harness == "codex").then(|| root.clone()),
        })
    }

    /// The discovery root the binding was saved under: the context setup
    /// recorded, else the root a previous refresh recorded. `None` means the
    /// binding carries no root of its own (a pre-context or capture-only
    /// binding), so no single root has to answer before a match is accepted.
    pub(super) fn recorded_discovery_root(
        binding: &Binding<T::Live>,
        harness: &str,
    ) -> Option<PathBuf> {
        binding
            .discovery
            .as_ref()
            .and_then(|context| super::refresh::harness_root(context, harness))
            .cloned()
            .or_else(|| {
                Self::prior_refresh_context(binding)
                    .and_then(|context| super::refresh::harness_root(&context, harness).cloned())
            })
    }

    /// Whether a binding carries discovery information beyond the host's
    /// ambient context: a non-default recorded context, a valid registered
    /// context, or a context recorded by a previous refresh.
    fn has_context_coverage(&self, binding: &Binding<T::Live>) -> bool {
        use super::refresh::{harness_root, harness_root_key};
        let harness = binding.reference.harness.as_str();
        // Only a harness with a live listing mechanism can be discovered in a
        // configuration context. A harness the platform cannot probe live
        // (Codex on Windows) reports no coverage, so its binding keeps the
        // ambient verdict instead of routing into a reconcile that can only
        // hold.
        if !self.transport.builtin_harnesses().contains(&harness) {
            return false;
        }
        let default = self.default_discovery_context();
        if binding.discovery.as_ref().is_some_and(|context| {
            harness_root_key(context, harness).is_some()
                && harness_root_key(context, harness) != harness_root_key(&default, harness)
        }) {
            return true;
        }
        let (registered, _) = self.registered_discovery_contexts();
        let beyond_default = |context: &DiscoveryContext| {
            harness_root_key(context, harness).is_some()
                && harness_root_key(context, harness) != harness_root_key(&default, harness)
        };
        registered
            .iter()
            .any(|context| harness_root(&context.context(), harness).is_some())
            || Self::prior_refresh_context(binding)
                .as_ref()
                .is_some_and(beyond_default)
    }

    /// Contexts one refresh probes for a binding, in attempt order. The
    /// binding's recorded root goes first: listings run sequentially under the
    /// claim-time ceiling, and a slow context registered earlier would
    /// otherwise leave the recorded root "not attempted", which refresh rule 2
    /// treats as permanently inconclusive.
    pub(super) fn refresh_contexts(
        &self,
        binding: &Binding<T::Live>,
        harness: &str,
        default: &DiscoveryContext,
        registered: &[crate::messaging::contexts::RegisteredContext],
        prior: &[DiscoveryContext],
    ) -> Vec<(DiscoveryContext, bool)> {
        let mut contexts = self.harness_contexts(
            default,
            std::slice::from_ref(binding),
            registered,
            harness,
            prior,
        );
        if let Some(recorded) = Self::recorded_discovery_root(binding, harness)
            && let Some(index) = contexts.iter().position(|(context, _)| {
                super::refresh::harness_root(context, harness)
                    .is_some_and(|root| super::refresh::same_root(root, &recorded))
            })
        {
            let first = contexts.remove(index);
            contexts.insert(0, first);
        }
        contexts
    }

    /// What the stored attachment records and whether its endpoint answers,
    /// regardless of the mailbox's recorded workspace. The send guard and a
    /// cross-workspace move both use this probed answer rather than a status
    /// word.
    pub(crate) async fn stored_attachment(&self, local: &LocalAgent) -> Result<StoredAttachment> {
        let _lock = self.bindings.lock().await;
        self.stored_attachment_locked(local).await
    }

    /// [`Self::stored_attachment`] with the caller already holding the
    /// bindings guard, so a probe and a following detach are atomic. The hook
    /// branch owns the hook store; every built-in harness reads one v1
    /// binding.
    pub(crate) async fn stored_attachment_locked(
        &self,
        local: &LocalAgent,
    ) -> Result<StoredAttachment> {
        if self.adapters.has_hook(&local.harness) {
            // The hook is asked where a built-in endpoint is probed, mirroring
            // the hook attach conflict rule: only a session the adapter
            // confirms missing is stale. An unknown answer keeps the record as
            // the live owner; it is never treated as missing.
            return Ok(match self.hooks.saved(local).await? {
                Some((session_id, SavedHookSession::Missing)) => StoredAttachment::Stale {
                    harness: local.harness.clone(),
                    session_id,
                },
                Some((session_id, SavedHookSession::Reachable | SavedHookSession::Unknown(_))) => {
                    StoredAttachment::Reachable(SessionTarget {
                        harness: local.harness.clone(),
                        session_id,
                        workspace: local.workspace.clone(),
                    })
                }
                None => StoredAttachment::None,
            });
        }
        self.stored_v1_attachment_locked(local).await
    }

    /// Status of a hook mailbox's saved session as its adapter reports it:
    /// attached (reachable), unavailable (confirmed missing) or unknown. The
    /// inspection is bounded by [`HOOK_STATUS_BUDGET`] so a slow adapter makes
    /// a listing say "unknown" instead of holding it for the hook's whole
    /// timeout; the scheduler and the ownership guard use the full timeout.
    #[cfg_attr(not(unix), allow(dead_code))]
    pub(super) async fn hook_status(&self, local: &LocalAgent) -> Result<SessionStatus> {
        let saved = match tokio::time::timeout(HOOK_STATUS_BUDGET, self.hooks.saved(local)).await {
            Ok(saved) => saved?,
            Err(_) => self.hooks.status(local)?.map(|session_id| {
                (
                    session_id,
                    SavedHookSession::Unknown(format!(
                        "the {} adapter did not answer within {} s",
                        local.harness,
                        HOOK_STATUS_BUDGET.as_secs()
                    )),
                )
            }),
        };
        let (status, session_id, diagnostics) = match saved {
            None => ("detached", None, Vec::new()),
            Some((session_id, SavedHookSession::Reachable)) => {
                ("attached", Some(session_id), Vec::new())
            }
            Some((session_id, SavedHookSession::Missing)) => {
                ("unavailable", Some(session_id), Vec::new())
            }
            Some((session_id, SavedHookSession::Unknown(detail))) => (
                "unknown",
                Some(session_id),
                vec![crate::messaging::v1::sessions::bounded_diagnostic(detail)],
            ),
        };
        Ok(SessionStatus {
            pending_ids: Vec::new(),
            status: status.into(),
            harness: Some(local.harness.clone()),
            session_id,
            diagnostics,
        })
    }

    /// The v1 half of the stored-attachment probe under the bindings-lock
    /// contract. A mailbox harness with no installed adapter (a hook id with
    /// no registration, or `manual`) has no v1 binding store to consult, so
    /// the result is `None` rather than an error.
    pub(crate) async fn stored_v1_attachment_locked(
        &self,
        local: &LocalAgent,
    ) -> Result<StoredAttachment> {
        if !self.adapters.has_adapter(&local.harness) {
            return Ok(StoredAttachment::None);
        }
        match self.v1_binding(local.agent, &local.harness) {
            Ok(Some(binding)) => {
                let harness = binding.reference.harness.clone();
                let session_id = binding.reference.session_id.clone();
                let reachable = match &binding.live {
                    Some(live) => matches!(
                        self.transport.probe_live(live).await.probe,
                        AttachmentProbe::Alive
                    ),
                    None => false,
                };
                if reachable {
                    return Ok(StoredAttachment::Reachable(SessionTarget {
                        harness,
                        session_id,
                        // The stored probe reports the record's saved workspace
                        // verbatim on both platforms. Display normalization is
                        // `target()`'s job (Windows strips the verbatim prefix
                        // there); applying it here would change the send and
                        // move guards' view of a saved record.
                        workspace: PathBuf::from(&binding.reference.workspace),
                    }));
                }
                Ok(StoredAttachment::Stale {
                    harness,
                    session_id,
                })
            }
            Ok(None) => Ok(StoredAttachment::None),
            Err(error) => {
                // Removing a v1 record is a plain unlink, so an uninterpretable
                // record is never deleted silently. The identity is unknown, so
                // the harness is the caller's and the session id is empty.
                tracing::warn!(
                    target: "ax::messaging",
                    agent = %hex::encode(local.agent.0),
                    %error,
                    "saved v1 session binding is unreadable while probing attachment ownership"
                );
                Ok(StoredAttachment::Unreadable {
                    harness: local.harness.clone(),
                    session_id: String::new(),
                })
            }
        }
    }

    /// Hold the attachment bookkeeping lock. A caller that must decide and act
    /// on one stored attachment atomically (move: probe then detach) takes this
    /// guard once. Lock order is harness bindings before the host operation
    /// lock; no host path acquires a harness binding, so the order is acyclic.
    pub(crate) async fn bindings_guard(&self) -> tokio::sync::MutexGuard<'_, ()> {
        self.bindings.lock().await
    }

    /// The reachable v1 target for this mailbox, or none. Every other probe
    /// arm is not evidence of a live owner. The platform decides whether the
    /// stored record's workspace must match the mailbox's current workspace
    /// (Windows) or is reported as recorded (Unix).
    pub(crate) async fn target(&self, local: &LocalAgent) -> Result<Option<SessionTarget>> {
        let _lock = self.bindings.lock().await;
        Ok(match self.stored_v1_attachment_locked(local).await? {
            StoredAttachment::Reachable(target)
                if !T::target_requires_workspace_match()
                    || Path::new(&target.workspace) == local.workspace =>
            {
                Some(SessionTarget {
                    harness: target.harness,
                    session_id: target.session_id,
                    workspace: T::display_workspace(&target.workspace),
                })
            }
            _ => None,
        })
    }

    /// Test/embedding entry point; the local handler runs the same body under
    /// one bindings guard.
    #[allow(dead_code)]
    pub(crate) async fn status(&self, local: &LocalAgent) -> Result<SessionStatus> {
        let _lock = self.bindings.lock().await;
        self.transport.status(self, local).await
    }

    /// A mailbox snapshot naming the harness an attach request targets, so the
    /// conflict probe reads the binding the save will replace.
    fn request_snapshot(local: &LocalAgent, harness: &str) -> LocalAgent {
        LocalAgent {
            harness: harness.into(),
            ..local.clone()
        }
    }

    /// Whether one built-in harness can be attached on this platform.
    pub(crate) fn attach_harness_supported(&self, harness: &str) -> bool {
        self.transport.attach_supported(harness)
    }

    /// Whether a caller may attach one built-in harness at all.
    fn ensure_attach_supported(&self, harness: &str) -> Result<()> {
        if !self.transport.attach_supported(harness) {
            return Err(self.transport.unsupported_attach_error(harness));
        }
        Ok(())
    }

    /// Read-only validation of an attach target before a mailbox-harness
    /// transition commits. The platform decides exactly what it validates; it
    /// performs no write and no mailbox transition.
    pub(crate) async fn prevalidate_attach(
        &self,
        local: &LocalAgent,
        claude: Option<&Attachment>,
        codex: Option<&str>,
        discovery: Option<&DiscoveryContext>,
    ) -> Result<()> {
        self.transport
            .prevalidate_attach(local, claude, codex, discovery)
            .await
    }

    /// Test/embedding entry point; the local handler runs the same body under
    /// one bindings guard.
    #[allow(dead_code)]
    pub(crate) async fn attach(
        &self,
        local: &LocalAgent,
        claude: Option<Attachment>,
        codex: Option<String>,
        session: Option<String>,
        takeover: bool,
        discovery: Option<DiscoveryContext>,
    ) -> Result<SessionStatus> {
        let _lock = self.bindings.lock().await;
        self.attach_locked(local, claude, codex, session, takeover, discovery)
            .await
    }

    /// [`Self::attach`] with the caller already holding the bindings guard.
    /// The attach-time mailbox-harness transition uses it so the conflict
    /// probe, the transition and the binding save are one critical section.
    pub(crate) async fn attach_locked(
        &self,
        local: &LocalAgent,
        claude: Option<Attachment>,
        codex: Option<String>,
        session: Option<String>,
        takeover: bool,
        discovery: Option<DiscoveryContext>,
    ) -> Result<SessionStatus> {
        if let Some(discovery) = &discovery {
            discovery.validate()?;
        }
        if let Some(session) = session {
            if !self.adapters.has_hook(&local.harness) {
                let mut message = format!(
                    "a generic session attachment requires a local executable adapter, and none is registered for harness {}",
                    local.harness
                );
                if let Some(command) =
                    crate::messaging::v1::adapters::shipped_hook_registration(&local.harness)
                {
                    message.push_str(&format!(
                        "; register the adapter ax ships for it with `{command}`, restart the ax service so it loads the registration, then repeat this setup"
                    ));
                }
                anyhow::bail!(message);
            }
            let reference = self.hooks.attach(local, &session, takeover).await?;
            for other in ["claude", "codex"] {
                if other != reference.harness {
                    self.remove_v1_binding(local.agent, other)?;
                }
            }
            return Ok(SessionStatus {
                pending_ids: Vec::new(),
                status: "attached".into(),
                harness: Some(reference.harness),
                session_id: Some(reference.session_id),
                diagnostics: Vec::new(),
            });
        }
        let request = BuiltinAttach {
            attachment: claude.as_ref(),
            thread: codex.as_deref(),
        };
        if let Some(harness) = request.harness() {
            self.ensure_attach_supported(harness)?;
            let requested_session = request
                .requested_session_id()
                .unwrap_or_default()
                .to_owned();
            // Platform pre-probe validation (read-only) runs before the stored
            // conflict probe, so a malformed request is never reported as a
            // conflict.
            let validated = self
                .transport
                .validate_attach(local, request, discovery.as_ref())
                .await?;
            // `--takeover` governs the stored session; it skips the conflict
            // probe so a corrupt record cannot turn takeover into a read error.
            if !takeover {
                let stored = self
                    .stored_v1_attachment_locked(&Self::request_snapshot(local, harness))
                    .await?;
                super::attach_conflict(&local.name, harness, &requested_session, &stored, false)?;
            }
            // A pre-context client that re-attaches without naming a context
            // keeps the record's existing context; setup and move name one.
            let discovery = discovery.or_else(|| {
                self.v1_binding(local.agent, harness)
                    .ok()
                    .flatten()
                    .and_then(|binding| binding.discovery)
            });
            let prepared = self
                .transport
                .prepare_attach(local, request, validated, discovery.as_ref())
                .await?;
            let session_id = prepared.reference.session_id.clone();
            self.save_v1_binding(&Binding {
                agent: local.agent,
                reference: prepared.reference,
                generation: self.next_binding_generation(local.agent, harness),
                captured_at_ms: crate::messaging::routing::now_ms(),
                live: Some(prepared.live),
                discovery: prepared.discovery,
            })?;
            // Fresh validated attach: supersedes any stale observation even when
            // the endpoint path is unchanged (a service-stable daemon path).
            self.remove_stale(local.agent, harness);
            for other in ["claude", "codex"] {
                if other != harness {
                    self.remove_v1_binding(local.agent, other)?;
                }
            }
            return Ok(SessionStatus {
                pending_ids: Vec::new(),
                status: "attached".into(),
                harness: Some(harness.into()),
                session_id: Some(session_id),
                diagnostics: Vec::new(),
            });
        }
        self.transport.status(self, local).await
    }

    pub(crate) async fn detach(&self, agent: PublicKey) -> Result<()> {
        let _lock = self.bindings.lock().await;
        self.detach_locked(agent)
    }

    /// [`Self::detach`] with the caller already holding the bindings guard, so
    /// a reachability probe and this removal are one atomic decision. The
    /// platform's known pre-reset filenames are unlinked without parsing them;
    /// the v1 binding and stale record are then removed.
    pub(crate) fn detach_locked(&self, agent: PublicKey) -> Result<()> {
        for harness in self.adapters.hook_ids() {
            let _ = self.hooks.detach_agent(agent.0, harness);
        }
        for path in self.transport.legacy_detach_paths(&self.directory, agent) {
            match std::fs::remove_file(path) {
                Ok(()) => {}
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
                Err(error) => return Err(error.into()),
            }
        }
        self.remove_all_v1_bindings(agent)?;
        Ok(())
    }

    /// Saved attachments whose endpoint answers at discovery time. Reachability
    /// is re-probed, never assumed from the record; a stale record is not
    /// listed as running, and probing never rewrites a binding.
    ///
    /// Every re-probe shares the whole-operation deadline, so a wedged saved
    /// endpoint cannot push the operation past [`super::DISCOVERY_OPERATION_CEILING`];
    /// attachments not re-probed by then are counted in a diagnostic.
    pub(super) async fn merged_attachments(
        &self,
        v1: &[Binding<T::Live>],
        default: &DiscoveryContext,
        registered: &[crate::messaging::contexts::RegisteredContext],
        deadline: Instant,
    ) -> (Vec<SessionInfo>, Vec<String>) {
        let mut rows: Vec<SessionInfo> = Vec::new();
        let mut diagnostics: Vec<String> = Vec::new();
        let mut skipped = 0usize;
        let mut stopped = false;
        let mut push = |info: SessionInfo| {
            if !rows.iter().any(|row| row.target == info.target) {
                rows.push(info);
            }
        };
        for binding in v1 {
            let Some(live) = &binding.live else {
                // A capture-only binding has no interactive endpoint; it is a
                // saved conversation, not a running session.
                continue;
            };
            if stopped {
                skipped += 1;
                continue;
            }
            let alive = extract_alive(
                within_deadline(deadline, self.transport.probe_live(live))
                    .await
                    .map(|probed| probed.probe),
            );
            let Some(alive) = alive else {
                skipped += 1;
                stopped = true;
                continue;
            };
            if !alive {
                continue;
            }
            let target = SessionTarget {
                harness: binding.reference.harness.clone(),
                session_id: binding.reference.session_id.clone(),
                workspace: T::display_workspace(Path::new(&binding.reference.workspace)),
            };
            if let Err(error) = target.validate() {
                diagnostics.push(format!(
                    "saved session attachment {}: invalid target: {error}",
                    visible(&target.session_id)
                ));
                continue;
            }
            push(SessionInfo {
                target,
                name: None,
                mailbox: None,
                ambiguous_mailboxes: Vec::new(),
                context: binding.discovery.as_ref().and_then(|context| {
                    super::refresh::row_label(
                        context,
                        default,
                        &binding.reference.harness,
                        registered,
                    )
                }),
            });
        }
        if skipped > 0 {
            diagnostics.push(format!(
                "saved-attachment verification stopped at the discovery operation ceiling; {skipped} saved attachment(s) were not re-probed"
            ));
        }
        (rows, diagnostics)
    }

    /// One bounded pass over the listed contexts of one harness. `only_session`
    /// narrows per-row validation to a single session id; discovery lists
    /// everything and a delivery-side refresh passes the binding's target.
    /// `incomplete` is set when any context did not produce a listing (not
    /// attempted, failed, or timed out), so a caller can tell a genuine
    /// no-match from an inconclusive observation.
    pub(super) async fn list_harness(
        &self,
        harness: &str,
        contexts: Vec<(DiscoveryContext, bool)>,
        default: &DiscoveryContext,
        registered: &[crate::messaging::contexts::RegisteredContext],
        deadline: Instant,
        only_session: Option<&str>,
    ) -> ContextListings<T::Candidate> {
        let mut listings = ContextListings::default();
        for (context, ambient) in contexts {
            let prefix = super::refresh::context_prefix(&context, default, harness);
            let root = super::refresh::harness_root(&context, harness).cloned();
            let label =
                super::refresh::context_display_label(&context, default, harness, registered);
            let mut listing = ContextListing::default();
            let left = remaining(deadline);
            if left.is_zero() {
                listings.incomplete = true;
                listings.diagnostics.push(format!(
                    "{prefix}: discovery was not attempted because the operation ceiling was reached"
                ));
                listings.contexts.push(ContextListingStatus {
                    root,
                    label,
                    answered: false,
                });
                continue;
            }
            let limit = DISCOVERY_CONTEXT_TIMEOUT.min(left);
            let answered = match tokio::time::timeout(
                limit,
                self.transport.list_context(
                    harness,
                    &context,
                    ambient,
                    only_session,
                    limit,
                    &mut listing,
                ),
            )
            .await
            {
                Ok(Ok(())) => true,
                Ok(Err(error)) => {
                    // A harness that is simply not installed is a definite
                    // empty context; any other error leaves it unobserved.
                    let running = harness_not_running(&error);
                    if !running {
                        listings.incomplete = true;
                    }
                    listings.diagnostics.push(format!("{prefix}: {error}"));
                    running
                }
                Err(_) if limit < DISCOVERY_CONTEXT_TIMEOUT => {
                    listings.incomplete = true;
                    listings.diagnostics.push(format!(
                        "{prefix}: discovery stopped at the operation ceiling"
                    ));
                    false
                }
                Err(_) => {
                    listings.incomplete = true;
                    listings
                        .diagnostics
                        .push(format!("{prefix}: discovery timed out"));
                    false
                }
            };
            // The transport returns rows unlabelled and diagnostics unprefixed;
            // every row of one context shares one label, and every diagnostic
            // is decorated exactly once here — including the rows and
            // diagnostics a self-bounded transport copied before its deadline.
            let row_label = super::refresh::row_label(&context, default, harness, registered);
            for mut session in listing.sessions {
                session.info.context = row_label.clone();
                listings.sessions.push(session);
            }
            listings.diagnostics.extend(
                listing
                    .diagnostics
                    .into_iter()
                    .map(|diagnostic| format!("{prefix}: {diagnostic}")),
            );
            listings.contexts.push(ContextListingStatus {
                root,
                label,
                answered,
            });
        }
        listings
    }

    /// Discover every reachable same-account session within one whole-operation
    /// budget. Remote session discovery has no v1 peer operation; this is the
    /// local, format-independent source.
    ///
    /// The built-in harnesses are probed once per configuration context (the
    /// host's default context first, then contexts recorded by setup and
    /// registered by the owner), concurrently. Contexts are independent: one
    /// failure is a diagnostic naming that context while every other context's
    /// rows are still published. The ceiling spans the context listings,
    /// executable-adapter discovery and the saved-attachment re-probes.
    pub(crate) async fn discover_until(&self, deadline: Instant) -> Result<SessionDiscovery> {
        let default = self.default_discovery_context();
        let (valid_registered, mut registered_diagnostics) = self.registered_discovery_contexts();
        let (v1_bindings, mut binding_diagnostics, binding_failures) = self.saved_v1_bindings();
        let mut passes = Vec::new();
        for harness in self.transport.builtin_harnesses() {
            let contexts =
                self.harness_contexts(&default, &v1_bindings, &valid_registered, harness, &[]);
            passes.push(self.list_harness(
                harness,
                contexts,
                &default,
                &valid_registered,
                deadline,
                None,
            ));
        }
        let listings = futures_util::future::join_all(passes).await;
        let mut result = SessionDiscovery::default();
        for listing in listings {
            let mut context_diagnostics = listing.diagnostics;
            result
                .sessions
                .extend(listing.sessions.into_iter().map(|session| session.info));
            result.diagnostics.append(&mut context_diagnostics);
        }
        for harness in self.adapters.discovery_hooks() {
            // Executable adapters have no configuration-directory mechanism, so
            // their rows belong to the host's default context and carry no
            // label. The registered-context file names Claude and Codex roots
            // only.
            let left = remaining(deadline);
            if left.is_zero() {
                result.diagnostics.push(format!(
                    "{harness}: discovery was not attempted because the operation ceiling was reached"
                ));
                continue;
            }
            match tokio::time::timeout(left, self.adapters.discover_sessions(&harness)).await {
                Ok(Ok(sessions)) => {
                    for session in sessions {
                        result.sessions.push(SessionInfo {
                            target: SessionTarget {
                                harness: harness.clone(),
                                session_id: session.session_id,
                                workspace: PathBuf::from(session.workspace),
                            },
                            name: None,
                            mailbox: None,
                            ambiguous_mailboxes: Vec::new(),
                            context: None,
                        });
                    }
                }
                Ok(Err(error)) => result
                    .diagnostics
                    .push(format!("{harness}: {}", error.diagnostic)),
                Err(_) => result.diagnostics.push(format!(
                    "{harness}: discovery stopped at the operation ceiling"
                )),
            }
        }
        let (merged, mut merge_diagnostics) = self
            .merged_attachments(&v1_bindings, &default, &valid_registered, deadline)
            .await;
        let merge_failures = merge_diagnostics.len();
        for info in merged {
            if !result
                .sessions
                .iter()
                .any(|session| session.target == info.target)
            {
                result.sessions.push(info);
            }
        }
        result
            .diagnostics
            .extend(self.transport.discovery_diagnostics());
        // Context diagnostics are named by label and path; the remaining
        // sources report saved-session records with their own remainder count.
        let omitted_contexts = registered_diagnostics
            .len()
            .saturating_sub(MAX_BINDING_DIAGNOSTICS);
        result.diagnostics.extend(
            registered_diagnostics
                .drain(..)
                .take(MAX_BINDING_DIAGNOSTICS),
        );
        if omitted_contexts > 0 {
            result.diagnostics.push(format!(
                "{omitted_contexts} more discovery-context diagnostic(s) were omitted"
            ));
        }
        for (diagnostics, failed) in [
            (&mut binding_diagnostics, binding_failures),
            (&mut merge_diagnostics, merge_failures),
        ] {
            append_saved_diagnostics(&mut result.diagnostics, diagnostics, failed);
        }
        Ok(result)
    }

    /// Record a failed refresh durably. The record is keyed for dedupe by the
    /// binding generation, the stored endpoint and the reason: a repeated
    /// notice for the same stale state preserves the first observation while
    /// advancing its last-seen time. It never mutates the binding.
    pub(super) fn remember_stale(
        &self,
        binding: &Binding<T::Live>,
        target: &SessionTarget,
        reason: &str,
        contexts: Vec<String>,
        uninspected: Vec<String>,
        diagnostics: &[String],
    ) -> Result<()> {
        super::refresh::remember_stale(
            &self.v1_directory,
            StaleBinding {
                agent: binding.agent,
                harness: binding.reference.harness.clone(),
                session_id: target.session_id.clone(),
                workspace: target.workspace.display().to_string(),
                stored_socket: binding
                    .live
                    .as_ref()
                    .map(T::socket)
                    .map(Path::to_owned)
                    .unwrap_or_default(),
                generation: binding.generation,
                reason: reason.to_owned(),
                contexts,
                diagnostics: diagnostics.to_vec(),
                uninspected,
                uninspected_remainder: None,
                first_seen_ms: 0,
                last_seen_ms: 0,
            },
        )
    }

    /// Remove a stale-binding record.
    pub(super) fn remove_stale(&self, agent: PublicKey, harness: &str) {
        super::refresh::remove_stale(&self.v1_directory, agent, harness);
    }

    /// Visibility lines for a saved binding whose last refresh, or last failed
    /// refresh, could not inspect every discovery context. Both records store
    /// the bounded context labels; naming them here makes a partial match
    /// visible in `ax agent list` and the setup output instead of silent.
    pub(super) fn refresh_context_visibility(
        &self,
        agent: PublicKey,
        harness: &str,
    ) -> Vec<String> {
        let mut lines = Vec::new();
        let refresh = self
            .v1_binding(agent, harness)
            .ok()
            .flatten()
            .and_then(|binding| binding.live)
            .and_then(|live| {
                T::refresh(&live)
                    .map(|refresh| (refresh.uninspected.clone(), refresh.uninspected_remainder))
            });
        if let Some((uninspected, remainder)) = refresh
            && (!uninspected.is_empty() || remainder.is_some())
        {
            // Labels are stored raw and bounded; escape only at the display
            // boundary (`visible` in the CLI) so non-ASCII names survive.
            lines.push(uninspected_visibility(
                "the last refresh did not inspect discovery context(s)",
                &uninspected,
                remainder,
            ));
        }
        if let Some(stale) = super::refresh::read_stale(&super::refresh::stale_record_path(
            &self.v1_directory,
            agent,
            harness,
        )) {
            if !stale.uninspected.is_empty() || stale.uninspected_remainder.is_some() {
                lines.push(uninspected_visibility(
                    "the last failed refresh did not inspect discovery context(s)",
                    &stale.uninspected,
                    stale.uninspected_remainder,
                ));
            }
            if stale.reason == STALE_REASON_SELECTION_CONFLICT {
                lines.push(bounded_label(
                    "the saved Codex attachment record names a different reachable session; repeat `ax agent setup` from the intended session to choose one",
                ));
            }
        }
        lines
    }

    /// Clear the stale record only when the saved binding's live transport
    /// actually differs from the endpoint the record names (or the binding has
    /// no live transport). A capture save that preserves the dead transport
    /// must not erase the observation.
    fn clear_stale_if_healed(&self, binding: &Binding<T::Live>) {
        super::refresh::clear_stale_if_healed(
            &self.v1_directory,
            binding.agent,
            &binding.reference.harness,
            binding.live.as_ref().map(T::socket),
        );
    }

    /// Bounded discovery for one binding's exact logical target, using the
    /// context set: the host's default context, the context recorded on the
    /// binding, every owner-registered context and the context a prior refresh
    /// recorded, deduplicated by harness root. Each context listing is bounded
    /// by [`DISCOVERY_CONTEXT_TIMEOUT`] and the caller's deadline. Candidates
    /// pass the same registry and endpoint validation discovery uses for
    /// setup; no weaker path exists here.
    pub(super) async fn refresh_live_target(
        &self,
        binding: &Binding<T::Live>,
        target: &SessionTarget,
        deadline: Instant,
        origin: RefreshOrigin,
    ) -> super::refresh::RefreshOutcome<T::Live> {
        if !self
            .transport
            .builtin_harnesses()
            .contains(&target.harness.as_str())
        {
            return super::refresh::RefreshOutcome::Inconclusive {
                uninspected: Vec::new(),
                diagnostics: vec![
                    self.transport
                        .refresh_unsupported_diagnostic(&target.harness),
                ],
            };
        }
        let default = self.default_discovery_context();
        let (registered, mut diagnostics) = self.registered_discovery_contexts();
        let prior = Self::prior_refresh_context(binding);
        let contexts = self.refresh_contexts(
            binding,
            &target.harness,
            &default,
            &registered,
            prior.as_slice(),
        );
        let mut listings = self
            .list_harness(
                &target.harness,
                contexts,
                &default,
                &registered,
                deadline,
                Some(&target.session_id),
            )
            .await;
        diagnostics.append(&mut listings.diagnostics);
        // Raw diagnostics stay raw here: the record sinks escape exactly once
        // (`remember_stale`, the `LiveRefresh` construction below), and the
        // held claim detail lets `SessionProbe::unavailable` escape the
        // composed detail exactly once.
        let uninspected = listings.uninspected();
        let incomplete = listings.incomplete;
        // Evaluate the recorded root before the session rows are consumed.
        let recorded = Self::recorded_discovery_root(binding, &target.harness);
        let recorded_answered = recorded
            .as_deref()
            .is_some_and(|root| listings.recorded_root_answered(root));
        // Ambiguity counts distinct live endpoints, not rows: two contexts
        // that resolve to the same endpoint are one endpoint.
        let mut distinct: Vec<Discovered<T::Candidate>> = Vec::new();
        for candidate in listings
            .sessions
            .into_iter()
            .filter(|candidate| T::target_matches(&candidate.info, target))
        {
            if distinct
                .iter()
                .any(|existing| T::same_endpoint(&existing.candidate, &candidate.candidate))
            {
                continue;
            }
            distinct.push(candidate);
        }
        // The binding's own recorded root is the one that proves the saved
        // session gone. If it did not answer, a match from another root is not
        // evidence enough: hold the refresh inconclusive and retry next time.
        // A unique match observed under the recorded root itself is different:
        // that root answered the match question even when its listing timed out
        // before completing, so the rows kept from it are usable.
        let recorded_match = match (&recorded, distinct.as_slice()) {
            (Some(recorded), [candidate]) => candidate
                .context_root
                .as_deref()
                .is_some_and(|root| super::refresh::same_root(root, recorded)),
            _ => false,
        };
        if recorded.is_some() && !recorded_match && !recorded_answered {
            return super::refresh::RefreshOutcome::Inconclusive {
                uninspected,
                diagnostics,
            };
        }
        match distinct.len() {
            0 if incomplete => super::refresh::RefreshOutcome::Inconclusive {
                uninspected,
                diagnostics,
            },
            0 => super::refresh::RefreshOutcome::NoMatch {
                uninspected,
                diagnostics,
            },
            1 => {
                let candidate = distinct.pop().expect("one distinct endpoint");
                // Record sink: the raw discovery diagnostics are escaped once
                // here (`remember_stale` does the same for the stale record;
                // the held claim detail escapes its composed raw text once).
                let (uninspected, uninspected_remainder) =
                    super::refresh::bounded_uninspected(uninspected);
                let refresh = LiveRefresh {
                    refreshed_at: crate::messaging::routing::now_ms(),
                    origin,
                    context: candidate.context_root.clone(),
                    previous_socket: binding.live.as_ref().map(T::socket).map(Path::to_owned),
                    diagnostics: durable_diagnostics(diagnostics),
                    uninspected,
                    uninspected_remainder,
                };
                super::refresh::RefreshOutcome::Replaced(T::make_live(
                    target,
                    candidate.candidate,
                    refresh,
                ))
            }
            _ => {
                let mut contexts = Vec::new();
                for candidate in &distinct {
                    let name = candidate
                        .info
                        .context
                        .clone()
                        .unwrap_or_else(|| "default".into());
                    if !contexts.contains(&name) {
                        contexts.push(name);
                    }
                }
                super::refresh::RefreshOutcome::Ambiguous {
                    contexts,
                    uninspected,
                    diagnostics,
                }
            }
        }
    }

    /// Persist a validated replacement transport: one durable v1 save followed
    /// by clearing the superseded stale record.
    pub(super) fn persist_refresh(
        &self,
        current: &Binding<T::Live>,
        live: T::Live,
    ) -> Result<Binding<T::Live>> {
        let mut refreshed = current.clone();
        refreshed.live = Some(live);
        self.save_v1_binding(&refreshed)?;
        // A verified refresh supersedes any recorded stale observation, even
        // when the endpoint path is unchanged (a service-stable daemon path).
        // The path-comparison rule in `clear_stale_if_healed` keeps governing
        // capture saves that preserve a dead transport; a successful refresh
        // is an explicit supersession.
        self.remove_stale(current.agent, &current.reference.harness);
        Ok(refreshed)
    }

    /// Record why a refresh could not heal and return the actionable failure.
    /// A record-write failure is logged; it never masks the notice diagnostic.
    fn stale_failure(
        &self,
        current: &Binding<T::Live>,
        target: &SessionTarget,
        reason: &str,
        observation: StaleObservation,
        error: anyhow::Error,
    ) -> anyhow::Error {
        let StaleObservation {
            contexts,
            uninspected,
            diagnostics,
        } = observation;
        if let Err(record_error) =
            self.remember_stale(current, target, reason, contexts, uninspected, &diagnostics)
        {
            tracing::warn!(
                target: "ax::messaging",
                %record_error,
                "stale session state could not be recorded"
            );
        }
        error
    }

    /// Heal one stale live binding and retry delivery once. Discovery runs
    /// outside the bindings lock; the lock is re-taken only to verify the
    /// binding did not change and to save the refreshed transport. When the
    /// caller supplies a notification deadline, discovery gets the remaining
    /// time minus a margin so the scheduler's timeout is only a last resort.
    async fn refresh_after_stale(
        &self,
        local: &LocalAgent,
        notice: Notice<'_>,
        stale: StaleNotice<T::Live>,
        caller_deadline: Option<Instant>,
    ) -> Result<()> {
        let StaleNotice {
            binding,
            target,
            reason,
            error,
        } = stale;
        let outcome = match caller_deadline {
            Some(deadline) => {
                let left = deadline.saturating_duration_since(Instant::now());
                if left > REFRESH_RETRY_MARGIN {
                    let budget = left
                        .saturating_sub(REFRESH_RETRY_MARGIN)
                        .min(super::DISCOVERY_OPERATION_CEILING);
                    self.refresh_live_target(
                        &binding,
                        &target,
                        Instant::now() + budget,
                        RefreshOrigin::NoticeRetry,
                    )
                    .await
                } else {
                    // No context was listed at all, so there is no per-context
                    // uninspected record to publish; the diagnostic names the
                    // reason instead.
                    super::refresh::RefreshOutcome::Inconclusive {
                        uninspected: Vec::new(),
                        diagnostics: vec![
                            "the caller's notification budget left no time for refresh discovery"
                                .into(),
                        ],
                    }
                }
            }
            None => {
                self.refresh_live_target(
                    &binding,
                    &target,
                    Instant::now() + super::DISCOVERY_OPERATION_CEILING,
                    RefreshOrigin::NoticeRetry,
                )
                .await
            }
        };
        let _lock = self.bindings.lock().await;
        let Some(current) = self.v1_binding(local.agent, &target.harness)? else {
            return Err(error);
        };
        let unchanged = match (current.live.as_ref(), binding.live.as_ref()) {
            (None, None) => true,
            (Some(current), Some(attempted)) => T::same_live(current, attempted),
            _ => false,
        };
        if current.reference != binding.reference || !unchanged {
            // Another operation replaced the attachment while discovery ran;
            // never overwrite it from a stale observation.
            return Err(error);
        }
        match outcome {
            super::refresh::RefreshOutcome::Replaced(live) => {
                let refreshed = self.persist_refresh(&current, live)?;
                // The binding is durably refreshed. If the caller's remaining
                // budget (recomputed after the bindings lock and the save)
                // cannot fit a worst-case retry, skip the retry with a clean
                // error; the next attempt delivers through the saved endpoint.
                if let Some(deadline) = caller_deadline
                    && deadline.saturating_duration_since(Instant::now())
                        < retry_budget(&target.harness)
                {
                    return Err(anyhow!(
                        "the saved {} session {} transport was refreshed and saved, but the remaining notification budget cannot fit the retry; the next attempt delivers through the refreshed endpoint",
                        visible(&target.harness),
                        visible(&target.session_id)
                    ));
                }
                // Exactly one retry against the refreshed endpoint. A second
                // failure is reported; it never starts another refresh.
                match self
                    .transport
                    .deliver(
                        refreshed.live.as_ref().expect("a refreshed live transport"),
                        local,
                        notice,
                    )
                    .await
                {
                    Ok(()) => Ok(()),
                    Err(failure) => Err(failure.into_anyhow()),
                }
            }
            super::refresh::RefreshOutcome::NoMatch {
                uninspected,
                diagnostics,
            } => Err(self.stale_failure(
                &current,
                &target,
                reason,
                StaleObservation {
                    contexts: Vec::new(),
                    uninspected,
                    diagnostics,
                },
                anyhow!(
                    "the saved {} session {} endpoint is stale and no live session matches its recorded workspace; the message remains pending",
                    visible(&target.harness),
                    visible(&target.session_id)
                ),
            )),
            super::refresh::RefreshOutcome::Inconclusive {
                uninspected,
                diagnostics,
            } => Err(self.stale_failure(
                &current,
                &target,
                STALE_REASON_INCONCLUSIVE,
                StaleObservation {
                    contexts: Vec::new(),
                    uninspected,
                    diagnostics,
                },
                anyhow!(
                    "the saved {} session {} endpoint is stale and could not be verified within the notification budget; the message remains pending",
                    visible(&target.harness),
                    visible(&target.session_id)
                ),
            )),
            super::refresh::RefreshOutcome::Ambiguous {
                contexts,
                uninspected,
                diagnostics,
            } => {
                let named = contexts
                    .iter()
                    .map(|context| visible(context))
                    .collect::<Vec<_>>()
                    .join(", ");
                Err(self.stale_failure(
                    &current,
                    &target,
                    STALE_REASON_AMBIGUOUS,
                    StaleObservation {
                        contexts,
                        uninspected,
                        diagnostics,
                    },
                    anyhow!(
                        "the saved {} session {} endpoint is stale and the session is live at more than one distinct endpoint ({named}); refusing to choose a replacement and leaving the message pending",
                        visible(&target.harness),
                        visible(&target.session_id)
                    ),
                ))
            }
        }
    }

    /// Probe the persisted v1 binding. The ambient reconciliation is
    /// authoritative first. When it finds nothing and the binding names
    /// additional discovery contexts, the result carries the binding so the
    /// caller can run context discovery outside the bindings lock.
    async fn probe_unlocked(&self, local: &LocalAgent) -> ProbeOutcome<T::Live> {
        if self.adapters.has_hook(&local.harness) {
            return ProbeOutcome::Resolved(self.hooks.probe(local).await);
        }
        if self.adapters.has_adapter(&local.harness) {
            match self.v1_binding(local.agent, &local.harness) {
                Ok(Some(binding)) => return self.probe_binding(local, binding).await,
                Ok(None) => {}
                Err(error) => {
                    return ProbeOutcome::Resolved(SessionProbe::unavailable(format!(
                        "saved {} session binding could not be read: {error}",
                        local.harness
                    )));
                }
            }
        }
        ProbeOutcome::Resolved(SessionProbe::NotAttached)
    }

    /// Classify a v1 binding with the adapter-declared reconciliation
    /// capability. A dead endpoint is no longer automatically a closed
    /// session: if the adapter can verify the saved session in the harness's
    /// own store, a present session is resumable and only a verified absence
    /// permits a fresh fallback. An uncertain verification still holds. When
    /// the ambient reconciliation finds nothing, a binding that carries other
    /// discovery contexts is handed back for a bounded, context-aware
    /// reconciliation.
    ///
    /// The one uncertain observation that is not held is the replaced-endpoint
    /// identity a platform's probe reports as reconcilable: a restarted daemon
    /// at its service-stable path is the common reboot journey, and the
    /// default ambient listing can find it even without registered contexts.
    /// Platforms whose endpoint identity cannot prove that (a pid-keyed socket
    /// or a process-scoped pipe name) report `replaced_identity: false`, so a
    /// same-path identity change stays held.
    async fn probe_binding(
        &self,
        local: &LocalAgent,
        binding: Binding<T::Live>,
    ) -> ProbeOutcome<T::Live> {
        if Path::new(&binding.reference.workspace) != local.workspace {
            return ProbeOutcome::Resolved(SessionProbe::unavailable(
                "saved session belongs to a previous workspace; repeat setup",
            ));
        }
        let reference = binding.reference.clone();
        let target = SessionTarget {
            harness: reference.harness.clone(),
            session_id: reference.session_id.clone(),
            workspace: PathBuf::from(&reference.workspace),
        };
        let (live, replaced_identity) = match &binding.live {
            None => (None, false),
            Some(live) => {
                let probed = self.transport.probe_live(live).await;
                (Some(probed.probe), probed.replaced_identity)
            }
        };
        match (live, replaced_identity) {
            (Some(AttachmentProbe::Alive), _) => {
                ProbeOutcome::Resolved(SessionProbe::Reachable(reference))
            }
            // A replaced endpoint identity that the platform reports as
            // reconcilable (a restarted daemon at its service-stable path).
            // Route into the same bounded claim-time reconciliation used for
            // context coverage; a non-match returns this ambient observation
            // verbatim (held).
            (Some(AttachmentProbe::Uncertain(detail)), true) => ProbeOutcome::Reconcile {
                binding: Box::new(binding),
                reference,
                ambient: SessionProbe::Uncertain { detail },
                target,
            },
            (Some(AttachmentProbe::Uncertain(detail)), false) => {
                ProbeOutcome::Resolved(SessionProbe::Uncertain { detail })
            }
            (absence, _) => {
                let ambient = match absence {
                    Some(AttachmentProbe::Absent(detail)) => {
                        self.reconcile_probe(reference.clone(), Some(detail))
                    }
                    _ => self.reconcile_probe(reference.clone(), None),
                };
                // Ambient-first: a session the ambient store already verifies
                // never pays the context-discovery spawn.
                if matches!(
                    ambient,
                    SessionProbe::Reachable(_) | SessionProbe::Resumable(_)
                ) || !self.has_context_coverage(&binding)
                {
                    return ProbeOutcome::Resolved(ambient);
                }
                ProbeOutcome::Reconcile {
                    target,
                    binding: Box::new(binding),
                    reference,
                    ambient,
                }
            }
        }
    }

    /// Consult the adapter's session reconciliation before concluding that a
    /// saved session is gone. An adapter without the capability keeps the 3b
    /// classification: definite live absence permits a fresh fallback, while a
    /// capture-only binding (no live endpoint) stays uncertain.
    pub(super) fn reconcile_probe(
        &self,
        reference: SessionReference,
        live_absence: Option<String>,
    ) -> SessionProbe {
        let Some(adapter) = adapters::builtin(&reference.harness) else {
            return match live_absence {
                Some(detail) => SessionProbe::confirmed_unavailable(detail),
                None => SessionProbe::unavailable(
                    "no live attachment exists and no local adapter can verify the saved session",
                ),
            };
        };
        if !adapter.capabilities().session_reconciliation {
            return match live_absence {
                Some(detail) => SessionProbe::confirmed_unavailable(detail),
                None => SessionProbe::unavailable(format!(
                    "no live attachment exists and the {} adapter cannot verify the saved session",
                    adapter.id()
                )),
            };
        }
        match adapter.reconcile_session(&reference, &self.environment) {
            SessionReconciliation::Present => SessionProbe::Resumable(reference),
            SessionReconciliation::Missing(detail) => SessionProbe::confirmed_unavailable(detail),
            SessionReconciliation::Uncertain(detail) => SessionProbe::unavailable(detail),
        }
    }

    /// Bind a session captured from a durably succeeded run. The binding is
    /// always recorded under the current mailbox generation, but a different
    /// reachable or resumable session is never replaced: that conflict is
    /// reported as a bounded diagnostic and the existing binding is kept.
    async fn capture_unlocked(
        &self,
        local: &LocalAgent,
        attempt: &Attempt,
        adapter: &'static dyn Adapter,
        reference: SessionReference,
        now: u64,
    ) -> Result<bool> {
        ensure!(
            local.harness == adapter.id(),
            "the mailbox harness changed while the run was active"
        );
        let deliberate_fresh = matches!(
            attempt.session,
            SessionIntent::Initial | SessionIntent::FreshFallback(_)
        );
        let existing = match self.v1_binding(local.agent, adapter.id()) {
            Ok(existing) => existing,
            Err(error) if T::capture_treats_unreadable_as_absent() => {
                // Windows pre-unification tolerance: a corrupt record is absent
                // for the capture decision. The ambient probe below then reports
                // it as unavailable, so a deliberate fresh launch overwrites it
                // and a resume is not wedged on a record it cannot read.
                tracing::warn!(
                    target: "ax::messaging",
                    agent = %hex::encode(local.agent.0),
                    %error,
                    "saved v1 session binding is unreadable while capturing a session"
                );
                None
            }
            Err(error) => return Err(error),
        };
        if let Some(existing) = existing
            && existing.reference == reference
        {
            self.save_v1_binding(&Binding {
                agent: local.agent,
                reference,
                generation: attempt.generation,
                captured_at_ms: now,
                live: existing.live,
                discovery: existing.discovery,
            })?;
            return Ok(true);
        }
        // Never silently replace another reachable session. A deliberate fresh
        // launch may replace a binding that is definitively unavailable or
        // uncertain, because the completed run is the current session for this
        // mailbox. A resume that produced another id is a conflict instead.
        // Capture keeps the cheap ambient observation: context discovery is a
        // claim-time concern, not a per-capture cost.
        let probe = match self.probe_unlocked(local).await {
            ProbeOutcome::Resolved(probe) => probe,
            ProbeOutcome::Reconcile { ambient, .. } => ambient,
        };
        match probe {
            SessionProbe::Reachable(other) | SessionProbe::Resumable(other)
                if other != reference =>
            {
                tracing::warn!(
                    target: "ax::messaging",
                    attempt_id = %attempt.attempt_id,
                    harness = adapter.id(),
                    captured = %reference.session_id,
                    persisted = %other.session_id,
                    "captured session conflicts with a reachable persisted session; keeping the existing binding"
                );
                return Ok(false);
            }
            SessionProbe::Uncertain { detail } if !deliberate_fresh => {
                tracing::warn!(
                    target: "ax::messaging",
                    attempt_id = %attempt.attempt_id,
                    harness = adapter.id(),
                    detail = %detail,
                    "captured session conflicts with an uncertain persisted attachment; keeping the existing binding"
                );
                return Ok(false);
            }
            _ => {}
        }
        self.save_v1_binding(&Binding {
            agent: local.agent,
            reference,
            generation: attempt.generation,
            captured_at_ms: now,
            live: None,
            discovery: None,
        })?;
        Ok(true)
    }

    async fn notify_unlocked(
        &self,
        local: &LocalAgent,
        attempt: &Attempt,
    ) -> Result<(), NoticeFailure<T::Live>> {
        if self.adapters.has_hook(&local.harness) {
            return self
                .hooks
                .notify(local, attempt)
                .await
                .map_err(NoticeFailure::Fatal);
        }
        let SessionIntent::Resume(reference) = &attempt.session else {
            return Ok(());
        };
        self.deliver_notice_unlocked(
            local,
            reference,
            Notice {
                attempt_id: Some(&attempt.attempt_id),
                messages: &attempt.messages,
            },
            false,
            "the persisted session attachment changed since the claim",
        )
        .await
    }

    /// Deliver one fetch notice to the recorded live attachment, verifying the
    /// binding still names the probed session. Shared by the claim path (whose
    /// notice echoes the attempt id) and the no-launch pending-notice path
    /// (whose notice echoes the message id as its label). The pending path has
    /// no launch plan to fall back on, so with `require_live` a captured
    /// (live-less) binding fails the notice instead of silently skipping it.
    async fn deliver_notice_unlocked(
        &self,
        local: &LocalAgent,
        reference: &SessionReference,
        notice: Notice<'_>,
        require_live: bool,
        changed_since: &'static str,
    ) -> Result<(), NoticeFailure<T::Live>> {
        let Some(binding) = self.v1_binding(local.agent, &reference.harness)? else {
            // Detach, move or setup for the other harness can land between the
            // probe/claim and this notice. A missing binding is a changed
            // attachment, never a silent success: the message stays pending.
            return Err(NoticeFailure::Fatal(anyhow!("{changed_since}")));
        };
        let fatal = |message: &str| NoticeFailure::Fatal(anyhow!("{message}"));
        if &binding.reference != reference {
            return Err(fatal(changed_since));
        }
        if std::path::Path::new(&binding.reference.workspace) != local.workspace {
            return Err(fatal(
                "saved session belongs to a previous workspace; repeat setup",
            ));
        }
        if binding.live.is_none() {
            // A captured (supervised) session has no live interactive
            // endpoint; the launch plan is the delivery path.
            if require_live {
                // The pending path has no such plan: a capture can land
                // between a Reachable probe and the notice, and a skipped
                // notice would be durably marked. Fail so the next pass
                // re-probes and routes the message to the launch path.
                return Err(fatal(
                    "the probed session lost its live endpoint before the notice",
                ));
            }
            return Ok(());
        }
        let target = SessionTarget {
            harness: reference.harness.clone(),
            session_id: reference.session_id.clone(),
            workspace: PathBuf::from(&reference.workspace),
        };
        let live = binding
            .live
            .as_ref()
            .expect("a live transport was checked above");
        match self.transport.deliver(live, local, notice).await {
            Ok(()) => Ok(()),
            Err(DeliveryError::Stale { reason, error }) => Err(NoticeFailure::Stale(StaleNotice {
                binding: Box::new(binding),
                target,
                reason,
                error,
            })),
            Err(DeliveryError::Fatal(error)) => Err(NoticeFailure::Fatal(error)),
        }
    }

    /// Remove the fetch notice for `message_id` that the mailbox's recorded
    /// live session still holds queued. The bindings lock covers only the
    /// binding read; the transport call runs outside it. A hook mailbox, a
    /// mailbox with no binding, a binding from another workspace and a
    /// captured binding without a live endpoint have nothing to remove.
    pub(crate) async fn withdraw_notice(&self, local: &LocalAgent, message_id: &str) -> Result<()> {
        if self.adapters.has_hook(&local.harness) || !self.adapters.has_adapter(&local.harness) {
            return Ok(());
        }
        let binding = {
            let _lock = self.bindings.lock().await;
            self.v1_binding(local.agent, &local.harness)?
        };
        let Some(binding) = binding else {
            return Ok(());
        };
        if Path::new(&binding.reference.workspace) != local.workspace {
            return Ok(());
        }
        let Some(live) = &binding.live else {
            return Ok(());
        };
        self.transport.withdraw_notice(live, message_id).await
    }

    /// Context-aware claim reconciliation. The cheap ambient probe ran under
    /// the bindings lock; a binding that needs context discovery is probed
    /// outside it, with the claim-time ceiling. A unique validated live match
    /// updates the v1 binding through the shared refresh path and becomes
    /// `Reachable`, so the claim freezes a Resume intent.
    /// A full pass with no live match corroborates the ambient absence. An
    /// ambiguous, inconclusive or unsaveable pass is never proof that the saved
    /// session is gone: it holds as `Uncertain` instead of letting a fresh
    /// fallback start a second session. Claim time records no stale state.
    async fn reconcile_claim_probe(
        &self,
        local: &LocalAgent,
        binding: Binding<T::Live>,
        reference: SessionReference,
        ambient: SessionProbe,
        target: SessionTarget,
    ) -> SessionProbe {
        let outcome = self
            .refresh_live_target(
                &binding,
                &target,
                Instant::now() + CLAIM_RECONCILE_CEILING,
                RefreshOrigin::ClaimReconcile,
            )
            .await;
        let live = match outcome {
            super::refresh::RefreshOutcome::Replaced(live) => live,
            // Every listed context answered and none matched: the saved
            // session is corroborated absent and the ambient verdict stands.
            super::refresh::RefreshOutcome::NoMatch { .. } => return ambient,
            super::refresh::RefreshOutcome::Ambiguous { contexts, .. } => {
                let named = contexts
                    .iter()
                    .map(|context| visible(context))
                    .collect::<Vec<_>>()
                    .join(", ");
                return SessionProbe::unavailable(format!(
                    "the saved {} session {} is live at more than one distinct endpoint ({named}); refusing to start a second session and leaving the message pending until one is selected",
                    visible(&target.harness),
                    visible(&target.session_id)
                ));
            }
            super::refresh::RefreshOutcome::Inconclusive {
                uninspected,
                diagnostics,
            } => {
                // Compose from RAW strings: `SessionProbe::unavailable` escapes
                // the whole detail exactly once. The rule-4 uninspected clause
                // leads so escape expansion can only truncate the advisory
                // diagnostics tail; each clause keeps its raw 150-byte budget.
                return SessionProbe::unavailable(held_detail(&target, uninspected, diagnostics));
            }
        };
        let _lock = self.bindings.lock().await;
        let Some(current) = self.v1_binding(local.agent, &target.harness).ok().flatten() else {
            // The binding vanished or became unreadable while discovery ran;
            // the next claim re-probes it. Never fall back to a possibly stale
            // ambient "missing" verdict after discovery saw live evidence.
            return SessionProbe::unavailable(
                "the saved session binding changed while discovery ran; re-probing on the next claim",
            );
        };
        let unchanged = match (current.live.as_ref(), binding.live.as_ref()) {
            (None, None) => true,
            (Some(current), Some(attempted)) => T::same_live(current, attempted),
            _ => false,
        };
        if current.reference != binding.reference || !unchanged {
            return SessionProbe::unavailable(
                "the saved session binding changed while discovery ran; re-probing on the next claim",
            );
        }
        match self.persist_refresh(&current, live) {
            Ok(_) => SessionProbe::Reachable(reference),
            Err(error) => {
                tracing::warn!(
                    target: "ax::messaging",
                    harness = %target.harness,
                    %error,
                    "claim-time session reconciliation could not save the refreshed attachment"
                );
                // Discovery just validated a live saved session; a failed save
                // is a conflict to hold on, not a verified absence. Falling
                // back to a ConfirmedUnavailable ambient would start a second
                // session beside the one discovery found.
                SessionProbe::unavailable(format!(
                    "the refreshed session attachment could not be saved: {error}"
                ))
            }
        }
    }

    /// One notice attempt plus at most one bounded refresh and one retry.
    /// `deadline` is the caller's notification budget; refresh discovery gets
    /// the remaining time minus the retry margin so the scheduler's timeout is
    /// only a last-resort guard. The launch delay cap is unaffected.
    async fn notify_inner(
        &self,
        local: &LocalAgent,
        attempt: &Attempt,
        deadline: Option<Instant>,
    ) -> Result<()> {
        let notice = Notice {
            attempt_id: Some(&attempt.attempt_id),
            messages: &attempt.messages,
        };
        let first = {
            let _lock = self.bindings.lock().await;
            self.notify_unlocked(local, attempt).await
        };
        match first {
            Ok(()) => Ok(()),
            Err(NoticeFailure::Fatal(error)) => Err(error),
            Err(NoticeFailure::Stale(stale)) => {
                // Bounded discovery must not hold the bindings lock: one
                // context listing can take the whole per-context timeout.
                self.refresh_after_stale(local, notice, stale, deadline)
                    .await
            }
        }
    }
}

#[async_trait::async_trait]
impl<T: LiveTransport> SessionChannel for Harnesses<T> {
    async fn probe(&self, local: &LocalAgent) -> SessionProbe {
        let first = {
            let _lock = self.bindings.lock().await;
            self.probe_unlocked(local).await
        };
        match first {
            ProbeOutcome::Resolved(probe) => probe,
            ProbeOutcome::Reconcile {
                binding,
                reference,
                ambient,
                target,
            } => {
                self.reconcile_claim_probe(local, *binding, reference, ambient, target)
                    .await
            }
        }
    }

    async fn notify(&self, local: &LocalAgent, attempt: &Attempt) -> Result<()> {
        self.notify_inner(local, attempt, None).await
    }

    async fn notify_pending(
        &self,
        local: &LocalAgent,
        reference: &SessionReference,
        message_ids: &[String],
        label: &str,
        attempt: Option<&str>,
    ) -> Result<()> {
        if self.adapters.has_hook(&local.harness) {
            return self
                .hooks
                .notify_pending(local, reference, message_ids, label, attempt)
                .await;
        }
        let notice = Notice {
            attempt_id: attempt,
            messages: message_ids,
        };
        let first = {
            let _lock = self.bindings.lock().await;
            self.deliver_notice_unlocked(
                local,
                reference,
                notice,
                true,
                "the persisted session attachment changed since the probe",
            )
            .await
        };
        match first {
            Ok(()) => Ok(()),
            Err(NoticeFailure::Fatal(error)) => Err(error),
            Err(NoticeFailure::Stale(stale)) => {
                self.refresh_after_stale(local, notice, stale, None).await
            }
        }
    }

    async fn notify_within(
        &self,
        local: &LocalAgent,
        attempt: &Attempt,
        budget: std::time::Duration,
    ) -> Result<()> {
        self.notify_inner(local, attempt, Some(Instant::now() + budget))
            .await
    }

    async fn offer_mailbox(
        &self,
        local: &LocalAgent,
        newest: &str,
        budget: std::time::Duration,
    ) -> Result<Vec<String>> {
        self.offer_within(local, newest, Instant::now() + budget)
            .await
    }

    async fn capture_session(
        &self,
        local: &LocalAgent,
        attempt: &Attempt,
        output: &TerminalOutput,
        now: u64,
    ) -> Option<SessionReference> {
        if self.adapters.has_hook(attempt.harness_id()?) {
            let _lock = self.bindings.lock().await;
            return self
                .hooks
                .capture_session(local, attempt, output, now)
                .await;
        }
        let adapter = adapters::builtin(attempt.harness_id()?)?;
        let session_id = adapter.capture_session(&output.stdout)?;
        let reference = match session_reference(
            adapter.id(),
            &session_id,
            Path::new(&attempt.launch_request.cwd),
        ) {
            Ok(reference) => reference,
            Err(error) => {
                tracing::warn!(
                    target: "ax::messaging",
                    attempt_id = %attempt.attempt_id,
                    %error,
                    "captured session reference is invalid"
                );
                return None;
            }
        };
        let _lock = self.bindings.lock().await;
        match self
            .capture_unlocked(local, attempt, adapter, reference.clone(), now)
            .await
        {
            Ok(true) => Some(reference),
            Ok(false) => None,
            Err(error) => {
                tracing::warn!(
                    target: "ax::messaging",
                    attempt_id = %attempt.attempt_id,
                    harness = adapter.id(),
                    %error,
                    "captured session binding was not recorded"
                );
                None
            }
        }
    }

    async fn failure_evidence(
        &self,
        _local: &LocalAgent,
        attempt: &Attempt,
        output: &TerminalOutput,
        now: u64,
    ) -> Option<HarnessFailureEvidence> {
        // The classifier reads only the retained terminal outcome and bounded
        // harness output. An unrecognized failure stays generic; login,
        // permission, configuration, missing-executable and confirmed
        // missing-session evidence are reported here.
        if self.adapters.has_hook(attempt.harness_id()?) {
            return None;
        }
        let adapter = adapters::builtin(attempt.harness_id()?)?;
        let terminal = attempt.outcome.terminal.as_deref()?;
        adapter.classify_failure(&attempt.session, terminal, output, &self.environment, now)
    }
}
