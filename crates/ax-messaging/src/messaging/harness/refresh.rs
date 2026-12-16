//! Platform-neutral attachment-transport refresh records and bounds.
//!
//! Unix and Windows store the same two private records beside their session
//! bindings: a [`LiveRefresh`] that records how a live transport was replaced
//! for the same logical session, and a [`StaleBinding`] that records why a
//! refresh could not heal (used for deduplication and never for delivery
//! decisions). Both record types are deliberately lenient serde, so a later
//! package can extend them; whether a *binding* that embeds one still parses on
//! an older binary is the platform record's own posture, stated below.
//!
//! Only the record shape, its bounds and the stale-file bookkeeping are shared.
//! Discovery and validation are per platform, and each platform writes one
//! validated v1 binding: Unix speaks pid-keyed Unix sockets and the Codex
//! app-server, while Windows speaks a per-session named pipe validated through
//! the server process and account SID.
//!
//! Forward-compatibility is per platform. On Unix a [`LiveRefresh`] is embedded
//! in the v1 binding, so a pre-15a binary parses a refreshed binding and simply
//! ignores the provenance. On Windows the private `LiveClaude` record keeps
//! `deny_unknown_fields`, so a pre-15b binary REFUSES a post-15b binding
//! (fail-closed; the owner recovers with `ax agent setup --takeover`).

use std::path::{Path, PathBuf};

use anyhow::{Result, ensure};
use serde::{Deserialize, Serialize};

use crate::messaging::keys::PublicKey;

use super::{DiscoveryContext, SessionTarget, visible};

/// Bound on saved stale-binding diagnostic entries and recorded contexts.
pub(crate) const MAX_STALE_DIAGNOSTICS: usize = 5;

/// Durable private records are read with a 64 KiB bound and `save_private`
/// refuses to replace an existing file above it. Every write here stays below
/// that bound so a diagnostic can never wedge the binding or stale record.
pub(crate) const MAX_PERSISTED_RECORD_BYTES: usize = 65_536;

/// Time reserved after refresh discovery for the durable save and a healthy
/// single delivery retry. The discovery deadline is the caller's remaining
/// budget minus this margin. A *slow* retry (each transport's connect and write
/// bounds) can still be cut by the scheduler's last-resort notification guard;
/// that is benign because the refreshed binding is saved first and the next
/// attempt delivers through it.
pub(crate) const REFRESH_RETRY_MARGIN: std::time::Duration = std::time::Duration::from_secs(1);

/// Whole-operation bound for claim-time context discovery. The probe call site
/// has no outer timeout; the bounded parts are the metadata check, the store
/// scan and the per-context listings. Five seconds keeps discovery bounded and
/// never stalls the claim task indefinitely. The refresh save that follows runs
/// under the bindings lock and is one atomic v1 write. If this discovery
/// ceiling expires first, the outcome is a fail-closed hold, never a verified
/// absence.
pub(crate) const CLAIM_RECONCILE_CEILING: std::time::Duration = std::time::Duration::from_secs(5);

/// What triggered a delivery-side transport refresh. Recorded so the
/// provenance distinguishes a claim-time reconciliation from a notice retry.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum RefreshOrigin {
    /// The one-shot notice failed at the stored endpoint and delivery retried
    /// once against the refreshed transport.
    #[default]
    NoticeRetry,
    /// The claim-time probe reconciled a saved session through a discovery
    /// context before any notice was attempted.
    ClaimReconcile,
}

/// Record of a delivery-side transport refresh. A refresh rewrites only the
/// live transport of the same logical session; the saved reference and the
/// mailbox identity are never part of it. This record itself is lenient (no
/// `deny_unknown_fields`), so a later package can extend it without breaking a
/// reader. Whether an older binary can read a *binding* that embeds it is the
/// platform record's own posture: Unix's v1 binding ignores it gracefully;
/// Windows' private record refuses the newer binding (fail-closed, recoverable
/// with `ax agent setup --takeover`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct LiveRefresh {
    /// Unix milliseconds when the replacement endpoint was saved.
    pub(crate) refreshed_at: u64,
    /// Which path observed and saved the replacement transport.
    #[serde(default)]
    pub(crate) origin: RefreshOrigin,
    /// Resolved harness configuration root the live replacement was found
    /// under. A root (not a registration label) so the context survives
    /// `ax agent contexts remove`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) context: Option<PathBuf>,
    /// Endpoint path the binding named before the refresh; absent when the
    /// claim-time reconcile attaches a live endpoint to a capture-only record.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) previous_socket: Option<PathBuf>,
    /// Bounded discovery diagnostics from the refresh. A unique match from the
    /// contexts that answered is accepted even when another context failed, as
    /// long as the binding's own recorded root either answered or itself
    /// yielded that unique match; the failures are recorded here rather than
    /// silently dropped.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub(crate) diagnostics: Vec<String>,
    /// Bounded RAW labels of the discovery contexts that did not answer during
    /// this refresh (truncated, not escaped; see [`bounded_label`]). A partial
    /// match is visible to the operator instead of being silent.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub(crate) uninspected: Vec<String>,
    /// Number of uninspected contexts omitted from `uninspected` by its bound.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) uninspected_remainder: Option<usize>,
}

pub(crate) const STALE_REASON_NO_MATCH: &str = "no_live_match";
pub(crate) const STALE_REASON_AMBIGUOUS: &str = "ambiguous";
/// Historical: a saved legacy Codex record named a different logical session
/// whose thread was live, so the refresh refused to undo a newer explicit
/// takeover. The legacy record is no longer read, so nothing writes this
/// reason; it stays in the platform-neutral reason set so existing stale
/// records remain explainable.
pub(crate) const STALE_REASON_SELECTION_CONFLICT: &str = "selection_conflict";
/// Discovery did not finish within its bound, so no conclusion about live
/// sessions is possible. This must never be recorded as "no live session".
pub(crate) const STALE_REASON_INCONCLUSIVE: &str = "inconclusive";
/// The stored endpoint's identity no longer matches a live endpoint (a Codex
/// daemon restarted at its service-stable path) and no replacement was found.
/// Codex has no qualified Windows endpoint, so this reason is Unix-only.
#[cfg_attr(not(unix), allow(dead_code))]
pub(crate) const STALE_REASON_REPLACED_IDENTITY: &str = "replaced_identity";

/// One delivery-side observation that the saved live endpoint is stale and
/// bounded discovery could not name a single live replacement. The record is
/// durable so the state survives the daemon and so a later visibility surface
/// can deduplicate against it; it is not part of the binding and never changes
/// delivery decisions.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct StaleBinding {
    pub(crate) agent: PublicKey,
    pub(crate) harness: String,
    pub(crate) session_id: String,
    pub(crate) workspace: String,
    /// The endpoint path the binding named when the notice failed.
    pub(crate) stored_socket: PathBuf,
    /// Binding generation at observation time, for deduplication.
    pub(crate) generation: u64,
    /// One of [`STALE_REASON_NO_MATCH`], [`STALE_REASON_AMBIGUOUS`],
    /// [`STALE_REASON_INCONCLUSIVE`], [`STALE_REASON_REPLACED_IDENTITY`] or
    /// [`STALE_REASON_SELECTION_CONFLICT`].
    pub(crate) reason: String,
    /// Context labels that matched the target, when the match was ambiguous.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub(crate) contexts: Vec<String>,
    /// Bounded discovery diagnostics from the failed refresh.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub(crate) diagnostics: Vec<String>,
    /// Bounded RAW labels of the discovery contexts that did not answer during
    /// the failed refresh (truncated, not escaped; see [`bounded_label`]).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub(crate) uninspected: Vec<String>,
    /// Number of uninspected contexts omitted from `uninspected` by its bound.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) uninspected_remainder: Option<usize>,
    pub(crate) first_seen_ms: u64,
    pub(crate) last_seen_ms: u64,
}

/// Bound and sanitize one diagnostic string before it enters durable state.
pub(crate) fn durable_diagnostic(value: impl std::fmt::Display) -> String {
    crate::messaging::v1::sessions::bounded_diagnostic(value)
}

/// Truncate text at a character boundary without escaping it.
fn truncate_chars(mut text: String, max: usize) -> String {
    if text.len() > max {
        let mut cut = max;
        while !text.is_char_boundary(cut) {
            cut -= 1;
        }
        text.truncate(cut);
    }
    text
}

/// Bound one context label: ~1 KiB, truncated at a character boundary and NOT
/// escaped. Labels are stored raw so a non-ASCII context name survives to the
/// operator; JSON serialization escapes control bytes for the file, and the
/// human surfaces escape them exactly once (`visible`).
pub(crate) fn bounded_label(value: impl Into<String>) -> String {
    truncate_chars(value.into(), 1024)
}

/// Bound the labels one record keeps: at most [`MAX_STALE_DIAGNOSTICS`], each
/// truncated but raw. The omitted count is a separate field, never a
/// synthesized label.
pub(crate) fn bounded_label_list(labels: impl IntoIterator<Item = String>) -> Vec<String> {
    labels
        .into_iter()
        .take(MAX_STALE_DIAGNOSTICS)
        .map(bounded_label)
        .collect()
}

/// Split a raw context-label list into the bounded labels one record keeps and
/// the number of labels omitted by that bound. The count belongs in a
/// dedicated record field so a label can never be mistaken for it.
pub(crate) fn bounded_uninspected(
    labels: impl IntoIterator<Item = String>,
) -> (Vec<String>, Option<usize>) {
    let labels: Vec<String> = labels.into_iter().collect();
    let total = labels.len();
    (
        bounded_label_list(labels),
        (total > MAX_STALE_DIAGNOSTICS).then(|| total - MAX_STALE_DIAGNOSTICS),
    )
}

/// Bound one advisory clause of a held claim detail. The clause is composed
/// from RAW strings and `SessionProbe::unavailable` escapes the whole detail
/// once, so the raw clause is capped at a character boundary to leave room for
/// that single escape expansion. The rule-4 uninspected-contexts clause is
/// composed FIRST so it survives the 1 KiB escaped probe bound; the advisory
/// diagnostics tail may truncate under worst-case escape expansion.
pub(crate) fn bounded_clause(value: impl Into<String>) -> String {
    truncate_chars(value.into(), 150)
}

/// One status line for an uninspected-context list, bounded as a whole. The
/// dedicated remainder count leads the line so a whole-line truncation can
/// never hide the under-reporting guard. Labels stay raw; the CLI escapes
/// control bytes once at the display boundary. Nothing parses label text.
pub(crate) fn uninspected_visibility(
    prefix: &str,
    uninspected: &[String],
    remainder: Option<usize>,
) -> String {
    let mut entries = String::new();
    if let Some(remainder) = remainder {
        entries.push_str(&format!("{remainder} more context(s) were not inspected"));
        if !uninspected.is_empty() {
            entries.push_str(", ");
        }
    }
    entries.push_str(&uninspected.join(", "));
    bounded_label(format!("{prefix}: {entries}"))
}

/// Bound a whole diagnostic list: capped entry count, ~1 KiB per entry, every
/// control byte escaped. Raw harness errors can approach the platform
/// response bound; persisting them verbatim would exceed the 64 KiB reader cap.
pub(crate) fn durable_diagnostics(diagnostics: impl IntoIterator<Item = String>) -> Vec<String> {
    diagnostics
        .into_iter()
        .take(MAX_STALE_DIAGNOSTICS)
        .map(durable_diagnostic)
        .collect()
}

/// Serialize one durable record and verify the bounded-reader contract. If the
/// advisory fields push it over the cap, drop them once and retry; a
/// trust-relevant record that still does not fit is refused rather than written
/// unreadable.
pub(crate) fn bounded_record_bytes<T: Serialize + Clone>(
    record: &T,
    trim: impl FnOnce(&mut T),
) -> Result<Vec<u8>> {
    let bytes = serde_json::to_vec(record)?;
    if bytes.len() <= MAX_PERSISTED_RECORD_BYTES {
        return Ok(bytes);
    }
    let mut trimmed = record.clone();
    trim(&mut trimmed);
    let bytes = serde_json::to_vec(&trimmed)?;
    ensure!(
        bytes.len() <= MAX_PERSISTED_RECORD_BYTES,
        "session record exceeds its durable size bound"
    );
    tracing::warn!(
        target: "ax::messaging",
        size = bytes.len(),
        "dropped oversized advisory fields from a durable session record"
    );
    Ok(bytes)
}

/// A harness that is simply not running (its binary is absent, or the Codex
/// shared daemon reports stopped) is a definite empty context for refresh
/// classification. The listing diagnostic is still published unchanged; only
/// the internal "could not observe" flag is cleared.
pub(crate) fn harness_not_running(error: &anyhow::Error) -> bool {
    if error
        .to_string()
        .contains("Codex shared daemon is not running")
    {
        return true;
    }
    // Only a discovery-spawn failure means the harness is not installed. A
    // nested io NotFound (for example a Codex thread whose recorded cwd was
    // deleted) leaves the context unobserved and therefore incomplete.
    crate::messaging::harness::command_unavailable(error)
}

/// Conservative worst-case allowance for one delivery retry, derived from each
/// transport's own bounds (Unix: connect 3 s, plus a Codex websocket handshake
/// and per-call reads; Windows: pipe open and write 3 s). When the caller's
/// remaining budget cannot cover this, the retry is skipped: the refreshed
/// binding is already saved and the next attempt delivers through it.
pub(crate) fn retry_budget(harness: &str) -> std::time::Duration {
    match harness {
        "codex" => std::time::Duration::from_secs(9),
        _ => std::time::Duration::from_secs(6),
    }
}

/// Partial-coverage payload of one failed refresh: the context labels that
/// matched (ambiguity), the full raw labels of the contexts that did not
/// answer, and the raw discovery diagnostics. Grouped so the stale-record
/// write takes one record shape rather than a long positional argument list;
/// [`remember_stale`] applies the record bounds and derives the remainder.
#[derive(Default)]
pub(crate) struct StaleObservation {
    pub(crate) contexts: Vec<String>,
    pub(crate) uninspected: Vec<String>,
    pub(crate) diagnostics: Vec<String>,
}

/// Result of one bounded delivery-side discovery for a binding's exact
/// logical target. `T` is the platform's ready-to-save live transport.
pub(crate) enum RefreshOutcome<T> {
    /// Exactly one live session matched; its replacement transport is ready to
    /// be saved.
    Replaced(T),
    /// No live session matched the recorded harness/session/workspace and
    /// every context was listed. The failure is recorded and delivery stays
    /// pending.
    NoMatch {
        uninspected: Vec<String>,
        diagnostics: Vec<String>,
    },
    /// The same target is live at more than one distinct endpoint. Choosing
    /// one would be a guess, so the failure is recorded and refused.
    Ambiguous {
        contexts: Vec<String>,
        uninspected: Vec<String>,
        diagnostics: Vec<String>,
    },
    /// Discovery did not complete observably: a context listing failed or
    /// timed out, the operation ceiling was reached, or the caller's budget
    /// left no time. No conclusion about live sessions is possible, so this
    /// must never be recorded as a verified absence.
    Inconclusive {
        uninspected: Vec<String>,
        diagnostics: Vec<String>,
    },
}

/// Path of the private stale-binding record for one mailbox and harness.
pub(crate) fn stale_record_path(v1_directory: &Path, agent: PublicKey, harness: &str) -> PathBuf {
    v1_directory
        .join("stale")
        .join(format!("{harness}-{}.json", hex::encode(agent.0)))
}

/// Read one stale-binding record. A missing, unreadable or invalid record is
/// simply "no previous observation": it can only preserve a first-seen time.
pub(crate) fn read_stale(path: &Path) -> Option<StaleBinding> {
    crate::files::read_bounded(path, 65536, true)
        .ok()
        .and_then(|bytes| serde_json::from_slice::<StaleBinding>(&bytes).ok())
}

/// Record a failed refresh durably. The record is keyed for dedupe by the
/// binding generation, the stored endpoint, the reason and the bounded
/// contexts: a repeated notice for the same stale state preserves the first
/// observation while advancing its last-seen time. It never mutates a binding.
pub(crate) fn remember_stale(v1_directory: &Path, mut record: StaleBinding) -> Result<()> {
    let now = crate::messaging::routing::now_ms();
    let path = stale_record_path(v1_directory, record.agent, &record.harness);
    let previous = read_stale(&path);
    // Compare and store the same bounded/escaped form; comparing the raw
    // input against the stored form would never dedupe labels that need
    // escaping or lists over the cap.
    let contexts: Vec<String> = record
        .contexts
        .into_iter()
        .take(MAX_STALE_DIAGNOSTICS)
        .map(durable_diagnostic)
        .collect();
    let same_state = previous.as_ref().is_some_and(|previous| {
        previous.generation == record.generation
            && previous.stored_socket == record.stored_socket
            && previous.reason == record.reason
            && previous.contexts == contexts
    });
    record.contexts = contexts;
    record.diagnostics = durable_diagnostics(std::mem::take(&mut record.diagnostics));
    // Context labels are raw by design; bound them and derive the omitted
    // count for its dedicated field instead of escaping them.
    let (labels, remainder) = bounded_uninspected(std::mem::take(&mut record.uninspected));
    record.uninspected = labels;
    record.uninspected_remainder = remainder;
    record.first_seen_ms = if same_state {
        previous.map_or(now, |previous| previous.first_seen_ms)
    } else {
        now
    };
    record.last_seen_ms = now;
    crate::platform::private::private_dir(path.parent().unwrap())
        .map_err(|error| anyhow::anyhow!("{error}"))?;
    let bytes = bounded_record_bytes(&record, |record| {
        record.diagnostics.clear();
        record.contexts.clear();
        record.uninspected.clear();
        record.uninspected_remainder = None;
    })?;
    crate::platform::private::save_private(&path, &bytes)
        .map_err(|error| anyhow::anyhow!("{error}"))?;
    Ok(())
}

/// Remove a stale-binding record. On Unix, flush the parent directory to
/// make the deletion durable.
pub(crate) fn remove_stale(v1_directory: &Path, agent: PublicKey, harness: &str) {
    let path = stale_record_path(v1_directory, agent, harness);
    match std::fs::remove_file(&path) {
        Ok(()) => {
            #[cfg(unix)]
            if let Some(parent) = path.parent()
                && let Err(error) =
                    std::fs::File::open(parent).and_then(|directory| directory.sync_all())
            {
                tracing::warn!(
                    target: "ax::messaging",
                    path = %path.display(),
                    %error,
                    "stale session record deletion could not be flushed"
                );
            }
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        Err(error) => tracing::debug!(
            target: "ax::messaging",
            path = %path.display(),
            %error,
            "stale session record was not removed"
        ),
    }
}

/// Clear the stale record only when the saved binding's live transport
/// actually differs from the endpoint the record names (or the binding has no
/// live transport). A capture save that preserves the dead transport must not
/// erase the observation.
pub(crate) fn clear_stale_if_healed(
    v1_directory: &Path,
    agent: PublicKey,
    harness: &str,
    live_socket: Option<&Path>,
) {
    let path = stale_record_path(v1_directory, agent, harness);
    let Some(record) = read_stale(&path) else {
        return;
    };
    let healed = match live_socket {
        None => true,
        Some(socket) => socket != record.stored_socket,
    };
    if healed {
        remove_stale(v1_directory, agent, harness);
    }
}

// --- Platform-neutral discovery-context helpers (V6) -----------------------
//
// These were copied between the Unix and Windows harness files. They are
// generic over the harness id, so both platforms share one body.

/// The root one harness actually consults from a discovery context.
pub(crate) fn harness_root<'a>(
    context: &'a DiscoveryContext,
    harness: &str,
) -> Option<&'a PathBuf> {
    match harness {
        "claude" => context.claude_config_dir.as_ref(),
        "codex" => context.codex_home.as_ref(),
        _ => None,
    }
}

/// Whether two configuration roots name the same directory. Existing roots
/// compare by canonical form; an absent root keeps its lexical form.
pub(crate) fn same_root(left: &Path, right: &Path) -> bool {
    crate::messaging::contexts::same_root(left, right)
}

/// Contexts are probed once per harness root: two contexts that differ only in
/// the other harness's root would otherwise list the same sessions twice.
pub(crate) fn harness_root_key(context: &DiscoveryContext, harness: &str) -> Option<PathBuf> {
    harness_root(context, harness)
        .map(|root| std::fs::canonicalize(root).unwrap_or_else(|_| root.clone()))
}

/// One listed configuration context's outcome. A context that produced no
/// listing (listing error, context timeout, or the operation ceiling) is
/// unanswered: a refresh whose recorded root is unanswered must not accept a
/// match from another root, and the operator can see which contexts were not
/// inspected.
pub(crate) struct ContextListingStatus {
    /// Resolved root of the harness the pass was listing. `None` when the
    /// host's default context names no root (the ambient environment).
    pub(crate) root: Option<PathBuf>,
    /// Stable display label used in the uninspected-context record.
    pub(crate) label: String,
    /// Whether the context produced a listing (a harness that is simply not
    /// running is a definite empty answer).
    pub(crate) answered: bool,
}

/// Whether the root named by the binding produced a listing. A recorded root
/// that is not part of the pass at all did not answer either.
pub(crate) fn recorded_root_answered(contexts: &[ContextListingStatus], recorded: &Path) -> bool {
    let mut matching = contexts.iter().filter(|context| {
        context
            .root
            .as_deref()
            .is_some_and(|root| same_root(root, recorded))
    });
    match matching.next() {
        Some(context) => context.answered,
        None => false,
    }
}

/// Diagnostic prefix naming one context. The default context keeps the
/// existing harness name; every other context names its configuration so a
/// failure cannot be attributed to the wrong root.
pub(crate) fn context_prefix(
    context: &DiscoveryContext,
    default: &DiscoveryContext,
    harness: &str,
) -> String {
    let name = if harness == "claude" {
        "Claude Code"
    } else {
        "Codex"
    };
    if harness_root_key(context, harness) == harness_root_key(default, harness) {
        return name.into();
    }
    match context.label_for(harness) {
        Some(label) => format!("{name} [{}]", visible(&label)),
        None => format!("{name} [unnamed context]"),
    }
}

/// The context label published on one row: absent for the host's default
/// configuration root. An explicit context label wins, then the label an owner
/// registered for the same root, then the root itself. The default comparison
/// is canonical, matching the deduplication above, so a recorded root with a
/// lexical variant is still recognized as default.
pub(crate) fn row_label(
    context: &DiscoveryContext,
    default: &DiscoveryContext,
    harness: &str,
    registered: &[crate::messaging::contexts::RegisteredContext],
) -> Option<String> {
    let root = harness_root(context, harness)?;
    if harness_root_key(context, harness) == harness_root_key(default, harness) {
        return None;
    }
    if let Some(label) = &context.label {
        return Some(label.clone());
    }
    if let Some(registered) = registered.iter().find(|candidate| {
        let candidate = match harness {
            "claude" => candidate.claude_config_dir.as_deref(),
            "codex" => candidate.codex_home.as_deref(),
            _ => None,
        };
        candidate.is_some_and(|candidate| same_root(candidate, root))
    }) {
        return Some(registered.label.clone());
    }
    Some(root.display().to_string())
}

/// Display label for one listed context in the uninspected-context record. The
/// representation matches a row's context: an explicit or registered label,
/// then the root; the host's default context is `default`.
pub(crate) fn context_display_label(
    context: &DiscoveryContext,
    default: &DiscoveryContext,
    harness: &str,
    registered: &[crate::messaging::contexts::RegisteredContext],
) -> String {
    row_label(context, default, harness, registered).unwrap_or_else(|| "default".into())
}

/// Compose the held claim detail for an inconclusive context discovery pass.
/// Raw strings only: `SessionProbe::unavailable` escapes the whole detail
/// exactly once, so each clause keeps its raw 150-byte budget. The rule-4
/// uninspected-context clause leads so escape expansion can only truncate the
/// advisory diagnostics tail.
pub(crate) fn held_detail(
    target: &SessionTarget,
    uninspected: Vec<String>,
    diagnostics: Vec<String>,
) -> String {
    let mut detail = format!(
        "the saved {} session {} could not be verified because discovery did not finish",
        visible(&target.harness),
        visible(&target.session_id)
    );
    let (labels, remainder) = bounded_uninspected(uninspected);
    let labels = bounded_clause(labels.join(", "));
    let clause = match remainder {
        Some(remainder) if labels.is_empty() => {
            format!("{remainder} more context(s) were not inspected")
        }
        Some(remainder) => {
            format!("{remainder} more context(s) were not inspected, {labels}")
        }
        None => labels,
    };
    if !clause.is_empty() {
        detail.push_str(&format!(" (uninspected context(s): {clause})"));
    }
    let diagnostics = bounded_clause(diagnostics.join("; "));
    if !diagnostics.is_empty() {
        detail.push_str(&format!(" (diagnostics: {diagnostics})"));
    }
    detail
}
