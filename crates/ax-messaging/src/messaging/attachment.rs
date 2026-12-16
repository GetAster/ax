//! Platform-neutral local session attachment records.
//!
//! These types are part of the messaging v1 records and local CLI surface, so
//! they exist on every platform. The Unix Claude adapter owns live socket
//! handling, and the portable store and local transport share these records.

use anyhow::{Result, anyhow, ensure};
use serde::{Deserialize, Serialize};
use std::{fmt, path::PathBuf};

/// A live harness session and the local endpoint for its notices.
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Attachment {
    /// Path of the harness session’s local messaging socket.
    pub socket: PathBuf,
    /// Session identifier reported by the harness.
    pub session_id: String,
    /// Optional credential required by the harness endpoint.
    pub token: Option<String>,
}

impl fmt::Debug for Attachment {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Attachment")
            .field("socket", &self.socket)
            .field("session_id", &self.session_id)
            .field("token", &"[redacted]")
            .finish()
    }
}

impl Attachment {
    pub(crate) fn capture() -> Result<Option<Self>> {
        let socket = std::env::var_os("CLAUDE_CODE_MESSAGING_SOCKET");
        let session = std::env::var_os("CLAUDE_CODE_SESSION_ID");
        if socket.is_none() && session.is_none() {
            return Ok(None);
        }
        let attachment = Self {
            socket: socket
                .ok_or_else(|| anyhow!("Claude did not export its messaging socket"))?
                .into(),
            session_id: session
                .and_then(|s| s.into_string().ok())
                .ok_or_else(|| anyhow!("Claude did not export a valid session ID"))?,
            token: std::env::var("CLAUDE_CODE_MESSAGING_TOKEN").ok(),
        };
        attachment.validate()?;
        Ok(Some(attachment))
    }

    pub(crate) fn validate(&self) -> Result<()> {
        ensure!(
            self.socket.is_absolute() && self.socket.as_os_str().len() <= 4096,
            "Harness socket must be an absolute local path"
        );
        ensure!(
            uuid::Uuid::parse_str(&self.session_id).is_ok(),
            "Claude session ID must be a UUID"
        );
        ensure!(
            self.token.as_ref().is_none_or(|t| !t.is_empty()
                && t.len() <= 4096
                && !t.chars().any(char::is_control)),
            "Claude messaging token is invalid"
        );
        Ok(())
    }
}

/// Result of inspecting one persisted live attachment. Definite absence is
/// separated from uncertainty so a transient condition never starts a second
/// session.
#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(not(unix), allow(dead_code))]
pub(crate) enum AttachmentProbe {
    Alive,
    Absent(String),
    Uncertain(String),
}

/// Operator-facing status of a mailbox’s current attachment.
#[derive(Debug, Serialize, Deserialize)]
pub struct SessionStatus {
    /// Pending message IDs awaiting recipient pickup.
    #[serde(default)]
    pub pending_ids: Vec<String>,
    /// Attachment status reported by the local host.
    pub status: String,
    /// Harness associated with the attachment, when present.
    pub harness: Option<String>,
    /// Session identifier of the attachment, when present.
    pub session_id: Option<String>,
    /// Bounded per-mailbox diagnostics from this probe, such as an unreadable
    /// saved binding that was tolerated. Omitted from the wire when empty.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub diagnostics: Vec<String>,
}

impl SessionStatus {
    /// Render a concise attachment status for an operator.
    pub fn description(&self) -> String {
        match self.status.as_str() {
            "attached" => format!("Session: attached ({})", self.harness_label()),
            "captured" => format!(
                "Session: captured from a supervised run ({}) — no live attachment; the next message resumes or starts it",
                self.harness_label()
            ),
            "unavailable" => "Session: unavailable — run setup in the intended session".into(),
            "unknown" => format!(
                "Session: unknown — the {} adapter could not say whether the saved session exists; mail for it waits until the adapter can answer",
                self.harness_label()
            ),
            "unsupported" => {
                "Session: not attachable on this platform — the harness exposes no local session endpoint; supervised session capture still works".into()
            }
            _ => "Session: not attached — run setup to record a session".into(),
        }
    }

    /// Human label for the harness the status describes. The machine value is
    /// the harness id; only the two built-in ids have display names.
    fn harness_label(&self) -> String {
        match self.harness.as_deref() {
            Some("claude") | Some("claude-code") => "Claude Code".into(),
            Some("codex") => "Codex".into(),
            Some(other) => crate::messaging::harness::visible(other),
            None => "unknown harness".into(),
        }
    }
}

/// A different session already owns this mailbox and the caller did not pass
/// `--takeover`. The built-in paths raise it for a different reachable stored
/// session or an unreadable stored record; the hook path raises it for any
/// different stored binding its adapter does not confirm missing.
///
/// Every platform harness path raises this typed error so `ax agent setup` can
/// report a failed setup outcome (nonzero exit, structured details) instead of
/// a warning, while the existing registration and its stored attachment stay
/// untouched. The local transport preserves the classification; the CLI turns
/// it into a usage error whose `details.reason` is [`Self::REASON`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SessionConflict {
    /// Mailbox name whose attachment is retained.
    pub agent: String,
    /// Harness of the retained attachment.
    pub harness: String,
    /// Session id of the retained attachment.
    pub session_id: String,
    /// Harness of the requesting session.
    pub requested_harness: String,
    /// Session id the requesting caller asked to attach.
    pub requested_session_id: String,
}

impl SessionConflict {
    /// Stable marker in the structured CLI error `details`.
    pub const REASON: &'static str = "session_conflict";

    /// Structured application error context carried over the local transport.
    pub(crate) fn details(&self) -> serde_json::Value {
        serde_json::json!({
            "reason": Self::REASON,
            "agent": self.agent,
            "harness": self.harness,
            "session_id": self.session_id,
            "requested_harness": self.requested_harness,
            "requested_session_id": self.requested_session_id,
        })
    }
}

impl fmt::Display for SessionConflict {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // An unreadable record has no readable session id; name that state
        // instead of presenting an empty bound session.
        if self.session_id.is_empty() {
            return write!(
                f,
                "Agent `{}` has an unreadable stored {} session record; repeat `ax agent setup --takeover` to replace it",
                crate::messaging::harness::visible(&self.agent),
                crate::messaging::harness::visible(&self.harness),
            );
        }
        if self.session_id == self.requested_session_id {
            return write!(
                f,
                "Agent `{}` already owns this {} session {}; use another --name or repeat `ax agent setup --takeover` to replace it",
                crate::messaging::harness::visible(&self.agent),
                crate::messaging::harness::visible(&self.harness),
                crate::messaging::harness::visible(&self.session_id),
            );
        }
        write!(
            f,
            "Another session is already attached: agent `{}` is bound to {} session {}, not the requesting session {}; use another --name or repeat `ax agent setup --takeover` to replace it",
            crate::messaging::harness::visible(&self.agent),
            crate::messaging::harness::visible(&self.harness),
            crate::messaging::harness::visible(&self.session_id),
            crate::messaging::harness::visible(&self.requested_session_id),
        )
    }
}

impl std::error::Error for SessionConflict {}

/// The mailbox is registered for a different concrete harness than the attach
/// request targets. `--takeover` never overrides it: the flag governs a stored
/// session under the target harness, not the mailbox's own harness identity.
/// The owner chooses another name, removes and re-registers the mailbox, or
/// repeats setup from the matching harness.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HarnessMismatch {
    /// Mailbox name whose record names another harness.
    pub agent: String,
    /// Harness recorded on the mailbox.
    pub stored_harness: String,
    /// Harness the attach request targets.
    pub requested_harness: String,
}

impl HarnessMismatch {
    /// Stable marker in the structured CLI error `details`.
    pub const REASON: &'static str = "harness_mismatch";

    /// Structured application error context carried over the local transport.
    pub(crate) fn details(&self) -> serde_json::Value {
        serde_json::json!({
            "reason": Self::REASON,
            "agent": self.agent,
            "stored_harness": self.stored_harness,
            "requested_harness": self.requested_harness,
        })
    }
}

impl fmt::Display for HarnessMismatch {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "Agent `{}` belongs to {}; this attach targets {}. Choose another --name, remove and re-register the mailbox, or repeat setup with the matching harness",
            crate::messaging::harness::visible(&self.agent),
            crate::messaging::harness::visible(&self.stored_harness),
            crate::messaging::harness::visible(&self.requested_harness),
        )
    }
}

impl std::error::Error for HarnessMismatch {}

#[cfg_attr(not(unix), allow(dead_code))]
pub(crate) fn io_error_kind(error: &anyhow::Error) -> Option<std::io::ErrorKind> {
    error.chain().find_map(|cause| {
        cause
            .downcast_ref::<std::io::Error>()
            .map(|error| error.kind())
    })
}

/// Whether an error proves the socket no longer exists rather than being
/// temporarily unreachable.
#[cfg_attr(not(unix), allow(dead_code))]
pub(crate) fn definite_absence(error: &anyhow::Error) -> bool {
    matches!(
        io_error_kind(error),
        Some(std::io::ErrorKind::NotFound | std::io::ErrorKind::ConnectionRefused)
    )
}
