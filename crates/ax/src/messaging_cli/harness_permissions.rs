//! The one call `ax agent setup`, `ax agent move` and `ax admin processing
//! enable` make so a harness session may run the fetch and reply commands ax
//! names: Claude allow rules for a Claude agent, Codex rules for a Codex
//! agent, opencode rules for an opencode agent, nothing for any other harness.

use crate::messaging::harness::visible;
use crate::messaging_cli::claude_permissions::{
    self, ClaudeHooks, ClaudePermissions, PermissionsState,
};
use crate::messaging_cli::codex_permissions::{self, CodexPermissions};
use crate::messaging_cli::opencode_permissions::{self, OpencodePermissions};
use serde::Serialize;
use serde_json::Value;
use std::path::{Path, PathBuf};

/// Something ax wrote for a harness that is still in place after `ax agent
/// remove`. Removal reports these and never edits them: another agent or the
/// user may rely on them, and ax cannot tell who wrote an entry.
#[derive(Debug, Serialize)]
pub(crate) struct LeftInPlace {
    pub(crate) path: PathBuf,
    /// The rules or entry still there.
    pub(crate) entries: Vec<String>,
    /// How to remove them by hand.
    pub(crate) remove: String,
}

impl LeftInPlace {
    /// One human line.
    pub(crate) fn description(&self) -> String {
        format!(
            "Left in place: {} in {}; {}",
            visible(&list(&self.entries)),
            visible(&self.path.display().to_string()),
            visible(&self.remove)
        )
    }
}

/// What `ax agent remove` leaves behind for an agent's harness in its
/// workspace, when no other agent of that harness is registered there
/// (`others` are the workspaces of the other active agents of the harness).
pub(crate) fn left_in_place(harness: &str, workspace: &Path, others: &[&Path]) -> Vec<LeftInPlace> {
    if others.contains(&workspace) {
        return Vec::new();
    }
    match harness {
        "claude" => {
            let mut left = claude_permissions::left_in_place(workspace);
            left.extend(claude_permissions::hooks_left_in_place(workspace));
            left
        }
        "codex" => codex_permissions::left_in_place(workspace, others),
        "opencode" => opencode_permissions::left_in_place(workspace),
        _ => Vec::new(),
    }
}

/// What ax did for one agent's harness. Only the fields of that harness are
/// set: the Claude rules and, on Unix, the Claude hook entries; or the Codex
/// or opencode rules.
#[derive(Debug, Default)]
pub(crate) struct HarnessPermissions {
    pub(crate) claude: Option<ClaudePermissions>,
    pub(crate) claude_hooks: Option<ClaudeHooks>,
    pub(crate) codex: Option<CodexPermissions>,
    pub(crate) opencode: Option<OpencodePermissions>,
}

impl HarnessPermissions {
    pub(crate) fn ensure_for(harness: &str, workspace: &Path) -> Self {
        match harness {
            "claude" => Self {
                claude: Some(claude_permissions::ensure(workspace)),
                // The notice waiter the hooks run exists on Unix only.
                claude_hooks: cfg!(unix).then(|| claude_permissions::ensure_hooks(workspace)),
                ..Self::default()
            },
            "codex" => Self {
                codex: Some(codex_permissions::ensure(workspace)),
                ..Self::default()
            },
            "opencode" => Self {
                opencode: Some(opencode_permissions::ensure(workspace)),
                ..Self::default()
            },
            _ => Self::default(),
        }
    }

    /// Add the `claude_permissions` (and `claude_hooks`), `codex_permissions`
    /// or `opencode_permissions` field.
    pub(crate) fn insert_into(&self, value: &mut Value) -> serde_json::Result<()> {
        if let Some(permissions) = &self.claude {
            value["claude_permissions"] = serde_json::to_value(permissions)?;
        }
        if let Some(hooks) = &self.claude_hooks {
            value["claude_hooks"] = serde_json::to_value(hooks)?;
        }
        if let Some(permissions) = &self.codex {
            value["codex_permissions"] = serde_json::to_value(permissions)?;
        }
        if let Some(permissions) = &self.opencode {
            value["opencode_permissions"] = serde_json::to_value(permissions)?;
        }
        Ok(())
    }

    /// The human lines, if any.
    pub(crate) fn description(&self) -> Option<String> {
        self.claude
            .as_ref()
            .map(|permissions| {
                let mut lines = permissions.description();
                if let Some(hooks) = &self.claude_hooks {
                    lines.push('\n');
                    lines.push_str(&hooks.description());
                }
                lines
            })
            .or_else(|| self.codex.as_ref().map(CodexPermissions::description))
            .or_else(|| self.opencode.as_ref().map(OpencodePermissions::description))
    }
}

/// The state, added rules and reason for one writer's result: the rules it
/// added (none when all were already present), or why it wrote nothing.
pub(crate) fn outcome<T>(
    result: std::result::Result<Vec<T>, String>,
) -> (PermissionsState, Vec<T>, Option<String>) {
    match result {
        Ok(added) if added.is_empty() => (PermissionsState::AlreadyPresent, added, None),
        Ok(added) => (PermissionsState::Written, added, None),
        Err(reason) => (PermissionsState::NotWritten, Vec::new(), Some(reason)),
    }
}

/// The names of the `rules` a writer added, and of those already present, in
/// the order of `rules`.
pub(crate) fn partition<T: PartialEq>(
    rules: &[T],
    added: &[T],
    name: impl Fn(&T) -> String,
) -> (Vec<String>, Vec<String>) {
    let (added, present): (Vec<&T>, Vec<&T>) = rules.iter().partition(|rule| added.contains(rule));
    (
        added.into_iter().map(&name).collect(),
        present.into_iter().map(&name).collect(),
    )
}

/// `a`, `a and b`, or `a, b, c`.
pub(crate) fn list(names: &[String]) -> String {
    match names {
        [first, second] => format!("{first} and {second}"),
        _ => names.join(", "),
    }
}

/// The end of a written line naming the rules that were already there, so a
/// partial write does not read as if ax added them all. Empty when none were.
pub(crate) fn already_allowed(present: &[String]) -> String {
    if present.is_empty() {
        String::new()
    } else {
        format!("; {} already allowed", list(present))
    }
}
