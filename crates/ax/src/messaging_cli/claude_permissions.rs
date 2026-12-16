//! The Claude Code allow rules a mailbox's session needs to pick up and
//! answer its messages without an approval prompt, and the hook entries that
//! deliver ax notices to an interactive Claude session on Unix.
//!
//! `ax agent setup` (and `ax agent move`) ensure them for a Claude agent's
//! workspace, so a live attached session can fetch the messages it is
//! notified about; `ax admin processing enable` ensures them again for the
//! sessions it launches. Both use this one implementation, through
//! [`super::harness_permissions`].

pub(crate) use crate::messaging::harness::replace_file;
use crate::messaging::harness::visible;
use crate::messaging_cli::harness_permissions::{
    LeftInPlace, already_allowed, list, outcome, partition,
};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::path::{Path, PathBuf};

/// The rules every ax-written fetch and reply command matches, plus the two
/// read-only mailbox commands a session checks its mail with. `ax messages
/// retry` and `ax messages watch` are left to Claude's normal approval: retry
/// can re-arm any message on the node and watch reads the owner's events
/// without returning. Claude Code matches a `Bash(...)` rule against the
/// command as written, so these hold only because ax names itself as bare
/// `ax` in every command it tells a session to run (see
/// `harness::fetch_notice` and `adapters::supervised_instructions`).
pub(crate) const RULES: [&str; 4] = [
    "Bash(ax messages fetch:*)",
    "Bash(ax messages inbox:*)",
    "Bash(ax messages status:*)",
    "Bash(ax reply:*)",
];

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum PermissionsState {
    Written,
    AlreadyPresent,
    NotWritten,
}

/// What ax did to the workspace's Claude settings.
#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct ClaudePermissions {
    pub(crate) path: PathBuf,
    pub(crate) state: PermissionsState,
    pub(crate) rules: Vec<String>,
    /// The rules ax added in this run; the rest of `rules` were already there.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub(crate) added: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) reason: Option<String>,
}

impl ClaudePermissions {
    /// The one human line reporting the outcome.
    pub(crate) fn description(&self) -> String {
        let path = visible(&self.path.display().to_string());
        let rules = self.rules.join(", ");
        match self.state {
            PermissionsState::Written => {
                let (added, present) = partition(&self.rules, &self.added, |rule| rule.clone());
                format!(
                    "Claude permissions: allowed {} in {path}{}",
                    list(&added),
                    already_allowed(&present)
                )
            }
            PermissionsState::AlreadyPresent => {
                format!("Claude permissions: {rules} already allowed in {path}")
            }
            PermissionsState::NotWritten => format!(
                "Claude permissions: could not update {path} ({}); add {} to its permissions.allow list by hand",
                visible(self.reason.as_deref().unwrap_or("unknown reason")),
                self.rules
                    .iter()
                    .map(|rule| format!("\"{rule}\""))
                    .collect::<Vec<_>>()
                    .join(", ")
            ),
        }
    }
}

/// Add the rules to `<workspace>/.claude/settings.local.json`, creating it
/// when absent and keeping every other setting. A file that is not a JSON
/// object of the expected shape, or not a regular file, is left untouched.
pub(crate) fn ensure(workspace: &Path) -> ClaudePermissions {
    let directory = workspace.join(".claude");
    let path = directory.join("settings.local.json");
    let (state, added, reason) = outcome(add_rules(&directory, &path));
    ClaudePermissions {
        path,
        state,
        rules: RULES.map(str::to_owned).to_vec(),
        added: added.into_iter().map(str::to_owned).collect(),
        reason,
    }
}

/// The rules added to the file, or none when every rule was already present.
fn add_rules(directory: &Path, path: &Path) -> std::result::Result<Vec<&'static str>, String> {
    let mut settings = read_settings(path)?;
    let allow = settings
        .as_object_mut()
        .ok_or("it is not a JSON object")?
        .entry("permissions")
        .or_insert_with(|| json!({}))
        .as_object_mut()
        .ok_or("its `permissions` is not a JSON object")?
        .entry("allow")
        .or_insert_with(|| json!([]))
        .as_array_mut()
        .ok_or("its `permissions.allow` is not a JSON array")?;
    let missing: Vec<&str> = RULES
        .into_iter()
        .filter(|rule| !allow.iter().any(|entry| entry.as_str() == Some(rule)))
        .collect();
    if missing.is_empty() {
        return Ok(missing);
    }
    allow.extend(missing.iter().copied().map(Value::from));
    let mut text = serde_json::to_vec_pretty(&settings).map_err(|error| error.to_string())?;
    text.push(b'\n');
    std::fs::create_dir_all(directory).map_err(|error| error.to_string())?;
    replace_file(directory, path, &text)?;
    Ok(missing)
}

/// The rules of [`RULES`] still in the workspace's settings.
pub(crate) fn left_in_place(workspace: &Path) -> Vec<LeftInPlace> {
    let path = workspace.join(".claude").join("settings.local.json");
    let Some(settings) = std::fs::symlink_metadata(&path)
        .ok()
        .filter(std::fs::Metadata::is_file)
        .and_then(|_| std::fs::read(&path).ok())
        .and_then(|bytes| serde_json::from_slice::<Value>(&bytes).ok())
    else {
        return Vec::new();
    };
    let allow = settings["permissions"]["allow"]
        .as_array()
        .map(Vec::as_slice)
        .unwrap_or_default();
    let entries: Vec<String> = RULES
        .into_iter()
        .filter(|rule| allow.iter().any(|entry| entry.as_str() == Some(rule)))
        .map(str::to_owned)
        .collect();
    if entries.is_empty() {
        return Vec::new();
    }
    vec![LeftInPlace {
        path,
        entries,
        remove: "delete them from its permissions.allow list if no Claude session there should run them without asking".into(),
    }]
}

/// The Claude Code hook events whose entry runs the ax notice waiter: a
/// session start (including resume and `/clear`) and the end of each turn.
pub(crate) const HOOK_EVENTS: [&str; 2] = ["SessionStart", "Stop"];

/// The exit code `ax internal session-wait` uses for "a notice is on stdout".
/// No ax error path uses it: errors exit 1 to 5 or 130, and a command-line
/// parse error exits 2. Only the Unix waiter exits with it.
#[cfg(unix)]
pub(crate) const NOTICE_EXIT_CODE: u8 = 10;

/// The shell command both hook entries run. A missing `ax` prints nothing and
/// exits 0. ax writes a notice on its stdout, which the command points at the
/// hook's stderr, and the Unix waiter exits with status 10. The command then
/// exit 2, which Claude Code turns into a wake with that stderr as the text.
/// ax's own stderr is discarded, and every other outcome, including an ax
/// that does not know the command, exits 0. ax runs as a direct child of the
/// hook's shell, so it can tell when that shell is gone.
pub(crate) const HOOK_COMMAND: &str = "command -v ax >/dev/null 2>&1 || exit 0; ax internal session-wait --harness claude >&2 2>/dev/null; [ $? -eq 10 ] && exit 2; exit 0";

/// Seconds Claude Code lets one waiter run before it stops it.
pub(crate) const HOOK_TIMEOUT_SECONDS: u64 = 86_400;

/// The hook event whose second ax entry runs the session-context hook. It
/// fires on every session start: startup, resume, `/clear` and compaction.
pub(crate) const CONTEXT_HOOK_EVENT: &str = "SessionStart";

/// The shell command of the session-context entry. Claude Code adds a
/// synchronous `SessionStart` hook's stdout to the session's context, so the
/// one line `ax internal session-context` prints for a session with an
/// attached mailbox tells the session it is that mailbox. A missing `ax`, an
/// ax that does not know the command, and every error print nothing and exit
/// 0; ax's stderr is discarded.
pub(crate) const CONTEXT_HOOK_COMMAND: &str = "command -v ax >/dev/null 2>&1 || exit 0; ax internal session-context --harness claude 2>/dev/null; exit 0";

/// Seconds Claude Code lets the session-context hook run. ax itself gives up
/// sooner, so a session start is never held up for long.
pub(crate) const CONTEXT_HOOK_TIMEOUT_SECONDS: u64 = 5;

/// The prefix Claude Code puts before the hook's text when it wakes the
/// session, in place of its "Stop hook blocking error" wording.
pub(crate) const HOOK_REWAKE_MESSAGE: &str = "ax notice:";
/// What the terminal shows for the wake, in place of "Stop hook feedback".
pub(crate) const HOOK_REWAKE_SUMMARY: &str = "ax notice";

/// One hook entry as Claude Code reads it: `asyncRewake` runs it in the
/// background and wakes the session when it exits 2, with its stderr as the
/// text; `rewakeMessage` and `rewakeSummary` label that wake as an ax notice.
fn hook_entry() -> Value {
    json!({
        "type": "command",
        "command": HOOK_COMMAND,
        "asyncRewake": true,
        "rewakeMessage": HOOK_REWAKE_MESSAGE,
        "rewakeSummary": HOOK_REWAKE_SUMMARY,
        "timeout": HOOK_TIMEOUT_SECONDS,
    })
}

/// The session-context entry: a plain synchronous command hook whose stdout
/// Claude Code adds to the session's context.
fn context_hook_entry() -> Value {
    json!({
        "type": "command",
        "command": CONTEXT_HOOK_COMMAND,
        "timeout": CONTEXT_HOOK_TIMEOUT_SECONDS,
    })
}

/// Set the wake labels on an existing ax entry. Returns whether anything
/// changed; every other field of the entry stays as it is.
fn label_entry(entry: &mut Value) -> bool {
    let Some(entry) = entry.as_object_mut() else {
        return false;
    };
    let mut changed = false;
    for (field, value) in [
        ("rewakeMessage", HOOK_REWAKE_MESSAGE),
        ("rewakeSummary", HOOK_REWAKE_SUMMARY),
    ] {
        if entry.get(field).and_then(Value::as_str) != Some(value) {
            entry.insert(field.to_owned(), json!(value));
            changed = true;
        }
    }
    changed
}

/// What ax did to the hook entries in the workspace's Claude settings.
#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct ClaudeHooks {
    pub(crate) path: PathBuf,
    pub(crate) state: PermissionsState,
    /// The hook events that carry ax entries.
    pub(crate) events: Vec<String>,
    /// The events ax added an entry to, or whose entry it updated, in this
    /// run; the rest were already there as written.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub(crate) added: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) reason: Option<String>,
}

impl ClaudeHooks {
    /// The one human line reporting the outcome.
    pub(crate) fn description(&self) -> String {
        let path = visible(&self.path.display().to_string());
        let events = list(&self.events);
        match self.state {
            PermissionsState::Written => {
                let (added, present) = partition(&self.events, &self.added, |event| event.clone());
                let present = if present.is_empty() {
                    String::new()
                } else {
                    format!("; {} already present", list(&present))
                };
                format!(
                    "Claude hooks: added or updated the ax notice hook on {} in {path}{present}",
                    list(&added)
                )
            }
            PermissionsState::AlreadyPresent => {
                format!("Claude hooks: the ax notice hook is already on {events} in {path}")
            }
            PermissionsState::NotWritten => format!(
                "Claude hooks: could not update {path} ({}); add {{\"hooks\": [{}]}} to its hooks.SessionStart and hooks.Stop lists and {{\"hooks\": [{}]}} to its hooks.{CONTEXT_HOOK_EVENT} list by hand",
                visible(self.reason.as_deref().unwrap_or("unknown reason")),
                hook_entry(),
                context_hook_entry()
            ),
        }
    }
}

/// Add the ax notice hook to `SessionStart` and `Stop`, and the
/// session-context hook to `SessionStart`, in
/// `<workspace>/.claude/settings.local.json`, creating the file when absent
/// and keeping every other setting and hook. An entry whose command is
/// [`HOOK_COMMAND`] or [`CONTEXT_HOOK_COMMAND`] counts as present wherever it
/// sits in its event, so a repeat adds nothing; a notice entry without the
/// wake labels of [`hook_entry`] gets them in place. Each missing entry is
/// appended as its own matcher group. A file or `hooks` value of an
/// unexpected shape is left untouched.
pub(crate) fn ensure_hooks(workspace: &Path) -> ClaudeHooks {
    let directory = workspace.join(".claude");
    let path = directory.join("settings.local.json");
    let (state, added, reason) = outcome(add_hooks(&directory, &path));
    ClaudeHooks {
        path,
        state,
        events: HOOK_EVENTS.map(str::to_owned).to_vec(),
        added: added.into_iter().map(str::to_owned).collect(),
        reason,
    }
}

/// Whether one event's matcher groups already run `command`.
fn has_hook(groups: &[Value], command: &str) -> bool {
    groups.iter().any(|group| {
        group["hooks"].as_array().is_some_and(|hooks| {
            hooks
                .iter()
                .any(|hook| hook["command"].as_str() == Some(command))
        })
    })
}

/// Label every entry in one event's matcher groups that runs
/// [`HOOK_COMMAND`]. Returns whether any such entry exists and whether any
/// changed.
fn label_hooks(groups: &mut [Value]) -> (bool, bool) {
    let (mut found, mut changed) = (false, false);
    for group in groups {
        let Some(hooks) = group.get_mut("hooks").and_then(Value::as_array_mut) else {
            continue;
        };
        for hook in hooks {
            if hook["command"].as_str() == Some(HOOK_COMMAND) {
                found = true;
                changed |= label_entry(hook);
            }
        }
    }
    (found, changed)
}

/// The events an entry was added to or updated on, or none when every entry
/// was already there as written.
fn add_hooks(directory: &Path, path: &Path) -> std::result::Result<Vec<&'static str>, String> {
    let mut settings = read_settings(path)?;
    let hooks = settings
        .as_object_mut()
        .ok_or("it is not a JSON object")?
        .entry("hooks")
        .or_insert_with(|| json!({}))
        .as_object_mut()
        .ok_or("its `hooks` is not a JSON object")?;
    let mut added = Vec::new();
    for event in HOOK_EVENTS {
        let groups = hooks
            .entry(event)
            .or_insert_with(|| json!([]))
            .as_array_mut()
            .ok_or_else(|| format!("its `hooks.{event}` is not a JSON array"))?;
        let mut changed = match label_hooks(groups) {
            (false, _) => {
                groups.push(json!({"hooks": [hook_entry()]}));
                true
            }
            (true, changed) => changed,
        };
        if event == CONTEXT_HOOK_EVENT && !has_hook(groups, CONTEXT_HOOK_COMMAND) {
            groups.push(json!({"hooks": [context_hook_entry()]}));
            changed = true;
        }
        if changed {
            added.push(event);
        }
    }
    if added.is_empty() {
        return Ok(added);
    }
    let mut text = serde_json::to_vec_pretty(&settings).map_err(|error| error.to_string())?;
    text.push(b'\n');
    std::fs::create_dir_all(directory).map_err(|error| error.to_string())?;
    replace_file(directory, path, &text)?;
    Ok(added)
}

/// The settings file as JSON, or an empty object when it does not exist.
fn read_settings(path: &Path) -> std::result::Result<Value, String> {
    match std::fs::symlink_metadata(path) {
        Ok(metadata) if !metadata.is_file() => Err("it is not a regular file".into()),
        Ok(_) => serde_json::from_slice::<Value>(
            &std::fs::read(path).map_err(|error| error.to_string())?,
        )
        .map_err(|error| format!("it is not valid JSON ({error})")),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(json!({})),
        Err(error) => Err(error.to_string()),
    }
}

/// The ax entries of [`HOOK_EVENTS`] still in the workspace's settings.
pub(crate) fn hooks_left_in_place(workspace: &Path) -> Vec<LeftInPlace> {
    let path = workspace.join(".claude").join("settings.local.json");
    let Some(settings) = std::fs::symlink_metadata(&path)
        .ok()
        .filter(std::fs::Metadata::is_file)
        .and_then(|_| std::fs::read(&path).ok())
        .and_then(|bytes| serde_json::from_slice::<Value>(&bytes).ok())
    else {
        return Vec::new();
    };
    let present = |event: &str, command: &str| {
        settings["hooks"][event]
            .as_array()
            .is_some_and(|groups| has_hook(groups, command))
    };
    let mut entries: Vec<String> = HOOK_EVENTS
        .into_iter()
        .filter(|event| present(event, HOOK_COMMAND))
        .map(|event| format!("the ax notice hook on {event}"))
        .collect();
    if present(CONTEXT_HOOK_EVENT, CONTEXT_HOOK_COMMAND) {
        entries.push(format!(
            "the ax session-context hook on {CONTEXT_HOOK_EVENT}"
        ));
    }
    if entries.is_empty() {
        return Vec::new();
    }
    vec![LeftInPlace {
        path,
        entries,
        remove: "delete the entries that run `ax internal session-wait` or `ax internal session-context` from its hooks lists if no Claude session there should receive ax notices".into(),
    }]
}
