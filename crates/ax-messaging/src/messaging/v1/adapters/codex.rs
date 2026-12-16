//! Built-in Codex adapter, pinned against codex-cli 0.166.0.
//!
//! ## Launch forms (proposed interface, pinned to 0.166.0)
//!
//! Fresh:
//! `codex exec --json --skip-git-repo-check -`
//!
//! Resume:
//! `codex exec --json --skip-git-repo-check resume <thread-id> -`
//!
//! An owner-configured model adds `--model <model>` after
//! `--skip-git-repo-check`, before `resume`, as an `exec` option.
//!
//! `-` makes Codex read the instructions from stdin. `--json` emits JSONL
//! events; the first `thread.started` event carries `thread_id`, which is the
//! captured session reference. In 0.166.0 every `thread_id` is a UUID
//! (observed UUIDv7 in real runs), so resume accepts only that form: an
//! unknown non-UUID is a *thread name*, and `codex exec resume <unknown-name>`
//! silently starts a new thread instead of failing (qualified 2026-11-05).
//! `--skip-git-repo-check` keeps an ordinary workspace usable when it is not a
//! Git repository. `--ephemeral` is never used: a resumed session must persist.

use anyhow::{Result, ensure};
use serde_json::Value;

use super::{
    Adapter, AdapterCapabilities, AdapterEnvironment, LaunchInput, LaunchPlan,
    SessionReconciliation, bounded_session_id, classify_common, read_prefix, safe_store_id,
    same_workspace, supervised_instructions,
};
use crate::messaging::v1::records::{SessionIntent, SessionReference};
use crate::messaging::v1::sessions::TerminalOutput;

pub(super) struct CodexAdapter;

impl Adapter for CodexAdapter {
    fn id(&self) -> &'static str {
        "codex"
    }

    fn contract_version(&self) -> &'static str {
        "codex-cli/0.166.0+ax-adapter-1"
    }

    fn capabilities(&self) -> AdapterCapabilities {
        AdapterCapabilities::FULL
    }

    fn prepare_launch(&self, input: &LaunchInput<'_>) -> Result<LaunchPlan> {
        ensure!(
            input.workspace.is_absolute(),
            "Codex launch workspace must be absolute"
        );
        let mut argv = vec![
            "exec".into(),
            "--json".into(),
            "--skip-git-repo-check".into(),
        ];
        if let Some(model) = input.model {
            argv.push("--model".into());
            argv.push(model.into());
        }
        match input.session {
            SessionIntent::Resume(reference) => {
                ensure!(
                    reference.harness == "codex",
                    "a Codex launch cannot resume another harness's session"
                );
                let session_id = thread_uuid(&reference.session_id)
                    .ok_or_else(|| anyhow::anyhow!("the saved Codex thread id is not a UUID"))?;
                argv.push("resume".into());
                argv.push(session_id);
                argv.push("-".into());
            }
            SessionIntent::Initial | SessionIntent::FreshFallback(_) => {
                argv.push("-".into());
            }
        }
        Ok(LaunchPlan {
            executable: "codex".into(),
            argv,
            cwd: input.workspace.to_owned(),
            environment: super::owner_launch_environment(),
            stdin: supervised_instructions(input, crate::messaging::harness::CODEX_REPLY_QUOTING),
        })
    }

    fn capture_session(&self, stdout: &[u8]) -> Option<String> {
        for line in stdout.split(|byte| *byte == b'\n').take(1024) {
            let Ok(value) = serde_json::from_slice::<Value>(line) else {
                continue;
            };
            let event_type = value
                .get("type")
                .and_then(Value::as_str)
                .unwrap_or_default();
            // The pinned JSONL form is `{"type":"thread.started",
            // "thread_id":"..."}`. Accept another thread-scoped event with the
            // same field, but never an arbitrary nested value.
            let is_thread_event =
                event_type == "thread.started" || event_type.starts_with("thread.");
            if !is_thread_event {
                continue;
            }
            let Some(thread_id) = value.get("thread_id").and_then(Value::as_str) else {
                continue;
            };
            if let Some(thread_id) = thread_uuid(thread_id) {
                return Some(thread_id);
            }
        }
        None
    }

    fn classify_failure(
        &self,
        session: &SessionIntent,
        terminal: &super::JobStatusSummary,
        output: &TerminalOutput,
        environment: &AdapterEnvironment,
        now: u64,
    ) -> Option<crate::messaging::v1::records::HarnessFailureEvidence> {
        classify_common("Codex", session, terminal, output, environment, now)
    }

    fn reconcile_session(
        &self,
        reference: &SessionReference,
        environment: &AdapterEnvironment,
    ) -> SessionReconciliation {
        reconcile_codex(reference, environment)
    }
}

/// Codex persists each thread as `sessions/YYYY/MM/DD/rollout-*-<id>.jsonl`
/// with a first-line session record carrying `payload.session_id` and
/// `payload.cwd`. That local store is independent of the shared app-server
/// daemon, so a thread remains resumable when the daemon socket is gone.
fn reconcile_codex(
    reference: &SessionReference,
    environment: &AdapterEnvironment,
) -> SessionReconciliation {
    if reference.harness != "codex" {
        return SessionReconciliation::Uncertain(
            "the saved session belongs to another harness".into(),
        );
    }
    if !safe_store_id(&reference.session_id) {
        return SessionReconciliation::Uncertain(
            "the saved Codex thread id is not a safe store lookup key".into(),
        );
    }
    let Some(home) = &environment.codex_home else {
        return SessionReconciliation::Uncertain("CODEX_HOME and HOME are unavailable".into());
    };
    let sessions = home.join("sessions");
    match std::fs::symlink_metadata(&sessions) {
        Ok(metadata) if metadata.is_dir() => {}
        Ok(_) => {
            return SessionReconciliation::Uncertain(
                "Codex's session store is not a directory".into(),
            );
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            return SessionReconciliation::Uncertain(
                "Codex's local session store was not found".into(),
            );
        }
        Err(error) => {
            return SessionReconciliation::Uncertain(format!(
                "Codex's session store cannot be inspected: {error}"
            ));
        }
    }
    let suffix = format!("-{}.jsonl", reference.session_id);
    let rollout = match find_rollout(&sessions, &suffix) {
        Ok(RolloutLookup::Found(path)) => path,
        Ok(RolloutLookup::Missing) => {
            return SessionReconciliation::Missing(
                "no saved Codex rollout exists in the local session store".into(),
            );
        }
        Ok(RolloutLookup::Incomplete) => {
            return SessionReconciliation::Uncertain(
                "Codex's session store exceeded the bounded reconciliation scan".into(),
            );
        }
        Err(error) => {
            return SessionReconciliation::Uncertain(format!(
                "Codex's session store cannot be walked: {error}"
            ));
        }
    };
    let bytes = match read_prefix(&rollout, 256 * 1024) {
        Ok(bytes) => bytes,
        Err(error) => {
            return SessionReconciliation::Uncertain(format!(
                "the saved Codex rollout cannot be read: {error}"
            ));
        }
    };
    let first = bytes
        .split(|byte| *byte == b'\n')
        .next()
        .unwrap_or_default();
    let Ok(value) = serde_json::from_slice::<Value>(first) else {
        return SessionReconciliation::Uncertain(
            "the saved Codex rollout has no readable session record".into(),
        );
    };
    let payload = &value["payload"];
    if payload.get("session_id").and_then(Value::as_str) != Some(reference.session_id.as_str()) {
        return SessionReconciliation::Uncertain(
            "the saved Codex rollout names another session".into(),
        );
    }
    match payload.get("cwd").and_then(Value::as_str) {
        Some(cwd) if same_workspace(cwd, &reference.workspace) => SessionReconciliation::Present,
        Some(_) => SessionReconciliation::Missing(
            "the saved Codex rollout belongs to another workspace".into(),
        ),
        None => SessionReconciliation::Uncertain(
            "the saved Codex rollout has no readable workspace metadata".into(),
        ),
    }
}

/// Validate a Codex thread reference captured from `thread.started`.
///
/// 0.166.0 emits UUID thread ids; a non-UUID argument to `resume` is treated
/// as a thread name, and an unknown name starts a fresh thread with exit 0.
/// Accepting only UUIDs keeps every captured reference resumable and turns a
/// corrupted saved id into a preparation failure instead of a duplicate run.
fn thread_uuid(value: &str) -> Option<String> {
    let bounded = bounded_session_id(value)?;
    uuid::Uuid::parse_str(&bounded).ok()?;
    Some(bounded)
}

enum RolloutLookup {
    Found(std::path::PathBuf),
    Missing,
    /// The walk hit its entry bound before examining the whole store; absence
    /// cannot be concluded.
    Incomplete,
}

/// Bounded walk of `sessions/YYYY/MM/DD/`. The walk never follows symlinks and
/// stops after a fixed number of entries.
fn find_rollout(root: &std::path::Path, suffix: &str) -> std::io::Result<RolloutLookup> {
    const MAX_ENTRIES: usize = 4096;
    const MAX_DEPTH: usize = 5;
    let mut stack = vec![(root.to_owned(), 0usize)];
    let mut seen = 0usize;
    while let Some((directory, depth)) = stack.pop() {
        if depth > MAX_DEPTH {
            continue;
        }
        for entry in std::fs::read_dir(&directory)? {
            seen += 1;
            if seen > MAX_ENTRIES {
                return Ok(RolloutLookup::Incomplete);
            }
            let entry = entry?;
            let file_type = entry.file_type()?;
            if file_type.is_symlink() {
                continue;
            }
            if file_type.is_dir() {
                stack.push((entry.path(), depth + 1));
                continue;
            }
            let name = entry.file_name();
            let Some(name) = name.to_str() else { continue };
            if name.starts_with("rollout-") && name.ends_with(suffix) {
                return Ok(RolloutLookup::Found(entry.path()));
            }
        }
    }
    Ok(RolloutLookup::Missing)
}
