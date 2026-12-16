//! Built-in Claude Code adapter, pinned against Claude Code 2.1.318.
//!
//! ## Launch forms (proposed interface, pinned to 2.1.318)
//!
//! Fresh:
//! `claude --print --input-format text --output-format stream-json --verbose
//! --session-id <uuid>`
//!
//! Resume:
//! `claude --print --input-format text --output-format stream-json --verbose
//! --resume <session-id>`
//!
//! An owner-configured model adds `--model <model>` before the session flag.
//!
//! Instructions are written to stdin; `--print` with no prompt argument reads
//! the prompt from stdin. A fresh launch pre-selects a UUID so the captured
//! session id is deterministic, but capture still reads the id from
//! `stream-json` output evidence rather than assuming the flag succeeded.
//! `--session-id` is never combined with `--resume`.

use anyhow::{Result, ensure};
use serde_json::Value;

use super::{
    Adapter, AdapterCapabilities, AdapterEnvironment, LaunchInput, LaunchPlan,
    SessionReconciliation, bounded_session_id, classify_common, read_prefix, safe_store_id,
    same_workspace, supervised_instructions,
};
use crate::messaging::v1::records::{SessionIntent, SessionReference};
use crate::messaging::v1::sessions::TerminalOutput;

pub(super) struct ClaudeAdapter;

impl Adapter for ClaudeAdapter {
    fn id(&self) -> &'static str {
        "claude"
    }

    fn contract_version(&self) -> &'static str {
        "claude-code/2.1.318+ax-adapter-1"
    }

    fn capabilities(&self) -> AdapterCapabilities {
        AdapterCapabilities::FULL
    }

    fn prepare_launch(&self, input: &LaunchInput<'_>) -> Result<LaunchPlan> {
        ensure!(
            input.workspace.is_absolute(),
            "Claude launch workspace must be absolute"
        );
        let mut argv = vec![
            "--print".into(),
            "--input-format".into(),
            "text".into(),
            "--output-format".into(),
            "stream-json".into(),
            "--verbose".into(),
        ];
        if let Some(model) = input.model {
            argv.push("--model".into());
            argv.push(model.into());
        }
        match input.session {
            SessionIntent::Resume(reference) => {
                ensure!(
                    reference.harness == "claude",
                    "a Claude launch cannot resume another harness's session"
                );
                let session_id = uuid::Uuid::parse_str(&reference.session_id)
                    .map_err(|_| anyhow::anyhow!("the saved Claude session id is not a UUID"))?;
                argv.push("--resume".into());
                argv.push(session_id.to_string());
            }
            SessionIntent::Initial | SessionIntent::FreshFallback(_) => {
                // Pre-select the fresh session id. The plan is frozen into the
                // attempt, so submission recovery rebuilds the same argv.
                argv.push("--session-id".into());
                argv.push(uuid::Uuid::new_v4().to_string());
            }
        }
        Ok(LaunchPlan {
            executable: "claude".into(),
            argv,
            cwd: input.workspace.to_owned(),
            environment: super::owner_launch_environment(),
            stdin: supervised_instructions(input, crate::messaging::harness::REPLY_QUOTING),
        })
    }

    fn capture_session(&self, stdout: &[u8]) -> Option<String> {
        let mut candidate = None;
        for line in stdout.split(|byte| *byte == b'\n').take(1024) {
            let Ok(value) = serde_json::from_slice::<Value>(line) else {
                continue;
            };
            let Some(session_id) = value.get("session_id").and_then(Value::as_str) else {
                continue;
            };
            if uuid::Uuid::parse_str(session_id).is_err()
                || bounded_session_id(session_id).is_none()
            {
                continue;
            }
            // Any stream-json `system` event names the session before model
            // output. 2.1.318 emits hook lifecycle events before `init`; every
            // one carries the same id, and the result event repeats it.
            if value.get("type").and_then(Value::as_str) == Some("system") {
                return Some(session_id.to_owned());
            }
            candidate.get_or_insert_with(|| session_id.to_owned());
        }
        candidate
    }

    fn classify_failure(
        &self,
        session: &SessionIntent,
        terminal: &super::JobStatusSummary,
        output: &TerminalOutput,
        environment: &AdapterEnvironment,
        now: u64,
    ) -> Option<crate::messaging::v1::records::HarnessFailureEvidence> {
        classify_common("Claude Code", session, terminal, output, environment, now)
    }

    fn reconcile_session(
        &self,
        reference: &SessionReference,
        environment: &AdapterEnvironment,
    ) -> SessionReconciliation {
        reconcile_claude(reference, environment)
    }
}

/// Verify a Claude session from Claude's own transcript store:
/// `<CLAUDE_CONFIG_DIR>/projects/<escaped-workspace>/<session-id>.jsonl`.
/// The project directory encoding is not part of a stable contract, so the
/// scan looks for the session file across the bounded project listing and then
/// verifies the transcript's recorded `cwd`.
fn reconcile_claude(
    reference: &SessionReference,
    environment: &AdapterEnvironment,
) -> SessionReconciliation {
    if reference.harness != "claude" {
        return SessionReconciliation::Uncertain(
            "the saved session belongs to another harness".into(),
        );
    }
    if !safe_store_id(&reference.session_id) {
        return SessionReconciliation::Uncertain(
            "the saved Claude session id is not a safe store lookup key".into(),
        );
    }
    let Some(root) = &environment.claude_config_dir else {
        return SessionReconciliation::Uncertain(
            "CLAUDE_CONFIG_DIR and HOME are unavailable".into(),
        );
    };
    let projects = root.join("projects");
    let entries = match std::fs::read_dir(&projects) {
        Ok(entries) => entries,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            return SessionReconciliation::Uncertain(
                "Claude's local session store was not found".into(),
            );
        }
        Err(error) => {
            return SessionReconciliation::Uncertain(format!(
                "Claude's session store cannot be read: {error}"
            ));
        }
    };
    let file = format!("{}.jsonl", reference.session_id);
    let mut transcript = None;
    let mut inspection_error = None;
    let mut examined = 0usize;
    for entry in entries.take(256) {
        examined += 1;
        let entry = match entry {
            Ok(entry) => entry,
            Err(error) => {
                inspection_error.get_or_insert_with(|| {
                    format!("Claude's project listing cannot be read: {error}")
                });
                continue;
            }
        };
        let kind = match entry.file_type() {
            Ok(kind) => kind,
            Err(error) => {
                inspection_error.get_or_insert_with(|| {
                    format!("Claude's project entry type cannot be read: {error}")
                });
                continue;
            }
        };
        if !kind.is_dir() {
            continue;
        }
        let candidate = entry.path().join(&file);
        match std::fs::symlink_metadata(&candidate) {
            Ok(metadata) if metadata.is_file() && !metadata.file_type().is_symlink() => {
                transcript = Some(candidate);
                break;
            }
            Ok(_) => {}
            // A candidate that is absent in this project directory does not
            // rule out the others; any other inspection failure does.
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(error) => {
                inspection_error.get_or_insert_with(|| {
                    format!("Claude's transcript store cannot be inspected: {error}")
                });
            }
        }
    }
    if transcript.is_none() && examined == 256 {
        return SessionReconciliation::Uncertain(
            "Claude's project listing exceeded the bounded reconciliation scan".into(),
        );
    }
    let Some(transcript) = transcript else {
        // Absence is only definite when every candidate was conclusively
        // absent; permission and other inspection failures stay uncertain.
        if let Some(detail) = inspection_error {
            return SessionReconciliation::Uncertain(detail);
        }
        return SessionReconciliation::Missing(
            "no saved Claude transcript exists in the local session store".into(),
        );
    };
    let bytes = match read_prefix(&transcript, 256 * 1024) {
        Ok(bytes) => bytes,
        Err(error) => {
            return SessionReconciliation::Uncertain(format!(
                "the saved Claude transcript cannot be read: {error}"
            ));
        }
    };
    let mut saw_workspace = false;
    for line in bytes.split(|byte| *byte == b'\n').take(256) {
        let Ok(value) = serde_json::from_slice::<Value>(line) else {
            continue;
        };
        let Some(cwd) = value.get("cwd").and_then(Value::as_str) else {
            continue;
        };
        saw_workspace = true;
        if same_workspace(cwd, &reference.workspace) {
            return SessionReconciliation::Present;
        }
    }
    if saw_workspace {
        SessionReconciliation::Missing(
            "the saved Claude transcript belongs to another workspace".into(),
        )
    } else {
        SessionReconciliation::Uncertain(
            "the saved Claude transcript has no readable workspace metadata".into(),
        )
    }
}
