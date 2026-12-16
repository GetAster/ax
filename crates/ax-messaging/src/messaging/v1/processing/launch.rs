//! Validated launch plans and executable selection.

use super::super::adapters::{self, AdapterRegistry};
use super::super::local::{LaunchExecutable, LaunchExecutableSource, LocalAgent};
use super::super::records::{MailboxPolicy, SessionIntent};
use super::MAX_SUPERVISED_INPUT_BYTES;
use aster_exec_client::ExecRequestV1;

/// For a harness without a built-in adapter, the launcher setup recorded:
/// ax passes it to the hook, which chooses the program. Shown only; a launch
/// plan's executable is the hook's.
pub(super) fn adapter_launcher(
    policy: &MailboxPolicy,
    agent: &LocalAgent,
) -> Option<LaunchExecutable> {
    let harness = &policy.harness.harness;
    if adapters::builtin(harness).is_some() || harness == "manual" {
        return None;
    }
    Some(LaunchExecutable {
        path: agent.launcher.as_ref()?.display().to_string(),
        source: LaunchExecutableSource::PassedToAdapter,
    })
}

/// The program a built-in harness launch runs: the owner's `--executable`,
/// else the launcher recorded at setup, else the harness's program name on
/// the launch search path. `None` for a harness with no built-in adapter.
pub(super) fn launch_executable(
    policy: &MailboxPolicy,
    agent: &LocalAgent,
) -> Option<LaunchExecutable> {
    let harness = &policy.harness.harness;
    adapters::builtin(harness)?;
    Some(match (&policy.harness.executable, &agent.launcher) {
        (Some(executable), _) => LaunchExecutable {
            path: executable.clone(),
            source: LaunchExecutableSource::Owner,
        },
        (None, Some(launcher)) => LaunchExecutable {
            path: launcher.display().to_string(),
            source: LaunchExecutableSource::RecordedAtSetup,
        },
        (None, None) => LaunchExecutable {
            path: harness.clone(),
            source: LaunchExecutableSource::SearchPath,
        },
    })
}

/// Whether a recorded launcher is still a file this account may run.
fn runnable(path: &std::path::Path) -> bool {
    let Ok(metadata) = std::fs::metadata(path) else {
        return false;
    };
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        metadata.is_file() && metadata.permissions().mode() & 0o111 != 0
    }
    #[cfg(not(unix))]
    {
        metadata.is_file()
    }
}

/// Build the launch request for a frozen session intent.
///
/// A locally registered adapter supplies the executable, argv, cwd,
/// environment and stdin through its pure launch plan. Executable hooks are
/// dispatched through the registry with the same call; message bodies, session
/// preamble text and signing keys never appear in argv. A harness with no
/// usable local adapter is held before this point, so there is no generic
/// fallback command.
pub(super) async fn launch_request(
    adapters: &AdapterRegistry,
    policy: &MailboxPolicy,
    agent: &LocalAgent,
    target: &str,
    messages: &[String],
    session: &SessionIntent,
) -> std::result::Result<ExecRequestV1, adapters::AdapterError> {
    let workspace = policy
        .harness
        .workspace
        .as_deref()
        .map(std::path::PathBuf::from)
        .unwrap_or_else(|| agent.workspace.clone());
    if !workspace.is_absolute() {
        return Err(adapters::AdapterError::blocked(
            "launch_workspace",
            "launch workspace must be absolute",
        ));
    }
    let request_id = uuid::Uuid::new_v4().to_string();
    let input = adapters::LaunchInput {
        session,
        mailbox: policy.mailbox,
        workspace: &workspace,
        request_id: &request_id,
        agent_name: &agent.name,
        messages,
        launcher: agent.launcher.as_deref(),
        model: policy.harness.model.as_deref(),
    };
    let mut plan = adapters
        .prepare_launch(&policy.harness.harness, &input)
        .await?;
    // The owner-configured executable, else the launcher the agent's own
    // session ran at setup, replaces the program name a built-in plan
    // resolves on the launch PATH; no sender supplies either. A recorded
    // launcher that is gone holds the launch rather than running whichever
    // program of that name the search path finds.
    if let Some(executable) = launch_executable(policy, agent) {
        if executable.source == LaunchExecutableSource::RecordedAtSetup
            && !runnable(std::path::Path::new(&executable.path))
        {
            return Err(adapters::AdapterError::blocked(
                "launch_executable",
                format!(
                    "the launcher recorded at setup, {}, no longer exists or is not executable; repeat `ax agent setup` from a {} session in {}, or name a program with `ax admin processing enable {} --executable PATH`",
                    executable.path,
                    policy.harness.harness,
                    workspace.display(),
                    agent.name
                ),
            ));
        }
        if executable.source != LaunchExecutableSource::SearchPath {
            plan.executable = executable.path;
        }
    }
    if plan.stdin.len() > MAX_SUPERVISED_INPUT_BYTES {
        return Err(adapters::AdapterError::blocked(
            "launch_instructions",
            "launch instructions exceed the bound",
        ));
    }
    Ok(ExecRequestV1 {
        request_id,
        target_id: target.to_owned(),
        profile: None,
        cwd: plan.cwd.display().to_string(),
        executable: plan.executable,
        argv: plan.argv,
        environment_overrides: plan.environment,
        stdin_bytes: Some(plan.stdin),
        execution_timeout_ms: None,
        output_limit_bytes: None,
        on_behalf_of: None,
    })
}
