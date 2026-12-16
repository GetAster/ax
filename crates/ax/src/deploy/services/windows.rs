//! Windows startup integration through Task Scheduler.
//!
//! The scheduled task runs `cmd.exe /D /S /C ""<launcher>" serve --config
//! <config> >> <host.log> 2>&1` in the user's interactive desktop context at
//! logon, with Task Scheduler restart settings. The explicit cmd.exe action
//! captures startup output in `%LOCALAPPDATA%\ax\host.log` and avoids relying
//! on Task Scheduler executing a `.cmd` action directly. `host::serve` has a
//! native Windows messaging backend, so the task starts a real host once the
//! deployment (or `ax admin setup`) has written the private configuration it
//! names.
//!
//! Registration never starts the task; `ax deploy ssh` opts in through the
//! hidden `start-host` action, which re-runs the same idempotent registration,
//! stops the previous task and host process, rotates an oversized log, and
//! starts the task. The task runs only while that user is logged on (never as
//! a session-0 service).

#[cfg(target_os = "windows")]
use aster_cli_kit::{Error, ErrorKind, Result};
#[cfg(target_os = "windows")]
use serde_json::{Value, json};
use std::path::Path;
#[cfg(target_os = "windows")]
use std::path::PathBuf;
#[cfg(target_os = "windows")]
use std::process::Stdio;
#[cfg(target_os = "windows")]
use std::time::Duration;

/// The scheduled task name; one per user, system scope is refused.
const TASK_NAME: &str = "ax-host";
/// Ownership marker; the script refuses to change a task whose description,
/// action, principal or logon do not match.
const DESCRIPTION: &str = "Managed by ax deploy v1: keep the ax execution host running.";
/// The host log the task redirects into, relative to `%LOCALAPPDATA%\ax`.
#[cfg(target_os = "windows")]
const HOST_LOG: &str = "host.log";

/// The launcher the task runs; the release pointer keeps it current across updates.
#[cfg(target_os = "windows")]
fn launcher_path() -> Option<PathBuf> {
    std::env::var_os("LOCALAPPDATA")
        .map(|base| Path::new(&base).join("ax").join("bin").join("ax.cmd"))
}

/// The host configuration the task passes to `serve`. Deployment and
/// `ax admin setup` both write this file.
#[cfg(target_os = "windows")]
fn config_path() -> Option<PathBuf> {
    std::env::var_os("LOCALAPPDATA").map(|base| Path::new(&base).join("ax").join("server.json"))
}

/// The captured host log.
#[cfg(target_os = "windows")]
fn host_log_path() -> Option<PathBuf> {
    std::env::var_os("LOCALAPPDATA").map(|base| Path::new(&base).join("ax").join(HOST_LOG))
}

use super::super::ps_literal;

/// The previous managed action's arguments: the launcher direct, no redirect.
/// Existing installs carry this shape; registration accepts it as ours and
/// rewrites it to the current cmd.exe action.
fn legacy_arguments(config: &Path) -> String {
    format!("serve --config \"{}\"", config.to_string_lossy())
}

/// The current action arguments. Single quotes are not argv quotes for the
/// CRT, so the launcher and config are double-quoted inside cmd's `/C` tail.
fn task_arguments(launcher: &Path, config: &Path, log: &Path) -> String {
    format!(
        "/D /S /C \"\"{}\" serve --config \"{}\" >> \"{}\" 2>&1\"",
        launcher.to_string_lossy(),
        config.to_string_lossy(),
        log.to_string_lossy()
    )
}

/// The PowerShell that manages the task; a pure function so tests pin what
/// register and start write. Install registers and deliberately never starts
/// the task; Remove stops and unregisters; Start repairs registration, stops
/// the previous task and host process, rotates an oversized log, then starts
/// and waits for Running.
fn script(action: &str, replace: bool, launcher: &Path, config: &Path, log: &Path) -> String {
    let launcher_literal = ps_literal(&launcher.to_string_lossy());
    let config_literal = ps_literal(&config.to_string_lossy());
    let log_literal = ps_literal(&log.to_string_lossy());
    let legacy_arguments = ps_literal(&legacy_arguments(config));
    let arguments_literal = ps_literal(&task_arguments(launcher, config, log));
    let description_literal = ps_literal(DESCRIPTION);
    let task_literal = ps_literal(TASK_NAME);
    let action_literal = ps_literal(action);
    let replace_literal = if replace { "$True" } else { "$False" };
    format!(
        r#"$ErrorActionPreference = 'Stop'
$Action = {action_literal}
$Replace = {replace_literal}
$TaskName = {task_literal}
$description = {description_literal}
$launcher = {launcher_literal}
$config = {config_literal}
$hostLog = {log_literal}
$legacyArguments = {legacy_arguments}
$arguments = {arguments_literal}
$cmdExe = Join-Path $env:SystemRoot 'System32\cmd.exe'
$identity = [Security.Principal.WindowsIdentity]::GetCurrent()
$task = Get-ScheduledTask -TaskName $TaskName -ErrorAction SilentlyContinue
function Test-ManagedHostCommandLine($commandLine, $config) {{
    # The command line is written by whoever started the process, so a
    # substring test treats `server.json.other` as `server.json`. Split it
    # quote-aware and require the `serve` subcommand and an exact `--config`
    # argument value.
    if ([string]::IsNullOrWhiteSpace($commandLine)) {{ return $false }}
    $parts = @($commandLine -split '"')
    $tokens = New-Object 'System.Collections.Generic.List[string]'
    for ($i = 0; $i -lt $parts.Count; $i++) {{
        if ($i % 2 -eq 0) {{
            foreach ($piece in ($parts[$i] -split '\s+')) {{ if ($piece) {{ $tokens.Add($piece) }} }}
        }} else {{ $tokens.Add($parts[$i]) }}
    }}
    $serve = $false
    for ($i = 0; $i -lt $tokens.Count; $i++) {{
        if ($tokens[$i] -ceq 'serve') {{ $serve = $true }}
        elseif ($tokens[$i] -ceq '--config' -and $serve -and $i + 1 -lt $tokens.Count -and [string]::Equals($tokens[$i + 1], $config, [StringComparison]::OrdinalIgnoreCase)) {{ return $true }}
    }}
    return $false
}}

if ($task) {{
    $taskUser = [Security.Principal.NTAccount]::new($task.Principal.UserId)
    $taskSid = $taskUser.Translate([Security.Principal.SecurityIdentifier]).Value
    $taskActions = @($task.Actions)
    # The previous managed shape ran the launcher directly. Accept it as ours
    # so an upgrade rewrites the action instead of demanding --replace.
    $owned = $task.Description -eq $description -and
        $taskActions.Count -eq 1 -and
        ($taskActions[0].Execute -eq $cmdExe -or $taskActions[0].Execute -eq $launcher) -and
        ($taskActions[0].Arguments -eq $arguments -or
            ($taskActions[0].Execute -eq $launcher -and $taskActions[0].Arguments -eq $legacyArguments)) -and
        $taskSid -eq $identity.User.Value -and
        $task.Principal.LogonType -eq 3 -and
        $task.Principal.RunLevel -eq 0
    if ($Replace) {{
        Stop-ScheduledTask -TaskName $TaskName -ErrorAction SilentlyContinue
        Unregister-ScheduledTask -TaskName $TaskName -Confirm:$false
        $task = $null
    }} elseif (!$owned) {{
        throw "Task '$TaskName' is not managed by ax deploy for this user; refusing to change it."
    }}
}}

function Register-Host {{
    $taskAction = New-ScheduledTaskAction -Execute $cmdExe -Argument $arguments
    $trigger = New-ScheduledTaskTrigger -AtLogOn -User $identity.Name
    $principal = New-ScheduledTaskPrincipal -UserId $identity.Name -LogonType Interactive -RunLevel Limited
    # The host that keeps failing must not go dark until the next logon. The
    # Task Scheduler schema caps RestartCount at 255 (unsignedByte) and
    # RestartInterval is the spacing between attempts (minimum PT1M), so 255
    # attempts one minute apart is the largest restart budget the platform
    # accepts with quick recovery: about 4.25 hours of restarts per logon
    # session after a failure. A previously registered task keeps its old
    # settings until this registration runs again (Start re-registers on
    # every deploy).
    $settings = New-ScheduledTaskSettingsSet -ExecutionTimeLimit ([TimeSpan]::Zero) `
        -RestartCount 255 -RestartInterval (New-TimeSpan -Minutes 1) `
        -MultipleInstances IgnoreNew -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries
    if ($script:task) {{
        # Set-ScheduledTask has no -Description parameter. The task is already
        # owned, so its description already matches; only Register sets it.
        $script:task = Set-ScheduledTask -TaskName $TaskName -Action $taskAction -Trigger $trigger `
            -Principal $principal -Settings $settings
    }} else {{
        $script:task = Register-ScheduledTask -TaskName $TaskName -Action $taskAction -Trigger $trigger `
            -Principal $principal -Settings $settings -Description $description
    }}
}}

$restarted = $false
$reason = ''

switch ($Action) {{
    'Install' {{
        if (!$task -or $task.Actions[0].Arguments -ne $arguments -or $task.Actions[0].Execute -ne $cmdExe) {{
            Register-Host
        }}
        # Registering startup is the owner's opt-in. The task starts at the
        # next logon (or on demand); register never starts a background host.
    }}
    'Remove' {{
        if ($task) {{
            Stop-ScheduledTask -TaskName $TaskName
            Unregister-ScheduledTask -TaskName $TaskName -Confirm:$false
        }}
        $task = $null
    }}
    'Start' {{
        try {{
            Register-Host
            $task = Get-ScheduledTask -TaskName $TaskName
            # Stop the task's cmd.exe action first.
            if ($task.State -eq 'Running') {{
                Stop-ScheduledTask -TaskName $TaskName
            }}
            $deadline = (Get-Date).AddSeconds(30)
            while ([string](Get-ScheduledTask -TaskName $TaskName).State -eq 'Running') {{
                if ((Get-Date) -ge $deadline) {{ break }}
                Start-Sleep -Milliseconds 200
            }}
            if ([string](Get-ScheduledTask -TaskName $TaskName).State -eq 'Running') {{
                throw "the ax-host task did not stop within 30 seconds"
            }}
            # Stop-ScheduledTask terminates the task's cmd.exe action but the
            # ax.exe child survives it. Stop exactly the process serving this
            # configuration, and only when it runs as this account.
            $targets = @(Get-CimInstance Win32_Process -Filter "Name = 'ax.exe'" | Where-Object {{
                Test-ManagedHostCommandLine $_.CommandLine $config
            }})
            foreach ($target in $targets) {{
                $owner = Invoke-CimMethod -InputObject $target -MethodName GetOwnerSid -ErrorAction SilentlyContinue
                if ($owner -and $owner.Sid -eq $identity.User.Value) {{
                    Stop-Process -Id $target.ProcessId -Force -ErrorAction SilentlyContinue
                }}
            }}
            $deadline = (Get-Date).AddSeconds(15)
            $survivors = @(Get-CimInstance Win32_Process -Filter "Name = 'ax.exe'" | Where-Object {{
                Test-ManagedHostCommandLine $_.CommandLine $config
            }})
            while ($survivors.Count -gt 0 -and (Get-Date) -lt $deadline) {{
                Start-Sleep -Milliseconds 200
                $survivors = @(Get-CimInstance Win32_Process -Filter "Name = 'ax.exe'" | Where-Object {{
                    Test-ManagedHostCommandLine $_.CommandLine $config
                }})
            }}
            if ($survivors.Count -gt 0) {{
                throw "the previous Windows host process (PID $($survivors[0].ProcessId)) that serves this configuration did not stop within 15 seconds; refusing to start a second instance"
            }}
            # Rotate only after both the task and its host process are gone: a
            # running host holds the log without FILE_SHARE_DELETE.
            if (Test-Path -LiteralPath $hostLog) {{
                if ((Get-Item -LiteralPath $hostLog).Length -gt 1MB) {{
                    Move-Item -LiteralPath $hostLog -Destination "$hostLog.1" -Force
                }}
            }}
            Start-ScheduledTask -TaskName $TaskName
            $deadline = (Get-Date).AddSeconds(30)
            $state = [string](Get-ScheduledTask -TaskName $TaskName).State
            while ($state -ne 'Running') {{
                if ((Get-Date) -ge $deadline) {{ break }}
                Start-Sleep -Milliseconds 200
                $state = [string](Get-ScheduledTask -TaskName $TaskName).State
            }}
            if ($state -ne 'Running') {{
                throw "the ax-host task did not reach Running within 30 seconds (state: $state)"
            }}
            $restarted = $true
        }} catch {{
            $restarted = $false
            $reason = $_.Exception.Message
        }}
    }}
}}

$task = Get-ScheduledTask -TaskName $TaskName -ErrorAction SilentlyContinue
$tail = ''
if (Test-Path -LiteralPath $hostLog) {{
    try {{ $tail = (Get-Content -LiteralPath $hostLog -Tail 40 -ErrorAction Stop) -join "`n" }} catch {{ $tail = '' }}
}}
[ordered]@{{
    task = $TaskName
    installed = $null -ne $task
    registered = $null -ne $task
    state = if ($task) {{ [string]$task.State }} else {{ 'absent' }}
    restarted = $restarted
    reason = $reason
    user = $identity.Name
    starts_at = 'user_logon'
    pre_logon_available = $false
    last_run_time = if ($task) {{ [string]$task.LastRunTime }} else {{ '' }}
    last_task_result = if ($task) {{ $task.LastTaskResult }} else {{ $null }}
    log_tail = $tail
}} | ConvertTo-Json -Compress
"#
    )
}

#[cfg(target_os = "windows")]
async fn run_script(
    action: &str,
    replace: bool,
    launcher: &Path,
    config: &Path,
    log: &Path,
) -> Result<Value> {
    let output = tokio::time::timeout(
        Duration::from_secs(180),
        tokio::process::Command::new("powershell.exe")
            .args([
                "-NoLogo",
                "-NoProfile",
                "-NonInteractive",
                "-EncodedCommand",
            ])
            .arg(super::super::ssh::encode_powershell(&script(
                action, replace, launcher, config, log,
            )))
            .stdin(Stdio::null())
            .kill_on_drop(true)
            .output(),
    )
    .await
    .map_err(|_| Error::usage("Windows scheduled-task operation timed out"))??;
    if !output.status.success() {
        let mut reason = String::from_utf8_lossy(&output.stderr).trim().to_owned();
        if reason.is_empty() {
            reason = format!("scheduled-task script exited with {}", output.status);
        }
        return Err(Error::new(ErrorKind::Unavailable, reason));
    }
    serde_json::from_slice(&output.stdout)
        .map_err(|_| Error::usage("scheduled-task script returned unexpected output"))
}

#[cfg(target_os = "windows")]
pub(super) async fn register(system: bool, replace: bool) -> Result<Value> {
    if system {
        return Ok(
            json!({"registered": false, "boot_enabled": false, "role": "execution_host",
            "reason": "system-scope startup integration is not available on Windows; the scheduled task registers for the current user"}),
        );
    }
    let launcher = launcher_path().ok_or_else(|| {
        Error::usage("cannot determine the ax launcher path (LOCALAPPDATA is unset)")
    })?;
    let config = config_path().ok_or_else(|| {
        Error::usage("cannot determine the ax configuration path (LOCALAPPDATA is unset)")
    })?;
    let log = host_log_path().ok_or_else(|| {
        Error::usage("cannot determine the ax host log path (LOCALAPPDATA is unset)")
    })?;
    let mut value = match run_script("Install", replace, &launcher, &config, &log).await {
        Ok(value) => value,
        Err(error) => {
            return Ok(
                json!({"registered": false, "boot_enabled": false, "role": "execution_host", "reason": error.message()}),
            );
        }
    };
    let object = value
        .as_object_mut()
        .expect("the scheduled-task script emits an object");
    let registered = object.get("installed").cloned().unwrap_or(json!(false));
    object.insert("registered".into(), registered);
    object.insert("boot_enabled".into(), json!(false));
    object.insert("role".into(), json!("execution_host"));
    object.insert("scope".into(), json!("user"));
    object.insert("configured".into(), json!(config.is_file()));
    object.insert("note".into(), json!("The scheduled task is registered and owned by ax deploy for this user's interactive session and runs at logon. It starts the messaging host only when the private configuration it names exists; registration itself starts nothing."));
    Ok(value)
}

/// Re-run the idempotent registration, restart the task and its host process,
/// and report the result. The deployment requires `restarted: true` and
/// `state: "Running"`; a survivor of the stop phase is an honest no-op
/// refusal, never a second instance.
#[cfg(target_os = "windows")]
pub(crate) async fn start() -> Result<Value> {
    let launcher = launcher_path().ok_or_else(|| {
        Error::usage("cannot determine the ax launcher path (LOCALAPPDATA is unset)")
    })?;
    let config = config_path().ok_or_else(|| {
        Error::usage("cannot determine the ax configuration path (LOCALAPPDATA is unset)")
    })?;
    let log = host_log_path().ok_or_else(|| {
        Error::usage("cannot determine the ax host log path (LOCALAPPDATA is unset)")
    })?;
    run_script("Start", false, &launcher, &config, &log).await
}
