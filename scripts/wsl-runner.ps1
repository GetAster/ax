param(
    [ValidateSet('Install', 'Status', 'Remove')]
    [string]$Action = 'Status',
    [ValidatePattern('^[A-Za-z0-9_.-]+$')]
    [string]$Distribution = 'Ubuntu',
    [ValidatePattern('^(?:ax-wsl-runner(?:-[A-Za-z0-9_.-]+)?)?$')]
    [string]$TaskName = ''
)

$ErrorActionPreference = 'Stop'
if (!$TaskName) { $TaskName = "ax-wsl-runner-$Distribution" }
$description = "Managed by ax: keep WSL distribution $Distribution running after SSH disconnects."
$identity = [Security.Principal.WindowsIdentity]::GetCurrent()
$wsl = Join-Path $env:SystemRoot 'System32\wsl.exe'
$arguments = "--distribution $Distribution --exec /bin/sleep infinity"
$task = Get-ScheduledTask -TaskName $TaskName -ErrorAction SilentlyContinue

if ($task) {
    $taskUser = [Security.Principal.NTAccount]::new($task.Principal.UserId)
    $taskSid = $taskUser.Translate([Security.Principal.SecurityIdentifier]).Value
    $owned = $task.Description -eq $description -and
        @($task.Actions).Count -eq 1 -and
        $task.Actions[0].Execute -eq $wsl -and
        $task.Actions[0].Arguments -eq $arguments -and
        $taskSid -eq $identity.User.Value -and
        $task.Principal.LogonType -eq 3 -and
        $task.Principal.RunLevel -eq 0
    if (!$owned) { throw "Task '$TaskName' is not managed by this script for this user/distribution; refusing to change it." }
}

switch ($Action) {
    'Install' {
        $distributions = @(& $wsl --list --quiet) -replace "`0", ''
        if ($LASTEXITCODE -ne 0 -or $Distribution -notin @($distributions | ForEach-Object { $_.Trim() })) {
            throw "WSL distribution '$Distribution' is not registered for $($identity.Name)."
        }
        if (!$task) {
            $taskAction = New-ScheduledTaskAction -Execute $wsl -Argument $arguments
            $trigger = New-ScheduledTaskTrigger -AtLogOn -User $identity.Name
            $principal = New-ScheduledTaskPrincipal -UserId $identity.Name -LogonType Interactive -RunLevel Limited
            $settings = New-ScheduledTaskSettingsSet -ExecutionTimeLimit ([TimeSpan]::Zero) `
                -RestartCount 3 -RestartInterval (New-TimeSpan -Minutes 1) `
                -MultipleInstances IgnoreNew -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries
            $task = Register-ScheduledTask -TaskName $TaskName -Action $taskAction -Trigger $trigger `
                -Principal $principal -Settings $settings -Description $description
        }
        if ($task.State -ne 'Running') { Start-ScheduledTask -TaskName $TaskName }
        $deadline = [DateTime]::UtcNow.AddSeconds(15)
        do {
            $task = Get-ScheduledTask -TaskName $TaskName
            if ($task.State -eq 'Running') { break }
            Start-Sleep -Milliseconds 250
        } while ([DateTime]::UtcNow -lt $deadline)
        if ($task.State -ne 'Running') { throw "Task '$TaskName' did not start; inspect Task Scheduler and WSL." }
    }
    'Remove' {
        if ($task) {
            Stop-ScheduledTask -TaskName $TaskName
            Unregister-ScheduledTask -TaskName $TaskName -Confirm:$false
        }
        $task = $null
    }
}

[ordered]@{
    task = $TaskName
    distribution = $Distribution
    installed = $null -ne $task
    state = if ($task) { [string]$task.State } else { 'absent' }
    user = $identity.Name
    starts_at = 'user_logon'
    pre_logon_available = $false
} | ConvertTo-Json -Compress
