$ErrorActionPreference = 'Stop'
[Console]::OutputEncoding = New-Object System.Text.UTF8Encoding($false)
$digest = '__DIGEST__'
$size = __SIZE__
$version = __VERSION__
$marker = '__MARKER__'
$nonce = '__NONCE__'
$replace = __REPLACE__
# Empty selects the stdin payload; `ax deploy ssh` stages the artifact over
# SFTP and injects its remote path instead (binary stdin through the SSH
# PowerShell loader is pathologically slow).
$provided = __PAYLOAD__
if (!$env:LOCALAPPDATA) { throw 'Windows SSH account needs LOCALAPPDATA' }
$base = Join-Path $env:LOCALAPPDATA 'ax'
$bin = Join-Path $base 'bin'
$versions = Join-Path $base 'versions'
foreach ($path in @($base, $bin, $versions)) {
    if (Test-Path -LiteralPath $path) {
        if ((Get-Item -LiteralPath $path -Force).Attributes -band [IO.FileAttributes]::ReparsePoint) { throw 'Managed directories must not be reparse points' }
    } else { [IO.Directory]::CreateDirectory($path) | Out-Null }
}
$lock = [IO.File]::Open((Join-Path $base '.deploy-lock'), [IO.FileMode]::OpenOrCreate, [IO.FileAccess]::ReadWrite, [IO.FileShare]::None)
$stage = Join-Path $base ('.stage-' + $nonce)
$pointerTmp = Join-Path $base ('.current-' + $nonce)
$launcherTmp = Join-Path $bin ('.ax-' + $nonce + '.cmd')
try {
    [IO.Directory]::CreateDirectory($stage) | Out-Null
    $payload = Join-Path $stage 'ax.exe'
    if ($provided -ne '') {
        # The SFTP-staged payload lives inside the stage directory, so the
        # finally block removes it together with the rest of the staging.
        if (!(Test-Path -LiteralPath $provided)) { throw 'Transferred payload is missing; rerun the deployment' }
        $inputStream = [IO.File]::OpenRead($provided)
        $file = [IO.File]::Open($payload, [IO.FileMode]::CreateNew)
        try { $inputStream.CopyTo($file) } finally { $file.Dispose(); $inputStream.Dispose() }
        Remove-Item -LiteralPath $provided -Force
    } else {
        $inputStream = [Console]::OpenStandardInput()
        $file = [IO.File]::Open($payload, [IO.FileMode]::CreateNew)
        try { $inputStream.CopyTo($file) } finally { $file.Dispose() }
    }
    if ((Get-Item -LiteralPath $payload).Length -ne $size) { throw 'Transferred artifact size mismatch' }
    if ((Get-FileHash -Algorithm SHA256 -LiteralPath $payload).Hash.ToLowerInvariant() -ne $digest) { throw 'Transferred artifact checksum mismatch' }
    $reported = & $payload --version
    if ($LASTEXITCODE -ne 0 -or $reported -ne ('ax ' + $version)) { throw 'Staged ax failed version/loader compatibility check' }
    & $payload deploy installed-report --check-only --marker $marker --launcher (Join-Path $bin 'ax.cmd') --binary $payload --sha256 $digest --changed false | Out-Null
    if ($LASTEXITCODE -ne 0) { throw 'Artifact does not support this deployment protocol' }
    $release = Join-Path $versions $digest
    if (Test-Path -LiteralPath $release) {
        if ((Get-Item -LiteralPath $release -Force).Attributes -band [IO.FileAttributes]::ReparsePoint) { throw 'Release directory must not be a reparse point' }
        $existing = Join-Path $release 'ax.exe'
        if ((Get-Item -LiteralPath $existing -Force).Attributes -band [IO.FileAttributes]::ReparsePoint) { throw 'Release executable must not be a reparse point' }
        if ((Get-FileHash -Algorithm SHA256 -LiteralPath $existing).Hash.ToLowerInvariant() -ne $digest) { throw 'Existing immutable release failed verification' }
    } else { Move-Item -LiteralPath $stage -Destination $release }
    $launcher = Join-Path $bin 'ax.cmd'
    $current = Join-Path $base 'current'
    # Versioned executables allow upgrade while Windows holds the old EXE open.
    $shim = "@echo off`r`nsetlocal`r`nset /p AX_RELEASE=<`"%~dp0..\current`"`r`n`"%~dp0..\versions\%AX_RELEASE%\ax.exe`" %*`r`nexit /b %errorlevel%`r`n"
    $backup = ''
    if (Test-Path -LiteralPath $launcher) {
        $item = Get-Item -LiteralPath $launcher -Force
        if (($item.Attributes -band [IO.FileAttributes]::ReparsePoint) -or $item.PSIsContainer) { throw 'Launcher must be a regular file' }
        if ([IO.File]::ReadAllText($launcher) -ne $shim) {
            if (!$replace) { throw 'An unmanaged ax launcher exists; use --replace' }
            $backup = Join-Path $base ('previous-' + $nonce + '.cmd')
            Copy-Item -LiteralPath $launcher -Destination $backup
        }
    }
    if (Test-Path -LiteralPath (Join-Path $bin 'ax.exe')) { throw 'An unmanaged ax.exe exists in the launcher directory; relocate it before installing' }
    if (Test-Path -LiteralPath $current) {
        $item = Get-Item -LiteralPath $current -Force
        if (($item.Attributes -band [IO.FileAttributes]::ReparsePoint) -or $item.PSIsContainer) { throw 'Current release pointer must be a regular file' }
        if ([IO.File]::ReadAllText($current).Trim() -notmatch '^[0-9a-f]{64}$') { throw 'Invalid current release pointer' }
    }
    $previousDigest = ''
    if (Test-Path -LiteralPath $current) { $previousDigest = [IO.File]::ReadAllText($current).Trim() }
    $changed = ($previousDigest -eq '') -or ($previousDigest -ne $digest)
    [IO.File]::WriteAllText($pointerTmp, $digest, [Text.Encoding]::ASCII)
    if (Test-Path -LiteralPath $current) { [IO.File]::Replace($pointerTmp, $current, [NullString]::Value) } else { [IO.File]::Move($pointerTmp, $current) }
    if (!(Test-Path -LiteralPath $launcher) -or [IO.File]::ReadAllText($launcher) -ne $shim) {
        [IO.File]::WriteAllText($launcherTmp, $shim, [Text.Encoding]::ASCII)
        if (Test-Path -LiteralPath $launcher) { [IO.File]::Replace($launcherTmp, $launcher, [NullString]::Value) } else { [IO.File]::Move($launcherTmp, $launcher) }
        $changed = $true
    }
    if ($changed) {
        # Bounded retention: keep the release now selected and the one it replaced.
        # Cleanup is best-effort so it never fails a successful installation.
        foreach ($path in Get-ChildItem -LiteralPath $versions -Directory -ErrorAction SilentlyContinue) {
            if ($path.Name -notmatch '^[0-9a-f]{64}$') { continue }
            if ($path.Name -eq $digest -or $path.Name -eq $previousDigest) { continue }
            try { Remove-Item -LiteralPath $path.FullName -Recurse -Force -ErrorAction Stop }
            catch { Write-Warning "Could not remove old ax version $($path.Name): $_" }
        }
        foreach ($path in Get-ChildItem -LiteralPath $base -Filter 'previous-*.cmd' -File -ErrorAction SilentlyContinue) {
            if ($backup -and $path.FullName -eq $backup) { continue }
            try { Remove-Item -LiteralPath $path.FullName -Force -ErrorAction Stop }
            catch { Write-Warning "Could not remove old launcher backup $($path.Name): $_" }
        }
    }
    $binary = Join-Path $release 'ax.exe'
    $reportArgs = @('deploy', 'installed-report', '--marker', $marker, '--launcher', $launcher, '--binary', $binary, '--sha256', $digest, '--changed', $changed.ToString().ToLowerInvariant())
    if ($backup) { $reportArgs += @('--backup', $backup) }
    if ($replace) { $reportArgs += '--replace' }
    & $binary @reportArgs
    if ($LASTEXITCODE -ne 0) { throw 'Post-install report failed; rerun to reconcile activation' }
} finally {
    if (Test-Path -LiteralPath $stage) { Remove-Item -LiteralPath $stage -Recurse -Force }
    if (Test-Path -LiteralPath $pointerTmp) { Remove-Item -LiteralPath $pointerTmp -Force }
    if (Test-Path -LiteralPath $launcherTmp) { Remove-Item -LiteralPath $launcherTmp -Force }
    $lock.Dispose()
}
