$ErrorActionPreference = 'Stop'
[Console]::OutputEncoding = New-Object System.Text.UTF8Encoding($false)
$marker = '__MARKER__'
$plan = __PLAN__
$purge = __PURGE__
$stopServices = __STOP_SERVICES__
if (!$env:LOCALAPPDATA -or !$env:USERPROFILE) { throw 'Windows SSH account needs LOCALAPPDATA and USERPROFILE' }
$base = Join-Path $env:LOCALAPPDATA 'ax'
$bin = Join-Path $base 'bin'
$versions = Join-Path $base 'versions'
$current = Join-Path $base 'current'
$launcher = Join-Path $bin 'ax.cmd'
$data = Join-Path $env:USERPROFILE '.ax'
$reasons = New-Object 'System.Collections.Generic.List[string]'
$releases = New-Object 'System.Collections.Generic.List[string]'
$hasLauncher = $false
$hasCurrent = $false
$changed = $false
$removed = $false
$services = 0
$lock = $null
$taskName = 'ax-host'
$taskDescription = 'Managed by ax deploy v1: keep the ax execution host running.'
$identity = [Security.Principal.WindowsIdentity]::GetCurrent()
$config = Join-Path $base 'server.json'
$hostLog = Join-Path $base 'host.log'
$cmdExe = Join-Path $env:SystemRoot 'System32\cmd.exe'
$taskArguments = '/D /S /C ""' + $launcher + '" serve --config "' + $config + '" >> "' + $hostLog + '" 2>&1"'
$legacyArguments = 'serve --config "' + $config + '"'
$provisionLock = Join-Path $base '.provision-lock'
$provisionLocked = $false
$provisionClaimAt = $null
$managedPids = New-Object 'System.Collections.Generic.List[int]'
$hostState = New-Object 'System.Collections.Generic.List[string]'
# The kernel's FILETIME creation time is the exact instant. WMI's CreationDate
# is a local DateTime that discards the UTC offset, so a process created in a
# DST fall-back repeated hour cannot be placed in time; a FILETIME has no such
# ambiguity. If this type cannot be loaded, the creation time is unverifiable
# and the owner is never treated as stale.
$processTimesReady = $false
try {
    if (-not ('AxProcessTimes' -as [type])) {
        Add-Type -TypeDefinition @'
using System;
using System.Runtime.InteropServices;
public static class AxProcessTimes {
    [StructLayout(LayoutKind.Sequential)]
    private struct FILETIME { public uint Low; public uint High; }
    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern IntPtr OpenProcess(uint access, bool inherit, int pid);
    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool GetProcessTimes(IntPtr process, out FILETIME creation, out FILETIME exit, out FILETIME kernel, out FILETIME user);
    [DllImport("kernel32.dll")]
    private static extern bool CloseHandle(IntPtr handle);
    public static long? CreationUnixMs(int pid) {
        IntPtr handle = OpenProcess(0x1000, false, pid);
        if (handle == IntPtr.Zero) { return null; }
        try {
            FILETIME created, exited, kernel, user;
            if (!GetProcessTimes(handle, out created, out exited, out kernel, out user)) { return null; }
            long filetime = ((long)created.High << 32) | created.Low;
            return filetime / 10000L - 11644473600000L;
        } finally {
            CloseHandle(handle);
        }
    }
}
'@
    }
    $processTimesReady = $null -ne ('AxProcessTimes' -as [type])
} catch {
    $processTimesReady = $false
}
function Assert-Directory($path) {
    if (Test-Path -LiteralPath $path) {
        $item = Get-Item -LiteralPath $path -Force
        if (!$item.PSIsContainer -or ($item.Attributes -band [IO.FileAttributes]::ReparsePoint)) { throw "Unsafe managed directory: $path" }
    }
}
function Assert-File($path) {
    $item = Get-Item -LiteralPath $path -Force
    if ($item.PSIsContainer -or ($item.Attributes -band [IO.FileAttributes]::ReparsePoint)) { throw "Expected regular managed file: $path" }
}
function Read-ProvisionOwner($lockPath) {
    $ownerFile = Join-Path $lockPath 'owner.json'
    if (!(Test-Path -LiteralPath $ownerFile)) { return $null }
    try { return (Get-Content -LiteralPath $ownerFile -Raw | ConvertFrom-Json) } catch { return $null }
}
function ConvertTo-SecurityIdentifier($name) {
    try { return ([Security.Principal.SecurityIdentifier]::new([string]$name)).Value } catch { }
    return ([Security.Principal.NTAccount]::new([string]$name)).Translate([Security.Principal.SecurityIdentifier]).Value
}
function Test-PrivateProvisionOwnerAcl($acl) {
    # Mirror the deploy side's secret-file admission on the ACL obtained from
    # the open handle: owned by this account (the token user or the default
    # owner the OS assigns to objects it creates, which is
    # BUILTIN\Administrators for an elevated token), with allow entries only
    # for the owner, this account, LocalSystem or Administrators, and at least
    # one of them naming the owner. A shared record is not the deployment's
    # claim.
    if ($null -eq $acl) { return $false }
    $current = $identity.User.Value
    try { $defaultOwner = $identity.Owner.Value } catch { $defaultOwner = $current }
    try { $owner = ConvertTo-SecurityIdentifier $acl.Owner } catch { return $false }
    if ($owner -ne $current -and $owner -ne $defaultOwner) { return $false }
    $ownerAllowed = $false
    foreach ($rule in @($acl.Access)) {
        if ($rule.AccessControlType -ne 'Allow') { continue }
        try { $sid = ConvertTo-SecurityIdentifier $rule.IdentityReference } catch { return $false }
        if ($sid -eq $owner) { $ownerAllowed = $true; continue }
        if ($sid -ne $current -and $sid -ne $defaultOwner -and $sid -ne 'S-1-5-18' -and $sid -ne 'S-1-5-32-544') { return $false }
    }
    return $ownerAllowed
}
function Test-ProvisionOwnerInteger($value) {
    # serde's u32/u64 accept JSON integers only. A string, boolean, array,
    # object, Decimal or Double is a different type; PowerShell 5.1 and 7
    # render some floats as bare integers ("4242.0" vs "4242"), so the CLR
    # type is the only reliable check.
    if ($null -eq $value) { return $false }
    return ($value -is [int]) -or ($value -is [long]) -or ($value -is [uint32]) -or ($value -is [uint64]) -or ($value -is [int16]) -or ($value -is [uint16]) -or ($value -is [byte]) -or ($value -is [sbyte])
}
function Get-ProvisionOwnerJsonKeys($text) {
    # The document must be exactly one flat JSON object. ConvertFrom-Json
    # accepts top-level arrays, loses duplicate keys and ignores unknown ones,
    # while serde rejects all three (unknown fields via deny_unknown_fields);
    # this scanner enforces the shape before conversion, and refuses escaped
    # key spellings too. Returns a set of top-level key
    # names, or $null when the text is not one object.
    $i = 0
    $length = $text.Length
    while ($i -lt $length -and [char]::IsWhiteSpace($text[$i])) { $i++ }
    if ($i -ge $length -or $text[$i] -ne '{') { return $null }
    $i++
    $keys = @{}
    while ($true) {
        while ($i -lt $length -and [char]::IsWhiteSpace($text[$i])) { $i++ }
        if ($i -ge $length) { return $null }
        if ($text[$i] -eq '}') { $i++; break }
        if ($text[$i] -ne '"') { return $null }
        $key = ''
        $i++
        $closed = $false
        while ($i -lt $length) {
            $c = $text[$i]
            if ($c -eq '\') { return $null }
            if ($c -eq '"') { $closed = $true; $i++; break }
            $key += $c
            $i++
        }
        if (!$closed) { return $null }
        while ($i -lt $length -and [char]::IsWhiteSpace($text[$i])) { $i++ }
        if ($i -ge $length -or $text[$i] -ne ':') { return $null }
        $i++
        # Skip one complete JSON value at the top level.
        $depth = 0
        while ($i -lt $length) {
            $c = $text[$i]
            if ($depth -eq 0 -and ($c -eq ',' -or $c -eq '}')) { break }
            if ($c -eq '"') {
                $i++
                while ($i -lt $length) {
                    if ($text[$i] -eq '\') { $i += 2; continue }
                    if ($text[$i] -eq '"') { break }
                    $i++
                }
                if ($i -ge $length) { return $null }
                $i++
                continue
            }
            if ($c -eq '{' -or $c -eq '[') { $depth++; $i++; continue }
            if ($c -eq '}' -or $c -eq ']') { if ($depth -eq 0) { return $null }; $depth--; $i++; continue }
            $i++
        }
        if ($depth -ne 0) { return $null }
        if ($keys.ContainsKey($key)) { return $null }
        $keys[$key] = $true
        while ($i -lt $length -and [char]::IsWhiteSpace($text[$i])) { $i++ }
        if ($i -lt $length -and $text[$i] -eq ',') { $i++; continue }
        if ($i -lt $length -and $text[$i] -eq '}') { $i++; break }
        return $null
    }
    while ($i -lt $length -and [char]::IsWhiteSpace($text[$i])) { $i++ }
    if ($i -ne $length) { return $null }
    return $keys
}
function Read-ProvisionOwnerRecord($lockPath) {
    # The deploy side's tri-state read. Only an ABSENT owner record is
    # 'missing', the one state the caller recovers by age. A present record
    # that is a link, a non-directory lock, shared, oversized, BOM-prefixed
    # or malformed (a non-object root, extra, duplicate, case-variant or
    # escaped key spellings, non-integral values) is 'invalid' and blocks in
    # place: age is not evidence about it. The gate is deliberately strict:
    # escaped key spellings (which serde would accept) are refused too, while
    # PowerShell remains more lenient than serde about number spellings and
    # whitespace separators; neither writer emits any of these forms.
    $invalid = @{ kind = 'invalid'; owner = $null; label = 'an unreadable owner record' }
    $missing = @{ kind = 'missing'; owner = $null; label = 'no owner record' }
    $lock = Get-Item -LiteralPath $lockPath -Force -ErrorAction SilentlyContinue
    if ($null -eq $lock) { return $missing }
    if (!$lock.PSIsContainer -or ($lock.Attributes -band [IO.FileAttributes]::ReparsePoint)) { return $invalid }
    $ownerFile = Join-Path $lockPath 'owner.json'
    if (!(Test-Path -LiteralPath $ownerFile)) { return $missing }
    if (!(Test-Path -LiteralPath $ownerFile -PathType Leaf)) { return $invalid }
    $item = Get-Item -LiteralPath $ownerFile -Force -ErrorAction SilentlyContinue
    if ($null -eq $item -or $item.PSIsContainer -or ($item.Attributes -band [IO.FileAttributes]::ReparsePoint)) { return $invalid }
    # One open for both the ACL and the bytes: verifying a path and then
    # reading it again could check one object and parse another.
    $stream = $null
    try {
        $stream = [IO.File]::Open($ownerFile, [IO.FileMode]::Open, [IO.FileAccess]::Read, [IO.FileShare]::ReadWrite)
        if (!(Test-PrivateProvisionOwnerAcl ($stream.GetAccessControl()))) { return $invalid }
        if ($stream.Length -gt 4096) { return $invalid }
        $bytes = New-Object byte[] $stream.Length
        $offset = 0
        while ($offset -lt $bytes.Length) {
            $read = $stream.Read($bytes, $offset, $bytes.Length - $offset)
            if ($read -le 0) { return $invalid }
            $offset += $read
        }
        if ($stream.ReadByte() -ne -1) { return $invalid }
    } catch { return $invalid } finally { if ($null -ne $stream) { $stream.Dispose() } }
    # The deploy side reads UTF-8 and serde rejects a leading BOM.
    if ($bytes.Length -ge 3 -and $bytes[0] -eq 0xEF -and $bytes[1] -eq 0xBB -and $bytes[2] -eq 0xBF) { return $invalid }
    if ($bytes.Length -ge 2 -and (($bytes[0] -eq 0xFF -and $bytes[1] -eq 0xFE) -or ($bytes[0] -eq 0xFE -and $bytes[1] -eq 0xFF))) { return $invalid }
    try { $text = (New-Object System.Text.UTF8Encoding($false, $true)).GetString($bytes) } catch { return $invalid }
    $keys = Get-ProvisionOwnerJsonKeys $text
    if ($null -eq $keys) { return $invalid }
    foreach ($key in @($keys.Keys)) {
        if (@('pid', 'created_at_ms', 'process_created_at_ms') -cnotcontains $key) { return $invalid }
    }
    try { $owner = $text | ConvertFrom-Json } catch { return $invalid }
    if ($null -eq $owner -or $owner -is [array] -or $owner -is [string] -or $owner -is [ValueType]) { return $invalid }
    if (!(Test-ProvisionOwnerInteger $owner.pid)) { return $invalid }
    [uint32]$pidValue = 0
    if (!([uint32]::TryParse([string]$owner.pid, [ref]$pidValue)) -or $pidValue -le 0) { return $invalid }
    if (!(Test-ProvisionOwnerInteger $owner.created_at_ms)) { return $invalid }
    [uint64]$created = 0
    if (!([uint64]::TryParse([string]$owner.created_at_ms, [ref]$created)) -or $created -le 0) { return $invalid }
    $hasProcess = $null -ne $owner.PSObject.Properties['process_created_at_ms'] -and $null -ne $owner.process_created_at_ms
    if ($hasProcess -and !(Test-ProvisionOwnerInteger $owner.process_created_at_ms)) { return $invalid }
    if ($hasProcess) {
        [uint64]$processCreated = 0
        if (!([uint64]::TryParse([string]$owner.process_created_at_ms, [ref]$processCreated)) -or $processCreated -le 0) { return $invalid }
    }
    return @{ kind = 'owner'; owner = $owner; label = "pid $pidValue created at $created ms" }
}
function Get-ProvisionCreationMs($processId) {
    if (!$processTimesReady) { return $null }
    try { $value = [AxProcessTimes]::CreationUnixMs([int]$processId) } catch { return $null }
    if ($null -eq $value) { return $null }
    return [int64]$value
}
function Get-ProvisionOwnerState($record) {
    # The record was validated once by Read-ProvisionOwnerRecord: the PID is
    # already an integer in the deploy side's uint32 domain. Re-parsing with a
    # narrower type here once turned a PID above Int32.Max into 'ownerless'
    # where OpenProcess reports it gone.
    # 'dead' means stale and safe to take over. 'live' and 'unverifiable' both
    # block: an unverified creation time must never delete a live lock.
    if ($null -eq $record -or $record.kind -ne 'owner' -or $null -eq $record.owner) { return 'unverifiable' }
    $owner = $record.owner
    [uint32]$processId = $owner.pid
    # Windows process IDs are Int32 in the provider API; a value above it
    # cannot name a live process, exactly as OpenProcess reports it.
    if ($processId -gt [int]::MaxValue) { return 'dead' }
    # Verified liveness wins over age: a PID that still exists (with a matching
    # creation time, or with no recorded creation time) blocks no matter how
    # old the record is, so a long or wedged run is never displaced. An
    # unverifiable owner blocks until manual intervention.
    try {
        $null = Get-Process -Id ([int]$processId) -ErrorAction Stop
    } catch {
        # A PID the provider cannot find is gone: the recorded owner is dead.
        if ($_.FullyQualifiedErrorId -like 'NoProcessFoundForGivenId*') { return 'dead' }
        # Any other failure cannot prove death; never take over on it.
        return 'unverifiable'
    }
    if ($null -eq $owner.process_created_at_ms) { return 'live' }
    [uint64]$recordedCreated = $owner.process_created_at_ms
    # A live PID with a different creation time is a reused PID, not the
    # recorded owner. Both sides of the comparison are exact UTC milliseconds
    # from the kernel, so a process started in a DST fall-back repeated hour
    # is still distinguished correctly.
    $started = Get-ProvisionCreationMs ([int]$processId)
    if ($null -eq $started) { return 'unverifiable' }
    if ([Math]::Abs($started - $recordedCreated) -gt 2000) { return 'dead' }
    return 'live'
}
function Write-ProvisionOwner($path, $json) {
    [IO.File]::WriteAllText($path, $json, (New-Object System.Text.UTF8Encoding($false)))
    # The same private state policy as the product: owner-only plus
    # SYSTEM/Administrators, protected from inherited ACEs. The deploy side
    # reads this record with its private-file check.
    $acl = New-Object System.Security.AccessControl.FileSecurity
    $acl.SetOwner([Security.Principal.SecurityIdentifier]::new($identity.User.Value))
    $acl.SetAccessRuleProtection($true, $false)
    foreach ($s in @($identity.User.Value, 'S-1-5-18', 'S-1-5-32-544')) {
        $acl.AddAccessRule((New-Object System.Security.AccessControl.FileSystemAccessRule([Security.Principal.SecurityIdentifier]::new($s), 'FullControl', 'Allow')))
    }
    Set-Acl -LiteralPath $path -AclObject $acl
}
function ProvisionClaimKey($owner) {
    if ($null -eq $owner) { return '' }
    [uint32]$pidValue = 0
    if ($null -eq $owner.pid -or !([uint32]::TryParse([string]$owner.pid, [ref]$pidValue)) -or $pidValue -le 0) { return '' }
    [uint64]$created = 0
    if ($null -eq $owner.created_at_ms -or !([uint64]::TryParse([string]$owner.created_at_ms, [ref]$created)) -or $created -le 0) { return '' }
    return "$pidValue|$created"
}
function Resolve-ProvisionLockTakeover($provisionLock, $taken, $existingOwner, $reasons) {
    # Compare the moved claim with the inspected one and decide: delete the
    # stale claim that was actually inspected, or restore the contender's live
    # claim. If a third contender claimed the canonical name in this window,
    # retry while the name is free again, then refuse loudly naming BOTH claims
    # and leave the moved claim at the named-aside path. A claim that was not
    # inspected is never deleted.
    $actualRead = Read-ProvisionOwnerRecord $taken
    $expectedKey = ProvisionClaimKey $existingOwner
    $sameClaim = $false
    if ($actualRead.kind -eq 'missing' -and $expectedKey -eq '') { $sameClaim = $true }
    if ($actualRead.kind -eq 'owner' -and (ProvisionClaimKey $actualRead.owner) -eq $expectedKey) { $sameClaim = $true }
    if ($sameClaim) {
        Remove-Item -LiteralPath $taken -Recurse -Force
        return
    }
    $restored = $false
    for ($attempt = 0; $attempt -lt 3 -and !$restored; $attempt++) {
        try { [IO.Directory]::Move($taken, $provisionLock); $restored = $true }
        catch {
            if ([IO.Directory]::Exists($provisionLock)) { break }
        }
    }
    if ($restored) {
        $reasons.Add('The provisioning lock changed while it was being taken over')
    } else {
        $canonicalRead = Read-ProvisionOwnerRecord $provisionLock
        $reasons.Add("The provisioning lock changed while it was being taken over and the moved claim could not be restored (moved claim: $($actualRead.label); canonical claim: $($canonicalRead.label)); the moved claim is left at $taken")
    }
}
function Test-ManagedHostCommandLine($commandLine, $config) {
    # The command line is written by whoever started the process, so a
    # substring test treats `server.json.other` as `server.json`. Split it
    # quote-aware and require the `serve` subcommand and an exact `--config`
    # argument value.
    if ([string]::IsNullOrWhiteSpace($commandLine)) { return $false }
    $parts = @($commandLine -split '"')
    $tokens = New-Object 'System.Collections.Generic.List[string]'
    for ($i = 0; $i -lt $parts.Count; $i++) {
        if ($i % 2 -eq 0) {
            foreach ($piece in ($parts[$i] -split '\s+')) { if ($piece) { $tokens.Add($piece) } }
        } else { $tokens.Add($parts[$i]) }
    }
    $serve = $false
    for ($i = 0; $i -lt $tokens.Count; $i++) {
        if ($tokens[$i] -ceq 'serve') { $serve = $true }
        elseif ($tokens[$i] -ceq '--config' -and $serve -and $i + 1 -lt $tokens.Count -and [string]::Equals($tokens[$i + 1], $config, [StringComparison]::OrdinalIgnoreCase)) { return $true }
    }
    return $false
}
function Assert-PurgeTree($path) {
    # Do not traverse junctions, symlinks or mounted folders during purge.
    $pending = New-Object 'System.Collections.Generic.Stack[string]'
    $pending.Push($path)
    while ($pending.Count -gt 0) {
        $next = $pending.Pop()
        foreach ($item in @(Get-ChildItem -LiteralPath $next -Force)) {
            if ($item.Attributes -band [IO.FileAttributes]::ReparsePoint) { throw 'Purge tree contains a reparse point; inspect it before removal' }
            if ($item.PSIsContainer) { $pending.Push($item.FullName) }
        }
    }
}
foreach ($root in @($base, $bin, $versions, $data)) {
    $path = $root
    while ($path) {
        Assert-Directory $path
        $parent = [IO.Directory]::GetParent($path)
        if ($null -eq $parent) { break }
        $path = $parent.FullName
    }
}
$dataPaths = 0
if ($purge -and (Test-Path -LiteralPath $data)) { Assert-PurgeTree $data; $dataPaths = 1 }
if ($purge) {
    # Deploy-managed host state that lives outside the per-user data tree.
    foreach ($stateFile in @($config, (Join-Path $base 'host.log'), (Join-Path $base 'host.log.1'), (Join-Path $base 'deployment.json'))) {
        if (Test-Path -LiteralPath $stateFile) {
            Assert-File $stateFile
            $hostState.Add($stateFile)
            $dataPaths += 1
        }
    }
}
try {
    $lockPath = Join-Path $base '.deploy-lock'
    if (Test-Path -LiteralPath $lockPath) { Assert-File $lockPath }
    if ($plan) {
        if (Test-Path -LiteralPath $lockPath) {
            try { $lock = [IO.File]::Open($lockPath, [IO.FileMode]::Open, [IO.FileAccess]::Read, [IO.FileShare]::None) }
            catch { $reasons.Add('Another deployment or removal holds the install lock') }
        }
    } else {
        [IO.Directory]::CreateDirectory($base) | Out-Null
        $lock = [IO.File]::Open($lockPath, [IO.FileMode]::OpenOrCreate, [IO.FileAccess]::ReadWrite, [IO.FileShare]::None)
    }
    # Provisioning (prepare/configure/start-host) uses its own lock directory.
    # Removal takes it too, so an undeploy cannot unregister the task or delete
    # server.json in the middle of a deployment. A live owner, or a live process
    # whose creation time cannot be verified, blocks; a dead or reused PID, or
    # a lock directory with NO owner record older than the bound, is taken
    # over, so a crashed deployment OR removal cannot wedge every later
    # removal. A present but unreadable, malformed or shared owner record is
    # refused in place: it may belong to a live holder, and age proves nothing
    # about it.
    if (Test-Path -LiteralPath $provisionLock) {
        # The same tri-state read the deploy side uses: only an ABSENT record
        # is recovered by age. Compare in UTC so a local/DST offset cannot skew
        # the age.
        $existingRead = Read-ProvisionOwnerRecord $provisionLock
        $existingOwner = $null
        if ($existingRead.kind -eq 'missing') {
            $age = ([DateTime]::UtcNow - (Get-Item -LiteralPath $provisionLock -Force).LastWriteTimeUtc).TotalMilliseconds
            if ($age -le 3600000) { $existingState = 'ownerless-fresh' } else { $existingState = 'dead' }
        } elseif ($existingRead.kind -eq 'owner') {
            $existingOwner = $existingRead.owner
            $existingState = Get-ProvisionOwnerState $existingRead
        } else {
            $existingState = 'invalid'
        }
        if ($existingState -eq 'invalid') {
            # Present but unreadable, malformed or shared: refuse without
            # moving the lock. The remedy is manual removal only once the
            # provisioning process is confirmed gone; age proves nothing.
            $reasons.Add("The provisioning lock owner record is unreadable or malformed (lock at $provisionLock); if the provisioning process is confirmed gone, remove the lock manually")
        } elseif ($existingState -ne 'dead') {
            $reasons.Add("Another deployment is provisioning this host (lock at $provisionLock); wait for it to finish, or remove the lock if that process is gone")
            if ($existingState -eq 'unverifiable') {
                # Never take over on unverifiable state; name why we block.
                $reasons.Add('The provisioning lock owner state could not be verified; refusing to take over')
            }
        } elseif (!$plan) {
            $taken = Join-Path $base ('.provision-lock.taken-' + $PID + '-' + [DateTimeOffset]::UtcNow.ToUnixTimeMilliseconds())
            try { [IO.Directory]::Move($provisionLock, $taken) }
            catch { $reasons.Add("Cannot take over the stale provisioning lock at $provisionLock") }
            if ([IO.Directory]::Exists($taken)) {
                Resolve-ProvisionLockTakeover $provisionLock $taken $existingOwner $reasons
            }
        }
    }
    if ($reasons.Count -eq 0 -and !$plan) {
        # Prepare the claim with its owner record BEFORE the atomic move, then
        # read it back: a directory we did not just claim blocks rather than
        # racing a deployment's configure/start-host.
        $claimAt = [DateTimeOffset]::UtcNow.ToUnixTimeMilliseconds()
        $claim = Join-Path $base ('.provision-lock.claim-' + $PID + '-' + $claimAt)
        try {
            [IO.Directory]::CreateDirectory($claim) | Out-Null
            $claimOwner = @{ pid = $PID; created_at_ms = $claimAt }
            # Best effort: record the removal process's own creation time so a
            # crashed removal whose PID is reused is detected as stale by the
            # deploy side instead of wedging the lock until manual removal.
            $claimCreated = Get-ProvisionCreationMs ([int]$PID)
            if ($null -ne $claimCreated) { $claimOwner.process_created_at_ms = $claimCreated }
            Write-ProvisionOwner (Join-Path $claim 'owner.json') ($claimOwner | ConvertTo-Json -Compress)
            try { [IO.Directory]::Move($claim, $provisionLock) }
            catch { $reasons.Add("Another deployment is provisioning this host (lock at $provisionLock)") }
            if ([IO.Directory]::Exists($provisionLock)) {
                $mine = Read-ProvisionOwner $provisionLock
                if ((ProvisionClaimKey $mine) -ne (ProvisionClaimKey ([pscustomobject]@{ pid = $PID; created_at_ms = $claimAt }))) {
                    $reasons.Add('The provisioning lock claim could not be verified')
                } else {
                    $provisionClaimAt = $claimAt
                    $provisionLocked = $true
                }
            }
        } finally {
            # A half-written or losing claim directory never outlives the
            # attempt (mirrors the deploy side's PreparedClaim drop).
            if ([IO.Directory]::Exists($claim)) { Remove-Item -LiteralPath $claim -Recurse -Force -ErrorAction SilentlyContinue }
        }
    }
    if (Test-Path -LiteralPath $versions) {
        foreach ($entry in @(Get-ChildItem -LiteralPath $versions -Force)) {
            if ($entry.Name -notmatch '^[0-9a-f]{64}$') { throw 'Unmanaged entry exists in releases directory' }
            Assert-Directory $entry.FullName
            $exe = Join-Path $entry.FullName 'ax.exe'
            Assert-File $exe
            if ((Get-FileHash -Algorithm SHA256 -LiteralPath $exe).Hash.ToLowerInvariant() -ne $entry.Name) { throw 'Release executable failed its directory checksum' }
            $contents = @(Get-ChildItem -LiteralPath $entry.FullName -Force)
            if ($contents.Count -ne 1 -or $contents[0].Name -ne 'ax.exe') { throw 'Unmanaged files exist in a release directory' }
            $releases.Add($entry.FullName)
        }
    }
    $shim = "@echo off`r`nsetlocal`r`nset /p AX_RELEASE=<`"%~dp0..\current`"`r`n`"%~dp0..\versions\%AX_RELEASE%\ax.exe`" %*`r`nexit /b %errorlevel%`r`n"
    if (Test-Path -LiteralPath $launcher) {
        Assert-File $launcher
        if ([IO.File]::ReadAllText($launcher) -ne $shim) { throw 'An unmanaged ax launcher exists' }
        $hasLauncher = $true
    }
    if (Test-Path -LiteralPath (Join-Path $bin 'ax.exe')) { throw 'An unmanaged ax.exe exists in the launcher directory' }
    if (Test-Path -LiteralPath $current) {
        Assert-File $current
        if ([IO.File]::ReadAllText($current).Trim() -notmatch '^[0-9a-f]{64}$') { throw 'Invalid current release pointer' }
        $hasCurrent = $true
    }
    # The deploy-registered logon task. Removal must stop and unregister it
    # when it is ours: deleting the launcher would otherwise leave a logon
    # task pointing at a deleted executable. An absent task is not an error.
    $task = Get-ScheduledTask -TaskName $taskName -ErrorAction SilentlyContinue
    $taskOurs = $false
    $taskRunning = $false
    if ($task) {
        try {
            $taskUser = [Security.Principal.NTAccount]::new($task.Principal.UserId)
            $taskSid = $taskUser.Translate([Security.Principal.SecurityIdentifier]).Value
        } catch {
            $reasons.Add('Cannot inspect the ax-host scheduled task owner')
            $taskSid = ''
        }
        # Ownership matches the deployment guard: description, account SID,
        # principal/logon type and the exact managed action (current
        # cmd.exe+log form or the previous launcher-direct form).
        $taskActions = @($task.Actions)
        $actionOwned = $taskActions.Count -eq 1 -and
            ($taskActions[0].Execute -eq $cmdExe -or $taskActions[0].Execute -eq $launcher) -and
            ($taskActions[0].Arguments -eq $taskArguments -or
                ($taskActions[0].Execute -eq $launcher -and $taskActions[0].Arguments -eq $legacyArguments))
        $principalOwned = $task.Principal.LogonType -eq 3 -and $task.Principal.RunLevel -eq 0
        $sameIdentity = $taskSid -and $taskSid -eq $identity.User.Value
        if ($sameIdentity -and $task.Description -eq $taskDescription -and $actionOwned -and $principalOwned) {
            $taskOurs = $true
            $services = 1
            $taskRunning = ([string]$task.State -eq 'Running')
        } elseif (!$taskSid) {
            # The owner could not be inspected; that reason is already recorded.
        } elseif ($sameIdentity -and $task.Description -eq $taskDescription) {
            $reasons.Add('The ax-host task definition is not managed by this deployment')
        } else {
            $reasons.Add('A different task is using the ax-host name')
        }
    }
    # Query executable paths, never trust a PID from a writable state file.
    foreach ($process in @(Get-CimInstance Win32_Process -Filter "Name='ax.exe'")) {
        if (!$process.ExecutablePath) { $reasons.Add('Cannot establish the executable path of an ax process') }
        elseif ($process.ExecutablePath.StartsWith($versions + '\', [StringComparison]::OrdinalIgnoreCase)) {
            $isManagedHost = Test-ManagedHostCommandLine $process.CommandLine $config
            $owner = $null
            if ($isManagedHost) { $owner = Invoke-CimMethod -InputObject $process -MethodName GetOwnerSid -ErrorAction SilentlyContinue }
            if ($isManagedHost -and $owner -and $owner.Sid -eq $identity.User.Value -and ($taskOurs -or $stopServices)) {
                # The task's host process survives Stop-ScheduledTask; stop it
                # by exact configuration and owner before deleting releases.
                $managedPids.Add([int]$process.ProcessId)
            } elseif ($isManagedHost -and $owner -and $owner.Sid -eq $identity.User.Value) {
                $reasons.Add('A managed service is running; use --stop-services to permit stopping it')
            } else {
                $reasons.Add('An installed ax process is running; stop it before removal')
            }
        }
    }
    if (!$plan -and $reasons.Count -eq 0) {
        # A running ax.exe cannot be deleted, and stopping it after the
        # launcher is gone leaves a partial install. Stop the task and every
        # selected host process before any deletion. The task's host is stopped
        # as part of undeploying the owned task; a separate managed host
        # process is stopped only with --stop-services (without it, the PID is
        # never collected and the removal blocks above).
        if ($taskOurs -or $stopServices) {
            if ($taskOurs -and $taskRunning) {
                Stop-ScheduledTask -TaskName $taskName
                $deadline = (Get-Date).AddSeconds(15)
                while ([string](Get-ScheduledTask -TaskName $taskName).State -eq 'Running') {
                    if ((Get-Date) -ge $deadline) { throw 'the ax-host task did not stop within 15 seconds' }
                    Start-Sleep -Milliseconds 200
                }
            }
            if ($managedPids.Count -gt 0) {
                foreach ($processId in $managedPids) { Stop-Process -Id $processId -Force -ErrorAction SilentlyContinue }
                $deadline = (Get-Date).AddSeconds(15)
                while (@(Get-Process -Id $managedPids.ToArray() -ErrorAction SilentlyContinue).Count -gt 0 -and (Get-Date) -lt $deadline) {
                    Start-Sleep -Milliseconds 200
                }
                if (@(Get-Process -Id $managedPids.ToArray() -ErrorAction SilentlyContinue).Count -gt 0) {
                    throw 'the ax-host host process did not stop within 15 seconds'
                }
            }
            if ($taskOurs) {
                Unregister-ScheduledTask -TaskName $taskName -Confirm:$false
                $changed = $true
                if (Get-ScheduledTask -TaskName $taskName -ErrorAction SilentlyContinue) { throw 'the ax-host task is still registered' }
            }
        }
        if ($hasLauncher) { Remove-Item -LiteralPath $launcher -Force; $changed = $true }
        if ($hasCurrent) { Remove-Item -LiteralPath $current -Force; $changed = $true }
        foreach ($release in $releases) {
            Remove-Item -LiteralPath (Join-Path $release 'ax.exe') -Force
            [IO.Directory]::Delete($release)
            $changed = $true
        }
        if ($purge -and (Test-Path -LiteralPath $data)) { Remove-Item -LiteralPath $data -Recurse -Force; $changed = $true }
        foreach ($stateFile in $hostState) { Remove-Item -LiteralPath $stateFile -Force; $changed = $true }
        $removed = $true
    }
    $result = @{ protocol=1; plan=$plan; purge=$purge; stop_services=$stopServices; removed=$removed; changed=$changed; blocked=($reasons.Count -gt 0); reasons=@($reasons.ToArray()); releases=$releases.Count; services=$services; launcher=$hasLauncher; data_paths=$dataPaths }
    [Console]::WriteLine($marker + ($result | ConvertTo-Json -Compress -Depth 4))
} finally {
    if ($provisionLocked) {
        # Release only our own claim. Rename the canonical name aside first:
        # a takeover landing after the rename claims a fresh canonical and is
        # never deleted by this release. Verify the moved owner before deleting;
        # a foreign claim (a takeover that replaced it before the rename) is
        # restored, never removed.
        $mine = Read-ProvisionOwner $provisionLock
        if ((ProvisionClaimKey $mine) -eq (ProvisionClaimKey ([pscustomobject]@{ pid = $PID; created_at_ms = $provisionClaimAt }))) {
            $released = Join-Path $base ('.provision-lock.released-' + $PID + '-' + [DateTimeOffset]::UtcNow.ToUnixTimeMilliseconds())
            try { [IO.Directory]::Move($provisionLock, $released) } catch { $released = $null }
            if ($null -ne $released) {
                $moved = Read-ProvisionOwner $released
                if ((ProvisionClaimKey $moved) -eq (ProvisionClaimKey ([pscustomobject]@{ pid = $PID; created_at_ms = $provisionClaimAt }))) {
                    Remove-Item -LiteralPath $released -Recurse -Force -ErrorAction SilentlyContinue
                } else {
                    # Not ours after all: restore it unless a new owner already
                    # claimed the canonical name; never delete a foreign claim.
                    try { [IO.Directory]::Move($released, $provisionLock) } catch { }
                }
            }
        }
    }
    if ($null -ne $lock) { $lock.Dispose() }
    # Keep the install lock file and containing directory for future reconciliation.
}
