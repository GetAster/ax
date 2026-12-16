$ErrorActionPreference = 'Stop'
[Console]::OutputEncoding = New-Object System.Text.UTF8Encoding($false)
if ([Environment]::OSVersion.Platform -ne [PlatformID]::Win32NT) { throw 'Expected Windows' }
$arch = $env:PROCESSOR_ARCHITEW6432
if (!$arch) { $arch = $env:PROCESSOR_ARCHITECTURE }
switch ($arch.ToLowerInvariant()) {
    'amd64' { $arch = 'x86_64' }
    'arm64' { $arch = 'aarch64' }
    default { $arch = 'unsupported' }
}
$localappdata = if ($env:LOCALAPPDATA) { $env:LOCALAPPDATA } else { '' }
$info = @{os='windows'; arch=$arch; libc='none'; systemd=$false; cgroup_v2=$false; localappdata=$localappdata}
[Console]::Out.WriteLine('__MARKER__' + ($info | ConvertTo-Json -Compress))
