//! OpenSSH transport and the remote scripts used during installation.

use super::{SshConnection, artifact, wsl};
use aster_cli_kit::{Error, ErrorKind, Result};
use base64::Engine;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::{
    path::{Path, PathBuf},
    process::Stdio,
    time::Duration,
};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWriteExt},
    process::Command,
};

const MAX_OUTPUT: u64 = 1024 * 1024;

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Probe {
    pub(super) os: String,
    pub(super) arch: String,
    pub(super) libc: String,
    pub(super) systemd: bool,
    pub(super) cgroup_v2: bool,
    /// LOCALAPPDATA as reported by the Windows probe; empty elsewhere. The
    /// deploy derives the artifact staging path from it so the transfer and
    /// the installer address the same directory.
    #[serde(default)]
    pub(super) localappdata: String,
}

pub(super) fn quote(value: &str) -> String {
    format!("'{}'", value.replace('\'', "'\\''"))
}

pub(super) fn encode_powershell(script: &str) -> String {
    let bytes: Vec<u8> = script.encode_utf16().flat_map(u16::to_le_bytes).collect();
    base64::engine::general_purpose::STANDARD.encode(bytes)
}

pub(super) fn powershell(script: &str) -> String {
    format!(
        "powershell.exe -NoLogo -NoProfile -NonInteractive -EncodedCommand {}",
        encode_powershell(script)
    )
}

/// A PowerShell single-quoted literal. PowerShell's tokenizer also closes a
/// single-quoted literal at U+2018..U+201B (the typographic single quotes), so
/// every quote character is doubled, not only ASCII `'`; a doubled quote of
/// either kind is the tokenizer's escape for one quote.
pub(super) fn ps_literal(value: &str) -> String {
    let mut literal = String::with_capacity(value.len() + 2);
    literal.push('\'');
    for c in value.chars() {
        if matches!(c, '\'' | '\u{2018}'..='\u{201B}') {
            literal.push(c);
        }
        literal.push(c);
    }
    literal.push('\'');
    literal
}

/// Quote one sftp batch argument for the client's batch grammar. Plain values
/// pass through unchanged. The parser treats both quote forms as delimiters
/// and backslash as an escape (quoted or not), so a value containing either
/// quote, a backslash, whitespace or nothing at all is double-quoted with
/// backslashes and double quotes escaped. `?`, `*` and `[` are quoting
/// triggers too: the local `put` source is globbed, so they must be quoted for
/// `makeargv` to escape them for glob(). `#` starts a batch comment when it is
/// not inside quotes, so it must be quoted to keep the line intact. Batch
/// commands are line-oriented, so a value containing a line break cannot be
/// represented.
pub(super) fn sftp_quote(value: &str) -> Result<String> {
    if value.contains(['\n', '\r', '\0']) {
        return Err(Error::usage(
            "cannot transfer a path containing a line break or NUL through an sftp batch",
        ));
    }
    if !value.is_empty()
        && !value
            .chars()
            .any(|c| c.is_whitespace() || matches!(c, '"' | '\'' | '\\' | '?' | '*' | '[' | '#'))
    {
        return Ok(value.to_owned());
    }
    let mut quoted = String::with_capacity(value.len() + 2);
    quoted.push('"');
    for c in value.chars() {
        if c == '"' || c == '\\' {
            quoted.push('\\');
        }
        quoted.push(c);
    }
    quoted.push('"');
    Ok(quoted)
}

/// The local batch file that drives one sftp `put`. The client parses it, so
/// paths with spaces or quotes survive without any remote shell in the loop.
pub(super) fn sftp_batch(local: &Path, remote: &str) -> Result<tempfile::NamedTempFile> {
    use std::io::Write as _;
    let mut batch = tempfile::Builder::new()
        .prefix("ax-deploy-sftp-")
        .tempfile()?;
    writeln!(
        batch,
        "put {} {}",
        sftp_quote(&local.to_string_lossy())?,
        sftp_quote(remote)?
    )?;
    batch.flush()?;
    Ok(batch)
}

/// The sftp client next to the configured ssh binary. Windows deployment
/// stages its artifact over SFTP, so an OpenSSH client is required.
fn sftp_binary(ssh_bin: &Path) -> Result<PathBuf> {
    match ssh_bin
        .file_name()
        .and_then(|name| name.to_str())
        .map(|name| name == "ssh" || name == "ssh.exe")
    {
        Some(true) => Ok(ssh_bin.with_file_name(if ssh_bin.extension().is_some() {
            "sftp.exe"
        } else {
            "sftp"
        })),
        _ => Err(Error::usage(format!(
            "cannot derive an sftp client from {}; Windows deployment requires an OpenSSH sftp",
            ssh_bin.display()
        ))),
    }
}

pub(super) fn sftp_command(args: &SshConnection, batch: &Path) -> Result<Command> {
    let mut command = Command::new(sftp_binary(&args.ssh_bin)?);
    command.args([
        "-b",
        batch.to_string_lossy().as_ref(),
        "-o",
        "ConnectTimeout=10",
        "-o",
        "ServerAliveInterval=15",
        "-o",
        "ServerAliveCountMax=2",
    ]);
    // Deployment never needs the caller's agent or remote port forwardings;
    // refusing both keeps a hostile remote from reaching local sockets.
    command.args(["-o", "ForwardAgent=no", "-o", "ClearAllForwardings=yes"]);
    command.args([
        "-o",
        if args.interactive {
            "BatchMode=no"
        } else {
            "BatchMode=yes"
        },
    ]);
    if let Some(port) = args.port {
        command.arg("-P").arg(port.to_string());
    }
    if let Some(file) = &args.identity {
        command.arg("-i").arg(file);
    }
    if let Some(file) = &args.ssh_config {
        command.arg("-F").arg(file);
    }
    if let Some(jump) = &args.jump {
        command.arg("-J").arg(jump);
    }
    // The destination is validated input; sftp takes it as a positional argument.
    command.arg(&args.destination);
    command
        .kill_on_drop(true)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    Ok(command)
}

/// Run one sftp batch transfer under the same per-operation deadline as ssh.
pub(super) async fn sftp(args: &SshConnection, batch: &Path) -> Result<Reply> {
    let mut child = sftp_command(args, batch)?.spawn()?;
    let stdout = child.stdout.take().unwrap();
    let stderr = child.stderr.take().unwrap();
    let operation = async {
        let (stdout, stderr, status) =
            tokio::try_join!(read_limited(stdout), read_limited(stderr), async {
                Ok::<_, Error>(child.wait().await?)
            })?;
        Ok(Reply {
            code: status.code(),
            stdout,
            stderr,
        })
    };
    tokio::time::timeout(Duration::from_secs(args.timeout), operation)
        .await
        .map_err(|_| Error::new(ErrorKind::Unavailable, "SSH operation deadline exceeded; remote outcome unverified; inspect the host before retrying"))?
}

pub(super) fn marker() -> String {
    format!("AX_DEPLOY_{}_", uuid::Uuid::new_v4().simple())
}

pub(super) fn protocol(output: &[u8], marker: &str) -> Result<Value> {
    let text = std::str::from_utf8(output)
        .map_err(|_| Error::usage("deployment response is not UTF-8"))?;
    let mut lines = text.lines().filter_map(|line| line.strip_prefix(marker));
    let value = lines
        .next()
        .ok_or_else(|| Error::usage("host did not return the expected deployment response"))?;
    if lines.next().is_some() {
        return Err(Error::usage("host returned multiple deployment responses"));
    }
    Ok(serde_json::from_str(value)?)
}

pub(super) struct Reply {
    pub(super) code: Option<i32>,
    pub(super) stdout: Vec<u8>,
    pub(super) stderr: Vec<u8>,
}

async fn read_limited(mut reader: impl AsyncRead + Unpin) -> Result<Vec<u8>> {
    let mut bytes = Vec::new();
    (&mut reader)
        .take(MAX_OUTPUT + 1)
        .read_to_end(&mut bytes)
        .await?;
    if bytes.len() as u64 > MAX_OUTPUT {
        return Err(Error::usage("SSH response exceeds 1 MiB"));
    }
    Ok(bytes)
}

pub(super) fn ssh_command(args: &SshConnection, remote: &str) -> Command {
    let mut command = Command::new(&args.ssh_bin);
    command.args([
        "-T",
        "-o",
        "ConnectTimeout=10",
        "-o",
        "ServerAliveInterval=15",
        "-o",
        "ServerAliveCountMax=2",
    ]);
    // Deployment never needs the caller's agent or remote port forwardings;
    // refusing both keeps a hostile remote from reaching local sockets.
    command.args(["-o", "ForwardAgent=no", "-o", "ClearAllForwardings=yes"]);
    command.args([
        "-o",
        if args.interactive {
            "BatchMode=no"
        } else {
            "BatchMode=yes"
        },
    ]);
    if let Some(port) = args.port {
        command.arg("-p").arg(port.to_string());
    }
    if let Some(file) = &args.identity {
        command.arg("-i").arg(file);
    }
    if let Some(file) = &args.ssh_config {
        command.arg("-F").arg(file);
    }
    if let Some(jump) = &args.jump {
        command.arg("-J").arg(jump);
    }
    // Destination is never interpreted by a local shell or as an ssh option.
    command.arg("--").arg(&args.destination).arg(remote);
    command
        .kill_on_drop(true)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    command
}

pub(super) async fn ssh(
    args: &SshConnection,
    remote: &str,
    payload: Option<(Option<&Path>, &[u8])>,
) -> Result<Reply> {
    let wrapped = args.wsl_dispatcher.then(|| wsl::transport(remote));
    let remote = wrapped
        .as_ref()
        .map_or(remote, |(command, _)| command.as_str());
    let mut child = ssh_command(args, remote).spawn()?;
    let mut input = child.stdin.take().unwrap();
    let stdout = child.stdout.take().unwrap();
    let stderr = child.stderr.take().unwrap();
    let operation = async {
        let send = async {
            let result = async {
                if let Some((_, prefix)) = &wrapped {
                    input.write_all(prefix).await?;
                }
                if let Some((path, prefix)) = payload {
                    input.write_all(prefix).await?;
                    if let Some(path) = path {
                        let mut file = tokio::fs::File::open(path).await?;
                        tokio::io::copy(&mut file, &mut input).await?;
                    }
                }
                input.shutdown().await
            }
            .await;
            drop(input);
            Ok::<_, Error>(result)
        };
        let (sent, stdout, stderr, status) =
            tokio::try_join!(send, read_limited(stdout), read_limited(stderr), async {
                Ok::<_, Error>(child.wait().await?)
            })?;
        // Preserve the server's actual failure diagnostic if it closed stdin early.
        if status.success() {
            sent?;
        }
        Ok(Reply {
            code: status.code(),
            stdout,
            stderr,
        })
    };
    tokio::time::timeout(Duration::from_secs(args.timeout), operation).await
        .map_err(|_| Error::new(ErrorKind::Unavailable, "SSH operation deadline exceeded; remote outcome unverified; inspect the host before retrying"))?
}

/// Render remote error text for a terminal safely: control characters are
/// escaped, so a hostile host cannot forge lines, colors or cursor movement
/// in the operator's output. Printable text and line breaks pass through, so
/// a multi-line remote error reads as the remote wrote it.
fn escape_output(text: &str) -> String {
    crate::messaging::harness::visible_multiline(text)
}

pub(super) fn ssh_error(reply: &Reply) -> Error {
    Error::new(
        ErrorKind::Unavailable,
        format!(
            "SSH operation failed (exit {:?}): {}",
            reply.code,
            escape_output(String::from_utf8_lossy(&reply.stderr).trim())
        ),
    )
}

pub(super) async fn probe(args: &SshConnection) -> Result<Probe> {
    let token = marker();
    let posix = include_str!("probe.sh").replace("__MARKER__", &token);
    let mut reply = ssh(args, &format!("sh -c {}", quote(&posix)), None).await?;
    if reply.code == Some(255) || (args.wsl_dispatcher && reply.code != Some(0)) {
        return Err(ssh_error(&reply));
    }
    if reply.code != Some(0) {
        let script = include_str!("probe.ps1").replace("__MARKER__", &token);
        reply = ssh(args, &powershell(&script), None).await?;
    }
    if reply.code != Some(0) {
        return Err(ssh_error(&reply));
    }
    let probe: Probe = serde_json::from_value(protocol(&reply.stdout, &token)?)?;
    if !matches!(probe.os.as_str(), "linux" | "macos" | "windows")
        || !matches!(probe.arch.as_str(), "x86_64" | "aarch64")
    {
        return Err(Error::usage(format!(
            "unsupported remote platform: {} / {}",
            probe.os, probe.arch
        )));
    }
    Ok(probe)
}

pub(super) struct RemoteInstall {
    pub(super) command: String,
    pub(super) prefix: Vec<u8>,
    /// Windows: the binary cannot be streamed through the SSH PowerShell
    /// loader (a script reading the console stdin transfers at a crawl), so
    /// the artifact is staged over SFTP first and install.ps1 reads it from
    /// disk. install.ps1's stdin path stays for the development updater,
    /// whose build output is already a local file on the Windows host.
    pub(super) transfer: Option<Transfer>,
}

/// A small loader for script-sized stdin payloads (the undeploy removal
/// script); never use it for artifacts, whose console reads stall.
pub(super) fn powershell_stdin(script: String) -> RemoteInstall {
    let prefix = script.into_bytes();
    let loader = format!(
        r#"$ErrorActionPreference='Stop';$s=[Console]::OpenStandardInput();$b=New-Object byte[] {}; $i=0;while($i -lt $b.Length){{$n=$s.Read($b,$i,$b.Length-$i);if($n -eq 0){{throw 'Incomplete installer script'}};$i+=$n}};& ([ScriptBlock]::Create([Text.Encoding]::UTF8.GetString($b)))"#,
        prefix.len()
    );
    RemoteInstall {
        command: powershell(&loader),
        prefix,
        transfer: None,
    }
}

pub(super) struct Transfer {
    /// PowerShell that creates the staging directories; sftp's put cannot
    /// create missing parent directories on its own.
    pub(super) create: String,
    /// Remote destination of the sftp put, `/C:/...` absolute form.
    pub(super) destination: String,
}

fn create_directories_script(directories: &[&str]) -> String {
    let list = directories
        .iter()
        .map(|directory| ps_literal(directory))
        .collect::<Vec<_>>()
        .join(", ");
    powershell(&format!(
        "$ErrorActionPreference='Stop'; foreach ($d in @({list})) {{ [IO.Directory]::CreateDirectory($d) | Out-Null }}"
    ))
}

/// Deploy mode rides the install check only when the deployment's Configure
/// phase follows the switch: `--install-only` transfers the CLI with no
pub(super) fn install_command(
    probe: &Probe,
    artifact: &artifact::Artifact,
    marker: &str,
    replace: bool,
    system: bool,
    configure: bool,
) -> Result<RemoteInstall> {
    let nonce = uuid::Uuid::new_v4().simple().to_string();
    let windows = probe.os == "windows";
    let script = if windows {
        include_str!("install.ps1")
    } else {
        include_str!("install.sh")
    };
    let script = script
        .replace("__DIGEST__", &artifact.sha256)
        .replace("__SIZE__", &artifact.size.to_string())
        .replace(
            "__VERSION__",
            &if windows {
                ps_literal(&artifact.version)
            } else {
                quote(&artifact.version)
            },
        )
        .replace(
            "__MARKER__",
            &if windows {
                marker.into()
            } else {
                quote(marker)
            },
        )
        .replace(
            "__NONCE__",
            &if windows {
                nonce.clone()
            } else {
                quote(&nonce)
            },
        )
        .replace(
            "__REPLACE__",
            if windows {
                if replace { "$true" } else { "$false" }
            } else if replace {
                "true"
            } else {
                "false"
            },
        );
    let script = script
        .replace("__SYSTEM__", if system { "true" } else { "false" })
        .replace("__CONFIGURE__", if configure { "true" } else { "false" })
        .replace(
            "__LAUNCHD__",
            if probe.os == "macos" { "true" } else { "false" },
        );
    if windows {
        if probe.localappdata.is_empty() {
            return Err(Error::usage("Windows SSH account needs LOCALAPPDATA"));
        }
        // The staged payload path is injected into the installer; stdin mode
        // (empty __PAYLOAD__) is reserved for the development updater.
        let base = format!(r"{}\ax", probe.localappdata);
        let stage = format!(r"{base}\.stage-{nonce}");
        let provided = format!(r"{stage}\incoming.exe");
        let script = script.replace("__PAYLOAD__", &ps_literal(&provided));
        // -EncodedCommand travels through CreateProcess, not cmd.exe, so the
        // installer script fits well below the 32K command-line limit.
        // The Win32 OpenSSH sftp-server resolves bare drive-letter paths
        // against its working directory; the POSIX-style `/C:/...` form is
        // the absolute path it accepts.
        let transfer = Transfer {
            create: create_directories_script(&[&base, &stage]),
            destination: format!("/{}", provided.replace('\\', "/")),
        };
        Ok(RemoteInstall {
            command: powershell(&script),
            prefix: vec![],
            transfer: Some(transfer),
        })
    } else if system {
        let command = format!("sh -c {}", quote(&script));
        Ok(RemoteInstall {
            command: format!(
                r#"if [ "$(id -u)" = 0 ]; then {command}; else sudo -n {command}; fi"#
            ),
            prefix: vec![],
            transfer: None,
        })
    } else {
        Ok(RemoteInstall {
            command: format!("sh -c {}", quote(&script)),
            prefix: vec![],
            transfer: None,
        })
    }
}

/// PowerShell that reads the Windows host's startup diagnostic: the private
/// Exec readiness record, the routing address and a bounded host-log tail.
///
/// The record is written by the running host only after it composes the Exec
/// runtime and activates the peer surface. This check is host-reported
/// readiness: it verifies the recorded process is alive with the same creation
/// time, but it does not submit an Exec call over the network. The deployment
/// sets `exec_ready` only after the authenticated diagnostic. The record is
/// expected to be private host state read as the same account; this script
/// does not re-verify its DACL. A missing, stale, malformed or creation-time-less
/// record is a definite "not verified", never a pass.
#[cfg(unix)]
pub(super) fn windows_exec_readiness_script(wait_ms: u64) -> String {
    r#"$ErrorActionPreference = 'Stop'
$script:logTail = ''
function Reply($ready, $reason, $extra = @{}) {
    $value = [ordered]@{ ready = $ready; reason = $reason; log_tail = $script:logTail }
    foreach ($key in $extra.Keys) { $value[$key] = $extra[$key] }
    $value
}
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
function Get-ProcessCreationMs($processId) {
    if (!$processTimesReady) { return $null }
    try { $value = [AxProcessTimes]::CreationUnixMs([int]$processId) } catch { return $null }
    if ($null -eq $value) { return $null }
    return [int64]$value
}
function Invoke-Probe {
    if (!$env:LOCALAPPDATA) { return Reply $false 'LOCALAPPDATA is unavailable' }
    # Each probe refreshes the tail so a timeout reports the latest failure.
    $script:logTail = ''
    $logPath = Join-Path $env:LOCALAPPDATA 'ax\host.log'
    if (Test-Path -LiteralPath $logPath) {
        try { $script:logTail = (Get-Content -LiteralPath $logPath -Tail 40 -ErrorAction Stop) -join "`n" } catch { $script:logTail = '' }
    }
    $configPath = Join-Path $env:LOCALAPPDATA 'ax\server.json'
    if (!(Test-Path -LiteralPath $configPath)) { return Reply $false 'host configuration is absent; redeploy from the owner machine' }
    try { $config = Get-Content -LiteralPath $configPath -Raw | ConvertFrom-Json } catch { return Reply $false 'host configuration is unreadable' }
    $state = [string]$config.state_directory
    if ([string]::IsNullOrWhiteSpace($state)) { return Reply $false 'host configuration has no state directory' }
    $readinessPath = Join-Path $state 'exec\readiness.json'
    if (!(Test-Path -LiteralPath $readinessPath)) { return Reply $false 'the Windows host has not reported an Exec runtime' }
    try { $record = Get-Content -LiteralPath $readinessPath -Raw | ConvertFrom-Json } catch { return Reply $false 'the Exec readiness record is unreadable' }
    if ($record.ready -ne $true) { return Reply $false 'the Windows host reported its Exec runtime not ready' }
    $hostProcess = Get-Process -Id ([int]$record.server_pid) -ErrorAction SilentlyContinue
    if (!$hostProcess) { return Reply $false 'the recorded Windows host process is not running' }
    if ([long]$record.server_started_at_ms -le 0) { return Reply $false 'the readiness record has no verified host creation time' }
    $started = Get-ProcessCreationMs ([int]$record.server_pid)
    if ($null -eq $started) { return Reply $false 'cannot verify the Windows host process start time' }
    if ([Math]::Abs($started - [long]$record.server_started_at_ms) -gt 2000) { return Reply $false 'the recorded host process identity no longer matches' }
    # The routing record is written separately after the peer surface activates;
    # a just-started host may answer ready before address.json exists, so the
    # caller polls. A stale record from a previous process is not selected: the
    # host clears it at startup and the credential expiry never matches a fresh
    # deployment's credential.
    $address = $null
    $addressPath = Join-Path $state 'address.json'
    if (Test-Path -LiteralPath $addressPath) {
        try { $address = Get-Content -LiteralPath $addressPath -Raw | ConvertFrom-Json } catch { $address = $null }
    }
    # Readiness is not the same as a routable host: address.json appears after
    # the peer surface activates. Keep polling in this session until the
    # address names this very process, so the caller's single wait cannot end
    # on a half-started host.
    if ($null -eq $address -or [string]$address.node_id -ne [string]$record.node_id) {
        return Reply $false 'the Windows host has not published its routing address'
    }
    return Reply $true '' @{ node_id = [string]$record.node_id; target_id = [string]$record.target_id; account_alias = [string]$record.account_alias; ax_version = [string]$record.ax_version; provider = [string]$record.provider; default_cwd = [string]$record.default_cwd; address = $address }
}
# One SSH session spans the whole startup budget: the probe loops locally
# rather than paying a new transport and PowerShell start every 300 ms.
$deadline = [DateTime]::UtcNow.AddMilliseconds(__WAIT_MS__)
while ($true) {
    $probe = Invoke-Probe
    if ($probe.ready -eq $true -or [DateTime]::UtcNow -ge $deadline) { break }
    Start-Sleep -Milliseconds 300
}
$probe | ConvertTo-Json -Compress
"#
    .replace("__WAIT_MS__", &wait_ms.to_string())
}

#[cfg(unix)]
pub(super) async fn windows_exec_readiness(
    connection: &SshConnection,
    wait_ms: u64,
) -> Result<Value> {
    let reply = ssh(
        connection,
        &powershell(&windows_exec_readiness_script(wait_ms)),
        None,
    )
    .await?;
    if reply.code != Some(0) {
        return Err(ssh_error(&reply));
    }
    serde_json::from_slice(&reply.stdout)
        .map_err(|_| Error::usage("Windows Exec readiness probe returned unexpected output"))
}
