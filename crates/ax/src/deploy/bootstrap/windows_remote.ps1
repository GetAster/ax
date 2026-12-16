$ErrorActionPreference = 'Stop'
$binary = __BINARY__
$arguments = 'deploy __OPERATION__ --marker __MARKER__ --user'
$readStdin = __READ__
$payloadBytes = $null
if ($readStdin) {
    $stream = [Console]::OpenStandardInput()
    $memory = New-Object System.IO.MemoryStream
    $stream.CopyTo($memory)
    $payloadBytes = $memory.ToArray()
}
$info = New-Object System.Diagnostics.ProcessStartInfo
$info.FileName = $binary
$info.Arguments = $arguments
$info.UseShellExecute = $false
$info.RedirectStandardInput = $true
$info.RedirectStandardOutput = $true
$info.RedirectStandardError = $true
$process = [System.Diagnostics.Process]::Start($info)
try {
    if ($null -ne $payloadBytes) {
        $process.StandardInput.BaseStream.Write($payloadBytes, 0, $payloadBytes.Length)
        $process.StandardInput.BaseStream.Flush()
    }
    $process.StandardInput.Close()
    # Read both pipes concurrently. A child that fills the stderr pipe before
    # it closes stdout would otherwise block the child while this process
    # waits for stdout EOF, until the SSH deadline.
    $outputTask = $process.StandardOutput.ReadToEndAsync()
    $errorTask = $process.StandardError.ReadToEndAsync()
    $process.WaitForExit()
    $stdout = $outputTask.Result
    $stderr = $errorTask.Result
    [Console]::Out.Write($stdout)
    [Console]::Error.Write($stderr)
    exit $process.ExitCode
} finally {
    $process.Dispose()
}
