#Requires -Version 7.3
<#
.SYNOPSIS
Optional Windows wrapper that runs scripts\safebrowse.py with a verified native Python.

.DESCRIPTION
The primary interface is native Windows Python run directly, for example:

    & 'C:\path\to\python.exe' 'C:\path\to\SafeBrowse\scripts\safebrowse.py' run --fresh

This wrapper only finds a suitable interpreter, forwards every argument
unchanged and exits with Python's exit status. It never falls back to Bash,
WSL, docker compose or another launcher.

Interpreter selection:
  1. SAFEBROWSE_PYTHON, if set: the absolute path of python.exe (only this is tried).
  2. PEP 514 registrations for PythonCore 3.12+ (HKCU, then HKLM), newest first.
  3. python.exe in each PATH directory.
Reparse points, including the App Execution Aliases in WindowsApps that can
open the Microsoft Store or install a runtime, are skipped without being run.
Each other candidate is run once in isolated mode to confirm it is native
64-bit Windows CPython 3.12 or newer.

Exit status: Python's status, or 3 if the wrapper could not start the launcher.

When the wrapper's stdin, stdout or stderr is redirected (for example captured
by another program), Python's bytes pass through unchanged; no encoding or line
ending translation is applied. A PowerShell caller that stores the output in a
variable gets PowerShell's own decoding instead. A bare --% argument is the
PowerShell stop-parsing token and is consumed before this script runs.
#>

Set-StrictMode -Version 3.0
$ErrorActionPreference = 'Stop'
# Pass each argument as one argv entry, with embedded quotes escaped (PowerShell 7.3+).
$PSNativeCommandArgumentPassing = 'Standard'
$PSNativeCommandUseErrorActionPreference = $false
$forward = @($args)

function Stop-Wrapper([string] $Message) {
    [Console]::Error.WriteLine("safebrowse.ps1: $Message")
    exit 3
}

$entry = [IO.Path]::Join($PSScriptRoot, 'scripts', 'safebrowse.py')
if (-not [IO.File]::Exists($entry)) {
    Stop-Wrapper ("$entry was not found, so this checkout is incomplete. Windows launching needs the shared " +
        "Python launcher (scripts\safebrowse.py); clone SafeBrowse again into a private directory. This wrapper " +
        "does not fall back to Bash, WSL or docker compose.")
}

function Test-Python([string] $Path) {
    if (-not $Path -or -not [IO.Path]::IsPathFullyQualified($Path)) { return $null }
    $file = [IO.FileInfo]::new($Path)
    if (-not $file.Exists -or ($file.Attributes -band [IO.FileAttributes]::ReparsePoint)) { return $null }
    $info = [Diagnostics.ProcessStartInfo]::new($file.FullName)
    foreach ($argument in '-I', '-c', 'import struct, sys; print(sys.platform, sys.implementation.name, *sys.version_info[:2], struct.calcsize("P") * 8)') {
        $info.ArgumentList.Add($argument)
    }
    $info.UseShellExecute = $false
    $info.CreateNoWindow = $true
    $info.RedirectStandardInput = $true
    $info.RedirectStandardOutput = $true
    $info.RedirectStandardError = $true
    try { $process = [Diagnostics.Process]::Start($info) } catch { return $null }
    try {
        $process.StandardInput.Close()
        $output = $process.StandardOutput.ReadToEndAsync()
        $null = $process.StandardError.ReadToEndAsync()
        if (-not $process.WaitForExit(15000)) { $process.Kill($true); return $null }
        $fields = $output.Result.Trim() -split ' '
        if ($process.ExitCode -eq 0 -and $fields.Count -eq 5 -and $fields[0] -eq 'win32' -and
            $fields[1] -eq 'cpython' -and $fields[2] -eq '3' -and $fields[3] -match '^[0-9]{1,3}$' -and
            [int]$fields[3] -ge 12 -and $fields[4] -eq '64') {
            return $file.FullName
        }
    } finally {
        $process.Dispose()
    }
    return $null
}

function Get-PythonCandidates {
    if ($env:SAFEBROWSE_PYTHON) { return @($env:SAFEBROWSE_PYTHON) }
    $registered = foreach ($hive in 'HKCU:\Software\Python\PythonCore', 'HKLM:\Software\Python\PythonCore') {
        if (-not (Test-Path -LiteralPath $hive)) { continue }
        foreach ($key in Get-ChildItem -LiteralPath $hive -ErrorAction SilentlyContinue) {
            if ($key.PSChildName -notmatch '^3\.(\d+)(-64|-arm64)?$' -or [int]$Matches[1] -lt 12) { continue }
            $minor = [int]$Matches[1]
            $install = Get-ItemProperty -LiteralPath ([IO.Path]::Join($key.PSPath, 'InstallPath')) -ErrorAction SilentlyContinue
            if (-not $install) { continue }
            if ($install.PSObject.Properties['ExecutablePath']) {
                [pscustomobject]@{ Minor = $minor; Path = $install.ExecutablePath }
            } elseif ($install.PSObject.Properties['(default)']) {
                [pscustomobject]@{ Minor = $minor; Path = [IO.Path]::Join($install.'(default)', 'python.exe') }
            }
        }
    }
    @($registered | Sort-Object -Property Minor -Descending -Stable | ForEach-Object Path)
    foreach ($directory in ($env:PATH -split ';')) {
        if ($directory) { [IO.Path]::Join($directory, 'python.exe') }
    }
}

$python = $null
foreach ($candidate in Get-PythonCandidates) {
    $python = Test-Python $candidate
    if ($python) { break }
}
if (-not $python) {
    $source = if ($env:SAFEBROWSE_PYTHON) { "SAFEBROWSE_PYTHON ($env:SAFEBROWSE_PYTHON) is not" } else { 'no registered or PATH python.exe is' }
    Stop-Wrapper ("$source a usable 64-bit Windows CPython 3.12+. Install 64-bit Python 3.12 or newer (for example from " +
        "python.org), or set SAFEBROWSE_PYTHON to the absolute path of python.exe. App Execution Aliases are not used.")
}

& $python $entry @forward
exit $LASTEXITCODE
