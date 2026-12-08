# Builds (if needed) and installs Secure Wipe for the current user.
# Same as double-clicking SecureWipe.exe and choosing Yes. No admin rights needed.
$ErrorActionPreference = 'Stop'
$exe = Join-Path $PSScriptRoot 'bin\SecureWipe.exe'
if (-not (Test-Path $exe)) { & (Join-Path $PSScriptRoot 'build.ps1') }
$p = Start-Process $exe -ArgumentList '--install', '--silent' -Wait -PassThru
if ($p.ExitCode -ne 0) { throw "Install failed (exit $($p.ExitCode))" }
Write-Host "Installed. Right-click any file or folder in Explorer and choose 'Secure Wipe'."
Write-Host "(On Windows 11 it is under 'Show more options'.)"
