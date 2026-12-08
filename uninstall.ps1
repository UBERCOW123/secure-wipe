# Removes the "Secure Wipe" menu entry and the installed program.
$exe = Join-Path $PSScriptRoot 'bin\SecureWipe.exe'
if (-not (Test-Path $exe)) { & (Join-Path $PSScriptRoot 'build.ps1') }
Start-Process $exe -ArgumentList '--uninstall', '--silent' -Wait
Write-Host "Secure Wipe removed."
