# Installs SecureWipe for the current user and adds "Secure Wipe" to the Explorer
# right-click menu for files and folders. No admin rights needed.
$ErrorActionPreference = 'Stop'
$src = Join-Path $PSScriptRoot 'bin\SecureWipe.exe'
if (-not (Test-Path $src)) { & (Join-Path $PSScriptRoot 'build.ps1') }

$dest = Join-Path $env:LOCALAPPDATA 'Programs\SecureWipe'
New-Item -ItemType Directory -Force $dest | Out-Null
Copy-Item $src $dest -Force
$exe = Join-Path $dest 'SecureWipe.exe'

foreach ($cls in '*', 'Directory') {
    $key = "HKCU:\Software\Classes\$cls\shell\SecureWipe"
    # -LiteralPath everywhere: the '*' key name must not be treated as a wildcard.
    if (-not (Test-Path -LiteralPath $key)) { New-Item -Path $key -Force | Out-Null }
    Set-ItemProperty -LiteralPath $key -Name '(default)' -Value 'Secure Wipe'
    Set-ItemProperty -LiteralPath $key -Name 'Icon' -Value '%SystemRoot%\System32\shell32.dll,31'
    Set-ItemProperty -LiteralPath $key -Name 'MultiSelectModel' -Value 'Player'   # keep it visible with many items selected
    Set-ItemProperty -LiteralPath $key -Name 'Position' -Value 'Bottom'
    if (-not (Test-Path -LiteralPath "$key\command")) { New-Item -Path "$key\command" -Force | Out-Null }
    Set-ItemProperty -LiteralPath "$key\command" -Name '(default)' -Value "`"$exe`" `"%1`""
}
Write-Host "Installed to $exe"
Write-Host "Right-click any file or folder in Explorer and choose 'Secure Wipe'."
Write-Host "(On Windows 11 it is under 'Show more options'.)"
