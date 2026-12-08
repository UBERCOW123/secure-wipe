# Removes the "Secure Wipe" menu entry and the installed program.
foreach ($cls in '*', 'Directory') {
    Remove-Item -LiteralPath "HKCU:\Software\Classes\$cls\shell\SecureWipe" -Recurse -Force -ErrorAction SilentlyContinue
}
Remove-Item -Path (Join-Path $env:LOCALAPPDATA 'Programs\SecureWipe') -Recurse -Force -ErrorAction SilentlyContinue
Write-Host "Secure Wipe removed."
