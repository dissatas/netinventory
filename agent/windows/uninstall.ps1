# Removes the NetInventory agent: scheduled task, config and (unless -KeepFiles) program files.
# Run as Administrator.
param([switch]$KeepFiles)
$ErrorActionPreference = 'SilentlyContinue'
if (Get-Command Unregister-ScheduledTask) {
    Unregister-ScheduledTask -TaskName 'NetInventory Agent' -Confirm:$false
}
schtasks /Delete /TN 'NetInventory Agent' /F 2>$null | Out-Null
schtasks /Delete /TN 'NetInventory Agent (startup)' /F 2>$null | Out-Null
Remove-Item (Join-Path $env:ProgramData 'NetInventory') -Recurse -Force
if (-not $KeepFiles) { Remove-Item (Join-Path $env:ProgramFiles 'NetInventory') -Recurse -Force }
Write-Host 'ถอนการติดตั้ง NetInventory Agent แล้ว'
