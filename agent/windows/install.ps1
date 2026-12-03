<#
.SYNOPSIS
  Installs the NetInventory agent: copies files to C:\Program Files\NetInventory,
  writes config to C:\ProgramData\NetInventory and registers a scheduled task
  (runs as SYSTEM at startup and every 4 hours), then sends the first report.
  Must run as Administrator.
.EXAMPLE
  powershell -ExecutionPolicy Bypass -File install.ps1 -Server http://192.168.1.10:8080 -Token abc123
#>
param(
    [Parameter(Mandatory = $true)][string]$Server,
    [Parameter(Mandatory = $true)][string]$Token,
    [int]$IntervalHours = 4,
    [string]$SourceDir,
    [switch]$NoCopy
)
$ErrorActionPreference = 'Stop'
# $PSScriptRoot is empty inside param() defaults on Windows PowerShell 5.1
if (-not $SourceDir) { $SourceDir = Split-Path -Parent $MyInvocation.MyCommand.Path }

$principal = New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())
if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    throw 'ต้องรันด้วยสิทธิ์ Administrator'
}

$InstallDir = Join-Path $env:ProgramFiles 'NetInventory'
$DataDir = Join-Path $env:ProgramData 'NetInventory'
New-Item -ItemType Directory -Force -Path $InstallDir, $DataDir | Out-Null

if (-not $NoCopy) {
    Copy-Item (Join-Path $SourceDir 'NetInventoryAgent.ps1') $InstallDir -Force
}
$agent = Join-Path $InstallDir 'NetInventoryAgent.ps1'

$cfg = [ordered]@{ server = $Server.TrimEnd('/'); token = $Token } | ConvertTo-Json
[IO.File]::WriteAllText((Join-Path $DataDir 'config.json'), $cfg, (New-Object Text.UTF8Encoding $false))
# config holds the token: only SYSTEM and Administrators may read it
icacls $DataDir /inheritance:r /grant:r 'SYSTEM:(OI)(CI)F' 'Administrators:(OI)(CI)F' | Out-Null

$taskName = 'NetInventory Agent'
$psArgs = "-NoProfile -NonInteractive -ExecutionPolicy Bypass -WindowStyle Hidden -File `"$agent`""

if (Get-Command Register-ScheduledTask -ErrorAction SilentlyContinue) {
    Unregister-ScheduledTask -TaskName $taskName -Confirm:$false -ErrorAction SilentlyContinue
    $action = New-ScheduledTaskAction -Execute 'powershell.exe' -Argument $psArgs
    $t1 = New-ScheduledTaskTrigger -AtStartup
    $t1.Delay = 'PT5M'
    $t2 = New-ScheduledTaskTrigger -Once -At (Get-Date).AddMinutes(10) `
            -RepetitionInterval (New-TimeSpan -Hours $IntervalHours) -RepetitionDuration (New-TimeSpan -Days 3650)
    $settings = New-ScheduledTaskSettingsSet -StartWhenAvailable -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries `
                  -ExecutionTimeLimit (New-TimeSpan -Minutes 30) -MultipleInstances IgnoreNew
    $sys = New-ScheduledTaskPrincipal -UserId 'SYSTEM' -LogonType ServiceAccount -RunLevel Highest
    Register-ScheduledTask -TaskName $taskName -Action $action -Trigger $t1, $t2 -Settings $settings -Principal $sys `
        -Description 'ส่งข้อมูล spec และ software ของเครื่องไปยัง NetInventory server' | Out-Null
} else {
    # Windows 7 / Server 2008 R2
    schtasks /Delete /TN "$taskName" /F 2>$null | Out-Null
    schtasks /Delete /TN "$taskName (startup)" /F 2>$null | Out-Null
    schtasks /Create /TN "$taskName" /RU SYSTEM /RL HIGHEST /SC HOURLY /MO $IntervalHours /TR "powershell.exe $psArgs" /F | Out-Null
    schtasks /Create /TN "$taskName (startup)" /RU SYSTEM /RL HIGHEST /SC ONSTART /DELAY 0005:00 /TR "powershell.exe $psArgs" /F | Out-Null
}

Write-Host 'ติดตั้ง NetInventory Agent เรียบร้อย กำลังส่งข้อมูลครั้งแรก...'
& powershell.exe -NoProfile -ExecutionPolicy Bypass -File $agent
