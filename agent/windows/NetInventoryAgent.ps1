<#
.SYNOPSIS
  NetInventory agent for Windows. Collects hardware specs and installed software
  and sends them to the NetInventory server.

.DESCRIPTION
  Reads settings from C:\ProgramData\NetInventory\config.json:
     { "server": "http://192.168.1.10:8080", "token": "xxxx" }
  or from -Server / -Token parameters.
  Use -OutFile to only write the JSON locally (no server needed).
  Use -ComputerName to collect from ANOTHER Windows machine over WMI (DCOM, then WinRM)
  without installing anything there. Credentials: -Credential, or the environment
  variables NETINV_REMOTE_USER / NETINV_REMOTE_PASS (used by the server's web scan).
  Works on Windows PowerShell 5.1 (Windows 7 SP1+/Server 2008 R2+) and PowerShell 7.
#>
[CmdletBinding()]
param(
    [string]$Server,
    [string]$Token,
    [string]$OutFile,
    [string]$ComputerName,
    [System.Management.Automation.PSCredential]$Credential,
    [string]$ConfigPath = "$env:ProgramData\NetInventory\config.json"
)

$ErrorActionPreference = 'SilentlyContinue'
$AgentVersion = '1.1.0'
$LogFile = "$env:ProgramData\NetInventory\agent.log"

function Write-Log([string]$msg) {
    try {
        $dir = Split-Path $LogFile
        if (-not (Test-Path $dir)) { New-Item -ItemType Directory -Path $dir -Force | Out-Null }
        if ((Test-Path $LogFile) -and (Get-Item $LogFile).Length -gt 1MB) { Remove-Item $LogFile -Force }
        Add-Content -Path $LogFile -Value ("{0}  {1}" -f (Get-Date -Format s), $msg) -Encoding UTF8
    } catch {}
    Write-Verbose $msg
}

function Get-Cim([string]$Class, [string]$Namespace = 'root\cimv2', [string]$Filter) {
    $p = @{ ClassName = $Class; Namespace = $Namespace; ErrorAction = 'SilentlyContinue' }
    if ($Filter) { $p.Filter = $Filter }
    if ($script:CimSession) { return @(Get-CimInstance @p -CimSession $script:CimSession) }
    if (Get-Command Get-CimInstance -ErrorAction SilentlyContinue) { return @(Get-CimInstance @p) }
    $w = @{ Class = $Class; Namespace = $Namespace; ErrorAction = 'SilentlyContinue' }
    if ($Filter) { $w.Filter = $Filter }
    return @(Get-WmiObject @w)
}

function To-Iso($d) {
    if (-not $d) { return $null }
    if ($d -is [string]) {
        try { $d = [Management.ManagementDateTimeConverter]::ToDateTime($d) } catch { return $null }
    }
    return ([datetime]$d).ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ')
}

function Clean([object]$s) {
    if ($null -eq $s) { return $null }
    $t = ([string]$s).Trim()
    if ($t -eq '' -or $t -match '^(To be filled|Default string|System Serial Number|None|0+)$') { return $null }
    return $t
}

function GB($bytes) { if ($bytes) { [math]::Round([double]$bytes / 1GB, 1) } else { $null } }

# ---------------------------------------------------- remote (agentless) ---
$Remote = [bool]$ComputerName
$script:CimSession = $null
if ($Remote) {
    $cred = $Credential
    if (-not $cred -and $env:NETINV_REMOTE_USER) {
        $sec = ConvertTo-SecureString $env:NETINV_REMOTE_PASS -AsPlainText -Force
        $cred = New-Object Management.Automation.PSCredential($env:NETINV_REMOTE_USER, $sec)
    }
    $errs = @()
    foreach ($proto in 'Dcom', 'Wsman') {
        try {
            $sp = @{ ComputerName = $ComputerName; SessionOption = (New-CimSessionOption -Protocol $proto)
                     OperationTimeoutSec = 60; ErrorAction = 'Stop' }
            if ($cred) { $sp.Credential = $cred }
            $script:CimSession = New-CimSession @sp
            $null = Get-CimInstance -CimSession $script:CimSession -ClassName Win32_OperatingSystem -ErrorAction Stop
            break
        } catch {
            $errs += "${proto}: $($_.Exception.Message.Trim())"
            if ($script:CimSession) { Remove-CimSession $script:CimSession; $script:CimSession = $null }
        }
    }
    if (-not $script:CimSession) {
        Write-Output ("ERROR: connect $ComputerName failed - " + ($errs -join ' | '))
        exit 3
    }
}

$HKLM = [uint32]2147483650
$HKU = [uint32]2147483651
function Invoke-Reg([string]$Method, [hashtable]$Arguments) {
    Invoke-CimMethod -CimSession $script:CimSession -Namespace 'root\default' -ClassName StdRegProv -MethodName $Method -Arguments $Arguments
}
function Get-RegStr($Hive, [string]$Key, [string]$Name) {
    (Invoke-Reg GetStringValue @{ hDefKey = $Hive; sSubKeyName = $Key; sValueName = $Name }).sValue
}
function Get-RegDword($Hive, [string]$Key, [string]$Name) {
    (Invoke-Reg GetDWORDValue @{ hDefKey = $Hive; sSubKeyName = $Key; sValueName = $Name }).uValue
}
function Get-RegKeys($Hive, [string]$Key) {
    @((Invoke-Reg EnumKey @{ hDefKey = $Hive; sSubKeyName = $Key }).sNames | Where-Object { $_ })
}

# --------------------------------------------------------------- collect ---
$cs   = Get-Cim Win32_ComputerSystem | Select-Object -First 1
$os   = Get-Cim Win32_OperatingSystem | Select-Object -First 1
$bios = Get-Cim Win32_BIOS | Select-Object -First 1
$prod = Get-Cim Win32_ComputerSystemProduct | Select-Object -First 1
$board = Get-Cim Win32_BaseBoard | Select-Object -First 1
$HostName = if ($Remote -and $cs.Name) { [string]$cs.Name } else { $env:COMPUTERNAME }

$machineId = Clean $prod.UUID
if (-not $machineId -or $machineId -match '^(F|0|-)+$') { $machineId = "$HostName-$(Clean $bios.SerialNumber)" }

if ($Remote) {
    $cv = 'SOFTWARE\Microsoft\Windows NT\CurrentVersion'
    $displayVersion = Get-RegStr $HKLM $cv 'DisplayVersion'
    if (-not $displayVersion) { $displayVersion = Get-RegStr $HKLM $cv 'ReleaseId' }
    $ubr = Get-RegDword $HKLM $cv 'UBR'
} else {
    $displayVersion = (Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion').DisplayVersion
    if (-not $displayVersion) { $displayVersion = (Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion').ReleaseId }
    $ubr = (Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion').UBR
}
$osName = [string]$os.Caption
# Windows 11 still reports 'Windows 10' in some places; fix using build number
if ($osName -match 'Windows 10' -and [int]$os.BuildNumber -ge 22000) { $osName = $osName -replace 'Windows 10', 'Windows 11' }

$cpu = foreach ($p in Get-Cim Win32_Processor) {
    [ordered]@{ name = (Clean $p.Name); cores = $p.NumberOfCores; threads = $p.NumberOfLogicalProcessors; max_mhz = $p.MaxClockSpeed }
}

$modules = foreach ($m in Get-Cim Win32_PhysicalMemory) {
    [ordered]@{ slot = (Clean $m.DeviceLocator); capacity_gb = (GB $m.Capacity); speed = $m.Speed
                manufacturer = (Clean $m.Manufacturer); part = (Clean $m.PartNumber) }
}

# Physical disks: prefer Storage module (gives SSD/HDD + health), fall back to Win32_DiskDrive
$disks = @()
$pd = Get-Cim MSFT_PhysicalDisk 'root\Microsoft\Windows\Storage'
if ($pd.Count -gt 0) {
    $mediaMap = @{ 0 = 'Unknown'; 3 = 'HDD'; 4 = 'SSD'; 5 = 'SCM' }
    $busMap = @{ 1 = 'SCSI'; 3 = 'ATA'; 7 = 'USB'; 8 = 'RAID'; 10 = 'SAS'; 11 = 'SATA'; 12 = 'SD'; 17 = 'NVMe' }
    $healthMap = @{ 0 = 'Healthy'; 1 = 'Warning'; 2 = 'Unhealthy'; 5 = 'Unknown' }
    foreach ($d in $pd) {
        $media = $mediaMap[[int]$d.MediaType]
        if ([int]$d.BusType -eq 17) { $media = 'SSD' }
        $disks += [ordered]@{ model = (Clean $d.FriendlyName); size_gb = (GB $d.Size); media = $media
                              bus = $busMap[[int]$d.BusType]; health = $healthMap[[int]$d.HealthStatus]; serial = (Clean $d.SerialNumber) }
    }
} else {
    $smart = @{}
    foreach ($s in Get-Cim MSStorageDriver_FailurePredictStatus 'root\wmi') { $smart[$s.InstanceName] = $s.PredictFailure }
    foreach ($d in Get-Cim Win32_DiskDrive) {
        $media = if ($d.Model -match 'SSD|NVMe') { 'SSD' } else { 'HDD' }
        $disks += [ordered]@{ model = (Clean $d.Model); size_gb = (GB $d.Size); media = $media; bus = $d.InterfaceType
                              health = $(if ($d.Status -eq 'OK') { 'Healthy' } else { $d.Status }); serial = (Clean $d.SerialNumber) }
    }
}

$volumes = foreach ($v in Get-Cim Win32_LogicalDisk -Filter 'DriveType=3') {
    [ordered]@{ name = $v.DeviceID; fs = $v.FileSystem; size_gb = (GB $v.Size); free_gb = (GB $v.FreeSpace) }
}

$gpu = foreach ($g in Get-Cim Win32_VideoController) {
    $ram = $null
    if ($g.AdapterRAM -and $g.AdapterRAM -gt 0) { $ram = [math]::Round([double]$g.AdapterRAM / 1MB) }
    [ordered]@{ name = (Clean $g.Name); ram_mb = $ram; driver = $g.DriverVersion }
}

$network = foreach ($n in Get-Cim Win32_NetworkAdapterConfiguration -Filter 'IPEnabled=True') {
    $v4 = @($n.IPAddress | Where-Object { $_ -match '^\d+\.\d+\.\d+\.\d+$' -and $_ -notmatch '^169\.254\.' })
    if ($v4.Count -eq 0) { continue }
    [ordered]@{ name = $n.Description; mac = $n.MACAddress; ipv4 = $v4
                gateway = (@($n.DefaultIPGateway) -join ', '); dhcp = [bool]$n.DHCPEnabled }
}

$monitors = foreach ($m in Get-Cim WmiMonitorID 'root\wmi') {
    $dec = { param($a) if ($a) { (-join ($a | Where-Object { $_ -ne 0 } | ForEach-Object { [char]$_ })).Trim() } }
    [ordered]@{ manufacturer = (& $dec $m.ManufacturerName); model = (& $dec $m.UserFriendlyName); serial = (& $dec $m.SerialNumberID) }
}

$printers = foreach ($p in Get-Cim Win32_Printer) {
    if ($p.Name -match 'Microsoft (Print to PDF|XPS)|OneNote|Fax') { continue }
    [ordered]@{ name = $p.Name; port = $p.PortName }
}

$antivirus = $null   # SecurityCenter2 exists only on workstations
if ($os.ProductType -eq 1) {
    $antivirus = @(foreach ($a in Get-Cim AntiVirusProduct 'root\SecurityCenter2') {
        $state = '{0:X6}' -f [int]$a.productState
        [ordered]@{ name = $a.displayName; enabled = ($state.Substring(2, 2) -in @('10', '11')); up_to_date = ($state.Substring(4, 2) -eq '00') }
    })
}

$lastHotfix = Get-Cim Win32_QuickFixEngineering | Where-Object { $_.InstalledOn } |
    Sort-Object { try { [datetime]$_.InstalledOn } catch { [datetime]::MinValue } } -Descending | Select-Object -First 1
$lastHotfixText = if ($lastHotfix) { "$($lastHotfix.HotFixID) ($(([datetime]$lastHotfix.InstalledOn).ToString('yyyy-MM-dd')))" } else { $null }

# ------------------------------------------------------- installed software ---
$seen = @{}
if ($Remote) {
    $uk = 'SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall'
    $rk = @(@($HKLM, $uk), @($HKLM, 'SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall'))
    foreach ($sid in Get-RegKeys $HKU '') {
        if ($sid -match '^S-1-5-21-[\d-]+$') { $rk += , @($HKU, "$sid\$uk") }
    }
    $software = foreach ($r in $rk) {
        foreach ($sub in Get-RegKeys $r[0] $r[1]) {
            $k = "$($r[1])\$sub"
            $name = Get-RegStr $r[0] $k 'DisplayName'
            if (-not $name) { continue }
            if ((Get-RegDword $r[0] $k 'SystemComponent') -eq 1) { continue }
            if (Get-RegStr $r[0] $k 'ParentKeyName') { continue }
            if ((Get-RegStr $r[0] $k 'ReleaseType') -match 'Update|Hotfix') { continue }
            $ver = Get-RegStr $r[0] $k 'DisplayVersion'
            $key = "$name|$ver"
            if ($seen.ContainsKey($key)) { continue }
            $seen[$key] = 1
            $date = $null
            if ((Get-RegStr $r[0] $k 'InstallDate') -match '^(\d{4})(\d{2})(\d{2})$') { $date = "$($Matches[1])-$($Matches[2])-$($Matches[3])" }
            [ordered]@{ name = ([string]$name).Trim(); version = $ver; publisher = (Get-RegStr $r[0] $k 'Publisher'); install_date = $date }
        }
    }
} else {
$roots = @('HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall',
           'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall')
# per-user installs (Chrome/Zoom/Teams often install per user) - loaded user hives
foreach ($h in Get-ChildItem 'Registry::HKEY_USERS' | Where-Object { $_.PSChildName -match '^S-1-5-21-[\d-]+$' }) {
    $roots += "Registry::HKEY_USERS\$($h.PSChildName)\Software\Microsoft\Windows\CurrentVersion\Uninstall"
}
$software = foreach ($root in $roots) {
    foreach ($k in Get-ChildItem $root -ErrorAction SilentlyContinue) {
        $p = Get-ItemProperty $k.PSPath -ErrorAction SilentlyContinue
        if (-not $p.DisplayName -or $p.SystemComponent -eq 1 -or $p.ParentKeyName -or $p.ReleaseType -match 'Update|Hotfix') { continue }
        $key = "$($p.DisplayName)|$($p.DisplayVersion)"
        if ($seen.ContainsKey($key)) { continue }
        $seen[$key] = 1
        $date = $null
        if ($p.InstallDate -match '^(\d{4})(\d{2})(\d{2})$') { $date = "$($Matches[1])-$($Matches[2])-$($Matches[3])" }
        [ordered]@{ name = ([string]$p.DisplayName).Trim(); version = $p.DisplayVersion; publisher = $p.Publisher; install_date = $date }
    }
}
}

$report = [ordered]@{
    agent_version = $AgentVersion
    machine_id    = $machineId
    hostname      = $HostName
    collection    = $(if ($Remote) { 'wmi' } else { 'agent' })
    scanned_ip    = $(if ($Remote) { $ComputerName } else { $null })
    domain        = $cs.Domain
    logged_user   = $cs.UserName
    collected_at  = (Get-Date).ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ')
    os = [ordered]@{ name = $osName; version = $displayVersion; build = "$($os.BuildNumber).$ubr"; arch = $os.OSArchitecture
                     install_date = (To-Iso $os.InstallDate); last_boot = (To-Iso $os.LastBootUpTime) }
    system = [ordered]@{ manufacturer = (Clean $cs.Manufacturer); model = (Clean $cs.Model); serial = (Clean $bios.SerialNumber)
                         bios_version = (Clean $bios.SMBIOSBIOSVersion); board = (Clean "$($board.Manufacturer) $($board.Product)") }
    cpu       = @($cpu)
    memory    = [ordered]@{ total_gb = (GB $cs.TotalPhysicalMemory); modules = @($modules) }
    disks     = @($disks)
    volumes   = @($volumes)
    gpu       = @($gpu)
    network   = @($network)
    monitors  = @($monitors)
    printers  = @($printers)
    antivirus = $antivirus
    last_hotfix = $lastHotfixText
    software  = @($software | Sort-Object { $_.name })
}

$json = $report | ConvertTo-Json -Depth 6 -Compress

if ($OutFile) {
    [IO.File]::WriteAllText($OutFile, $json, (New-Object Text.UTF8Encoding $false))
    Write-Output "Saved report to $OutFile"
    if (-not $Server) { return }
}

# ------------------------------------------------------------------ send ---
if ((-not $Server -or -not $Token) -and (Test-Path $ConfigPath)) {
    $cfg = Get-Content $ConfigPath -Raw -Encoding UTF8 | ConvertFrom-Json
    if (-not $Server) { $Server = $cfg.server }
    if (-not $Token)  { $Token = $cfg.token }
}
if (-not $Server -or -not $Token) {
    Write-Log 'ERROR: no server/token configured'
    Write-Error "ไม่พบการตั้งค่า server/token (ระบุ -Server และ -Token หรือสร้าง $ConfigPath)"
    exit 2
}

try { [Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor 3072 } catch {}
$body = [Text.Encoding]::UTF8.GetBytes($json)
$uri = $Server.TrimEnd('/') + '/api/report'
$ok = $false
foreach ($attempt in 1..3) {
    try {
        $res = Invoke-RestMethod -Uri $uri -Method Post -Body $body -ContentType 'application/json; charset=utf-8' `
                                 -Headers @{ 'X-Agent-Token' = $Token } -TimeoutSec 60 -UseBasicParsing
        Write-Log "OK sent to $uri (ip=$($res.ip), changes=$($res.changes), software=$($report.software.Count))"
        Write-Output "ส่งข้อมูลสำเร็จ: $($report.hostname) -> $uri"
        $ok = $true
        break
    } catch {
        Write-Log "attempt $attempt failed: $($_.Exception.Message)"
        Start-Sleep -Seconds (15 * $attempt)
    }
}
if (-not $ok) { exit 1 }
