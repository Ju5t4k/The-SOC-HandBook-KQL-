<#
.SYNOPSIS
    Windows triage snapshot for Defender for Endpoint Live Response.

.DESCRIPTION
    Collects what the built-in Live Response commands don't show, or show one item at a time, into one zip:
      processes with command lines, owners, parents and hashes; TCP/UDP endpoints with the owning process; DNS cache;
      services; scheduled tasks with their actions; machine and per-user autoruns (including the user hives under
      HKEY_USERS, which Live Response's HKEY_CURRENT_USER does not reach); RunMRU and TypedPaths (ClickFix paste proof);
      COM hijacks in user hives; WMI event subscriptions; startup folders; local accounts and administrators; Defender
      exclusions; forced browser extensions and installed extensions; PowerShell PSReadLine history; recent files in
      user-writable folders with hashes and Mark-of-the-Web; remote support tool logs (AnyDesk, TeamViewer); hosts file.

    Read-only apart from writing the output folder and zip. Nothing is deleted or changed.
    Runs as SYSTEM under Live Response. Windows PowerShell 5.1 compatible.

    Handbook: docs/live-response.md

.PARAMETER OutDir
    Folder for the output. Default: C:\ProgramData\IR-Triage

.PARAMETER RecentDays
    How far back the recent-files sweep looks, by last write time. Default: 14

.PARAMETER ExtraPaths
    Comma-separated folders to add to the recent-files sweep, e.g. C:\inetpub\wwwroot,D:\Sites

.PARAMETER EventLogs
    Also export the PowerShell, Task Scheduler, Defender, WMI, BITS, RDP and System logs (.evtx). Adds size and time.

.PARAMETER CopyOfflineHives
    Copy NTUSER.DAT for profiles that are not logged on, for offline parsing. Loaded hives are read live instead.

.EXAMPLE
    run Collect-WindowsTriage.ps1
    run Collect-WindowsTriage.ps1 -parameters "-RecentDays 30 -EventLogs"
    run Collect-WindowsTriage.ps1 -parameters "-ExtraPaths C:\inetpub\wwwroot"
    Then: getfile "<zip path printed at the end>" &
#>
param(
    [string]$OutDir = "$env:ProgramData\IR-Triage",
    [int]$RecentDays = 14,
    [string]$ExtraPaths = '',
    [switch]$EventLogs,
    [switch]$CopyOfflineHives
)

$ErrorActionPreference = 'SilentlyContinue'
$started = Get-Date
$stamp = $started.ToUniversalTime().ToString('yyyyMMddTHHmmssZ')
$root = Join-Path $OutDir ("{0}-{1}" -f $env:COMPUTERNAME, $stamp)
New-Item -ItemType Directory -Path $root -Force | Out-Null
$log = New-Object System.Collections.Generic.List[string]
$Error.Clear()
$mode = $ExecutionContext.SessionState.LanguageMode
if ($mode -ne 'FullLanguage') {
    Write-Output ("WARNING: PowerShell language mode is {0} (WDAC or Restrict app execution). Some sections will be empty." -f $mode)
}

function Write-Step([string]$Text) {
    $line = '{0:u} {1}' -f (Get-Date).ToUniversalTime(), $Text
    $log.Add($line)
    Write-Output $line
}

function Save-Csv([string]$Name, $Data) {
    $path = Join-Path $root ($Name + '.csv')
    if ($null -eq $Data -or @($Data).Count -eq 0) { Set-Content -Path $path -Value '' -Encoding UTF8; return }
    $Data | Export-Csv -Path $path -NoTypeInformation -Encoding UTF8
}

function Get-Sha256([string]$Path) {
    if ([string]::IsNullOrEmpty($Path)) { return '' }
    if (-not (Test-Path -LiteralPath $Path -PathType Leaf)) { return '' }
    $h = Get-FileHash -LiteralPath $Path -Algorithm SHA256
    if ($h) { return $h.Hash } else { return '' }
}

# Profiles: SID, name, profile path, and whether the hive is loaded under HKEY_USERS
$profiles = foreach ($p in Get-CimInstance -ClassName Win32_UserProfile | Where-Object { -not $_.Special }) {
    [pscustomobject]@{
        Sid         = $p.SID
        User        = Split-Path $p.LocalPath -Leaf
        ProfilePath = $p.LocalPath
        Loaded      = Test-Path -LiteralPath ("Registry::HKEY_USERS\" + $p.SID)
        LastUseTime = $p.LastUseTime
    }
}
Save-Csv 'profiles' $profiles
Write-Step ("Profiles: {0}, hives loaded: {1}" -f @($profiles).Count, @($profiles | Where-Object Loaded).Count)

# 1. Processes
$procs = Get-CimInstance -ClassName Win32_Process
$procName = @{}
foreach ($p in $procs) { $procName[[int]$p.ProcessId] = $p.Name }
$hashCache = @{}
$procRows = foreach ($p in $procs) {
    $owner = ''
    $o = Invoke-CimMethod -InputObject $p -MethodName GetOwner
    if ($o -and $o.User) { $owner = '{0}\{1}' -f $o.Domain, $o.User }
    $exe = $p.ExecutablePath
    if ($exe -and -not $hashCache.ContainsKey($exe)) { $hashCache[$exe] = Get-Sha256 $exe }
    [pscustomobject]@{
        ProcessId       = $p.ProcessId
        Name            = $p.Name
        ParentProcessId = $p.ParentProcessId
        ParentName      = $procName[[int]$p.ParentProcessId]
        Owner           = $owner
        Created         = $p.CreationDate
        ExecutablePath  = $exe
        SHA256          = if ($exe) { $hashCache[$exe] } else { '' }
        CommandLine     = $p.CommandLine
    }
}
Save-Csv 'processes' $procRows
Write-Step ("Processes: {0}" -f @($procRows).Count)

# 2. Network endpoints and DNS cache
$tcp = foreach ($c in Get-NetTCPConnection) {
    [pscustomobject]@{
        Protocol = 'TCP'; State = [string]$c.State
        LocalAddress = $c.LocalAddress; LocalPort = $c.LocalPort
        RemoteAddress = $c.RemoteAddress; RemotePort = $c.RemotePort
        ProcessId = $c.OwningProcess; ProcessName = $procName[[int]$c.OwningProcess]
        Created = $c.CreationTime
    }
}
$udp = foreach ($u in Get-NetUDPEndpoint) {
    [pscustomobject]@{
        Protocol = 'UDP'; State = ''
        LocalAddress = $u.LocalAddress; LocalPort = $u.LocalPort
        RemoteAddress = ''; RemotePort = ''
        ProcessId = $u.OwningProcess; ProcessName = $procName[[int]$u.OwningProcess]
        Created = $u.CreationTime
    }
}
Save-Csv 'network' (@($tcp) + @($udp))
Save-Csv 'dns-cache' (Get-DnsClientCache | Select-Object Entry, Name, Type, Status, Data, TimeToLive)
Copy-Item -LiteralPath "$env:windir\System32\drivers\etc\hosts" -Destination (Join-Path $root 'hosts.txt')
Write-Step ("Network: {0} TCP, {1} UDP" -f @($tcp).Count, @($udp).Count)

# 3. Services and scheduled tasks
$svc = foreach ($s in Get-CimInstance -ClassName Win32_Service) {
    [pscustomobject]@{
        Name = $s.Name; DisplayName = $s.DisplayName; State = $s.State; StartMode = $s.StartMode
        StartName = $s.StartName; ProcessId = $s.ProcessId; PathName = $s.PathName
    }
}
Save-Csv 'services' $svc
$tasks = foreach ($t in Get-ScheduledTask) {
    $info = Get-ScheduledTaskInfo -TaskName $t.TaskName -TaskPath $t.TaskPath
    foreach ($a in @($t.Actions)) {
        [pscustomobject]@{
            TaskPath = $t.TaskPath; TaskName = $t.TaskName; State = [string]$t.State
            Author = $t.Author; Registered = $t.Date; RunAs = $t.Principal.UserId
            LastRun = $info.LastRunTime; NextRun = $info.NextRunTime
            Execute = $a.Execute; Arguments = $a.Arguments; ClassId = $a.ClassId
        }
    }
}
Save-Csv 'scheduled-tasks' $tasks
Write-Step ("Services: {0}, task actions: {1}" -f @($svc).Count, @($tasks).Count)

# 4. Registry: machine autoruns and per-user hives
function Get-RegValues([string]$Hive, [string]$Key, [string]$Owner) {
    $path = "Registry::$Hive\$Key"
    if (-not (Test-Path -LiteralPath $path)) { return }
    $item = Get-Item -LiteralPath $path
    foreach ($name in $item.GetValueNames()) {
        [pscustomobject]@{
            Owner = $Owner; Key = "$Hive\$Key"
            Name  = if ($name -eq '') { '(Default)' } else { $name }
            Value = [string]$item.GetValue($name, $null, 'DoNotExpandEnvironmentNames')
        }
    }
}

$machineKeys = @(
    'SOFTWARE\Microsoft\Windows\CurrentVersion\Run',
    'SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce',
    'SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Run',
    'SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\RunOnce',
    'SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon',
    'SOFTWARE\Microsoft\Windows NT\CurrentVersion\Windows',
    'SYSTEM\CurrentControlSet\Control\Lsa',
    'SOFTWARE\Policies\Google\Chrome\ExtensionInstallForcelist',
    'SOFTWARE\Policies\Microsoft\Edge\ExtensionInstallForcelist',
    'SOFTWARE\Microsoft\Windows Defender\Exclusions\Paths',
    'SOFTWARE\Microsoft\Windows Defender\Exclusions\Processes',
    'SOFTWARE\Microsoft\Windows Defender\Exclusions\Extensions',
    'SOFTWARE\Microsoft\Windows Defender\Exclusions\IpAddresses',
    'SYSTEM\CurrentControlSet\Control\Terminal Server',
    'SYSTEM\CurrentControlSet\Control\Terminal Server\WinStations\RDP-Tcp'
)
$userKeys = @(
    'Software\Microsoft\Windows\CurrentVersion\Run',
    'Software\Microsoft\Windows\CurrentVersion\RunOnce',
    'Software\Microsoft\Windows\CurrentVersion\Explorer\RunMRU',
    'Software\Microsoft\Windows\CurrentVersion\Explorer\TypedPaths',
    'Software\Microsoft\Windows NT\CurrentVersion\Windows',
    'Software\Microsoft\Windows NT\CurrentVersion\Winlogon',
    'Software\Microsoft\Windows\CurrentVersion\Explorer\User Shell Folders',
    'Environment',
    'Software\Policies\Google\Chrome\ExtensionInstallForcelist',
    'Software\Policies\Microsoft\Edge\ExtensionInstallForcelist'
)

$reg = New-Object System.Collections.Generic.List[object]
foreach ($k in $machineKeys) { foreach ($v in Get-RegValues 'HKEY_LOCAL_MACHINE' $k 'MACHINE') { $reg.Add($v) } }

# Image File Execution Options debuggers (sethc, utilman and others)
$ifeo = 'Registry::HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options'
foreach ($sub in Get-ChildItem -LiteralPath $ifeo) {
    $d = $sub.GetValue('Debugger')
    if ($d) { $reg.Add([pscustomobject]@{ Owner = 'MACHINE'; Key = $sub.Name; Name = 'Debugger'; Value = [string]$d }) }
}

$comRows = New-Object System.Collections.Generic.List[object]
foreach ($p in $profiles | Where-Object Loaded) {
    $hive = 'HKEY_USERS\' + $p.Sid
    foreach ($k in $userKeys) { foreach ($v in Get-RegValues $hive $k $p.User) { $reg.Add($v) } }
    # COM objects registered in the user hive override the machine ones: list every InprocServer32 / LocalServer32
    $clsid = "Registry::$hive\Software\Classes\CLSID"
    foreach ($c in Get-ChildItem -LiteralPath $clsid) {
        foreach ($server in 'InprocServer32', 'LocalServer32') {
            $sk = $c.PSPath + '\' + $server
            if (Test-Path -LiteralPath $sk) {
                $comRows.Add([pscustomobject]@{
                    User = $p.User; Clsid = $c.PSChildName; Server = $server
                    Path = [string](Get-Item -LiteralPath $sk).GetValue('', $null, 'DoNotExpandEnvironmentNames')
                })
            }
        }
    }
}
Save-Csv 'registry' $reg
Save-Csv 'com-user-hives' $comRows
Write-Step ("Registry values: {0}, user-hive COM servers: {1}" -f $reg.Count, $comRows.Count)

if ($CopyOfflineHives) {
    $hiveDir = Join-Path $root 'offline-hives'
    New-Item -ItemType Directory -Path $hiveDir -Force | Out-Null
    foreach ($p in $profiles | Where-Object { -not $_.Loaded }) {
        $src = Join-Path $p.ProfilePath 'NTUSER.DAT'
        if (Test-Path -LiteralPath $src) { Copy-Item -LiteralPath $src -Destination (Join-Path $hiveDir ($p.User + '_NTUSER.DAT')) }
    }
    Write-Step 'Offline hives copied'
}

# 5. WMI event subscriptions
$wmi = New-Object System.Collections.Generic.List[object]
foreach ($cls in '__EventFilter', 'CommandLineEventConsumer', 'ActiveScriptEventConsumer', '__FilterToConsumerBinding') {
    foreach ($o in Get-CimInstance -Namespace 'root\subscription' -ClassName $cls) {
        $wmi.Add([pscustomobject]@{
            Class = $cls; Name = $o.Name; Query = $o.Query
            CommandLine = $o.CommandLineTemplate; Script = $o.ScriptText
            Filter = [string]$o.Filter; Consumer = [string]$o.Consumer
        })
    }
}
Save-Csv 'wmi-subscriptions' $wmi
Write-Step ("WMI subscription objects: {0}" -f $wmi.Count)

# 6. Accounts
Save-Csv 'local-users' (Get-LocalUser | Select-Object Name, Enabled, LastLogon, PasswordLastSet, Description, SID)
# Get-LocalGroupMember throws on orphaned SIDs; fall back to net.exe
$admins = $null
try { $admins = Get-LocalGroupMember -Group 'Administrators' -ErrorAction Stop | Select-Object Name, ObjectClass, PrincipalSource, SID } catch { $admins = $null }
if (-not $admins) { $admins = & net.exe localgroup administrators | ForEach-Object { [pscustomobject]@{ Line = $_ } } }
Save-Csv 'local-administrators' $admins

# 7. Defender state (exclusions are also read from the registry above)
$mp = Get-MpPreference
if ($mp) {
    Save-Csv 'defender-exclusions' ([pscustomobject]@{
        ExclusionPath = ($mp.ExclusionPath -join '; '); ExclusionProcess = ($mp.ExclusionProcess -join '; ')
        ExclusionExtension = ($mp.ExclusionExtension -join '; '); ExclusionIpAddress = ($mp.ExclusionIpAddress -join '; ')
    })
}
Save-Csv 'defender-status' (Get-MpComputerStatus | Select-Object AMRunningMode, RealTimeProtectionEnabled, BehaviorMonitorEnabled, IsTamperProtected, AntivirusSignatureLastUpdated)

# 8. Per-user files: PowerShell history, startup folders, browser extensions
$histDir = Join-Path $root 'powershell-history'
New-Item -ItemType Directory -Path $histDir -Force | Out-Null
$startup = New-Object System.Collections.Generic.List[object]
$ext = New-Object System.Collections.Generic.List[object]
$startupFolders = @(@{ User = 'ALL USERS'; Path = "$env:ProgramData\Microsoft\Windows\Start Menu\Programs\StartUp" })
foreach ($p in $profiles) {
    $h = Join-Path $p.ProfilePath 'AppData\Roaming\Microsoft\Windows\PowerShell\PSReadLine\ConsoleHost_history.txt'
    if (Test-Path -LiteralPath $h) { Copy-Item -LiteralPath $h -Destination (Join-Path $histDir ($p.User + '_ConsoleHost_history.txt')) }
    $startupFolders += @{ User = $p.User; Path = (Join-Path $p.ProfilePath 'AppData\Roaming\Microsoft\Windows\Start Menu\Programs\Startup') }
    foreach ($browser in @(
        @{ Name = 'Chrome'; Path = 'AppData\Local\Google\Chrome\User Data' },
        @{ Name = 'Edge'; Path = 'AppData\Local\Microsoft\Edge\User Data' },
        @{ Name = 'Brave'; Path = 'AppData\Local\BraveSoftware\Brave-Browser\User Data' })) {
        $ud = Join-Path $p.ProfilePath $browser.Path
        if (-not (Test-Path -LiteralPath $ud)) { continue }
        foreach ($m in Get-ChildItem -LiteralPath $ud -Filter 'manifest.json' -Recurse -Depth 4 | Where-Object { $_.FullName -match '\\Extensions\\[a-p]{32}\\' }) {
            $j = Get-Content -LiteralPath $m.FullName -Raw | ConvertFrom-Json
            $ext.Add([pscustomobject]@{
                User = $p.User; Browser = $browser.Name
                ExtensionId = ($m.FullName -replace '^.*\\Extensions\\([a-p]{32})\\.*$', '$1')
                Name = $j.name; Version = $j.version; Installed = $m.Directory.CreationTime
                Permissions = (@($j.permissions) + @($j.host_permissions) | Where-Object { $_ -is [string] }) -join ' '
            })
        }
    }
}
foreach ($f in $startupFolders) {
    foreach ($i in Get-ChildItem -LiteralPath $f.Path -Force -File) {
        $startup.Add([pscustomobject]@{ User = $f.User; Path = $i.FullName; Created = $i.CreationTime; Modified = $i.LastWriteTime; SHA256 = Get-Sha256 $i.FullName })
    }
}
Save-Csv 'startup-folders' $startup
Save-Csv 'browser-extensions' $ext
Write-Step ("Startup items: {0}, browser extensions: {1}" -f $startup.Count, $ext.Count)

# 9. Recent files in user-writable and staging folders, with hashes and Mark-of-the-Web
$since = (Get-Date).AddDays(-$RecentDays)
$sweep = @("$env:windir\Temp", "$env:ProgramData", 'C:\Users\Public', 'C:\PerfLogs')
foreach ($p in $profiles) {
    $sweep += @('Downloads', 'Desktop', 'AppData\Roaming', 'AppData\Local') | ForEach-Object { Join-Path $p.ProfilePath $_ }
}
if (Test-Path -LiteralPath 'C:\inetpub') { $sweep += 'C:\inetpub' }
if ($ExtraPaths) { $sweep += $ExtraPaths.Split(',') | ForEach-Object { $_.Trim() } | Where-Object { $_ } }
$interesting = '\.(exe|dll|sys|scr|com|cpl|ps1|psm1|bat|cmd|vbs|vbe|js|jse|wsf|hta|lnk|msi|msix|iso|img|vhd|vhdx|zip|7z|rar|tar|gz|jar|py|php|aspx|ashx|asmx|jsp|config|conf|txt|log)$'
$skip = '\\(Google\\Chrome|Microsoft\\Edge|BraveSoftware|Mozilla\\Firefox)\\User Data\\.*\\(Cache|Code Cache|GPUCache|Service Worker)\\|\\Microsoft\\Windows\\(INetCache\\IE|WebCache|Explorer\\thumbcache)|\\IR-Triage\\'
$files = foreach ($dir in $sweep | Select-Object -Unique) {
    if (-not (Test-Path -LiteralPath $dir)) { continue }
    Get-ChildItem -LiteralPath $dir -File -Recurse -Force |
        Where-Object { $_.LastWriteTime -ge $since -and $_.Name -match $interesting -and $_.FullName -notmatch $skip }
}
$files = @($files | Sort-Object FullName -Unique | Sort-Object LastWriteTime -Descending | Select-Object -First 5000)
$hashed = 0
$fileRows = foreach ($f in $files) {
    $sha = ''
    if ($hashed -lt 1000 -and $f.Length -le 100MB -and $f.Extension -notin '.txt', '.log') { $sha = Get-Sha256 $f.FullName; $hashed++ }
    $motw = Get-Content -LiteralPath $f.FullName -Stream 'Zone.Identifier' -Raw
    [pscustomobject]@{
        Path = $f.FullName; Size = $f.Length; Created = $f.CreationTime; Modified = $f.LastWriteTime
        SHA256 = $sha
        ZoneId = if ($motw -match 'ZoneId=(\d)') { $Matches[1] } else { '' }
        HostUrl = if ($motw -match 'HostUrl=(\S+)') { $Matches[1] } else { '' }
        ReferrerUrl = if ($motw -match 'ReferrerUrl=(\S+)') { $Matches[1] } else { '' }
    }
}
Save-Csv 'recent-files' $fileRows
Write-Step ("Recent files: {0} listed, {1} hashed, window {2} days" -f @($fileRows).Count, $hashed, $RecentDays)

# 10. Remote support tool logs (Teams vishing / helpdesk impersonation)
$rmmDir = Join-Path $root 'rmm-logs'
New-Item -ItemType Directory -Path $rmmDir -Force | Out-Null
$rmmPaths = @("$env:ProgramData\AnyDesk", "${env:ProgramFiles}\TeamViewer", "${env:ProgramFiles(x86)}\TeamViewer")
foreach ($p in $profiles) { $rmmPaths += Join-Path $p.ProfilePath 'AppData\Roaming\AnyDesk' }
$i = 0
foreach ($rp in $rmmPaths) {
    if (-not (Test-Path -LiteralPath $rp)) { continue }
    foreach ($f in Get-ChildItem -LiteralPath $rp -File -Force | Where-Object { $_.Name -match '\.(trace|txt|log|conf)$' -and $_.Length -le 50MB }) {
        $i++
        Copy-Item -LiteralPath $f.FullName -Destination (Join-Path $rmmDir ('{0:000}_{1}' -f $i, $f.Name))
        $log.Add(('rmm-logs\{0:000}_{1} <- {2}' -f $i, $f.Name, $f.FullName))
    }
}
Write-Step ("Remote support tool files copied: {0}" -f $i)

# 11. Optional event logs
if ($EventLogs) {
    $evtDir = Join-Path $root 'eventlogs'
    New-Item -ItemType Directory -Path $evtDir -Force | Out-Null
    foreach ($ln in 'System', 'Microsoft-Windows-PowerShell/Operational', 'Windows PowerShell', 'Microsoft-Windows-TaskScheduler/Operational',
                    'Microsoft-Windows-Windows Defender/Operational', 'Microsoft-Windows-WMI-Activity/Operational', 'Microsoft-Windows-Bits-Client/Operational',
                    'Microsoft-Windows-TerminalServices-LocalSessionManager/Operational', 'Microsoft-Windows-TerminalServices-RemoteConnectionManager/Operational') {
        $target = Join-Path $evtDir (($ln -replace '[\\/ ]', '_') + '.evtx')
        & wevtutil.exe epl $ln $target 2>$null
    }
    Write-Step 'Event logs exported'
}

# Package
$log.Add(('Finished {0:u}, {1:n0} seconds, {2} suppressed errors (see errors.txt)' -f (Get-Date).ToUniversalTime(), ((Get-Date) - $started).TotalSeconds, $Error.Count))
$Error | Select-Object -First 300 | ForEach-Object { $_.ToString() } | Set-Content -Path (Join-Path $root 'errors.txt') -Encoding UTF8
Set-Content -Path (Join-Path $root 'collection-log.txt') -Value $log -Encoding UTF8
$zip = $root + '.zip'
Compress-Archive -Path (Join-Path $root '*') -DestinationPath $zip -Force
if (Test-Path -LiteralPath $zip) {
    Remove-Item -LiteralPath $root -Recurse -Force
    Write-Output ''
    Write-Output ('Output : {0}' -f $zip)
    Write-Output ('SHA256 : {0}' -f (Get-Sha256 $zip))
    Write-Output ('Next   : getfile "{0}" &' -f $zip)
} else {
    Write-Output ('Compression failed. Files are in {0}' -f $root)
}
