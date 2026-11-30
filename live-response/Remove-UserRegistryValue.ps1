<#
.SYNOPSIS
    Remove one registry value from a user's hive (HKEY_USERS\<SID>), after backing it up.

.DESCRIPTION
    Live Response's remediate command does not support the HKEY_USERS hive, and Live Response runs as SYSTEM,
    so HKEY_CURRENT_USER in a session is SYSTEM's hive, not the user's. This script reaches the user's own hive
    for per-user persistence: Run and RunOnce values, Winlogon or Windows "load" values, forced extension policies.

    Dry run by default: it prints what it would remove. Add -Apply to remove.
    Before removing, it exports the whole key with reg.exe to a .reg file you can collect with getfile.
    Only keys under Software\ or Environment are accepted, and the user's hive must be loaded (user logged on).

    Handbook: docs/live-response.md#remove-a-per-user-persistence-value

.PARAMETER Sid
    The user's SID, e.g. S-1-5-21-1111111111-2222222222-3333333333-1001. From the alert, AccountSid in
    DeviceProcessEvents, or profiles.csv from Collect-WindowsTriage.ps1.

.PARAMETER SubKey
    The key under the user's hive, e.g. Software\Microsoft\Windows\CurrentVersion\Run

.PARAMETER ValueName
    The value to remove. Quote it if it has spaces.

.PARAMETER Apply
    Remove the value. Without it, nothing changes.

.PARAMETER BackupDir
    Where the .reg backup goes. Default: C:\ProgramData\IR-Triage

.EXAMPLE
    run Remove-UserRegistryValue.ps1 -parameters "-Sid S-1-5-21-1-2-3-1001 -SubKey Software\Microsoft\Windows\CurrentVersion\Run -ValueName Updater"
    run Remove-UserRegistryValue.ps1 -parameters "-Sid S-1-5-21-1-2-3-1001 -SubKey Software\Microsoft\Windows\CurrentVersion\Run -ValueName Updater -Apply"
#>
param(
    [Parameter(Mandatory = $true)][string]$Sid,
    [Parameter(Mandatory = $true)][string]$SubKey,
    [Parameter(Mandatory = $true)][string]$ValueName,
    [switch]$Apply,
    [string]$BackupDir = "$env:ProgramData\IR-Triage"
)

$ErrorActionPreference = 'Stop'

if ($Sid -notmatch '^S-1-5-21-\d+-\d+-\d+-\d+$') {
    Write-Output "Refused: '$Sid' is not a domain or local user SID (S-1-5-21-...)."
    exit 1
}
$SubKey = $SubKey.Trim().Trim('\')
if ($SubKey -notmatch '^(Software|Environment)(\\|$)') {
    Write-Output "Refused: SubKey must start with Software\ or Environment. Got '$SubKey'."
    exit 1
}

$hiveRoot = "Registry::HKEY_USERS\$Sid"
if (-not (Test-Path -LiteralPath $hiveRoot)) {
    Write-Output "The hive for $Sid is not loaded (user not logged on). Remove the value after the user logs on, or offline."
    exit 1
}

$keyPath = "$hiveRoot\$SubKey"
if (-not (Test-Path -LiteralPath $keyPath)) {
    Write-Output "Key not found: HKEY_USERS\$Sid\$SubKey"
    exit 1
}

$key = Get-Item -LiteralPath $keyPath
if ($key.GetValueNames() -notcontains $ValueName) {
    Write-Output "Value '$ValueName' not found in HKEY_USERS\$Sid\$SubKey. Values present: $($key.GetValueNames() -join ', ')"
    exit 1
}

$data = [string]$key.GetValue($ValueName, $null, 'DoNotExpandEnvironmentNames')
$kind = $key.GetValueKind($ValueName)
Write-Output "Key   : HKEY_USERS\$Sid\$SubKey"
Write-Output "Value : $ValueName ($kind)"
Write-Output "Data  : $data"

if (-not $Apply) {
    Write-Output ''
    Write-Output 'Dry run. Nothing changed. Add -Apply to back up the key and remove the value.'
    exit 0
}

New-Item -ItemType Directory -Path $BackupDir -Force | Out-Null
$stamp = (Get-Date).ToUniversalTime().ToString('yyyyMMddTHHmmssZ')
$safeName = ($ValueName -replace '[^A-Za-z0-9_.-]', '_')
$backup = Join-Path $BackupDir ("{0}_{1}_{2}.reg" -f $Sid, $safeName, $stamp)
& reg.exe export "HKU\$Sid\$SubKey" $backup /y | Out-Null
if (-not (Test-Path -LiteralPath $backup)) {
    Write-Output "Backup failed, nothing removed: $backup"
    exit 1
}

Remove-ItemProperty -LiteralPath $keyPath -Name $ValueName
$still = (Get-Item -LiteralPath $keyPath).GetValueNames() -contains $ValueName
if ($still) {
    Write-Output "Removal failed: '$ValueName' is still present."
    exit 1
}

Write-Output ''
Write-Output "Removed '$ValueName'. Backup of the key: $backup"
Write-Output "Restore with: reg.exe import `"$backup`" (run as the user or SYSTEM)"
Write-Output "Collect the backup: getfile `"$backup`""
