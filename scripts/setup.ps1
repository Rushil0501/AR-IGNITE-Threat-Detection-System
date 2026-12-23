#Requires -RunAsAdministrator
# Turns on the Windows logs that AR IGNITE reads. Run scripts\undo.ps1 to put everything back.
$ErrorActionPreference = 'Stop'
$data = Join-Path $PSScriptRoot '..\data'
$auditBackup = Join-Path $data 'audit-backup.csv'
$undoFile = Join-Path $data 'setup-undo.json'
$scriptBlockKey = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging'

function Assert-Success($what) {
    if ($LASTEXITCODE -ne 0) { throw "$what failed with exit code $LASTEXITCODE" }
}

New-Item -ItemType Directory -Force $data | Out-Null

# Remember the original settings once, so that a second run does not overwrite them.
if (-not (Test-Path $undoFile)) {
    auditpol /backup /file:"$auditBackup" | Out-Null
    Assert-Success 'Saving the audit policy'
    @{
        ScriptBlockLogging = (Get-ItemProperty $scriptBlockKey -ErrorAction SilentlyContinue).EnableScriptBlockLogging
        SysmonFeature      = [string](Get-WindowsOptionalFeature -Online -FeatureName Sysmon).State
        SysmonService      = [bool](Get-Service 'Sysmon*' -ErrorAction SilentlyContinue)
    } | ConvertTo-Json | Set-Content -Encoding utf8 $undoFile
}
$before = Get-Content -Raw $undoFile | ConvertFrom-Json

Write-Host '1/3 Recording sign-ins, account changes and scheduled tasks'
# IDs instead of names, because Windows translates the names.
$subcategories = [ordered]@{
    '{0CCE9215-69AE-11D9-BED3-505054503030}' = 'Logon'
    '{0CCE9235-69AE-11D9-BED3-505054503030}' = 'User Account Management'
    '{0CCE9237-69AE-11D9-BED3-505054503030}' = 'Security Group Management'
    '{0CCE9227-69AE-11D9-BED3-505054503030}' = 'Other Object Access Events'
}
foreach ($id in $subcategories.Keys) {
    auditpol /set /subcategory:"$id" /success:enable /failure:enable | Out-Null
    Assert-Success "Auditing $($subcategories[$id])"
}

Write-Host '2/3 Recording PowerShell scripts'
if (-not (Test-Path $scriptBlockKey)) { New-Item -Force $scriptBlockKey | Out-Null }
Set-ItemProperty $scriptBlockKey EnableScriptBlockLogging 1 -Type DWord

Write-Host '3/3 Turning on Sysmon, which is built into Windows 11'
if ($before.SysmonService) {
    Write-Warning 'Sysmon was already installed, so its settings were left alone. Process starts and Run key changes must be recorded.'
} else {
    if ((Get-WindowsOptionalFeature -Online -FeatureName Sysmon).State -ne 'Enabled') {
        $result = Enable-WindowsOptionalFeature -Online -FeatureName Sysmon -All -NoRestart
        if ($result.RestartNeeded) {
            Write-Warning 'Windows needs a restart. Restart, then run this script again to finish.'
            exit
        }
    }
    $config = Join-Path $PSScriptRoot 'sysmon.xml'
    if (Get-Service 'Sysmon*' -ErrorAction SilentlyContinue) { sysmon -c "$config" } else { sysmon -accepteula -i "$config" }
    Assert-Success 'Setting up Sysmon'
}

Write-Host "`nDone. Start AR IGNITE from an administrator terminal." -ForegroundColor Green
