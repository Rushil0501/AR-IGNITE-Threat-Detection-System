#Requires -RunAsAdministrator
# Puts back the Windows settings that scripts\setup.ps1 changed.
$ErrorActionPreference = 'Stop'
$data = Join-Path $PSScriptRoot '..\data'
$auditBackup = Join-Path $data 'audit-backup.csv'
$undoFile = Join-Path $data 'setup-undo.json'
$scriptBlockKey = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging'

if (-not (Test-Path $undoFile)) { throw 'Nothing to undo: setup.ps1 has not been run, or the data folder was deleted.' }
$before = Get-Content -Raw $undoFile | ConvertFrom-Json

auditpol /restore /file:"$auditBackup" | Out-Null
if ($LASTEXITCODE -ne 0) { throw 'Restoring the audit policy failed' }

if ($null -eq $before.ScriptBlockLogging) {
    Remove-ItemProperty $scriptBlockKey EnableScriptBlockLogging -ErrorAction SilentlyContinue
} else {
    Set-ItemProperty $scriptBlockKey EnableScriptBlockLogging $before.ScriptBlockLogging -Type DWord
}

if (-not $before.SysmonService) {
    if (Get-Service 'Sysmon*' -ErrorAction SilentlyContinue) {
        sysmon -u
        if ($LASTEXITCODE -ne 0) { throw 'Removing Sysmon failed' }
    }
    if ($before.SysmonFeature -ne 'Enabled') {
        Disable-WindowsOptionalFeature -Online -FeatureName Sysmon -NoRestart | Out-Null
    }
}

Remove-Item $undoFile, $auditBackup
Write-Host 'Done. Your original settings are back.' -ForegroundColor Green
