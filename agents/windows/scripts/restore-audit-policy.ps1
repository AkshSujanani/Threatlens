#Requires -RunAsAdministrator
<#
.SYNOPSIS
    Restores the Windows audit policy saved by setup-audit-policy.ps1.
#>

$ErrorActionPreference = "Stop"

$BackupFile = Join-Path $env:ProgramData "ThreatLens\auditpol-before.csv"
if (-not (Test-Path $BackupFile)) {
    Write-Warning "No audit policy backup found at $BackupFile; nothing to restore."
    exit 0
}

Write-Host "Restoring audit policy from $BackupFile"
auditpol /restore /file:"$BackupFile" | Out-Null
if ($LASTEXITCODE -ne 0) {
    throw "auditpol /restore failed with exit code $LASTEXITCODE"
}

Write-Host "Audit policy restored."
