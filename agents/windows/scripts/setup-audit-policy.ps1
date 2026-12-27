#Requires -RunAsAdministrator
<#
.SYNOPSIS
    Enables the Windows audit subcategories required by ThreatLens v0.1 using MS-GPAC GUIDs.
.DESCRIPTION
    Backs up the current audit policy to %ProgramData%\ThreatLens\auditpol-before.csv before
    enabling Success auditing for:
      - 4688 Process Creation         ({0CCE922B-69AE-11D9-BED3-505054503030})
      - 4698 Other Object Access      ({0CCE9227-69AE-11D9-BED3-505054503030})
      - 4732 Security Group Mgmt      ({0CCE9237-69AE-11D9-BED3-505054503030})
      - 4697 Security System Ext      ({0CCE9211-69AE-11D9-BED3-505054503030})

    GUIDs are used instead of display names because subcategory names are localized.
    The ThreatLens agent itself NEVER modifies audit policy; it only reports gaps.

    Optional PowerShell/4688 command-line policy note:
      Command lines in Event 4688 require enabling:
        HKLM\Software\Microsoft\Windows\CurrentVersion\Policies\System\Audit
        DWORD: ProcessCreationIncludeCmdLine_Enabled = 1
      Microsoft warns that command lines are written to the Security log in plaintext and can
      expose passwords. ThreatLens defaults to command_line_mode = "none" and does NOT enable
      this registry value. Only enable it on an owned test machine if you intend to opt in to
      command_line_mode = "redacted". Supported on Windows Pro/Enterprise/Education/IoT.
#>

$ErrorActionPreference = "Stop"

$BackupDir = Join-Path $env:ProgramData "ThreatLens"
$BackupFile = Join-Path $BackupDir "auditpol-before.csv"

New-Item -ItemType Directory -Force -Path $BackupDir | Out-Null

if (-not (Test-Path $BackupFile)) {
    Write-Host "Backing up existing audit policy to $BackupFile"
    auditpol /backup /file:"$BackupFile" | Out-Null
    if ($LASTEXITCODE -ne 0) {
        throw "auditpol /backup failed with exit code $LASTEXITCODE"
    }
} else {
    Write-Host "Existing backup already present at $BackupFile (keeping original baseline)."
}

$Subcategories = @(
    @{ Id = "{0CCE922B-69AE-11D9-BED3-505054503030}"; Name = "Process Creation (4688)" },
    @{ Id = "{0CCE9227-69AE-11D9-BED3-505054503030}"; Name = "Other Object Access Events (4698)" },
    @{ Id = "{0CCE9237-69AE-11D9-BED3-505054503030}"; Name = "Security Group Management (4732)" },
    @{ Id = "{0CCE9211-69AE-11D9-BED3-505054503030}"; Name = "Security System Extension (4697)" }
)

foreach ($sub in $Subcategories) {
    Write-Host "Enabling Success auditing for $($sub.Name) [$($sub.Id)]"
    auditpol /set /subcategory:"$($sub.Id)" /success:enable | Out-Null
    if ($LASTEXITCODE -ne 0) {
        throw "auditpol /set failed for $($sub.Id) with exit code $LASTEXITCODE"
    }
}

Write-Host "Done. To revert, run restore-audit-policy.ps1."
