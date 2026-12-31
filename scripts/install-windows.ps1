<#
.SYNOPSIS
  One-command Windows Server / Windows 11 installer for Wardknox Security Agent.
.EXAMPLE
  .\install-windows.ps1 -Server https://control.example.com -Token sent_enr_xxx
#>
param(
  [Parameter(Mandatory=$true)][string]$Server,
  [Parameter(Mandatory=$true)][string]$Token,
  [string]$BinaryPath = ".\target\release\wardknox-agent.exe"
)

$ErrorActionPreference = "Stop"
$ConfigDir = "C:\ProgramData\Wardknox"
$RulesDir = "$ConfigDir\rules"
$QuarantineDir = "$ConfigDir\quarantine"
$InstalledBin = "$env:ProgramFiles\Wardknox\wardknox-agent.exe"

New-Item -ItemType Directory -Force -Path $ConfigDir, $RulesDir, $QuarantineDir, (Split-Path $InstalledBin) | Out-Null

if (Test-Path $BinaryPath) {
  Copy-Item -Force $BinaryPath $InstalledBin
} elseif (-not (Test-Path $InstalledBin)) {
  throw "wardknox-agent.exe not found. Build with: cargo build --release -p wardknox-agent"
}

if (Test-Path ".\rules-content") {
  Copy-Item -Force ".\rules-content\*.yaml" $RulesDir
}

& $InstalledBin --config "$ConfigDir\wardknox-agent.toml" enroll --server $Server --token $Token

$ServiceName = "WardknoxAgent"
if (Get-Service -Name $ServiceName -ErrorAction SilentlyContinue) {
  Stop-Service -Name $ServiceName -Force
  sc.exe delete $ServiceName | Out-Null
}

New-Service -Name $ServiceName `
  -BinaryPathName "`"$InstalledBin`" --config `"$ConfigDir\wardknox-agent.toml`" run" `
  -DisplayName "Wardknox Security Agent" `
  -StartupType Automatic `
  -Description "Lightweight outbound-only security monitoring & response agent." | Out-Null

Start-Service -Name $ServiceName
Write-Host "Wardknox Windows agent installed and running in ALERT-ONLY (dry-run) mode." -ForegroundColor Green
Write-Host "Emergency kill switch: New-Item $ConfigDir\KILL_SWITCH -ItemType File"
