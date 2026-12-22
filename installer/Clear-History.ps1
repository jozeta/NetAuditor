<#
.SYNOPSIS
  Deletes the collector's observation history (connections, DNS names, processes, rule usage). Run as administrator.
.DESCRIPTION
  Stops the collector, deletes the history database and starts the collector again, which then begins a new,
  empty history. Firewall backups and change records are kept: they are needed to undo changes.
  Nothing in the firewall changes.
#>
param([switch] $Force)
$ErrorActionPreference = 'Stop'
$Product = 'NetAuditor'   # must equal NetAuditor.Core.ProductInfo.Name (checked by ArchitectureTests)
$Service = "${Product}Collector"

$principal = [Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()
if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) { throw 'Run this script as administrator.' }

# The database is in the data folder, or in a fallback folder the collector chose when the data folder was not trusted.
$folders = @(Join-Path $env:ProgramData $Product) + @(Get-ChildItem -LiteralPath $env:ProgramData -Directory -Filter "$Product.fallback-*" -ErrorAction SilentlyContinue | ForEach-Object FullName)
$files = foreach ($f in $folders) { Get-ChildItem -LiteralPath $f -File -Filter 'history.db*' -ErrorAction SilentlyContinue }
if (-not $files) { Write-Host 'There is no history to clear.'; return }

Write-Host 'This deletes all observed history:'
$files | ForEach-Object { Write-Host "  $($_.FullName)" }
if (-not $Force) {
    $answer = Read-Host 'Type YES to delete it'
    if ($answer -cne 'YES') { Write-Host 'Nothing was deleted.'; return }
}

$svc = Get-Service -Name $Service -ErrorAction SilentlyContinue
$wasRunning = $svc -and $svc.Status -eq 'Running'
if ($wasRunning) { Stop-Service -Name $Service; $svc.WaitForStatus('Stopped', [TimeSpan]::FromSeconds(30)) }
try {
    $files | Remove-Item -Force
    Write-Host 'History deleted.'
} finally {
    if ($wasRunning) { Start-Service -Name $Service; Write-Host 'The collector was started again and begins a new history.' }
}
