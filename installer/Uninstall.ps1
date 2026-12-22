<#
.SYNOPSIS
  Removes the auditor. Run as administrator. Asks whether to keep the history and the firewall rules it created.
.DESCRIPTION
  Always: stops and removes the collector service, removes "%ProgramFiles%\<Product>" and the Start menu shortcut.
  Asked (or given as switches):
    - history: the observation database. Firewall backups and change records are always kept.
    - created rules: only rules in the local store whose group is <Product>, the group every rule this app
      creates gets. Rules from Group Policy or MDM, and all other rules, are never touched. The firewall is
      exported to a backup first. If an outbound default is Block, removing the allow rules would cut programs
      off, so the script then asks whether to set that default back to Allow.
  Pending automatic rollbacks (scheduled tasks under \<Product>\) are left in place: they protect an unconfirmed change.
#>
param(
    [switch] $KeepHistory, [switch] $RemoveHistory,
    [switch] $KeepRules, [switch] $RemoveRules
)
$ErrorActionPreference = 'Stop'
$Product = 'NetAuditor'   # must equal NetAuditor.Core.ProductInfo.Name (checked by ArchitectureTests)
$Service = "${Product}Collector"
$Sys32 = [Environment]::SystemDirectory

$principal = [Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()
if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) { throw 'Run this script as administrator.' }
if ($KeepHistory -and $RemoveHistory) { throw 'Give -KeepHistory or -RemoveHistory, not both.' }
if ($KeepRules -and $RemoveRules) { throw 'Give -KeepRules or -RemoveRules, not both.' }

function Ask([string] $question) {
    while ($true) {
        $a = Read-Host "$question [y/n]"
        if ($a -match '^(y|yes)$') { return $true }
        if ($a -match '^(n|no)$') { return $false }
    }
}

$dataDir = Join-Path $env:ProgramData $Product
$target = Join-Path $env:ProgramFiles $Product
$created = @(Get-NetFirewallRule -PolicyStore PersistentStore -ErrorAction SilentlyContinue | Where-Object { $_.Group -eq $Product })

$removeHistory = if ($RemoveHistory) { $true } elseif ($KeepHistory) { $false } else { Ask 'Delete the observed history (connections, DNS names, rule usage)?' }
$removeRules = $false
if ($created.Count -gt 0) {
    Write-Host "$($created.Count) firewall rule(s) created by $Product are in the local store."
    $removeRules = if ($RemoveRules) { $true } elseif ($KeepRules) { $false } else { Ask 'Remove these rules? Keeping them keeps the firewall as it is now' }
}

Set-Location -LiteralPath $env:TEMP   # not inside a folder this script removes

if ($removeRules) {
    $backups = Join-Path $dataDir 'backups'
    New-Item -ItemType Directory -Path $backups -Force | Out-Null
    $backup = Join-Path $backups ("pre-uninstall-{0}.wfw" -f (Get-Date -Format 'yyyyMMdd-HHmmss'))
    & (Join-Path $Sys32 'netsh.exe') advfirewall export $backup | Out-Null
    if ($LASTEXITCODE -ne 0 -or -not (Test-Path -LiteralPath $backup)) { throw "The firewall backup failed; no rule was removed." }
    Write-Host "Firewall backed up to $backup (restore with: netsh advfirewall import `"$backup`")."

    $blocking = @(Get-NetFirewallProfile -PolicyStore PersistentStore | Where-Object { $_.DefaultOutboundAction -eq 'Block' })
    if ($blocking.Count -gt 0) {
        $names = ($blocking | ForEach-Object Name) -join ', '
        Write-Host "Outbound connections are blocked by default on: $names. Without the created allow rules, programs that rely on them stop working."
        if (Ask "Set the default outbound action back to Allow on $names?") {
            foreach ($p in $blocking) { Set-NetFirewallProfile -PolicyStore PersistentStore -Name $p.Name -DefaultOutboundAction Allow }
            Write-Host 'Default outbound action set to Allow.'
        }
    }
    $created | Remove-NetFirewallRule
    Write-Host "Removed $($created.Count) rule(s) in the group $Product."
}

if (Get-Service -Name $Service -ErrorAction SilentlyContinue) {
    Stop-Service -Name $Service -ErrorAction SilentlyContinue
    & (Join-Path $Sys32 'sc.exe') delete $Service | Out-Null
    Write-Host "Removed the $Service service."
}

# Close the app if it runs from the install folder, so its files can be removed.
Get-Process -ErrorAction SilentlyContinue | Where-Object { $_.Path -and $_.Path.StartsWith($target + '\', [StringComparison]::OrdinalIgnoreCase) } | Stop-Process -Force
Remove-Item -LiteralPath (Join-Path $env:ProgramData "Microsoft\Windows\Start Menu\Programs\$Product.lnk") -ErrorAction SilentlyContinue
if (Test-Path -LiteralPath $target) { Remove-Item -LiteralPath $target -Recurse -Force; Write-Host "Removed $target." }

if ($removeHistory) {
    $folders = @($dataDir) + @(Get-ChildItem -LiteralPath $env:ProgramData -Directory -Filter "$Product.fallback-*" -ErrorAction SilentlyContinue | ForEach-Object FullName)
    foreach ($f in $folders) { Get-ChildItem -LiteralPath $f -File -Filter 'history.db*' -ErrorAction SilentlyContinue | Remove-Item -Force }
    Remove-Item -LiteralPath (Join-Path $env:LOCALAPPDATA $Product) -Recurse -Force -ErrorAction SilentlyContinue
    Write-Host 'Observed history and this user''s app settings deleted.'
}
if (Test-Path -LiteralPath $dataDir) { Write-Host "Kept: firewall backups and change records in $dataDir. Delete the folder when you no longer need them." }
if ($created.Count -gt 0 -and -not $removeRules) { Write-Host "Kept: $($created.Count) firewall rule(s) in the group $Product." }
Write-Host 'Uninstalled.'
