<#
.SYNOPSIS
  Removes the auditor. Run as administrator. Asks whether to keep the history and the firewall rules it created.
.DESCRIPTION
  Always: stops and removes the collector service, removes "%ProgramFiles%\<Product>" and the Start menu shortcut.
  Asked (or given as switches):
    - history: the observation database. Firewall backups and change records are always kept.
    - created rules: only rules in the local store whose group is exactly <Product> and whose description carries
      the "[<Product> id=...]" marker, as every rule this app creates does. Rules from Group Policy or MDM, and all other rules, are never touched. The firewall is
      exported to a backup first. If an outbound default is Block, removing the allow rules would cut programs
      off, so the script then asks whether to set that default back to Allow (-AllowOutboundAgain or
      -KeepOutboundBlock answer that question in advance, for an unattended uninstall).
  Pending automatic rollbacks (scheduled tasks under \<Product>\) are left in place: they protect an unconfirmed change.
#>
param(
    [switch] $KeepHistory, [switch] $RemoveHistory,
    [switch] $KeepRules, [switch] $RemoveRules,
    [switch] $AllowOutboundAgain, [switch] $KeepOutboundBlock
)
$ErrorActionPreference = 'Stop'
# Modules load only from the PowerShell and System32 folders, never through the PSModulePath this elevated process
# inherited from the user, where a planted module would run with administrator rights. Nothing loads automatically.
# Start the script with -NoProfile, so no profile script runs elevated either.
$SystemModules = [IO.Path]::Combine([Environment]::SystemDirectory, 'WindowsPowerShell', 'v1.0', 'Modules')
$env:PSModulePath = [IO.Path]::Combine($PSHOME, 'Modules') + ';' + $SystemModules
$PSModuleAutoLoadingPreference = 'None'
foreach ($m in 'Microsoft.PowerShell.Management', 'Microsoft.PowerShell.Utility', 'Microsoft.PowerShell.Security') {
    Import-Module ([IO.Path]::Combine($PSHOME, 'Modules', $m)) -ErrorAction Stop
}
foreach ($m in 'NetSecurity') { Import-Module ([IO.Path]::Combine($SystemModules, $m)) -ErrorAction Stop }
$Product = 'NetAuditor'   # must equal NetAuditor.Core.ProductInfo.Name (checked by ArchitectureTests)
$Service = "${Product}Collector"
$Sys32 = [Environment]::SystemDirectory

$principal = [Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()
if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) { throw 'Run this script as administrator.' }
# Folder paths come from the known-folder API, never from $env: an elevated process inherits the user's own
# environment (HKCU\Environment overrides the system value), so an unelevated program could redirect them.
$ProgramData = [Environment]::GetFolderPath([Environment+SpecialFolder]::CommonApplicationData)

# A folder this script may delete from or write to while elevated: a real folder (not a junction or symbolic
# link), owned by SYSTEM or Administrators, that no other account can write to. Anyone can create folders under
# ProgramData, so a folder with the expected name proves nothing on its own.
function Test-TrustedFolder([string] $Path) {
    $item = Get-Item -LiteralPath $Path -Force -ErrorAction SilentlyContinue
    if (-not $item -or -not $item.PSIsContainer) { return $false }
    if ($item.Attributes -band [IO.FileAttributes]::ReparsePoint) { return $false }
    $acl = Get-Acl -LiteralPath $Path
    $admins = 'S-1-5-18', 'S-1-5-32-544'
    if ($acl.GetOwner([Security.Principal.SecurityIdentifier]).Value -notin $admins) { return $false }
    $writes = [Security.AccessControl.FileSystemRights] 'WriteData, AppendData, WriteExtendedAttributes, WriteAttributes, DeleteSubdirectoriesAndFiles, Delete, ChangePermissions, TakeOwnership'
    foreach ($rule in $acl.GetAccessRules($true, $true, [Security.Principal.SecurityIdentifier])) {
        if ($rule.AccessControlType -ne 'Allow' -or $rule.IdentityReference.Value -in $admins) { continue }
        if ($rule.FileSystemRights -band $writes) { return $false }
    }
    return $true
}

# The data folder and the fallback folders the collector may have used, keeping only trusted ones.
function Get-TrustedDataFolders {
    $candidates = @(Join-Path $ProgramData $Product) + @(Get-ChildItem -LiteralPath $ProgramData -Directory -Filter "$Product.fallback-*" -ErrorAction SilentlyContinue | ForEach-Object FullName)
    foreach ($c in $candidates) {
        if (-not (Test-Path -LiteralPath $c)) { continue }
        if (Test-TrustedFolder $c) { $c } else { Write-Warning "Skipped $c`: it is not a folder only administrators control. Remove it by hand after checking what it is." }
    }
}

if ($KeepHistory -and $RemoveHistory) { throw 'Give -KeepHistory or -RemoveHistory, not both.' }
if ($KeepRules -and $RemoveRules) { throw 'Give -KeepRules or -RemoveRules, not both.' }
if ($AllowOutboundAgain -and $KeepOutboundBlock) { throw 'Give -AllowOutboundAgain or -KeepOutboundBlock, not both.' }

function Ask([string] $question) {
    while ($true) {
        $a = Read-Host "$question [y/n]"
        if ($a -match '^(y|yes)$') { return $true }
        if ($a -match '^(n|no)$') { return $false }
    }
}

$dataDir = Join-Path $ProgramData $Product
$target = Join-Path ([Environment]::GetFolderPath([Environment+SpecialFolder]::ProgramFiles)) $Product
# Rules this app created: in the local store, in the group named exactly $Product, and carrying the marker every rule
# the app writes puts in its description. A rule someone else put in a group of that name is left alone.
$created = @(Get-NetFirewallRule -PolicyStore PersistentStore -ErrorAction SilentlyContinue | Where-Object {
    $_.Group -ceq $Product -and $_.Description -and $_.Description -cmatch ('\[' + [regex]::Escape($Product) + ' id=[0-9a-f]{32}\]') })

$deleteHistory = if ($RemoveHistory) { $true } elseif ($KeepHistory) { $false } else { Ask 'Delete the observed history (connections, DNS names, rule usage)?' }
$deleteRules = $false   # not $removeRules: PowerShell names ignore case, so that would be the -RemoveRules switch
if ($created.Count -gt 0) {
    Write-Host "$($created.Count) firewall rule(s) created by $Product are in the local store:"
    $created | Sort-Object DisplayName | ForEach-Object { Write-Host "  $($_.DisplayName)" }
    $deleteRules = if ($RemoveRules) { $true } elseif ($KeepRules) { $false } else { Ask 'Remove these rules? Keeping them keeps the firewall as it is now' }
}

Set-Location -LiteralPath $Sys32   # not inside a folder this script removes

if ($deleteRules) {
    # The backup goes into the data folder only if administrators alone control it: otherwise another user could
    # redirect where this elevated export writes. RuleHelper created and secured the folder with the first rule.
    if (-not (Test-TrustedFolder $dataDir)) { throw "$dataDir is missing or not controlled by administrators only, so no backup could be made safely. No rule was removed." }
    $backups = Join-Path $dataDir 'backups'
    if (-not (Test-Path -LiteralPath $backups)) { New-Item -ItemType Directory -Path $backups | Out-Null }   # inherits the data folder's admin-only ACL
    if (-not (Test-TrustedFolder $backups)) { throw "$backups is not controlled by administrators only. No rule was removed." }
    $backup = Join-Path $backups ("pre-uninstall-{0}.wfw" -f (Get-Date -Format 'yyyyMMdd-HHmmss'))
    & (Join-Path $Sys32 'netsh.exe') advfirewall export $backup | Out-Null
    if ($LASTEXITCODE -ne 0 -or -not (Test-Path -LiteralPath $backup)) { throw "The firewall backup failed; no rule was removed." }
    Write-Host "Firewall backed up to $backup (restore with: netsh advfirewall import `"$backup`")."

    $blocking = @(Get-NetFirewallProfile -PolicyStore PersistentStore | Where-Object { $_.DefaultOutboundAction -eq 'Block' })
    if ($blocking.Count -gt 0) {
        $names = ($blocking | ForEach-Object Name) -join ', '
        Write-Host "Outbound connections are blocked by default on: $names. Without the created allow rules, programs that rely on them stop working."
        $allowAgain = if ($AllowOutboundAgain) { $true } elseif ($KeepOutboundBlock) { $false } else { Ask "Set the default outbound action back to Allow on $names?" }
        if ($allowAgain) {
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
Remove-Item -LiteralPath (Join-Path ([Environment]::GetFolderPath([Environment+SpecialFolder]::CommonPrograms)) "$Product.lnk") -ErrorAction SilentlyContinue
if (Test-Path -LiteralPath $target) { Remove-Item -LiteralPath $target -Recurse -Force; Write-Host "Removed $target." }

if ($deleteHistory) {
    foreach ($f in @(Get-TrustedDataFolders)) { Get-ChildItem -LiteralPath $f -File -Filter 'history.db*' -ErrorAction SilentlyContinue | Remove-Item -Force }
    Write-Host 'Observed history deleted.'
    # The app's per-user settings are not deleted here: this script runs elevated, and where a user's folders are is
    # under that user's control. Delete them from the user's own session.
    Write-Host "Each user's app settings remain in their %LOCALAPPDATA%\$Product folder; delete it from that user's session if wanted."
}
if (Test-Path -LiteralPath $dataDir) { Write-Host "Kept: firewall backups and change records in $dataDir. Delete the folder when you no longer need them." }
if ($created.Count -gt 0 -and -not $deleteRules) { Write-Host "Kept: $($created.Count) firewall rule(s) in the group $Product." }
Write-Host 'Uninstalled.'
