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
# Modules load only from the PowerShell and System32 folders, never through the PSModulePath this elevated process
# inherited from the user, where a planted module would run with administrator rights. Nothing loads automatically.
# Start the script with -NoProfile, so no profile script runs elevated either.
$SystemModules = [IO.Path]::Combine([Environment]::SystemDirectory, 'WindowsPowerShell', 'v1.0', 'Modules')
$env:PSModulePath = [IO.Path]::Combine($PSHOME, 'Modules') + ';' + $SystemModules
$PSModuleAutoLoadingPreference = 'None'
foreach ($m in 'Microsoft.PowerShell.Management', 'Microsoft.PowerShell.Utility', 'Microsoft.PowerShell.Security') {
    Import-Module ([IO.Path]::Combine($PSHOME, 'Modules', $m)) -ErrorAction Stop
}
$Product = 'NetAuditor'   # must equal NetAuditor.Core.ProductInfo.Name (checked by ArchitectureTests)
$Service = "${Product}Collector"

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

# The database is in the data folder, or in a fallback folder the collector chose when the data folder was not trusted.
$folders = @(Get-TrustedDataFolders)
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
    # List again now the collector has stopped: on closing, SQLite checkpoints and deletes its -wal and -shm files.
    $files = foreach ($f in $folders) { Get-ChildItem -LiteralPath $f -File -Filter 'history.db*' -ErrorAction SilentlyContinue }
    $files | Remove-Item -Force
    Write-Host 'History deleted.'
} finally {
    if ($wasRunning) { Start-Service -Name $Service; Write-Host 'The collector was started again and begins a new history.' }
}
