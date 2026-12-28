<#
.SYNOPSIS
  Installs the auditor from a package folder made by Build-Package.ps1. Run as administrator.
.DESCRIPTION
  What it changes, and nothing else:
    - copies the package to "%ProgramFiles%\<Product>" (writable by administrators only)
    - registers and starts the collector service (automatic start, restarts after a failure)
    - lets one user (by default the one running this script) query the collector's read-only pipe
    - adds a Start menu shortcut for the app
  It does not change the firewall, the firewall profiles, audit policy or any WFP option. The collector
  creates its data folder "%ProgramData%\<Product>" itself, with access for SYSTEM and Administrators only.
.PARAMETER AllowedUser
  Account (DOMAIN\name or a SID) whose unelevated app may read the collector's data. Defaults to the
  user running this script; give it when an administrator installs for someone else.
.PARAMETER RestrictPrivileges
  Limits the service to the privileges listed in docs/install.md. Not yet verified on every Windows
  build: if the collector then reports a source as degraded on the Coverage page, reinstall without it.
#>
param(
    [string] $AllowedUser,
    [switch] $RestrictPrivileges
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
$Product = 'NetAuditor'   # must equal NetAuditor.Core.ProductInfo.Name (checked by ArchitectureTests)
$Service = "${Product}Collector"
$Sys32 = [Environment]::SystemDirectory
$Sc = Join-Path $Sys32 'sc.exe'

$principal = [Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()
if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) { throw 'Run this script as administrator.' }

$source = $PSScriptRoot
foreach ($required in "App\$Product.exe", "App\RuleHelper\$Product.RuleHelper.exe", "Collector\$Product.Collector.exe", 'Cli\netauditor.exe') {
    if (-not (Test-Path -LiteralPath (Join-Path $source $required))) { throw "The package is incomplete: $required is missing. Build it with Build-Package.ps1." }
}

# The user whose app may read the pipe. A SID, so a later rename does not matter.
if ($AllowedUser) {
    $sid = if ($AllowedUser -match '^S-1-') { $AllowedUser } else { ([Security.Principal.NTAccount]$AllowedUser).Translate([Security.Principal.SecurityIdentifier]).Value }
} else {
    $sid = [Security.Principal.WindowsIdentity]::GetCurrent().User.Value
}
# S-1-5-21-…: local and domain accounts. S-1-12-1-…: Entra ID accounts.
if ($sid -notmatch '^S-1-(5-21|12-1)-[0-9-]+$') { throw "The allowed user must be a local, domain or Entra ID user account (got $sid)." }

# Known folders, never $env: the elevated process inherits the user's environment, which the user can change,
# and a service binary in a folder the user can write to would run their code as SYSTEM.
$target = Join-Path ([Environment]::GetFolderPath([Environment+SpecialFolder]::ProgramFiles)) $Product
if (Get-Service -Name $Service -ErrorAction SilentlyContinue) { throw "$Service is already installed. Run Uninstall.ps1 first (it asks before removing anything you may want to keep)." }
if (Test-Path -LiteralPath $target) { throw "$target exists. Run Uninstall.ps1 first, or remove the folder." }

Write-Host "Copying to $target"
New-Item -ItemType Directory -Path $target | Out-Null
Copy-Item -Path (Join-Path $source '*') -Destination $target -Recurse

# Quoted absolute path: an unquoted path with spaces is a classic privilege escalation (CWE-428).
$exe = Join-Path $target "Collector\$Product.Collector.exe"
$bin = "`"$exe`" --Collector:AllowedUserSid=$sid"
Write-Host "Registering the $Service service"
New-Service -Name $Service -BinaryPathName $bin -DisplayName "$Product collector" -StartupType Automatic `
    -Description "Observes network activity and reads the Windows Firewall configuration for $Product. It never changes the firewall." | Out-Null
& $Sc failure $Service reset= 86400 actions= restart/60000/restart/60000/restart/60000 | Out-Null
& $Sc sidtype $Service unrestricted | Out-Null
if ($RestrictPrivileges) {
    & $Sc privs $Service 'SeChangeNotifyPrivilege/SeSecurityPrivilege/SeSystemProfilePrivilege/SeImpersonatePrivilege/SeCreateGlobalPrivilege/SeDebugPrivilege' | Out-Null
}
Start-Service -Name $Service

$shortcut = Join-Path ([Environment]::GetFolderPath([Environment+SpecialFolder]::CommonPrograms)) "$Product.lnk"
$shell = New-Object -ComObject WScript.Shell
$lnk = $shell.CreateShortcut($shortcut)
$lnk.TargetPath = Join-Path $target "App\$Product.exe"
$lnk.WorkingDirectory = Join-Path $target 'App'
$lnk.Description = "$Product network and firewall auditor"
$lnk.Save()

Write-Host "Installed. The collector is running; start $Product from the Start menu."
Write-Host "Pipe access: SYSTEM, Administrators and $sid."
Write-Host "Uninstall with: powershell -NoProfile -ExecutionPolicy Bypass -File `"$target\Uninstall.ps1`" (as administrator)."
