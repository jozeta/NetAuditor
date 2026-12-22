<#
.SYNOPSIS
    VM-ONLY test of how NetAuditor recognises firewall rules and settings from Group Policy (and, if the local MDM
    bridge accepts it, MDM), and that an export never touches them.
.DESCRIPTION
    Run elevated, inside the disposable test VM only (Windows Pro or higher: it uses the local Group Policy), with
    NETAUDITOR_ALLOW_FIREWALL_WRITES=1, from a kit with cli\ (netauditor.exe) and exports\ (export-policy.ps1, prefix.txt).
    It adds an outbound block rule for 203.0.113.0/24 (TEST-NET-3, never routed) to the local Group Policy, sets one
    harmless Group Policy profile setting (log dropped packets, Private), tries to add an MDM rule for 198.51.100.0/24
    through the local MDM bridge, runs the export, then removes all of it. Restore the VM snapshot "clean" afterwards.
    Results: policy-results.txt and logs-policy\ next to this script.
#>
[CmdletBinding()]
param()

Set-StrictMode -Version 2.0
$ErrorActionPreference = 'Stop'
$Here = $PSScriptRoot
$Cli = Join-Path $Here 'cli\netauditor.exe'
$Export = Join-Path $Here 'exports\export-policy.ps1'
$PowerShell = Join-Path ([Environment]::SystemDirectory) 'WindowsPowerShell\v1.0\powershell.exe'
$GpUpdate = Join-Path ([Environment]::SystemDirectory) 'gpupdate.exe'
$Logs = Join-Path $Here 'logs-policy'
$ResultsFile = Join-Path $Here 'policy-results.txt'
$Results = New-Object Collections.Generic.List[string]
$script:Failures = 0

foreach ($f in $Cli, $Export, (Join-Path $Here 'exports\prefix.txt')) { if (-not (Test-Path -LiteralPath $f)) { throw "Kit incomplete: $f is missing." } }
$Prefix = (Get-Content -LiteralPath (Join-Path $Here 'exports\prefix.txt') -Raw).Trim()
$GpoName = "$Prefix-Gpo-Block"
$GpoDisplay = "$Prefix GPO block"
$MdmId = "${Prefix}MdmBlock"
$Gpo = 'localhost'   # the computer's local Group Policy object

# ---- Safety.
$isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
if (-not $isAdmin) { throw 'Run this script as administrator (inside the VM).' }
if ($env:NETAUDITOR_ALLOW_FIREWALL_WRITES -ne '1') { throw 'Set $env:NETAUDITOR_ALLOW_FIREWALL_WRITES = ''1'' first. This script changes the local Group Policy and the firewall.' }
$cs = Get-CimInstance Win32_ComputerSystem
if (("{0} {1}" -f $cs.Manufacturer, $cs.Model) -notmatch 'VMware|Virtual Machine|VirtualBox|KVM|QEMU|Xen|Parallels') { throw "Not a virtual machine ($($cs.Manufacturer) $($cs.Model)). Stopping." }
if ($cs.PartOfDomain) { throw 'This VM is joined to a domain; use a standalone VM so the results show only the local policy.' }
New-Item -ItemType Directory -Force -Path $Logs | Out-Null

function Write-Result([string]$Name, [bool]$Ok, [string]$Detail = '') {
    $line = '{0}  {1}{2}' -f ($(if ($Ok) { 'PASS' } else { 'FAIL' })), $Name, $(if ($Detail) { "  ($Detail)" } else { '' })
    if (-not $Ok) { $script:Failures++ }
    $Results.Add($line)
    Write-Host $line -ForegroundColor $(if ($Ok) { 'Green' } else { 'Red' })
}
function Write-Info([string]$Text) { $Results.Add("INFO  $Text"); Write-Host "INFO  $Text" }

function Invoke-Logged([string]$Command, [string]$Log) {
    # A child's stderr arrives as error records; under 'Stop' in Windows PowerShell 5.1 the first one would throw here.
    $ErrorActionPreference = 'Continue'
    $out = & $PowerShell -NoProfile -NonInteractive -ExecutionPolicy Bypass -Command "$Command; exit `$LASTEXITCODE" 2>&1 | Out-String
    $code = $LASTEXITCODE
    Set-Content -LiteralPath (Join-Path $Logs $Log) -Value ("exit code $code`r`n" + $out) -Encoding UTF8
    return [pscustomobject]@{ Code = $code; Output = $out }
}

function Get-Audit([string]$Log) {
    $r = Invoke-Logged "& '$Cli' audit --json --no-usage --no-files --no-sockets" $Log
    try { return ($r.Output | ConvertFrom-Json) } catch { return $null }
}
function Get-CliRules([string]$Origin, [string]$Log) {
    $r = Invoke-Logged "& '$Cli' rules --origin $Origin --json" $Log
    try { return @($r.Output | ConvertFrom-Json) } catch { return @() }
}
function Format-Management($a) { if ($a) { "$($a.management.kind): " + (@($a.management.evidence) -join ' | ') } else { 'audit unreadable' } }

function Update-Policy([string]$Log) {
    $ErrorActionPreference = 'Continue'
    $out = & $GpUpdate /target:computer /force 2>&1 | Out-String
    Set-Content -LiteralPath (Join-Path $Logs $Log) -Value $out -Encoding UTF8
}

# The rule as Windows applies it (ActiveStore), polled because Group Policy applies asynchronously.
function Wait-ActiveRule([string]$Name, [string]$Source, [int]$Seconds) {
    $deadline = (Get-Date).AddSeconds($Seconds)
    do {
        $rule = @(Get-NetFirewallRule -PolicyStore ActiveStore -ErrorAction SilentlyContinue | Where-Object { ($_.Name -eq $Name -or $_.DisplayName -eq $Name) -and [string]$_.PolicyStoreSourceType -eq $Source })
        if ($rule.Count -gt 0) { return $rule[0] }
        Start-Sleep -Seconds 3
    } while ((Get-Date) -lt $deadline)
    return $null
}

# Runs a script block as SYSTEM through a one-off scheduled task: the MDM bridge (root\cimv2\mdm\dmmap) accepts
# only SYSTEM. The script and its output stay in a folder only administrators can write to.
$SystemDir = Join-Path ([Environment]::GetFolderPath([Environment+SpecialFolder]::CommonApplicationData)) "$Prefix-System"
function Invoke-AsSystem([string]$Script, [string]$Log) {
    if (-not (Test-Path -LiteralPath $SystemDir)) {
        New-Item -ItemType Directory -Path $SystemDir | Out-Null
        $acl = New-Object Security.AccessControl.DirectorySecurity
        $acl.SetAccessRuleProtection($true, $false)
        foreach ($sid in 'S-1-5-18', 'S-1-5-32-544') {
            $acl.AddAccessRule((New-Object Security.AccessControl.FileSystemAccessRule((New-Object Security.Principal.SecurityIdentifier($sid)), 'FullControl', 'ContainerInherit, ObjectInherit', 'None', 'Allow')))
        }
        Set-Acl -LiteralPath $SystemDir -AclObject $acl
    }
    $file = Join-Path $SystemDir 'task.ps1'
    $out = Join-Path $SystemDir 'task-output.txt'
    Remove-Item -LiteralPath $out -ErrorAction SilentlyContinue
    Set-Content -LiteralPath $file -Value $Script -Encoding UTF8
    $name = "$Prefix-AsSystem"
    $action = New-ScheduledTaskAction -Execute $PowerShell -Argument "-NoProfile -NonInteractive -ExecutionPolicy Bypass -Command `"& '$file' *> '$out'`""
    Register-ScheduledTask -TaskName $name -Action $action -User 'NT AUTHORITY\SYSTEM' -RunLevel Highest -Force | Out-Null
    try {
        Start-ScheduledTask -TaskName $name
        $deadline = (Get-Date).AddSeconds(90)
        do { Start-Sleep -Seconds 2 } while ((Get-ScheduledTask -TaskName $name).State -eq 'Running' -and (Get-Date) -lt $deadline)
    } finally { Unregister-ScheduledTask -TaskName $name -Confirm:$false -ErrorAction SilentlyContinue }
    $text = Get-Content -LiteralPath $out -Raw -ErrorAction SilentlyContinue
    Set-Content -LiteralPath (Join-Path $Logs $Log) -Value $text -Encoding UTF8
    return $text
}

$MdmCommon = @"
`$ErrorActionPreference = 'Stop'
`$ns = 'root\cimv2\mdm\dmmap'
`$cls = Get-CimClass -Namespace `$ns -ClassName 'MDM_Firewall_FirewallRules*' -ErrorAction SilentlyContinue | Sort-Object CimClassName -Descending | Select-Object -First 1
if (-not `$cls) { 'RESULT: no MDM_Firewall_FirewallRules class in the MDM bridge'; return }
'class: ' + `$cls.CimClassName
'properties: ' + ((`$cls.CimClassProperties | ForEach-Object Name) -join ', ')
`$parent = './Vendor/MSFT/Firewall/MdmStore/FirewallRules'
"@
$MdmAdd = $MdmCommon + @"

`$wanted = @{ ParentID = `$parent; InstanceID = '$MdmId'; Name = '$Prefix MDM block'; Direction = 'OUT'; Action_Type = 0; Enabled = `$true; RemoteAddressRanges = '198.51.100.0/24' }
`$names = @(`$cls.CimClassProperties | ForEach-Object Name)
`$props = @{}
foreach (`$k in `$wanted.Keys) { if (`$names -contains `$k) { `$props[`$k] = `$wanted[`$k] } else { "not a property: `$k" } }
try { New-CimInstance -Namespace `$ns -ClassName `$cls.CimClassName -Property `$props | Out-Null; 'RESULT: created' } catch { 'RESULT: failed: ' + `$_ }
"@
$MdmRemove = $MdmCommon + @"

try { Get-CimInstance -Namespace `$ns -ClassName `$cls.CimClassName -Filter "InstanceID='$MdmId'" | Remove-CimInstance; 'RESULT: removed' } catch { 'RESULT: failed: ' + `$_ }
"@

$Results.Add("Computer: $($cs.Manufacturer) $($cs.Model); Windows $([Environment]::OSVersion.Version); edition $((Get-CimInstance Win32_OperatingSystem).Caption); PowerShell $($PSVersionTable.PSVersion)")
$mdmAttempted = $false
$exportRan = $false

try {
    # ---- 1. Baseline: nothing from central policy.
    $a = Get-Audit '1-audit-baseline.json'
    Write-Info "baseline management: $(Format-Management $a)"
    Write-Result '1  baseline is Standalone' ($a -and $a.management.kind -eq 'Standalone') $(if ($a) { $a.management.kind })
    if ($a -and $a.management.kind -ne 'Standalone') { throw 'The VM already has central firewall policy; restore the clean snapshot (or use a standalone VM).' }

    # ---- 2. A rule in the local Group Policy.
    New-NetFirewallRule -PolicyStore $Gpo -Name $GpoName -DisplayName $GpoDisplay -Direction Outbound -Action Block -RemoteAddress 203.0.113.0/24 | Out-Null
    Write-Result '2  rule written to the local Group Policy object' ($null -ne (Get-NetFirewallRule -PolicyStore $Gpo -Name $GpoName -ErrorAction SilentlyContinue))
    Update-Policy '2-gpupdate.txt'
    $active = Wait-ActiveRule $GpoName 'GroupPolicy' 90
    Write-Result '2  Windows applies it as a Group Policy rule' ($null -ne $active) $(if ($active) { "name in ActiveStore: $($active.Name), source $($active.PolicyStoreSource)" })
    $activeName = if ($active) { $active.Name } else { $GpoName }

    $a = Get-Audit '2-audit-gpo.json'
    Write-Info "management with a GPO rule: $(Format-Management $a)"
    Write-Result '2  audit: managed by Group Policy' ($a -and $a.management.kind -eq 'GroupPolicy') $(if ($a) { $a.management.kind })
    Write-Result '2  audit: evidence names the Group Policy rule' ($a -and (@($a.management.evidence) -join ' ') -match 'from Group Policy')
    $rules = Get-CliRules 'GroupPolicy' '2-rules-gpo.json'
    $mine = @($rules | Where-Object { $_.id -eq $activeName -or $_.displayName -eq $GpoDisplay })
    Write-Result '2  rules: listed with origin GroupPolicy' ($mine.Count -eq 1) "$($rules.Count) Group Policy rule(s); ours: $($mine.Count)"
    $local = Get-CliRules 'Local' '2-rules-local.json'
    Write-Result '2  rules: not listed as a local rule' (@($local | Where-Object { $_.displayName -eq $GpoDisplay }).Count -eq 0)

    # ---- 3. An export that asks to turn the Group Policy rule off must leave it alone.
    $before = [string](Get-NetFirewallRule -PolicyStore ActiveStore -Name $activeName).Enabled
    $r = Invoke-Logged "& '$Export'" '3-export.txt'
    $exportRan = $true
    $after = Get-NetFirewallRule -PolicyStore ActiveStore -Name $activeName -ErrorAction SilentlyContinue
    Write-Result '3  export warns that the rule is not in the local store' ($r.Output -match 'not in the local store') "exit $($r.Code)"
    Write-Result '3  the Group Policy rule is still there and enabled' ($after -and [string]$after.Enabled -eq 'True' -and $before -eq 'True')
    Write-Result '3  the local Group Policy object is unchanged' ([string](Get-NetFirewallRule -PolicyStore $Gpo -Name $GpoName).Enabled -eq 'True')

    # ---- 4. A Group Policy profile setting (harmless: log dropped packets on Private).
    Set-NetFirewallProfile -PolicyStore $Gpo -Name Private -LogBlocked True
    Update-Policy '4-gpupdate.txt'
    Start-Sleep -Seconds 5
    $a = Get-Audit '4-audit-gpo-setting.json'
    Write-Info "management with a GPO setting: $(Format-Management $a)"
    $evidence = @($a.management.evidence) -join ' '
    Write-Result '4  audit: Group Policy profile settings detected (RSOP)' ($evidence -match 'RSOP')
    Write-Result '4  audit: policy registry key detected' ($evidence -match 'WindowsFirewall holds policy values')

    # ---- 5. MDM through the local MDM bridge (best effort: not every Windows build accepts it without enrollment).
    $mdmAttempted = $true
    $text = Invoke-AsSystem $MdmAdd '5-mdm-add.txt'
    Write-Info ('MDM bridge: ' + ((($text -split "`r?`n") | Where-Object { $_ }) -join ' | '))
    $mdmRule = if ($text -match 'RESULT: created') { Wait-ActiveRule "$Prefix MDM block" 'MDM' 60 } else { $null }
    if ($mdmRule) {
        Write-Result '5  Windows applies the MDM rule' $true "source $($mdmRule.PolicyStoreSource)"
        $a = Get-Audit '5-audit-mixed.json'
        Write-Info "management with GPO and MDM: $(Format-Management $a)"
        Write-Result '5  audit: Mixed (Group Policy and MDM)' ($a -and $a.management.kind -eq 'Mixed' -and $a.management.conflict) $(if ($a) { $a.management.kind })
        $rules = Get-CliRules 'Mdm' '5-rules-mdm.json'
        Write-Result '5  rules: listed with origin Mdm' (@($rules | Where-Object { $_.displayName -eq "$Prefix MDM block" }).Count -eq 1) "$($rules.Count) MDM rule(s)"
    } else {
        Write-Info 'MDM NOT VERIFIED: the MDM bridge did not produce an MDM rule on this VM (see logs-policy\5-mdm-add.txt).'
    }
}
catch {
    Write-Result 'harness error' $false ($_ | Out-String).Trim()
}
finally {
    # ---- 6. Clean up: everything this script added, then check the computer is standalone again.
    try {
        if ($exportRan) { $r = Invoke-Logged "& '$Export' -Remove" '6-export-remove.txt'; Write-Info "export -Remove: exit $($r.Code)" }
        if ($mdmAttempted) { $t = Invoke-AsSystem $MdmRemove '6-mdm-remove.txt'; Write-Info ('MDM cleanup: ' + (($t -split "`r?`n" | Where-Object { $_ -match 'RESULT' }) -join ' ')) }
        Remove-NetFirewallRule -PolicyStore $Gpo -Name $GpoName -ErrorAction SilentlyContinue
        Set-NetFirewallProfile -PolicyStore $Gpo -Name Private -LogBlocked NotConfigured -ErrorAction SilentlyContinue
        Update-Policy '6-gpupdate.txt'
        Start-Sleep -Seconds 5
        Remove-Item -LiteralPath $SystemDir -Recurse -Force -ErrorAction SilentlyContinue
        $leftGpo = @(Get-NetFirewallRule -PolicyStore ActiveStore -ErrorAction SilentlyContinue | Where-Object { $_.DisplayName -like "$Prefix*" })
        Write-Result '6  test rules gone from the effective policy' ($leftGpo.Count -eq 0) "$($leftGpo.Count) left"
        $a = Get-Audit '6-audit-after.json'
        Write-Info "management after cleanup: $(Format-Management $a)"
    } catch { Write-Result 'cleanup error' $false ($_ | Out-String).Trim() }
}

$Results.Add("Failures: $script:Failures")
Set-Content -LiteralPath $ResultsFile -Value $Results -Encoding UTF8
Write-Host ''
Write-Host "Done: $script:Failures failure(s). Results in $ResultsFile, logs in $Logs."
Write-Host 'Restore the VM snapshot "clean" afterwards.'
