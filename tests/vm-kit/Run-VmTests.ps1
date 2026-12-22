<#
.SYNOPSIS
    VM-ONLY test of the rules-builder export and the firewall-write tests. Changes the firewall of this computer.
.DESCRIPTION
    Run elevated, inside the disposable test VM only, with NETAUDITOR_ALLOW_FIREWALL_WRITES=1.
    Restore the VM snapshot "clean" afterwards. Results: results.txt and the logs\ folder next to this script.
#>
[CmdletBinding()]
param([switch]$SkipRollbackWait, [switch]$SkipVmTests)

Set-StrictMode -Version 2.0
$ErrorActionPreference = 'Stop'
$Here = $PSScriptRoot
$Prefix = (Get-Content -LiteralPath (Join-Path $Here 'prefix.txt') -Raw).Trim()
$Group = $Prefix.Substring(0, $Prefix.Length - 'VmTest'.Length)          # the product's rule group
$PowerShell = Join-Path ([Environment]::SystemDirectory) 'WindowsPowerShell\v1.0\powershell.exe'
$Main = Join-Path $Here 'export-main.ps1'
$RollbackExport = Join-Path $Here 'export-rollback.ps1'
$Logs = Join-Path $Here 'logs'
$ResultsFile = Join-Path $Here 'results.txt'
$Results = New-Object Collections.Generic.List[string]
$script:Failures = 0

# ---- Safety: never on a physical computer, never without the explicit variable.
$isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
if (-not $isAdmin) { throw 'Run this script as administrator (inside the VM).' }
if ($env:NETAUDITOR_ALLOW_FIREWALL_WRITES -ne '1') { throw 'Set $env:NETAUDITOR_ALLOW_FIREWALL_WRITES = ''1'' first. This script changes the firewall.' }
$cs = Get-CimInstance Win32_ComputerSystem
if (("{0} {1}" -f $cs.Manufacturer, $cs.Model) -notmatch 'VMware|Virtual Machine|VirtualBox|KVM|QEMU|Xen|Parallels') { throw "Not a virtual machine ($($cs.Manufacturer) $($cs.Model)). Stopping." }
if (@(Get-NetFirewallRule -Group $Group -PolicyStore PersistentStore -ErrorAction SilentlyContinue).Count -gt 0) { throw "Rules of group $Group already exist. Restore the clean snapshot first." }
New-Item -ItemType Directory -Force -Path $Logs | Out-Null

function Write-Result([string]$Name, [bool]$Ok, [string]$Detail = '') {
    $line = '{0}  {1}{2}' -f ($(if ($Ok) { 'PASS' } else { 'FAIL' })), $Name, $(if ($Detail) { "  ($Detail)" } else { '' })
    if (-not $Ok) { $script:Failures++ }
    $Results.Add($line)
    Write-Host $line -ForegroundColor $(if ($Ok) { 'Green' } else { 'Red' })
}

# Runs an export in its own process, like a user would, and keeps its output. $Prelude is code run first (a test double).
function Invoke-Export([string]$Script, [string]$Arguments, [string]$Log, [string]$Prelude = '') {
    # A child's stderr arrives as error records; under 'Stop' in Windows PowerShell 5.1 the first one would throw here.
    $ErrorActionPreference = 'Continue'
    $cmd = "$Prelude & '$Script' $Arguments; exit `$LASTEXITCODE"
    $out = & $PowerShell -NoProfile -ExecutionPolicy Bypass -Command $cmd 2>&1 | Out-String
    $code = $LASTEXITCODE
    Set-Content -LiteralPath (Join-Path $Logs $Log) -Value ("exit code $code`r`n" + $out) -Encoding UTF8
    return [pscustomobject]@{ Code = $code; Output = $out }
}

function Get-Ours { @(Get-NetFirewallRule -Group $Group -PolicyStore PersistentStore -ErrorAction SilentlyContinue) }
function Get-Defaults { (Get-NetFirewallProfile -PolicyStore PersistentStore | Sort-Object Name | ForEach-Object { '{0}={1}/{2}' -f $_.Name, $_.DefaultInboundAction, $_.DefaultOutboundAction }) -join ' ' }
function Get-Enabled([string]$Name) {
    $rule = @(Get-NetFirewallRule -PolicyStore PersistentStore | Where-Object { $_.Name -ceq $Name })
    if ($rule.Count -eq 0) { return 'Missing' }
    return [string]$rule[0].Enabled
}
function Get-RollbackTasks { @(Get-ScheduledTask -TaskPath "\$Group\" -ErrorAction SilentlyContinue | Where-Object { $_.TaskName -like 'Rollback-*' }) }

$TurnOffAllow = "$Prefix-TurnOff-Allow"
$TurnOffBlock = "$Prefix-TurnOff-Block"
$Baseline = Get-Defaults
$Results.Add("Computer: $($cs.Manufacturer) $($cs.Model); Windows $([Environment]::OSVersion.Version); PowerShell $($PSVersionTable.PSVersion)")
$Results.Add("Baseline defaults (PersistentStore): $Baseline")

try {
    # ---- 0. Existing local rules for the plan to turn off.
    New-NetFirewallRule -Name $TurnOffAllow -DisplayName "$Prefix turn-off allow" -Direction Outbound -Action Allow -Program '%SystemRoot%\System32\curl.exe' -RemoteAddress '203.0.113.0/24' -PolicyStore PersistentStore | Out-Null
    New-NetFirewallRule -Name $TurnOffBlock -DisplayName "$Prefix turn-off block" -Direction Outbound -Action Block -RemoteAddress '203.0.113.0/24' -PolicyStore PersistentStore | Out-Null

    # ---- 1. -WhatIf changes nothing.
    $r = Invoke-Export $Main '-WhatIf' '1-whatif.txt'
    Write-Result '1  -WhatIf: no rule created' (@(Get-Ours).Count -eq 0) "rules: $(@(Get-Ours).Count), exit $($r.Code)"
    Write-Result '1  -WhatIf: existing rules still on' ((Get-Enabled $TurnOffAllow) -eq 'True' -and (Get-Enabled $TurnOffBlock) -eq 'True')
    Write-Result '1  -WhatIf: defaults unchanged, no rollback task' ((Get-Defaults) -eq $Baseline -and @(Get-RollbackTasks).Count -eq 0)

    # ---- 2. Apply.
    $r = Invoke-Export $Main '' '2-apply.txt'
    Write-Result '2  apply: exit code 0' ($r.Code -eq 0) "exit $($r.Code)"
    $expected = Get-Content -LiteralPath (Join-Path $Here 'expected-rules.txt')
    Write-Result '2  apply: rule count' (@(Get-Ours).Count -eq $expected.Count) "$(@(Get-Ours).Count) of $($expected.Count)"
    foreach ($line in $expected) {
        $f = $line.Split('|')   # Name|Action|Direction|Protocol|RemotePorts|LocalPorts|Program|Profiles
        $rule = Get-NetFirewallRule -Name $f[0] -PolicyStore PersistentStore -ErrorAction SilentlyContinue
        if (-not $rule) { Write-Result "2  rule $($f[0])" $false 'missing'; continue }
        $port = $rule | Get-NetFirewallPortFilter
        $app = $rule | Get-NetFirewallApplicationFilter
        $addr = $rule | Get-NetFirewallAddressFilter
        $profileOk = if ($f[7] -eq 'All') { [string]$rule.Profile -eq 'Any' } else { [string]$rule.Profile -eq $f[7] }
        $remote = if ($f[4]) { $f[4] } else { 'Any' }
        $localP = if ($f[5]) { $f[5] } else { 'Any' }
        $program = if ($f[6]) { $f[6] } else { 'Any' }
        $ok = ([string]$rule.Action -eq $f[1]) -and ([string]$rule.Direction -eq $f[2]) -and ([string]$port.Protocol -eq $f[3]) -and
              (($port.RemotePort -join ',') -eq $remote) -and (($port.LocalPort -join ',') -eq $localP) -and ($app.Program -eq $program) -and $profileOk -and
              ([string]$rule.Enabled -eq 'True') -and ($rule.Description -match [regex]::Escape("[$Group export="))
        Write-Result "2  rule $($rule.DisplayName)" $ok ("{0} {1} {2} remote {3} local {4} program {5} profile {6}; remote addresses: {7}" -f $rule.Action, $rule.Direction, $port.Protocol, ($port.RemotePort -join ','), ($port.LocalPort -join ','), $app.Program, $rule.Profile, (($addr.RemoteAddress | Select-Object -First 12) -join ', '))
    }
    $internet = Get-NetFirewallRule -Group $Group -PolicyStore PersistentStore | Where-Object { $_.DisplayName -like '*to the internet*' } | Get-NetFirewallAddressFilter
    Write-Result '2  IPv6 internet ranges accepted by Windows' ((@($internet | ForEach-Object { $_.RemoteAddress }) -join ' ') -match 'fe00::') ((@($internet | ForEach-Object { $_.RemoteAddress })) -join ', ')
    Write-Result '2  existing rules switched off' ((Get-Enabled $TurnOffAllow) -eq 'False' -and (Get-Enabled $TurnOffBlock) -eq 'False')
    Write-Result '2  a missing rule is reported, not fatal' ($r.Output -match [regex]::Escape("$Prefix-Missing"))
    $now = (Get-Defaults) -split ' '
    $was = $Baseline -split ' '
    Write-Result '2  default outbound Block on Private and Public, Domain untouched' (@($now -match '^Private=.*/Block$').Count -eq 1 -and @($now -match '^Public=.*/Block$').Count -eq 1 -and (@($now -like 'Domain=*')[0] -eq @($was -like 'Domain=*')[0])) (Get-Defaults)
    Write-Result '2  rollback task registered' (@(Get-RollbackTasks).Count -eq 1)

    # ---- 3. -ConfirmWorking cancels the rollback and keeps the change.
    $r = Invoke-Export $Main '-ConfirmWorking' '3-confirm.txt'
    Write-Result '3  -ConfirmWorking: task removed, defaults kept' ($r.Code -eq 0 -and @(Get-RollbackTasks).Count -eq 0 -and (Get-Defaults) -ne $Baseline) "exit $($r.Code)"

    # ---- 4. Running again changes nothing and creates no duplicates.
    $r = Invoke-Export $Main '' '4-again.txt'
    Write-Result '4  second run: no duplicates, all skipped' (@(Get-Ours).Count -eq $expected.Count -and $r.Output -match "Skipped \(already present\): $($expected.Count)") "rules $(@(Get-Ours).Count), exit $($r.Code)"
    Write-Result '4  second run re-registers a rollback (defaults applied again)' (@(Get-RollbackTasks).Count -eq 1)

    # ---- 5. -Remove undoes everything this export did.
    $r = Invoke-Export $Main '-Remove' '5-remove.txt'
    Write-Result '5  -Remove: rules gone' (@(Get-Ours).Count -eq 0) "rules $(@(Get-Ours).Count), exit $($r.Code)"
    Write-Result '5  -Remove: existing rules on again' ((Get-Enabled $TurnOffAllow) -eq 'True' -and (Get-Enabled $TurnOffBlock) -eq 'True')
    Write-Result '5  -Remove: defaults restored' ((Get-Defaults) -eq $Baseline) (Get-Defaults)
    Write-Result '5  -Remove: pending rollback cancelled' (@(Get-RollbackTasks).Count -eq 0) "tasks $(@(Get-RollbackTasks).Count)"

    # ---- 6. Fail closed: one new rule fails, so no existing rule is switched off and the defaults stay.
    $double = "`$ExecutionContext.InvokeCommand.PreCommandLookupAction = { param(`$n, `$e) if (`$n -eq 'New-NetFirewallRule') { `$e.CommandScriptBlock = { if ((`$args -join ' ') -match 'UDP 53') { throw 'Simulated failure (VM test)' }; NetSecurity\New-NetFirewallRule @args } } };"
    $r = Invoke-Export $Main '' '6-failclosed.txt' $double
    Write-Result '6  fail closed: exit code 1' ($r.Code -eq 1) "exit $($r.Code)"
    Write-Result '6  fail closed: the other rules were created' (@(Get-Ours).Count -eq $expected.Count - 1) "rules $(@(Get-Ours).Count)"
    Write-Result '6  fail closed: existing rules left on' ((Get-Enabled $TurnOffAllow) -eq 'True' -and (Get-Enabled $TurnOffBlock) -eq 'True')
    Write-Result '6  fail closed: defaults unchanged, no rollback task' ((Get-Defaults) -eq $Baseline -and @(Get-RollbackTasks).Count -eq 0) (Get-Defaults)
    Write-Result '6  the simulated failure is reported' ($r.Output -match 'Simulated failure') ''
    $r = Invoke-Export $Main '-Remove' '6-cleanup.txt'
    Write-Result '6  cleanup with -Remove' (@(Get-Ours).Count -eq 0 -and @(Get-RollbackTasks).Count -eq 0 -and (Get-Defaults) -eq $Baseline) (Get-Defaults)

    # ---- 7. The timed rollback restores the previous configuration on its own.
    if (-not $SkipRollbackWait) {
        $namesBefore = @(Get-NetFirewallRule -PolicyStore PersistentStore | ForEach-Object { $_.Name })
        $r = Invoke-Export $RollbackExport '' '7-rollback-apply.txt'
        Write-Result '7  rollback export applied' ($r.Code -eq 0 -and (Get-Defaults) -ne $Baseline -and @(Get-RollbackTasks).Count -eq 1) "exit $($r.Code), tasks $(@(Get-RollbackTasks).Count), $(Get-Defaults)"
        Write-Host 'Waiting for the 2-minute rollback (up to 5 minutes)...'
        $deadline = (Get-Date).AddMinutes(5)
        while ((Get-Date) -lt $deadline -and (Get-Defaults) -ne $Baseline) { Start-Sleep -Seconds 15 }
        Write-Result '7  rollback restored the defaults' ((Get-Defaults) -eq $Baseline) (Get-Defaults)
        Write-Result '7  rollback removed the rules the export created' (@(Get-Ours).Count -eq 0) "rules $(@(Get-Ours).Count)"
        # Does netsh advfirewall import keep rule names (IDs)? The app tracks rules by ID, so record exactly what came back.
        $back = @(Get-NetFirewallRule -PolicyStore PersistentStore | Where-Object { $_.DisplayName -like "$Prefix turn-off*" })
        $Results.Add('INFO  after import, test rules by display name: ' + (($back | ForEach-Object { '{0} -> Name {1}, Enabled {2}' -f $_.DisplayName, $_.Name, $_.Enabled }) -join '; '))
        $namesAfter = @(Get-NetFirewallRule -PolicyStore PersistentStore | ForEach-Object { $_.Name })
        $Results.Add(('INFO  rule names before the rollback export: {0}; after the import: {1}; names kept: {2}' -f $namesBefore.Count, $namesAfter.Count, @($namesBefore | Where-Object { $namesAfter -ccontains $_ }).Count))
        Write-Result '7  rollback brought back the existing rules, enabled' ($back.Count -eq 2 -and @($back | Where-Object { [string]$_.Enabled -ne 'True' }).Count -eq 0) "found $($back.Count)"
        Write-Result '7  rule names (IDs) kept by netsh import' ((Get-Enabled $TurnOffAllow) -ne 'Missing' -and (Get-Enabled $TurnOffBlock) -ne 'Missing')
        $r = Invoke-Export $RollbackExport '-ConfirmWorking' '7-confirm-after-rollback.txt'
        Write-Result '7  -ConfirmWorking after the rollback says so and exits 1' ($r.Code -eq 1 -and $r.Output -match 'rollback already ran') "exit $($r.Code)"
        Invoke-Export $RollbackExport '-Remove' '7-cleanup.txt' | Out-Null
        Get-RollbackTasks | ForEach-Object { Unregister-ScheduledTask -TaskName $_.TaskName -TaskPath $_.TaskPath -Confirm:$false }
    }
}
catch {
    Write-Result 'harness error' $false ($_ | Out-String).Trim()
}
finally {
    Get-NetFirewallRule -PolicyStore PersistentStore | Where-Object { $_.DisplayName -like "$Prefix turn-off*" } | Remove-NetFirewallRule -ErrorAction SilentlyContinue
    Write-Result 'end state: no product rules, defaults as at the start' (@(Get-Ours).Count -eq 0 -and (Get-Defaults) -eq $Baseline) (Get-Defaults)
}

# ---- 8. The firewall-write tests (ChangeApplier, RuleHelper scripts, undo), self-contained build.
if (-not $SkipVmTests) {
    $exe = Join-Path $Here 'vmtests\NetAuditor.VmTests.exe'
    $out = & $exe 2>&1 | Out-String
    $code = $LASTEXITCODE
    Set-Content -LiteralPath (Join-Path $Logs '8-vmtests.txt') -Value ("exit code $code`r`n" + $out) -Encoding UTF8
    $summary = ($out -split "`r?`n" | Where-Object { $_ -match 'total:|succeeded:|failed:|skipped:|^failed ' }) -join '; '
    Write-Result '8  firewall-write tests (NetAuditor.VmTests.exe)' ($code -eq 0) $summary
}

$Results.Add("Failures: $script:Failures")
Set-Content -LiteralPath $ResultsFile -Value $Results -Encoding UTF8
Write-Host ''
Write-Host "Done: $script:Failures failure(s). Results in $ResultsFile, logs in $Logs."
Write-Host 'Restore the VM snapshot "clean" afterwards.'
