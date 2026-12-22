<#
.SYNOPSIS
    VM-ONLY test of Install.ps1, Clear-History.ps1 and Uninstall.ps1, the collector service and pipe access.
.DESCRIPTION
    Run elevated, inside the disposable test VM only, with NETAUDITOR_ALLOW_FIREWALL_WRITES=1, from a kit whose
    package\ folder was made by installer\Build-Package.ps1. It installs and uninstalls the product twice, creates and
    deletes a temporary local user, and changes the Private outbound default. Restore the VM snapshot "clean" afterwards.
    Results: install-results.txt and logs-install\ next to this script.
#>
[CmdletBinding()]
param([int]$CollectSeconds = 60)

Set-StrictMode -Version 2.0
$ErrorActionPreference = 'Stop'
$Here = $PSScriptRoot
$Package = Join-Path $Here 'package'
$PowerShell = Join-Path ([Environment]::SystemDirectory) 'WindowsPowerShell\v1.0\powershell.exe'
$Sc = Join-Path ([Environment]::SystemDirectory) 'sc.exe'
$Logs = Join-Path $Here 'logs-install'
$ResultsFile = Join-Path $Here 'install-results.txt'
$Results = New-Object Collections.Generic.List[string]
$script:Failures = 0

# The product name comes from the package itself (Collector\<Product>.Collector.exe).
$collectorExe = @(Get-ChildItem -LiteralPath (Join-Path $Package 'Collector') -Filter '*.Collector.exe' -ErrorAction SilentlyContinue)
if ($collectorExe.Count -ne 1) { throw "No package found in $Package. Build it with installer\Build-Package.ps1 and copy it there." }
$Product = $collectorExe[0].Name -replace '\.Collector\.exe$', ''
$Service = "${Product}Collector"
$Target = Join-Path ([Environment]::GetFolderPath([Environment+SpecialFolder]::ProgramFiles)) $Product
$DataDir = Join-Path ([Environment]::GetFolderPath([Environment+SpecialFolder]::CommonApplicationData)) $Product
$Shortcut = Join-Path ([Environment]::GetFolderPath([Environment+SpecialFolder]::CommonPrograms)) "$Product.lnk"
$Cli = Join-Path $Target 'Cli\netauditor.exe'

# ---- Safety.
$isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
if (-not $isAdmin) { throw 'Run this script as administrator (inside the VM).' }
if ($env:NETAUDITOR_ALLOW_FIREWALL_WRITES -ne '1') { throw 'Set $env:NETAUDITOR_ALLOW_FIREWALL_WRITES = ''1'' first. This script installs a service and changes the firewall.' }
$cs = Get-CimInstance Win32_ComputerSystem
if (("{0} {1}" -f $cs.Manufacturer, $cs.Model) -notmatch 'VMware|Virtual Machine|VirtualBox|KVM|QEMU|Xen|Parallels') { throw "Not a virtual machine ($($cs.Manufacturer) $($cs.Model)). Stopping." }
if (Get-Service -Name $Service -ErrorAction SilentlyContinue) { throw "$Service is already installed. Restore the clean snapshot first." }
if (Test-Path -LiteralPath $Target) { throw "$Target exists. Restore the clean snapshot first." }
New-Item -ItemType Directory -Force -Path $Logs | Out-Null

function Write-Result([string]$Name, [bool]$Ok, [string]$Detail = '') {
    $line = '{0}  {1}{2}' -f ($(if ($Ok) { 'PASS' } else { 'FAIL' })), $Name, $(if ($Detail) { "  ($Detail)" } else { '' })
    if (-not $Ok) { $script:Failures++ }
    $Results.Add($line)
    Write-Host $line -ForegroundColor $(if ($Ok) { 'Green' } else { 'Red' })
}
function Write-Info([string]$Text) { $Results.Add("INFO  $Text"); Write-Host "INFO  $Text" }

# Runs an installer script in its own elevated process, as an administrator would.
function Invoke-Script([string]$Script, [string]$Arguments, [string]$Log) {
    # A child's stderr arrives as error records; under 'Stop' in Windows PowerShell 5.1 the first one would throw here.
    $ErrorActionPreference = 'Continue'
    # -NonInteractive: an unexpected prompt fails (and shows in the log) instead of waiting at the console.
    $out = & $PowerShell -NoProfile -NonInteractive -ExecutionPolicy Bypass -Command "& '$Script' $Arguments; exit `$LASTEXITCODE" 2>&1 | Out-String
    $code = $LASTEXITCODE
    Set-Content -LiteralPath (Join-Path $Logs $Log) -Value ("exit code $code`r`n" + $out) -Encoding UTF8
    return [pscustomobject]@{ Code = $code; Output = $out }
}

function Invoke-Cli([string]$Arguments, [string]$Log) {
    # A child's stderr arrives as error records; under 'Stop' in Windows PowerShell 5.1 the first one would throw here.
    $ErrorActionPreference = 'Continue'
    $out = & $PowerShell -NoProfile -Command "& '$Cli' $Arguments; exit `$LASTEXITCODE" 2>&1 | Out-String
    $code = $LASTEXITCODE
    Set-Content -LiteralPath (Join-Path $Logs $Log) -Value ("exit code $code`r`n" + $out) -Encoding UTF8
    return [pscustomobject]@{ Code = $code; Output = $out }
}

function Get-Json([string]$Text) { try { return ($Text | ConvertFrom-Json) } catch { return $null } }

# Same test as the installer scripts: not a link, owner SYSTEM or Administrators, nobody else may write.
function Test-AdminOnly([string]$Path) {
    $item = Get-Item -LiteralPath $Path -Force -ErrorAction SilentlyContinue
    if (-not $item) { return 'missing' }
    if ($item.Attributes -band [IO.FileAttributes]::ReparsePoint) { return 'reparse point' }
    $acl = Get-Acl -LiteralPath $Path
    $admins = 'S-1-5-18', 'S-1-5-32-544'
    $owner = $acl.GetOwner([Security.Principal.SecurityIdentifier]).Value
    if ($owner -notin $admins -and $owner -ne 'S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464') { return "owner $owner" }   # or TrustedInstaller
    $writes = [Security.AccessControl.FileSystemRights] 'WriteData, AppendData, WriteExtendedAttributes, WriteAttributes, DeleteSubdirectoriesAndFiles, Delete, ChangePermissions, TakeOwnership'
    foreach ($rule in $acl.GetAccessRules($true, $true, [Security.Principal.SecurityIdentifier])) {
        if ($rule.AccessControlType -ne 'Allow' -or $rule.IdentityReference.Value -in $admins) { continue }
        if ($rule.IdentityReference.Value -eq 'S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464') { continue }
        if ($rule.FileSystemRights -band $writes) { return "writable by $($rule.IdentityReference.Value)" }
    }
    return 'ok'
}

function Wait-Collector([int]$Seconds) {
    $deadline = (Get-Date).AddSeconds($Seconds)
    while ((Get-Date) -lt $deadline) {
        $r = Invoke-Cli 'status --json' 'status-poll.txt'
        if ($r.Code -eq 0) { return $true }
        Start-Sleep -Seconds 3
    }
    return $false
}

# Runs the CLI in the logged-on user's session with a filtered (unelevated) token, through a one-off task.
function Invoke-CliUnelevated([string]$Arguments, [string]$OutFile) {
    $name = "$Product-VmTest-Unelevated"
    $sid = [Security.Principal.WindowsIdentity]::GetCurrent().User.Value
    $cmd = Join-Path ([Environment]::SystemDirectory) 'cmd.exe'
    $action = New-ScheduledTaskAction -Execute $cmd -Argument ("/v:on /c `"`"$Cli`" $Arguments > `"$OutFile`" 2>&1 & echo exit=!errorlevel! >> `"$OutFile`"`"")
    $principal = New-ScheduledTaskPrincipal -UserId $sid -LogonType Interactive -RunLevel Limited
    Register-ScheduledTask -TaskName $name -Action $action -Principal $principal -Force | Out-Null
    try {
        Start-ScheduledTask -TaskName $name
        $deadline = (Get-Date).AddSeconds(60)
        do { Start-Sleep -Seconds 2 } while ((Get-ScheduledTask -TaskName $name).State -eq 'Running' -and (Get-Date) -lt $deadline)
        Start-Sleep -Seconds 1
        return (Get-Content -LiteralPath $OutFile -Raw -ErrorAction SilentlyContinue)
    } finally { Unregister-ScheduledTask -TaskName $name -Confirm:$false -ErrorAction SilentlyContinue }
}

$Results.Add("Computer: $($cs.Manufacturer) $($cs.Model); Windows $([Environment]::OSVersion.Version); PowerShell $($PSVersionTable.PSVersion); product $Product")
$tempUser = 'navmtest' + (Get-Random -Minimum 1000 -Maximum 9999)
$userCreated = $false

try {
    # ---- 1. Install.
    $r = Invoke-Script (Join-Path $Package 'Install.ps1') '' '1-install.txt'
    Write-Result '1  Install.ps1 exit code 0' ($r.Code -eq 0) "exit $($r.Code)"
    $svc = Get-CimInstance Win32_Service -Filter "Name='$Service'"
    Write-Result '1  service registered, automatic, running' ($svc -and $svc.StartMode -eq 'Auto' -and $svc.State -eq 'Running') $(if ($svc) { "$($svc.StartMode) $($svc.State) as $($svc.StartName)" } else { 'missing' })
    Write-Result '1  service path quoted and absolute' ($svc -and $svc.PathName.StartsWith('"' + $Target + '\')) $(if ($svc) { $svc.PathName })
    $failure = (& $Sc qfailure $Service | Out-String)
    Write-Result '1  restarts after a failure' ($failure -match 'RESTART') (($failure -split "`r?`n" | Where-Object { $_ -match 'RESTART|RESET' }) -join ' ').Trim()
    Write-Result '1  service SID unrestricted' ((& $Sc qsidtype $Service | Out-String) -match 'UNRESTRICTED')
    Write-Result "1  $Target writable by administrators only" ((Test-AdminOnly $Target) -eq 'ok') (Test-AdminOnly $Target)
    Write-Result '1  Start menu shortcut' (Test-Path -LiteralPath $Shortcut)
    $r = Invoke-Script (Join-Path $Package 'Install.ps1') '' '1-install-again.txt'
    Write-Result '1  a second install refuses and changes nothing' ($r.Code -ne 0 -and $r.Output -match 'already installed') "exit $($r.Code)"

    # ---- 2. The collector answers, keeps its data in an admin-only folder, and reports its sources.
    Write-Result '2  collector answers on the pipe' (Wait-Collector 90)
    Write-Result "2  $DataDir writable by administrators only" ((Test-AdminOnly $DataDir) -eq 'ok') (Test-AdminOnly $DataDir)
    $curl = Join-Path ([Environment]::SystemDirectory) 'curl.exe'
    for ($i = 0; $i -lt 3; $i++) { try { & $curl -s -o NUL --max-time 10 https://example.com 2>$null } catch { }; Resolve-DnsName example.org -ErrorAction SilentlyContinue | Out-Null; Start-Sleep -Seconds 2 }
    Write-Host "Collecting for $CollectSeconds seconds..."
    Start-Sleep -Seconds $CollectSeconds
    $cov = Get-Json (Invoke-Cli 'coverage --json' '2-coverage.json').Output
    if ($cov) {
        foreach ($s in $cov.sources) { Write-Info ('source {0}: {1}, events {2}, lost {3}, errors {4}{5}' -f $s.source, $s.state, $s.events, $s.eventsLost, $s.errors, $(if ($s.detail) { " - $($s.detail)" } else { '' })) }
        $bad = @($cov.sources | Where-Object { $_.state -in 'Degraded', 'Unavailable' })
        Write-Result '2  no source degraded or unavailable' ($bad.Count -eq 0) (($bad | ForEach-Object { "$($_.source): $($_.state)" }) -join '; ')
    } else { Write-Result '2  coverage readable' $false }
    $conn = Get-Json (Invoke-Cli 'connections --json --since 10m --limit 500' '2-connections.json').Output
    $curlSeen = @($conn | Where-Object { $_.processPath -like '*\curl.exe' })
    Write-Result '2  the test traffic (curl.exe) was recorded' ($curlSeen.Count -gt 0) "$(@($conn).Count) connections, curl $($curlSeen.Count)"
    $st = Get-Json (Invoke-Cli 'status --json' '2-status.json').Output
    Write-Result '2  history database in the data folder' ($st -and $st.databasePath -like "$DataDir*" -and (Test-Path -LiteralPath $st.databasePath)) $(if ($st) { "$($st.databasePath), flows $($st.flowsStored)" })

    # ---- 3. Pipe access: the installing user unelevated yes, another user no.
    $shared = Join-Path ([Environment]::GetFolderPath([Environment+SpecialFolder]::CommonApplicationData)) "$Product-VmTest"
    New-Item -ItemType Directory -Force -Path $shared | Out-Null
    $acl = Get-Acl -LiteralPath $shared
    $acl.AddAccessRule((New-Object Security.AccessControl.FileSystemAccessRule((New-Object Security.Principal.SecurityIdentifier('S-1-5-32-545')), 'Modify', 'ContainerInherit, ObjectInherit', 'None', 'Allow')))
    Set-Acl -LiteralPath $shared -AclObject $acl
    $out = Invoke-CliUnelevated 'status' (Join-Path $shared 'unelevated.txt')
    Set-Content -LiteralPath (Join-Path $Logs '3-unelevated.txt') -Value $out -Encoding UTF8
    Write-Result '3  the installing user can query unelevated' ($out -match 'exit=0' -and $out -match 'collector') (($out -split "`r?`n" | Select-Object -First 2) -join ' ')

    Add-Type -AssemblyName System.Web
    $password = [Web.Security.Membership]::GeneratePassword(20, 4) + 'Aa1!'   # never shown or stored
    $secure = ConvertTo-SecureString $password -AsPlainText -Force
    New-LocalUser -Name $tempUser -Password $secure -Description 'Temporary VM test user' -AccountNeverExpires | Out-Null
    $userCreated = $true
    $cred = New-Object Management.Automation.PSCredential(".\$tempUser", $secure)
    $otherOut = Join-Path $shared 'other.txt'
    $otherErr = Join-Path $shared 'other-err.txt'
    $p = Start-Process -FilePath $Cli -ArgumentList 'status' -Credential $cred -LoadUserProfile -WorkingDirectory $shared -RedirectStandardOutput $otherOut -RedirectStandardError $otherErr -PassThru -Wait
    $other = (Get-Content -LiteralPath $otherOut -Raw -ErrorAction SilentlyContinue) + (Get-Content -LiteralPath $otherErr -Raw -ErrorAction SilentlyContinue)
    Set-Content -LiteralPath (Join-Path $Logs '3-other-user.txt') -Value ("exit code $($p.ExitCode)`r`n$other") -Encoding UTF8
    Write-Result '3  another user is refused' ($p.ExitCode -ne 0 -and $other -notmatch 'flows stored') "exit $($p.ExitCode): $((($other -split "`r?`n") | Where-Object { $_ } | Select-Object -First 1))"

    # ---- 4. CLI report against the running collector.
    $reportRoot = Join-Path $Logs 'report'
    $r = Invoke-Cli "report --out '$reportRoot' --redact all" '4-report.txt'
    $files = @(Get-ChildItem -LiteralPath $reportRoot -Recurse -File -ErrorAction SilentlyContinue)
    Write-Result '4  netauditor report writes html, csv and json' ($r.Code -eq 0 -and @($files | Where-Object Extension -eq '.html').Count -gt 0 -and @($files | Where-Object Extension -eq '.json').Count -gt 0 -and @($files | Where-Object Extension -eq '.csv').Count -gt 0) "exit $($r.Code), $($files.Count) files"

    # ---- 5. Clear-History: stops the collector, deletes the history, starts it again with an empty one.
    $before = Get-Json (Invoke-Cli 'status --json' '5-status-before.json').Output
    $clearedAt = (Get-Date).ToUniversalTime()
    $r = Invoke-Script (Join-Path $Target 'Clear-History.ps1') '-Force' '5-clear-history.txt'
    Write-Result '5  Clear-History.ps1 exit code 0' ($r.Code -eq 0) "exit $($r.Code)"
    Write-Result '5  collector running again' ((Get-Service $Service).Status -eq 'Running' -and (Wait-Collector 60))
    $after = Get-Json (Invoke-Cli 'status --json' '5-status-after.json').Output
    Write-Result '5  history restarted' ($before -and $after -and [long]$after.flowsStored -lt [long]$before.flowsStored -and ([datetime]$after.firstDataUtc).ToUniversalTime() -ge $clearedAt.AddSeconds(-5)) $(if ($before -and $after) { "flows $($before.flowsStored) -> $($after.flowsStored); history since $($after.firstDataUtc)" })

    # ---- 6. Uninstall keeping history and rules.
    # One rule as the app writes it (group and id marker), and a decoy in the same group without the marker, which
    # was not created by the app and must survive every uninstall.
    New-NetFirewallRule -Name "$Product-VmTest-Rule" -DisplayName "$Product VM test rule" -Group $Product -Description ("VM test [{0} id={1}]" -f $Product, [guid]::NewGuid().ToString('N')) -Direction Outbound -Action Allow -Program '%SystemRoot%\System32\curl.exe' -RemoteAddress '203.0.113.0/24' -PolicyStore PersistentStore | Out-Null
    New-NetFirewallRule -Name "$Product-VmTest-Decoy" -DisplayName "$Product VM test decoy (not created by the app)" -Group $Product -Description 'made by another tool' -Direction Outbound -Action Allow -Program '%SystemRoot%\System32\curl.exe' -RemoteAddress '203.0.113.0/24' -PolicyStore PersistentStore | Out-Null
    $r = Invoke-Script (Join-Path $Target 'Uninstall.ps1') '-KeepHistory -KeepRules' '6-uninstall-keep.txt'
    Write-Result '6  Uninstall -KeepHistory -KeepRules exit code 0' ($r.Code -eq 0) "exit $($r.Code)"
    Write-Result '6  service, program folder and shortcut removed' (-not (Get-Service $Service -ErrorAction SilentlyContinue) -and -not (Test-Path -LiteralPath $Target) -and -not (Test-Path -LiteralPath $Shortcut))
    Write-Result '6  history kept' (@(Get-ChildItem -LiteralPath $DataDir -Filter 'history.db*' -ErrorAction SilentlyContinue).Count -gt 0)
    Write-Result '6  created rule kept' ($null -ne (Get-NetFirewallRule -Name "$Product-VmTest-Rule" -PolicyStore PersistentStore -ErrorAction SilentlyContinue))

    # ---- 7. Reinstall with -RestrictPrivileges: do all sources still work with the reduced privilege list?
    $r = Invoke-Script (Join-Path $Package 'Install.ps1') '-RestrictPrivileges' '7-install-restricted.txt'
    Write-Result '7  Install.ps1 -RestrictPrivileges exit code 0' ($r.Code -eq 0) "exit $($r.Code)"
    Write-Info ('privileges: ' + ((& $Sc qprivs $Service | Out-String) -split "`r?`n" | Where-Object { $_ -match 'Se[A-Za-z]+Privilege' } | ForEach-Object { $_.Trim() }) -join ', ')
    Write-Result '7  collector answers with restricted privileges' (Wait-Collector 90)
    for ($i = 0; $i -lt 3; $i++) { try { & $curl -s -o NUL --max-time 10 https://example.net 2>$null } catch { }; Start-Sleep -Seconds 2 }
    Start-Sleep -Seconds $CollectSeconds
    $cov = Get-Json (Invoke-Cli 'coverage --json' '7-coverage.json').Output
    if ($cov) {
        foreach ($s in $cov.sources) { Write-Info ('restricted: source {0}: {1}, events {2}, errors {3}{4}' -f $s.source, $s.state, $s.events, $s.errors, $(if ($s.detail) { " - $($s.detail)" } else { '' })) }
        $bad = @($cov.sources | Where-Object { $_.state -in 'Degraded', 'Unavailable' })
        Write-Result '7  no source degraded with restricted privileges' ($bad.Count -eq 0) (($bad | ForEach-Object { "$($_.source): $($_.state)" }) -join '; ')
    } else { Write-Result '7  coverage readable' $false }
    $conn = Get-Json (Invoke-Cli 'connections --json --since 5m --limit 500' '7-connections.json').Output
    Write-Result '7  traffic still recorded with restricted privileges' (@($conn | Where-Object { $_.processPath -like '*\curl.exe' }).Count -gt 0) "$(@($conn).Count) connections"

    # ---- 8. Uninstall removing history and rules, with outbound blocked by default on Private.
    $privateBefore = [string](Get-NetFirewallProfile -Name Private -PolicyStore PersistentStore).DefaultOutboundAction
    Set-NetFirewallProfile -Name Private -PolicyStore PersistentStore -DefaultOutboundAction Block
    $r = Invoke-Script (Join-Path $Target 'Uninstall.ps1') '-RemoveHistory -RemoveRules -AllowOutboundAgain' '8-uninstall-remove.txt'
    Write-Result '8  Uninstall -RemoveHistory -RemoveRules -AllowOutboundAgain exit code 0' ($r.Code -eq 0) "exit $($r.Code)"
    Write-Result '8  created rules removed' ($null -eq (Get-NetFirewallRule -Name "$Product-VmTest-Rule" -PolicyStore PersistentStore -ErrorAction SilentlyContinue))
    Write-Result '8  a rule in the group without the app marker kept' ($null -ne (Get-NetFirewallRule -Name "$Product-VmTest-Decoy" -PolicyStore PersistentStore -ErrorAction SilentlyContinue))
    Remove-NetFirewallRule -Name "$Product-VmTest-Decoy" -PolicyStore PersistentStore -ErrorAction SilentlyContinue
    Write-Result '8  firewall backed up first' (@(Get-ChildItem -LiteralPath (Join-Path $DataDir 'backups') -Filter 'pre-uninstall-*.wfw' -ErrorAction SilentlyContinue).Count -gt 0)
    Write-Result '8  Private outbound default back to Allow' ([string](Get-NetFirewallProfile -Name Private -PolicyStore PersistentStore).DefaultOutboundAction -eq 'Allow') "was $privateBefore"
    Write-Result '8  history deleted' (@(Get-ChildItem -LiteralPath $DataDir -Filter 'history.db*' -ErrorAction SilentlyContinue).Count -eq 0)
    Write-Result '8  service, program folder and shortcut removed' (-not (Get-Service $Service -ErrorAction SilentlyContinue) -and -not (Test-Path -LiteralPath $Target) -and -not (Test-Path -LiteralPath $Shortcut))
    Write-Result '8  backups and change records kept' (Test-Path -LiteralPath (Join-Path $DataDir 'backups'))
}
catch {
    Write-Result 'harness error' $false ($_ | Out-String).Trim()
}
finally {
    if ($userCreated) {
        $profile = Get-CimInstance Win32_UserProfile | Where-Object { $_.LocalPath -like "*\$tempUser" }
        if ($profile) { $profile | Remove-CimInstance -ErrorAction SilentlyContinue }
        Remove-LocalUser -Name $tempUser -ErrorAction SilentlyContinue
    }
    Remove-Item -LiteralPath (Join-Path ([Environment]::GetFolderPath([Environment+SpecialFolder]::CommonApplicationData)) "$Product-VmTest") -Recurse -Force -ErrorAction SilentlyContinue
    # If the run stopped half-way, leave the VM uninstalled (rules kept, nothing asked).
    if ((Get-Service $Service -ErrorAction SilentlyContinue) -and (Test-Path -LiteralPath (Join-Path $Target 'Uninstall.ps1'))) {
        Write-Info 'cleanup: uninstalling after an early stop'
        Invoke-Script (Join-Path $Target 'Uninstall.ps1') '-RemoveHistory -KeepRules' 'cleanup-uninstall.txt' | Out-Null
    }
    Write-Result 'end state: not installed' (-not (Get-Service $Service -ErrorAction SilentlyContinue) -and -not (Test-Path -LiteralPath $Target))
}

$Results.Add("Failures: $script:Failures")
Set-Content -LiteralPath $ResultsFile -Value $Results -Encoding UTF8
Write-Host ''
Write-Host "Done: $script:Failures failure(s). Results in $ResultsFile, logs in $Logs."
Write-Host 'Restore the VM snapshot "clean" afterwards.'
