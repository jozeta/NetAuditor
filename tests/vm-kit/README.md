# VM test kit: rules-builder export and firewall-write tests

**VM only.** The kit changes the firewall of the computer it runs on. Restore the VM snapshot `clean` afterwards.

Build the kit (on the development computer; this only writes files):

```powershell
dotnet run --project tests/vm-kit/generator -- artifacts/vm-kit          # export-main.ps1, export-rollback.ps1, expected-rules.txt, prefix.txt
Copy-Item tests/vm-kit/Run-VmTests.ps1 artifacts/vm-kit/
dotnet publish tests/NetAuditor.VmTests -c Release -r win-x64 --self-contained -o artifacts/vm-kit/vmtests
```

Run in the VM, elevated Windows PowerShell:

```powershell
$env:NETAUDITOR_ALLOW_FIREWALL_WRITES = '1'
Set-ExecutionPolicy -Scope Process Bypass -Force
& .\Run-VmTests.ps1          # -SkipRollbackWait, -SkipVmTests to shorten
```

The harness refuses to run unless it is elevated, the variable is set, the computer reports itself as a virtual
machine and no rule of the product's group exists. It writes `results.txt` and `logs\`.

What it checks: -WhatIf changes nothing; every rule as planned (incl. the TCP/UDP split and IPv6 ranges); turned-off
rules disabled and a missing one only warned about; default deny with a registered rollback; -ConfirmWorking;
idempotent second run; -Remove (rules, re-enable, defaults, pending rollback); fail closed when one rule fails
(a command-lookup hook makes one New-NetFirewallRule throw); the timed rollback restoring the backup by itself;
then the NetAuditor.VmTests firewall-write tests.

## Install, uninstall and clear history (`Run-InstallTests.ps1`)

Build the package next to the harness, then run it in the VM the same way (elevated, variable set):

```powershell
installer\Build-Package.ps1 -Output artifacts\install-kit\package
Copy-Item tests\vm-kit\Run-InstallTests.ps1 artifacts\install-kit\
```

It installs, checks the service (automatic, quoted path, restart on failure, service SID), the admin-only program
and data folders, that the collector answers and records test traffic, the source health on Coverage, pipe access
(the installing user unelevated: yes; a temporary second local user: no), `netauditor report`, Clear-History,
uninstall keeping history and rules, a reinstall with -RestrictPrivileges (source health with the reduced
privileges), and uninstall removing history and rules with -AllowOutboundAgain. Results: `install-results.txt`.

## Group Policy and MDM detection (`Run-PolicyTests.ps1`)

Needs Windows Pro or higher (local Group Policy). Kit layout: `cli\` (self-contained `dotnet publish src/NetAuditor.Cli
-r win-x64 --self-contained`), `exports\` (output of the generator, which now also writes `export-policy.ps1`), and the
harness. It adds a rule and a profile setting to the local Group Policy object and checks that `netauditor audit`
reports Group Policy management with evidence, that `netauditor rules` lists the rule with origin GroupPolicy, and
that an export asking to turn the rule off leaves it alone. It then tries an MDM rule through the local MDM bridge
(as SYSTEM); if Windows accepts it, it checks that the audit reports Mixed. Everything is removed at the end.
Results: `policy-results.txt`.
