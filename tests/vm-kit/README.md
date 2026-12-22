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
