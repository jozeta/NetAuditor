# VM validation: rules-builder export (2026-12-22)

Run of `tests/vm-kit` in the disposable VM (VMware, Windows 11 Pro build 26300, Windows PowerShell 5.1.26100),
elevated, with `NETAUDITOR_ALLOW_FIREWALL_WRITES=1`. Result: **0 failures**.

| Step | Checked | Result |
|---|---|---|
| 1 | `-WhatIf`: no rule, existing rules on, defaults and tasks unchanged | pass |
| 2 | Apply: 6 rules from 5 builder rules with exact action, direction, protocol, ports, program, profile and addresses; IPv6 internet ranges accepted by Windows; 2 local rules switched off; a missing rule only warned about; outbound Block on Private and Public, Domain untouched; rollback task registered | pass |
| 3 | `-ConfirmWorking` removes the task and keeps the defaults | pass |
| 4 | Second run: no duplicates, all skipped | pass |
| 5 | `-Remove`: rules gone, switched-off rules on again, defaults restored (including NotConfigured), pending rollback cancelled | pass |
| 6 | Fail closed: one rule fails, exit 1, the other 5 created, existing rules left on, defaults unchanged | pass |
| 7 | The 2-minute rollback restores defaults and rules by itself; `-ConfirmWorking` afterwards exits 1 | pass |
| 8 | `NetAuditor.VmTests` (ChangeApplier, RuleHelper scripts, undo): 9 tests, 0 failed, 1 skipped (development-build gate test, Release build) | pass |

Findings during the runs:

- **Fixed (e5ae835):** `-Remove` left a pending rollback task registered. It would later import the old backup and
  undo whatever changed after `-Remove`.
- `netsh advfirewall import` keeps rule names (IDs): 483 of 483 local rule names were identical after the
  rollback import. Rule-ID based history and drift tracking survive a restore.
- Windows stores the IPv4 CIDR ranges as address/mask (`10.0.0.0/255.0.0.0`) and keeps IPv6 ranges as given.

Not covered: the installer, uninstaller and clear-history scripts; Group Policy, MDM and Mixed detection (needs a
managed VM).
