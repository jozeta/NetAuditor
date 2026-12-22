# VM validation: installer, service and pipe access

Run with `tests/vm-kit/Run-InstallTests.ps1` in the disposable VM (VMware, Windows 11 Pro 10.0.26300, Windows PowerShell 5.1.26100), restored to the `clean` snapshot before each run. Final run, 2026-12-22: **0 failures**.

| Step | Checked | Result |
|---|---|---|
| 1 | `Install.ps1`: service automatic and running as LocalSystem, quoted absolute path with `AllowedUserSid`, restart ×3 after failure, unrestricted service SID, program folder admin-only, Start menu shortcut, second install refused | PASS |
| 2 | collector answers; data folder admin-only; every source OK/Running (Security 5157/5152 Off, opt-in); test traffic (`curl.exe`) recorded; database in the data folder | PASS |
| 3 | installing user unelevated can query; a temporary second local user is refused | PASS |
| 4 | `netauditor report --redact all` writes HTML, CSV and JSON | PASS |
| 5 | `Clear-History.ps1 -Force`: exit 0, collector restarted, history empty | PASS |
| 6 | `Uninstall.ps1 -KeepHistory -KeepRules`: service, folder, shortcut removed; history and created rule kept | PASS |
| 7 | `Install.ps1 -RestrictPrivileges`: privileges SeChangeNotify, SeSecurity, SeSystemProfile, SeImpersonate, SeCreateGlobal, SeDebug; every source OK; traffic recorded | PASS |
| 8 | `Uninstall.ps1 -RemoveHistory -RemoveRules -AllowOutboundAgain` with Private outbound set to Block: firewall backed up, created rules removed, Private outbound back to Allow, history deleted, backups kept | PASS |

## Defects the runs found (all fixed)

- **Unelevated clients refused the installed collector** (abf4a0b). A standard user may not open a SYSTEM service's process, so the client's image-name check always failed. The client now accepts the process the Service Control Manager reports for the collector service, after the pipe-owner check; the image check remains for a collector run in a console.
- **`Clear-History.ps1` exited 1 after clearing** (abf4a0b). It listed `history.db*` before stopping the collector; SQLite removes `-wal`/`-shm` on close, so deleting them failed. It lists again after the stop.
- **`Uninstall.ps1 -RemoveRules` still asked** (42e5b0c). PowerShell names ignore case, so `$removeRules = $false` reset the switch. Variables renamed; `ArchitectureTests.Installer_scripts_never_overwrite_their_parameters` guards against it.
- Added `-AllowOutboundAgain` / `-KeepOutboundBlock` so the uninstall can run unattended (868e80c).
- Harness-only fixes: child stderr under `Stop` in 5.1, SIDs passed as `SecurityIdentifier`, `-NonInteractive` for child scripts.

## Not verified

- "Clear history…" in Settings, which goes through UAC.
- Detection of Group Policy, MDM and mixed rule sources (needs a domain- or Intune-managed VM).
