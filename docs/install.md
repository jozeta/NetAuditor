# Installing and removing NetAuditor

## From a release

Download `NetAuditor-<version>-x64-Setup.exe` from the [releases page](https://github.com/jozeta/NetAuditor/releases) and start it.

- **Try it with made-up data** installs nothing and needs no administrator rights. The unpacked files are removed when you close the app.
- **Install…** opens Windows PowerShell with administrator permission (that is the name the Windows prompt shows) and runs the `Install.ps1` described below for your account.

The program is not signed, so Windows SmartScreen may warn: choose **More info → Run anyway** only if the SHA-256 matches the one on the release page (`Get-FileHash <file>`). The `.zip` on the same page holds the package itself, for installing with the script.

To install a newer version, uninstall the old one first and keep the history when asked.

## Build the package

On a build computer with the .NET 10 SDK:

```powershell
powershell -ExecutionPolicy Bypass -File installer\Build-Package.ps1            # x64
powershell -ExecutionPolicy Bypass -File installer\Build-Package.ps1 -Platform arm64
```

The script writes `artifacts\package-<platform>\`. It refuses to overwrite an existing folder. It changes nothing on the build computer.

| Folder | Contents |
|---|---|
| `App\` | WinUI app (self-contained), with `RuleHelper\` beside it |
| `Collector\` | collector service (self-contained) |
| `Cli\` | `netauditor.exe` command-line tool |
| root | `Install.ps1`, `Uninstall.ps1`, `Clear-History.ps1` |

`dotnet publish` leaves out the app's resource index (`NetAuditor.pri`) and its compiled XAML (`*.xbf`). Without them the window cannot open. The script copies them from the build output and stops with an error if they are missing.

## Install

Always start the elevated scripts with `-NoProfile`, so that no PowerShell profile runs with administrator rights. Each script also loads modules only from the PowerShell and System32 folders, never through the module path it inherits from the user.

Run as administrator, on the target computer:

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File <package>\Install.ps1 [-AllowedUser DOMAIN\name] [-RestrictPrivileges]
```

The script does the following:

- It copies the package to `%ProgramFiles%\NetAuditor`. All three scripts find Program Files and ProgramData through the Windows known-folder API, never through environment variables, which the user can change even for an elevated process. Only administrators can write there, so nobody else can replace RuleHelper or the scripts that run elevated.
- It registers the `NetAuditorCollector` service:
  - automatic start;
  - restarts after a failure (three times, one minute apart);
  - a quoted binary path;
  - a service SID (`sc sidtype unrestricted`).
- It lets one user's unelevated app read the collector's pipe. Local, domain and Entra ID accounts are accepted. By default that is the user who runs the script. Give `-AllowedUser` when an administrator installs for someone else, because with an over-the-shoulder UAC prompt the "current user" is the administrator.
- It adds a Start menu shortcut.

The script refuses to run if the service or the install folder already exists.

It does not change:

- firewall rules or profiles;
- audit policy;
- the WFP net-event option;
- the data folder.

The collector creates `%ProgramData%\NetAuditor` itself, with access for SYSTEM and Administrators only. If the folder already exists with another owner or ACL, the collector moves it aside and reports that on the Coverage page.

### Service account and privileges

The collector runs as LocalSystem. A virtual service account was considered, because it would need fewer rights. It needs these:

| Data source | Needs |
|---|---|
| Kernel-Network and DNS ETW sessions | Administrators or Performance Log Users, and `SeSystemProfilePrivilege` for kernel providers |
| Security log (5157/5152, 4946–4950) | Event Log Readers or `SeSecurityPrivilege` |
| Firewall configuration (CIM, `MSFT_NetFirewall*`) | Administrators for some stores |
| Process image paths and signatures of other users' processes | `PROCESS_QUERY_LIMITED_INFORMATION`, which `SeDebugPrivilege` covers for protected processes |

This combination has not been tested in the VM, so LocalSystem stays the default.

`-RestrictPrivileges` limits the service's token to these privileges:

- `SeChangeNotifyPrivilege`
- `SeSecurityPrivilege`
- `SeSystemProfilePrivilege`
- `SeImpersonatePrivilege`
- `SeCreateGlobalPrivilege`
- `SeDebugPrivilege`

Windows removes every other privilege of LocalSystem from the service's token.

> **Verified in the VM** (Windows 11 26300, 2026-12-22): with `-RestrictPrivileges`, every source on the Coverage page reported OK or Running and traffic was recorded. If a source shows as degraded on another Windows build, uninstall and install again without the switch.

## Clear history

Settings → Privacy → **Clear history…** runs `%ProgramFiles%\NetAuditor\Clear-History.ps1` after the Windows administrator prompt. The app uses only a copy of the script under Program Files.

You can also run it yourself as administrator.

- It stops the collector, deletes `history.db*` (including any `NetAuditor.fallback-*` folder) and starts the collector again.
- It deletes only from folders that only administrators control: not a junction, owned by SYSTEM or Administrators, and writable by no other account. It skips any other folder with a warning.
- Firewall backups and change records are kept, because undo needs them.
- The firewall does not change.

## Signed packages

`Build-Package.ps1 -CertificateThumbprint <thumbprint> [-TimestampServer <url>]` signs the product's programs and the
three scripts. See `docs/packaging.md` for details and for the choice between scripts, MSI and MSIX.

## Uninstall

Run as administrator:

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File "%ProgramFiles%\NetAuditor\Uninstall.ps1" [-KeepHistory|-RemoveHistory] [-KeepRules|-RemoveRules] [-AllowOutboundAgain|-KeepOutboundBlock]
```

Without switches, the script asks two questions.

1. **History.** Should the observation database be deleted (from trusted folders only, as above)? Per-user app settings in `%LOCALAPPDATA%\NetAuditor` are left for each user to delete, because an elevated script should not trust where a user's folders are. Firewall backups and change records are always kept in `%ProgramData%\NetAuditor`. Delete that folder yourself when you no longer need them.
2. **Created rules.** This question only comes up when such rules exist. It covers rules in the local store whose group is `NetAuditor`; RuleHelper gives every rule it creates that group. Group Policy, MDM and all other rules are never touched. Before removing anything, the script:
   - exports the firewall to `%ProgramData%\NetAuditor\backups\pre-uninstall-<time>.wfw` (restore it with `netsh advfirewall import`). If that folder is not controlled by administrators only, it stops without removing anything;
   - if any profile blocks outbound connections by default, warns that removing the allow rules would cut programs off, and offers to set that default back to Allow. It never sets an inbound default to Allow.

The script always:

- stops and removes the service;
- closes the app if it runs from the install folder;
- removes the install folder and the shortcut.

Scheduled tasks under `\NetAuditor\` are left in place: a pending automatic rollback protects a change you have not confirmed, and a temporary rule still has to end. If you turned block auditing on, put the earlier setting back on the Coverage page before you uninstall.

> **Verified in the VM** (Windows 11 Pro 26300, Windows PowerShell 5.1, 2026-12-22) with `tests/vm-kit/Run-InstallTests.ps1`: install, refusal of a second install, service settings, admin-only folders, pipe access (installing user unelevated: yes; another user: no), Coverage, `netauditor report`, `Clear-History.ps1`, uninstall with `-KeepHistory -KeepRules`, reinstall with `-RestrictPrivileges`, and uninstall with `-RemoveHistory -RemoveRules -AllowOutboundAgain`. See `docs/vm-validation-install.md`. Not verified: "Clear history…" in Settings (through UAC) and detection of Group Policy or MDM rules (needs a managed VM).
