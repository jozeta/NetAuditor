# Threat model

Scope: NetAuditor as installed by `installer\Install.ps1` on one Windows 11 computer.

The method: list the assets and trust boundaries, then for each boundary the threats (STRIDE) and what stands against them. "Residual" means what remains.

## Assets

| Asset | Why it matters |
|---|---|
| Firewall configuration | Changing it opens the computer, or cuts it off |
| Observation history (`history.db`) | Reveals which programs a person uses, where they connect and when |
| Change records and firewall backups | Needed to undo. A forged record could make "undo" do something else |
| RuleHelper and the scripts it runs | Run as administrator |
| The collector's view of the system | The user decides from it. A false picture leads to wrong rules |

## Components and trust boundaries

```
 [ network / other programs ] --ETW, sockets, Security log--> [ Collector (LocalSystem) ] --SQLite--> history.db (SYSTEM+Admins)
                                                                    |  read-only pipe (SYSTEM, Admins, one user SID)
                                                                    v
                                                  [ App (user, unelevated) ] --change set file--> [ RuleHelper (admin, UAC, short-lived) ] --> Windows Firewall
                                                                                                         |-- backups, scripts, change records (%ProgramData%)
```

1. Observed data → collector. Process names, paths, DNS names and rule names are attacker-controlled.
2. Collector ↔ app, over the pipe.
3. App → RuleHelper, over a file and an elevation boundary.
4. RuleHelper → the firewall, PowerShell and the file system.
5. Exports leaving the computer: reports, packages and scripts.
6. Installer and uninstaller scripts run by an administrator.

## Threats and mitigations

### 1. Observed data is hostile

- **Injection into generated scripts.**
  - Mitigation: every value goes through `PsEscaper.SingleQuoted`, which also handles U+2018–U+201B. Scripts are never built by concatenating raw values. Tests cover quotes, typographic quotes, `$()` and newlines.
- **Injection into exports.**
  - HTML: every value is encoded, and a CSP (`default-src 'none'`) means no script runs, even if encoding were missed.
  - CSV: every field is quoted. A leading `= + - @ \t \r` gets a `'`. So does a formula after an embedded `;`, tab or line break, for spreadsheets that split on those.
  - JSON: a serializer, never string building.
- **Spoofing a trusted program.**
  - Process identity is (PID, start time), never the PID alone, so PID reuse cannot attach one program's traffic to another.
  - The program path comes from the kernel.
  - Signatures and hashes are pinned per file identity. A read that is not pinned never upgrades a verified identity.
- **Event floods (denial of service on the collector).**
  - The queue between ETW and the collector is bounded.
  - Overflow is dropped and counted, and the Coverage page shows it, so a gap is visible and never silent.
- **Residual.** A local administrator can forge ETW events or the Security log. The collector cannot detect that, and does not claim to.

### 2. The pipe

- **Who can connect.**
  - The pipe ACL allows SYSTEM, Administrators and one user SID, set at install.
  - Other users, and sandboxed AppContainer processes, cannot connect.
- **Pipe squatting.**
  - The app checks that the server process is the collector before using the pipe (`GetNamedPipeServerProcessId` and its image path), and refuses otherwise.
- **What a client can do.**
  - Verbs only read or compute: queries, simulation, draft checks, package verification.
  - No verb changes the firewall or the database; the collector contains no firewall-writing code, and an architecture test enforces that.
  - Requests are capped at 64 KiB and responses at 4 MiB.
  - Each verb validates its arguments.
- **Residual.** Any process running as the allowed user can read the history through the pipe. This is the same trust as the app itself. The history is that user's own activity, plus whatever other accounts did on the computer. On a shared computer, install for a user who may see all of it, or leave `-AllowedUser` to an administrator.

### 3. App → RuleHelper

- **Tampering with the change set between review and apply (TOCTOU).**
  - RuleHelper reads the change set file **once**, with a size cap.
  - It validates the change set again against the firewall as it is now.
  - It shows the user the exact differences in its own elevated window, and asks for confirmation there.
  - It applies only what it showed.
  - The scripts it runs are written to `%ProgramData%\NetAuditor\scripts`, which only administrators can write, so a non-admin cannot swap a script between writing and running it. It checks the folder's owner and ACL before every use.
- **Same-user UAC environment.** The unelevated app runs as the same user as the administrator approving UAC. Malware running as that user can:
  - start RuleHelper with its own change set. The user still sees the exact differences in the elevated window and must confirm. Users who confirm without reading remain a risk.
  - imitate the app's window, or the elevation prompt itself. This is the generic weakness of UAC as a security boundary. On Windows' own terms, UAC in this mode is not a security boundary. Mitigation is limited to keeping the elevated surface small: RuleHelper accepts only a narrow, validated change format and starts by absolute path from Program Files.
- **Allowed operations.** RuleHelper enforces the product boundaries itself, not the app. It never does any of the following:
  - turn a profile off;
  - set an inbound default to Allow, except when restoring a backup;
  - delete a rule it did not create;
  - change Group Policy or MDM rules.
- **Temporary rules.** The danger is a rule that stays after its time.
  - The SYSTEM task that ends the rule is registered before the rule is created; if that fails, nothing changes.
  - The task's script is in the admin-only scripts folder. It removes a rule only if its group, name and marker all say that this app made it and its time has passed.
  - The task ends itself only when no marked rule needs it and no automatic rollback is pending. After every restore RuleHelper makes itself, it registers the tasks again from the rules that came back.
  - A description that could be read as an end time is refused.
  - Residual: restoring a backup with other tools can bring back a temporary rule without its task.
- **Audit policy.** RuleHelper changes one subcategory, only on request, after a complete backup in the admin-only backups folder. It puts the whole backup back only if nothing else has changed since; otherwise it resets only its own setting. It refuses on centrally managed computers.
- **Concurrency.** A lock file stops two RuleHelpers from working at once.

### 4. RuleHelper → the system

- **Binary planting (CWE-426/428).**
  - Child processes (`netsh.exe`, `powershell.exe`, `sc.exe`) start by absolute path from the system directory, with `UseShellExecute = false` and a trusted working directory.
  - The service path is quoted.
- **A change that locks the user out.**
  - Every change is preceded by a backup (`netsh advfirewall export`).
  - Risky stages register a rollback task that restores the backup unless the user confirms within the time limit.
  - The default-deny step comes last, and only after every earlier step succeeded.
- **Forged change records.** Records are written only by RuleHelper into an admin-only folder, which users can read. Undo uses the record RuleHelper wrote, validated against the current firewall, and never a record supplied by the app.
- **Residual.** A local administrator can change anything, including NetAuditor's records. Nothing here defends against an administrator.

### 5. Data leaving the computer

- **Report contents.**
  - Redaction covers user, account and SID; the computer name; and internal addresses (with consistent pseudonyms).
  - It works on patterns. A rule or program name chosen by an attacker or a user can still contain identifying text. The report says what was redacted, and the guide tells the user to check before sharing.
  - Reports always go into a new folder, and existing files are never overwritten (`FileMode.CreateNew`).
- **Packages for administrators.**
  - Packages are scripts the administrator reviews and runs. NetAuditor never signs in to Intune, Graph or AD.
  - Package verification counts only Group Policy and MDM origins as delivered. A program path is compared normalised, and an unresolved one counts as a possible conflict.
- **Telemetry.** There is none. Any internet feature is off by default, says what it sends and to whom, and is started by the user. Location data and the knowledge file are imported from files the user chooses.

### 6. Installer and uninstaller

- **The setup program.** It never runs elevated itself, because a library or `.config` file placed beside it in Downloads would then load with administrator rights. When the user chooses Install, it starts Windows PowerShell from System32 elevated. That copies the package to a new folder under Program Files, checks the SHA-256 of the copy, and only then unpacks it and runs `Install.ps1`. "Try it" runs unelevated from a new folder in the user's temporary files. Residual: malware already running as the user can change what Setup asks PowerShell to do, or set .NET profiler variables for the account (Setup refuses to start if it sees them); that is the weakness of UAC described in section 3. Releases are unsigned for now: compare the SHA-256 with the one on the release page.
- **Integrity of installed files.** Install goes into `%ProgramFiles%\NetAuditor` (administrator-write). The app starts RuleHelper and `Clear-History.ps1` only from there.
- **Data folder pre-created by an attacker.** The collector checks the owner and ACL of `%ProgramData%\NetAuditor`. If they are wrong, it moves the folder aside, uses a fresh fallback folder and reports this on the Coverage page.
- **Redirected paths.**
  - With UAC on one account, an elevated process inherits the user's environment, and `HKCU\Environment` overrides the system values. So `$env:ProgramFiles` or `$env:ProgramData` could point an elevated script at a folder the user controls. A service binary installed there would run the user's code as SYSTEM.
  - The installer scripts and the scripts RuleHelper runs therefore take folders from the known-folder API (`[Environment]::GetFolderPath`). Tests enforce this for both.
- **Deleting from, or writing to, a folder another user prepared.** Anyone can create folders under ProgramData. Before deleting history or exporting a backup, the scripts check that the folder:
  - is not a junction or symbolic link;
  - is owned by SYSTEM or Administrators;
  - grants write access to no other account.

  They skip a folder that fails, and the uninstaller removes no rule if its backup folder fails.
  - The uninstaller does not delete per-user app settings, because where a user's folders are is under that user's control.
- **Uninstall removing too much.**
  - It removes only local-store rules in the `NetAuditor` group, after exporting the firewall.
  - It warns before leaving an outbound default Block without its allow rules.
  - It never sets an inbound default to Allow.
  - It leaves pending rollback tasks in place.
- **Residual.**
  - A user, or another tool, could put their own rules into the `NetAuditor` group. The uninstaller would treat them as created by NetAuditor, after asking.
  - The scripts passed in the VM on 2026-12-22. The setup program's Install button has not been run in the VM.

## Out of scope

- A malicious local administrator, kernel-mode malware, and a compromised Windows Firewall or WFP.
- Network-level attackers. NetAuditor does not filter or inspect traffic content.
- The correctness of third-party location databases, which carry their source and confidence.
