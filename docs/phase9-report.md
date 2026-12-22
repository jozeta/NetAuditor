# Phase 9 report: reports, installer, documentation

**The installer, uninstaller and clear-history scripts are UNTESTED beyond parsing.** They register services and can remove firewall rules, so they may run only in the disposable VM, never on the development computer. `Build-Package.ps1` was run, and the published app was started.

## What works

- **Audit report (Core, `Reports/`).**
  - `AuditReportBuilder` turns the assessment, coverage, exposure, rules with usage, and the 24-hour inventory into one report with seven sections:
    1. executive risk summary;
    2. scope, observation period, data sources and limitations;
    3. assessment narrative;
    4. findings (risk, description, evidence, impact, root cause, remediation, frameworks);
    5. rule usage;
    6. default-deny gaps per profile;
    7. configuration, exposure and inventory.
  - The overall risk is the worst finding, or Critical when a firewall profile is off. The narrative is formal and in the third person.
  - Limitations are derived from the data:
    - blind spots;
    - sources that were not running;
    - lost events;
    - check errors;
    - inputs that could not be read;
    - synthetic data.
  - So a missing input is stated, never hidden.
- **Writers.**
  - HTML: self-contained, inline CSS, CSP `default-src 'none'`, no script, every value HTML-encoded.
  - CSV: six tables, every field quoted, formula injection neutralised at the start of a value and after an embedded `;`, tab or line break, UTF-8 with BOM.
  - JSON.
- **Redaction (`Redactor`).** It replaces:
  - user profile names in drive, device (`\Device\HarddiskVolumeN`), UNC and `\\?\` paths;
  - `DOMAIN\user`;
  - account SIDs;
  - known user names;
  - the computer name;
  - internal IPv4 and IPv6 addresses, with consistent `[internal-N]` pseudonyms. Version strings are left alone.

  The report states what was redacted.
- **App: Assessment → Export report….**
  - A dialog offers redaction (all on by default) and formats, then a folder picker.
  - The report is always written to a new folder. `FileMode.CreateNew` means no existing file is overwritten.
  - An input that cannot be read becomes a limitation in the report, not a failure.
- **CLI: `netauditor report --out <folder> [--redact all|none|users,host,addresses] [--format html,csv,json]`.**
- **Pickers.** Every file and folder picker now uses `Microsoft.Windows.Storage.Pickers` (Windows App SDK, already a transitive dependency):
  - export report;
  - save package;
  - export rule;
  - import location data.

  The WinRT `FolderPicker` failed with E_FAIL (0x80004005) in the unpackaged app. Found while testing the export.
- **Clear history.**
  - `Clear-History.ps1` stops the collector, deletes `history.db*` (including fallback folders), and starts the collector again. Backups and change records are kept.
  - Settings → Privacy → **Clear history…** confirms first, then runs the script through the administrator prompt, but only a copy under Program Files.
  - The pipe stays read-only: there is no "clear" verb.
- **Installer** (`installer/`):
  - `Build-Package.ps1` publishes the app, RuleHelper, collector and CLI into one folder (x64 or arm64).
  - `Install.ps1`:
    - copies to Program Files;
    - registers the collector (automatic start, restart on failure, quoted path, service SID);
    - gives the pipe to one user SID;
    - adds a Start menu shortcut;
    - takes an optional `-RestrictPrivileges`.
  - `Uninstall.ps1` asks about the history and the created rules:
    - it removes only local-store rules in the product's group;
    - it exports the firewall first;
    - it offers to set an outbound default Block back to Allow before removing the allow rules;
    - it leaves pending rollback tasks in place.
  - Every script names the product once. An architecture test checks that name against `ProductInfo.Name`.
- **Documentation.**
  - `docs/install.md`: build, install, privileges, clear history, uninstall.
  - `docs/user-guide.md`: pages, confidence labels, moving to default deny, reports, privacy.
  - `docs/threat-model.md`: assets, trust boundaries, STRIDE per boundary, residual risks, out of scope.
- **UI redesign (user request during this phase).**
  - A validated colour palette with light, dark and high-contrast variants.
  - Code-drawn charts:
    - area chart with crosshair;
    - donut;
    - rank bars;
    - score ring;
    - sparklines;
    - status pills.
  - An Overview dashboard, and every page restyled. Commit `bee232f`.

## Tests

- **Full suite:** `dotnet test NetAuditor.slnx` gives 552 tests, 545 passed, 7 skipped (VM-only firewall writes), 0 failed.
- **New tests:**
  - CSV encoding, including embedded formulas;
  - redaction (paths of every kind, accounts, SIDs, the computer name, internal addresses, version strings left alone);
  - report building (overall risk, narrative, gaps, limitations, redaction, synthetic marking);
  - every writer encoding hostile values;
  - the installer product name.
- **Manual checks:**
  - **Export through the real dialog and folder picker,** driven by UI Automation on synthetic data. Eight files were written. A search for the user name and the computer name in all of them found nothing. The HTML report was rendered and inspected.
  - **`Build-Package.ps1` was run.** The published app started on synthetic data, and the CLI's `help` command ran from the package.
  - **The installer scripts parse without errors** in PowerShell 7 and Windows PowerShell 5.1.

## Could not be verified

- **Install, uninstall and clear history** were not run. Doing so on the development computer is forbidden, and the VM run is pending. Steps for the VM:
  1. Build the package.
  2. Run `Install.ps1`.
  3. Check that the service runs and that Coverage shows every source.
  4. Apply a rule.
  5. Run `Uninstall.ps1` with each combination of answers.
- **`-RestrictPrivileges`.** The privilege list is reasoned, not measured. LocalSystem without the restriction stays the default.
- **Clear history from Settings** needs an installed copy and the administrator prompt. It was not run.
- **The CLI `report` command** needs a running collector. It was built, but not run against one.

## Deviations

- **Service account.** The plan's privilege experiment (a virtual account versus LocalSystem) was not done, because it needs the VM. The collector installs as LocalSystem with a service SID, and offers an optional privilege restriction. The reasoning is in `install.md`.
- **The installer is PowerShell scripts, not an MSI or MSIX.** That avoids a new tool dependency. An MSIX would also not fit an elevated Windows service and an unpackaged app with RuleHelper. The scripts are short and readable for the administrator who runs them.
- **Publishing fix.** `dotnet publish` omits the WinUI app's `.pri` and `.xbf` files when the app is unpackaged. `Build-Package.ps1` copies them from the build output and fails if they are missing.
- **UI redesign.** It was not in the plan. The user asked for it during this phase.
