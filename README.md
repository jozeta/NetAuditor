# NetAuditor

NetAuditor is a network and firewall auditor for Windows 11. It shows which programs use the network, explains what
Windows Firewall does about it, and helps you move to **default deny**, inbound and outbound, with narrow rules you
understand.

It never blocks, delays or changes traffic itself: Windows Firewall does all the enforcement. It never creates a rule
on its own. You review and confirm every change, a backup is made first, and every change can be undone.

## What it does

- **Observe**: connections per program and service, DNS names, listening ports, blocked traffic, and a map of
  destinations if you import a location database.
- **Explain**: all effective firewall rules with their origin (local, Group Policy, MDM), which rule applies to a
  connection, how much each rule is used, and an assessment with evidence and suggested fixes.
- **Plan**: build single rules or a whole ruleset from observed traffic, and simulate the effect on recorded traffic
  before anything changes.
- **Review**: a weekly summary, allowed programs whose file was replaced suspiciously, a clean-up assistant for
  redundant and unused rules, and a comparison of two reports.
- **Apply**: through a separate, short-lived administrator helper that shows the exact change and script, backs up,
  applies and verifies. Setting a default to Block always comes with an automatic timed rollback. A rule can be temporary and end by itself.
- **Export**: PowerShell scripts, packages for Group Policy or Intune, and an audit report (HTML, CSV, JSON) with
  optional redaction.

Statements about locations, host names and rule matches say how certain they are: *Observed*, *Evaluated* or *Unknown*.

## Screenshots

Select a picture to see it in full size. All of them show made-up data.

<table>
  <tr>
    <td align="center"><a href="docs/images/overview.png"><img src="docs/images/overview-thumb.png" width="400" alt="Overview page: assessment score, default actions per profile and activity of the last 24 hours"></a><br>Overview</td>
    <td align="center"><a href="docs/images/connections.png"><img src="docs/images/connections-thumb.png" width="400" alt="Connections page: a selected connection explained in the details panel"></a><br>Connections</td>
  </tr>
  <tr>
    <td align="center"><a href="docs/images/map.png"><img src="docs/images/map-thumb.png" width="400" alt="Map page: estimated locations of destinations, with a list of countries"></a><br>Map</td>
    <td align="center"><a href="docs/images/firewall-rules.png"><img src="docs/images/firewall-rules-thumb.png" width="400" alt="Firewall rules page: a selected rule with the programs and connections that used it"></a><br>Firewall rules</td>
  </tr>
  <tr>
    <td align="center"><a href="docs/images/blocked.png"><img src="docs/images/blocked-thumb.png" width="400" alt="Blocked traffic page: what stopped a selected connection and what would allow it"></a><br>Blocked traffic</td>
    <td align="center"><a href="docs/images/clean-up-rules.png"><img src="docs/images/clean-up-rules-thumb.png" width="400" alt="Clean up rules page: redundant and unused rules, each with its reason"></a><br>Clean up rules</td>
  </tr>
  <tr>
    <td align="center"><a href="docs/images/this-week.png"><img src="docs/images/this-week-thumb.png" width="400" alt="This week page: a replaced program file, rule changes and new programs"></a><br>This week</td>
    <td align="center"><a href="docs/images/rule-editor.png"><img src="docs/images/rule-editor-thumb.png" width="400" alt="Rule editor page: one rule with its conditions and how long it lasts"></a><br>Rule editor</td>
  </tr>
  <tr>
    <td align="center"><a href="docs/images/assessment.png"><img src="docs/images/assessment-thumb.png" width="400" alt="Assessment page: how the score was calculated, and the findings by severity"></a><br>Assessment</td>
    <td align="center"><a href="docs/images/rules-builder.png"><img src="docs/images/rules-builder-thumb.png" width="400" alt="Rules builder page: an app selected, with the effect of the plan on recorded traffic"></a><br>Rules builder</td>
  </tr>
</table>

## Download

Get `NetAuditor-<version>-x64-Setup.exe` from the [latest release](https://github.com/jozeta/NetAuditor/releases/latest).
Start it and choose:

- **Try it with made-up data**: installs nothing and needs no administrator rights.
- **Install…**: asks for administrator permission, installs the app and its observing service. It does not change the
  firewall. [docs/install.md](docs/install.md) lists exactly what it changes.

The program is **not signed**, so Windows SmartScreen may warn. Compare its SHA-256 with the one on the release page.

## Privacy

Everything stays on the computer. There is no telemetry. Command lines are not stored, and URL query strings and
headers are removed as they are collected. Details are in the [user guide](docs/user-guide.md#privacy).

## Requirements

- Windows 11, x64. ARM64 packages build but have never been run.
- To build: the .NET 10 SDK.

## Build, test and try it

```powershell
dotnet build NetAuditor.slnx -c Debug
dotnet test  NetAuditor.slnx
```

To look at the app on made-up data, without installing anything or needing administrator rights:

```powershell
dotnet build src/NetAuditor.App -p:Platform=x64
src\NetAuditor.App\bin\x64\Debug\net10.0-windows10.0.22621.0\NetAuditor.exe --synthetic 50000
```

Tests that write to the firewall are skipped by default. They run only elevated, in a disposable virtual machine, with
`NETAUDITOR_ALLOW_FIREWALL_WRITES=1`. A Debug build of the helper refuses to change the firewall without that variable.

## Build and install a package

```powershell
powershell -ExecutionPolicy Bypass -File installer\Build-Package.ps1    # add -Setup for the one-file installer

# then, as administrator:
powershell -NoProfile -ExecutionPolicy Bypass -File artifacts\package-x64\Install.ps1
```

[docs/install.md](docs/install.md) lists exactly what the installer changes, and how to uninstall.

## Command line

`netauditor.exe` reads the collector's history and audits the firewall without the app:

```powershell
netauditor audit                                  # check the firewall configuration
netauditor connections --limit 50                 # recent connections (needs the collector)
netauditor report --out <folder> --redact all     # audit report with names and addresses redacted
netauditor compare --old a.json --new b.json      # differences between two exported reports
netauditor help
```

An option or value it does not understand is refused with exit code 2, never ignored. Exit code 1 means the command failed.

## How it is built

| Project | Role | Runs as |
|---|---|---|
| `NetAuditor.Core` | Models, rule matching, assessment, simulation, reports. No Windows API calls | – |
| `NetAuditor.Scripting` | Generates PowerShell and packages as text | – |
| `NetAuditor.Platform` | Reads from Windows: ETW, sockets, firewall configuration, event logs | – |
| `NetAuditor.Collector` | Windows service: observes and keeps the history. Contains no code that can change the firewall | service |
| `NetAuditor.App` | WinUI 3 app; reads the collector through a read-only named pipe | user |
| `NetAuditor.RuleHelper` | The only part that changes the firewall, after your confirmation | administrator, short-lived |
| `NetAuditor.Cli` | Command-line audit and export | user or administrator |
| `NetAuditor.Setup` | The one-file download: installs the package or runs the app on made-up data | user; administrator to install |

## Status

- The installer, uninstaller, history clearing and the rules-builder export were
  [checked](docs/vm-validation-install.md) in a [virtual machine](docs/vm-validation-rules-builder.md) on 2026-12-22.
  Later changes to these scripts and to RuleHelper have automated tests but have not been run in the virtual machine.
- Temporary rules, block auditing and the setup program's **Install…** button are new and have **not been run in the
  virtual machine** yet. Export a firewall backup of your own before you rely on them.
- The Swedish translation is partial: findings, explanations and reports are in English.
- The Group Policy and Intune packages are **untested**: they were made without a test domain or tenant. Try them on a
  test device first.

## Documentation

- [User guide](docs/user-guide.md)
- [Installing and removing](docs/install.md), [packaging and signing](docs/packaging.md)
- [Threat model](docs/threat-model.md)
- [Dependencies and their licences](docs/DEPENDENCIES.md)
- [Framework mappings](docs/framework-mappings.md)

## Licence

[MIT](LICENSE). Third-party components keep their own licences; see [docs/DEPENDENCIES.md](docs/DEPENDENCIES.md).
