# Dependencies

Each dependency is checked for its licence, maintenance status and known vulnerabilities before it is added.
Versions are pinned centrally in `Directory.Packages.props`.
Last check: 2026-12-22. `dotnet list package --vulnerable --include-transitive` reported no vulnerable packages in any project.

| Package | Version | Used by | Why | Licence | Maintenance |
|---|---|---|---|---|---|
| Microsoft.Diagnostics.Tracing.TraceEvent | 4.0.2 | Platform (Collector) | Real-time ETW sessions and manifest decoding: Kernel-Network, DNS-Client, Kernel-Process | MIT | Microsoft (PerfView), active |
| Microsoft.Data.Sqlite | 11.0.1 | Collector | History database | MIT | Microsoft (.NET), active |
| SQLite (native library) | 3.55.0 | Collector | Native SQLite engine. Pinned because the default resolution (3.53.4) lacks CVE fixes from 3.54.0. A test asserts version ≥ 3.54.0. | Public domain | sqlite.org, active |
| Microsoft.Extensions.Hosting.WindowsServices | 11.0.1 | Collector | Run as a Windows service, plus Event Log logging | MIT | Microsoft (.NET), active |
| System.Management | 11.0.1 | Platform (Collector, CLI) | Read-only CIM queries of the effective firewall policy (`root\StandardCimv2`, context `PolicyStore=ActiveStore`), SecurityCenter2 and services. Chosen over Microsoft.Management.Infrastructure (archived repository) after the Phase 2 spike: same rule counts, same speed. Only `Get`/query methods are used. | MIT | Microsoft (.NET runtime), active |
| System.Diagnostics.EventLog | 11.0.1 | Platform (Collector) | Read-only Event Log queries: Firewall operational log events 2097/2099/2052 (rule changes and the responsible process), Security events 5157/5152 (blocked traffic, only if auditing is on). Already a transitive dependency of the Windows-service hosting package. | MIT | Microsoft (.NET runtime), active |
| Microsoft.WindowsAppSDK.WinUI | 2.7.2 | App | WinUI 3 user interface, self-contained (no separate runtime install). Only the WinUI package is referenced, not the `Microsoft.WindowsAppSDK` metapackage, which would add AI, ML, Widgets and Search components the app does not use (output 113 MB instead of 257 MB). Brings Foundation, Base, InteractiveExperiences and Microsoft.Web.WebView2 (unused by the app) transitively. | Microsoft Software License Terms (Windows App SDK; redistributable) | Microsoft, active |
| Microsoft.Windows.SDK.BuildTools | 10.0.28000.3231 | App (build only) | Windows SDK metadata and tools for the WinUI build; nothing from it is shipped beyond generated projections. | Microsoft Software License Terms (Windows SDK) | Microsoft, active |
| MaxMind.Db | 5.3.0 | Platform (App only) | Reads the MMDB location database the user imports (DB-IP Lite). Parsing happens in the unelevated app, never in the collector. No dependencies of its own. | Apache-2.0 | MaxMind, active |
| xunit.v3 | 4.0.4 | tests only | Test framework on Microsoft.Testing.Platform | Apache-2.0 | active |

The setup program targets .NET Framework 4.8, which is part of Windows 11. To compile it, the .NET SDK downloads Microsoft's reference assemblies (`Microsoft.NETFramework.ReferenceAssemblies`, MIT); nothing from them is shipped.

The GitHub workflow uses `actions/checkout`, `actions/setup-dotnet` and `actions/upload-artifact` (MIT), each pinned to a commit.

## Deliberately not used

- **System.CommandLine**: the CLI parses its few options by hand, which avoids a preview-quality dependency.
- **Windows Firewall COM / NetSecurity modules**: not referenced by the Collector, Core or CLI. `ArchitectureTests` fails the build if firewall-, WFP- or audit-changing calls appear outside `NetAuditor.RuleHelper`.

## Spikes

`spikes/` has its own `Directory.Packages.props`. Its packages are throwaway Phase 0 probes and are not shipped.

## Data

| Data | Version | Used by | Licence | Notes |
|---|---|---|---|---|
| Natural Earth admin-0 countries, 1:110m and 1:50m | 5.2.0-pre | App (map) | Public domain | Converted by `tools/mapdata/convert.py`; shipped in `src/NetAuditor.App/Assets/map/`. |
| DB-IP Lite (City, Country, ASN), MMDB | monthly | App (location), **not shipped** | CC BY 4.0 | The user downloads and imports it. Licence checked 2026-12-22 on db-ip.com: attribution to DB-IP.com is required, with the link `https://db-ip.com` and the text "IP Geolocation by DB-IP". |
