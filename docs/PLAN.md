# NetAuditor — Implementation plan

Status: drafted at the end of Phase 0 (2026-12-22). Evidence for every design decision marked (P0) is in `docs/phase0-feasibility.md`.

## 1. Deviations from the prompt (proposed, awaiting approval)

| # | Prompt says | Proposed | Why |
|---|---|---|---|
| D1 | Observed rule match through WFP net events and 5156/5157 | **Allowed traffic is Evaluated only.** Blocked traffic is Observed from 5157/5152 Filter Origin (opt-in failure auditing), or from WFP drop net events, which need no setting change (default filter names; rule display names with all candidates). The app never changes the WFP engine keyword option. | (P0) Allow events need a persistent, system-wide WFP option. TCP allows report filter ID 0. mpssvc filters carry only non-unique display names, not rule IDs. |
| D2 | WinINet/WinHTTP URLs "if useful" | Opt-in **WinINet only**. Keep scheme, host and path; strip the query and fragment in the ETW handler; never read header fields. | (P0) WinINet exposes full URLs, query strings and raw request headers (cookies, tokens). WinHTTP exposes nothing. |
| D3 | AppID binding is the strongest option | AppID cannot be combined with ServiceName, so for svchost services "program path plus service" stays the strongest binding. On Windows Home the app generates the policy XML, but compiling it needs Pro or higher, or the App Control Wizard. | Firewall CSP documentation; (P0) `New-CIPolicy` is absent on Home. |
| D4 | Service, program and package "may not be combinable" through Graph | The Firewall CSP allows the combination (intersection); only PolicyAppId + ServiceName is excluded. Phase 8 still verifies the settings catalog. | Firewall CSP documentation |
| D5 | (not covered) | Hyper-V firewall (WSL and containers) is read and reported; the default-deny workflow warns that WSL is governed separately. Managing it is out of scope unless approved. | (P0) Program-bound host rules do not apply to WSL. |
| D6 | Win2D or other map rendering | XAML `Path` geometry; Win2D is not needed. | (P0) 171 ms to first layout for the 1:110m map |
| D7 | Testing in "a VM" | VMware Workstation 26 VM `NetAuditor-Test` (full clone, Windows 11 Pro 26H2, NAT network, snapshot `clean`). Revert to `clean` before every test run. | Windows 11 Home has neither Hyper-V nor Sandbox |

## 2. Solution layout

```
NetAuditor.slnx
Directory.Build.props          # net10.0, nullable, warnings-as-errors, analyzers, x64+ARM64
Directory.Packages.props       # central package versions (SQLite native pinned >= 3.55.0)
src/
  NetAuditor.Core/             # no Windows API calls; netstandard-free net10.0
    ProductInfo.cs             # Name, rule group, pipe name, ProgramData path: single source
    Model/                     # ProcessKey(pid,start), ProcessInfo, Flow, DnsAnswer, FirewallRule, Profile, ...
    Addressing/                # IpRange, PortRange, AddressSet (IPv4/IPv6, CIDR, ranges, keywords)
    Matching/                  # RuleEvaluator (precedence), RuleScope, CoverageAnalyzer
    Assessment/                # ICheck + one class per check, catalogue, framework mappings
    Usage/                     # usage periods, Used/Covered/NoMatch/NotMeasurable classifier
    Planning/                  # ruleset builder, simulation, essentials knowledge
    Export/                    # PowerShell, GPO, Intune generators; PsEscaper; CsvEncoder; HtmlEncoder
    Pipe/                      # versioned read-only protocol contracts
  NetAuditor.Platform/         # Windows-specific *read-only* adapters, used by Collector and Cli
    Etw/                       # KernelNetworkSource, DnsClientSource, ProcessSource, WinInetSource (opt-in)
    Sockets/                   # TcpUdpTables, OwnerModule (svchost service)
    Firewall/                  # CimFirewallReader (bulk + in-memory join), ManagementStateDetector
    Wfp/                       # DropEventReader (FwpmNetEventSubscribe, read-only)
    Identity/                  # Authenticode, SHA-256, file version, service map, packages
  NetAuditor.Collector/        # Windows service host, SQLite store, pipe server
  NetAuditor.Cli/              # audit / connections / export commands
  NetAuditor.App/              # WinUI 3 (WinAppSDK 2.7.x, unpackaged self-contained)
  NetAuditor.RuleHelper/       # the only assembly that references firewall *write* APIs
tests/
  NetAuditor.Core.Tests/       # pure unit tests (the bulk)
  NetAuditor.Platform.Tests/   # read-only integration tests on the dev machine
  NetAuditor.VmTests/          # firewall writes; require NETAUDITOR_ALLOW_FIREWALL_WRITES=1
spikes/                        # Phase 0 throwaway probes
```

An architecture test in `Core.Tests` enforces the privilege boundary: it fails if any assembly other than `RuleHelper` references `New-NetFirewallRule`, `INetFwPolicy2` writes, `Set-NetFirewallProfile` or CIM `CreateInstance`/`ModifyInstance` on firewall classes.

## 3. Key designs

### 3.1 Collection pipeline (Collector)

```
ETW (Kernel-Network, DNS-Client, Kernel-Process [, WinINet opt-in])
   └─> decoders (payload PID, daddr = remote, LE uint32 IPv4)
        └─> ProcessRegistry: ProcessKey(pid, createTime) <- Kernel-Process start + snapshot at startup
        └─> FlowAggregator: TCP by connid/5-tuple; UDP by 5-tuple with 120 s idle timeout (setting)
        └─> DnsCorrelator: (process, address) -> names within TTL window; ambiguous => all candidates
   every 60 s: reconcile with GetExtendedTcpTable/UdpTable (+owner module) -> listeners, pre-existing flows
   every 5 s: batch write to SQLite (WAL), hourly rollup job, retention job
```

- Identity enrichment (signature, hash, version) runs asynchronously, keyed by (path, size, last-write time) and cached.
- Back-pressure: if the queues exceed their limits, the collector drops the oldest *detail* events, counts them, and shows them on Coverage. Aggregates stay correct where the byte counts allow.
- Data-source health records each source's state, last event time, events lost and errors. It is exposed over the pipe and on the Coverage page.

### 3.2 Process identity

`ProcessKey = (Pid, CreateTimeUtc)`. The Kernel-Process start event supplies `CreateTime`. For processes that existed before the service started, `GetProcessTimes` supplies it. Network events are joined to the newest key whose start time is not after the event time. A test covers PID reuse.

### 3.3 Firewall model and evaluation (Core)

- `FirewallRule` is the normalised union of the rule and its seven filter classes, plus `Origin` (Local, GroupPolicy, Mdm, Dynamic, Default, Hardcoded…), `PolicyStoreSource` and a `Hash` of the effective definition, used for change detection and usage periods.
- `RuleEvaluator.Evaluate(flow, profileSet, rules) -> Verdict` follows Windows precedence:
  1. Authenticated bypass allows (`OverrideBlockRules`, which need IPsec authentication; evaluated as Unknown unless IPsec is observed).
  2. Block rules.
  3. Allow rules.
  4. The profile default, or the default block filters, for example Query User.
  - Conditions: program, service, package SID, local user/owner, PolicyAppId (Unknown unless the tag is known), protocol, ICMP type, ports and port keywords, addresses and keywords (`LocalSubnet`, `DNS`, `DHCP`, `DefaultGateway`, `Intranet`… resolved against the current interface data, otherwise Unknown), interface type, interface, profile and edge traversal.
- Coverage and duplicate analysis works on rule *scopes* (products of interval sets). "Covered by" is proven with set operations, with property-based tests against brute-force evaluation.
- Every verdict carries a `Basis`: Observed, Evaluated or Unknown, plus the reasons.

### 3.4 Management state

Evidence collected separately for each profile:

- RSOP store profile values and rules (Group Policy)
- MDM store, or registry `FirewallPolicy\Mdm\*Profile` and `Mdm\FirewallRules` (MDM)
- `AllowLocalFirewallRules` and the default actions in ActiveStore compared with PersistentStore
- rule origins

Result: `Standalone | GroupPolicy | Mdm | Mixed`, with a list of evidence items. Join and enrolment state is shown only as context.

### 3.5 Storage

SQLite in `%ProgramData%\NetAuditor\netauditor.db`. The ACL grants SYSTEM and Administrators full control and the installing user nothing directly; the App reads through the pipe.

Tables:

- `process` (key, path, hashes, signer, service, package, user, parent key)
- `flow` (detail, 30 days)
- `flow_hourly` (12 months)
- `dns_answer`
- `rule_version` (rule ID, hash, valid from/to)
- `rule_usage_daily`
- `rule_change` (time, before, after, responsible process if logged)
- `blocked_event`
- `source_health`
- `setting`

Migrations are explicit and versioned.

### 3.6 Pipe protocol

- Named pipe `\\.\pipe\NetAuditor.v1`, created with `PipeOptions.CurrentUserOnly` = false and an explicit ACL: SYSTEM, Administrators, and the installing user's SID.
- `PIPE_REJECT_REMOTE_CLIENTS` is set.
- Messages are length-prefixed JSON with a maximum of 4 MiB. The request set is read-only (queries, subscriptions to live counters). There are no write verbs by design, and the server rejects unknown verbs.

### 3.7 RuleHelper

- Input: a signed-off **change set** file (JSON) that the App writes to a per-user temp file. RuleHelper re-validates it completely against the hard boundaries (prompt §2, `CLAUDE.md`) and refuses anything outside them.
- RuleHelper shows its own diff window, backs up with `netsh advfirewall export` to `%ProgramData%\NetAuditor\backups\` (admin-only ACL), applies the changes, reads them back to verify, and writes an undo record.
- Created rules get `Group = "NetAuditor"` and a `Description` suffix `[NetAuditor id=<guid>]`. Undo only touches rules carrying an ID this app issued.
- The rollback task (Phase 7) is a one-time SYSTEM scheduled task. It runs a script from the admin-only folder that calls `netsh advfirewall import`. It is registered **before** anything is applied, and RuleHelper aborts if registration fails.

### 3.8 Exports

All three generators consume the same `PlannedRuleset`. An `ExportEquivalenceTest` regenerates the rules from each format: it parses the PowerShell AST, parses the GPO script AST, and reads the Intune JSON. It then asserts semantic equality with the plan, or a documented `FormatLimitation`.

## 4. Phases

Each phase ends with a report and **a stop for approval**.

### Phase 1 — Collector and CLI
- Scaffold the solution, `Directory.*.props`, central package management, analyzers, `ProductInfo`, and the architecture test.
- Core: model, `ProcessKey`, address and port sets, and flow aggregation with UDP idle timeout (tests first).
- Platform: ETW sources (payload PID, address decoding), process registry, socket tables with owner module, and service mapping with ambiguity.
- Collector service: SQLite store, batching, retention, rollup, source health. Run as a console app in development; the service install script comes with documentation.
- Privilege experiment: a virtual service account in Performance Log Users + Network Configuration Operators versus LocalSystem with restricted SID. Document each required privilege.
- CLI: `connections`, `top`, `processes`, `coverage`.
- Validation:
  - `netstat -ano` and Resource Monitor comparison
  - a known-size download (10 MB): report the difference
  - a PID-reuse test
  - CPU and memory over 1 hour of normal use, against the target of under 2 % and 150 MB

### Phase 2 — Firewall inventory and assessment (CLI)
- `CimFirewallReader` (bulk with in-memory join), with a spike comparing MMI and System.Management. Profiles, interfaces, service state, third-party firewall (SecurityCenter2), Hyper-V firewall.
- Management-state detector with evidence.
- RuleEvaluator, coverage, duplicate and conflict analysis (tests first, with property-based tests).
- Check catalogue (Configuration + Rules from prompt §5). Each check has an ID, severity, evidence, impact, root cause, remediation and framework mapping. Framework identifiers are looked up when each check is written.
- CLI: `audit` (text and JSON), and `rules --origin`.
- Validation: rule count and origins equal `Get-NetFirewallRule -PolicyStore ActiveStore`; 2,000 synthetic rules load and are assessed in under 5 s.

### Phase 3 — Rule usage and exposure (continuous)
- Rule versioning and change journal. Installer-attribution evidence comes from the Firewall operational log, events 2097/2099 and related.
- Evaluated match per flow, written to `rule_usage_daily`. Used/Covered/NoMatch/NotMeasurable classification with observation-period metadata.
- Blocked traffic:
  - WFP drop net events (read-only subscription)
  - opt-in 5157 Filter Origin, with `auditpol /backup` and restore, and a test of whether 5156 carries Filter Origin on this build
- Exposure: listeners combined with inbound rules per profile.
- The collector runs continuously from here, collecting real data.

### Phase 4 — Main interface
WinUI 3 app: Overview, Connections (virtualized, query language), Firewall rules, Assessment, Exposure, Coverage, shared details panel, notification area icon, themes, keyboard use, and accessibility audit. Validated with 50,000 synthetic rows.

### Phase 5 — Location and map
- DB-IP Lite MMDB import (user-initiated), attribution, and approximation disclaimers.
- The map uses Natural Earth 1:110m and 1:50m, clustering, and filters shared with the Connections list.

### Phase 6 — Single-rule builder, RuleHelper, backup, undo, PowerShell export (VM)
- Builder with scope ladder, binding-strength table, history match preview, duplicates and conflicts.
- Explanations: outbound-allow no-op, block overrides allow, CDN, FQDN prerequisites. AppID generator (XML plus a reviewable script).
- RuleHelper as in §3.7. PowerShell export per prompt §9.
- VM tests: create, verify, undo; script idempotence and `-Remove`.

### Phase 7 — Ruleset builder and default-deny
- Steps 1–5: baseline coverage, application review, generation with Strict/Balanced/Broad, existing rules, simulation.
- Windows essentials set: verified in the VM, including the **Windows Update experiment**.
- Step 6 local route: rollback task, tested by cutting the network, killing the app, and restarting during the countdown. Blocked list, drift check.

### Phase 8 — Managed computers
- GPO script, Intune JSON with the Graph-beta import script, package A/B split, rollout guide, and on-device verification.
- Needs a test domain and a test tenant from the user; otherwise the files are delivered marked untested.

### Phase 9 — Reports, installer, documentation
HTML/CSV/JSON report with redaction, installer and uninstaller (asks about history and created rules), user documentation, and a threat model.

## 5. Test strategy

- Core: xUnit v3, tests first. Covers precedence matrices, IPv4/IPv6 range algebra, keyword resolution, coverage proofs (property-based against brute force), every check (positive and negative case), escaping (PowerShell quotes including U+2018–U+201B, CSV formula prefixes, HTML), and PID reuse.
- Platform: read-only integration tests on the dev machine. Tests that need elevation are skipped with a reason when not elevated.
- VM: firewall-writing tests are gated by `NETAUDITOR_ALLOW_FIREWALL_WRITES=1`. The gate is also enforced in RuleHelper's write path in debug builds.
- Performance: BenchmarkDotNet for the evaluator and assessment, and a soak test for the collector.

## 6. Risks

| Risk | Mitigation |
|---|---|
| No VM on this machine | User decision (D7). Without one, Phases 6–8 deliver code with unit tests only. |
| Windows Update needs broad svchost or 80/443 rules | Measure in the VM; show the extra exposure; let the user decide. |
| ETW volume and CPU | Aggregate in the handler; measure in Phase 1; reduce keywords if needed. |
| MMI frozen | Interface boundary; System.Management fallback spike in Phase 2. |
| Graph beta changes | Template and settings discovery at run time; the script stops on mismatch. |
| H.NotifyIcon with WinAppSDK 2.x | Early test in Phase 4; `Shell_NotifyIcon` fallback. |
