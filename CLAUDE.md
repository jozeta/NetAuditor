# NetAuditor — working rules

Windows 11 network and firewall auditor. It observes traffic, explains Windows Firewall, and guides the user to default-deny inbound **and** outbound with narrow, understood rules. Windows Firewall does all enforcement.

The product name lives in one constant: `NetAuditor.Core.ProductInfo.Name`. Never hard-code it elsewhere: service name, pipe name, rule group, paths and UI text all derive from it.

Full specification: `docs/PROMPT.md` (the original build prompt). Plan: `docs/PLAN.md`. Phase 0 evidence: `docs/phase0-feasibility.md`.

## Hard boundaries (never break; stop and ask if a feature seems to need it)

- Never block, delay, intercept or modify traffic. No kernel driver, no WFP filters or callouts, no proxy, no TLS interception, no DNS redirection.
- No "ask to connect" prompts. Observation produces suggestions only; no rule is ever created automatically.
- Allowed firewall changes, only after the user reviews and confirms them in RuleHelper:
  - create rules
  - edit or remove rules **this app created**
  - disable or re-enable existing *local* rules
  - set the default inbound and outbound action per profile
- Never turn the firewall off. Never set a default inbound action to Allow, except when restoring a backup. Never delete a rule the app did not create. Never touch Group Policy or MDM rules.
- Back up before every change, and make every change undoable.
- On managed computers, never bypass central policy. Produce a package for the administrator instead.
- Never sign in to Intune, Graph or AD, and never assign or link a policy. Only scripts the user runs may do that.
- Everything stays local: no telemetry. Internet features are off by default, say what they send and to whom, and are started by the user.
- Never present a guess as a fact. Location, hostname and rule matches carry their source and confidence (Observed / Evaluated / Unknown).
- The app never changes the WFP engine net-event keyword option, because it is persistent and system-wide. Audit-policy changes are opt-in only: back up with `auditpol /backup` and restore afterwards.

## Development-machine safety

- **Never create, change or delete firewall rules, change profile defaults, audit policy, WFP options or App Control policies on the development computer.**
- Tests that write to the firewall run only in a disposable VM and require `NETAUDITOR_ALLOW_FIREWALL_WRITES=1`. Without it, the write path must throw before touching any API.
- Read-only probes may run elevated, but only after telling the user what they read.
- `spikes/` holds throwaway Phase 0 probes. Do not reference them from production code.

## Architecture

| Project | Role | Privilege |
|---|---|---|
| `NetAuditor.Core` | models, rule matching, assessment, script generation. **No Windows API calls.** | none |
| `NetAuditor.Collector` | Windows service: ETW, socket tables, CIM firewall reads, SQLite history. **Contains no code that can change the firewall.** | elevated service (least privilege, documented) |
| `NetAuditor.App` | WinUI 3 UI and notification area icon, unelevated. Reads the collector through a read-only named pipe. | user |
| `NetAuditor.RuleHelper` | starts through UAC per change set, re-validates input, shows the exact diff, backs up, applies, verifies, exits | admin, short-lived |
| `NetAuditor.Setup` | one-file download (.NET Framework 4.8): runs the package's `Install.ps1`, or the app on made-up data. No installation logic of its own | user; admin to install |
| `NetAuditor.Cli` | headless audit and export using Core | user/admin |
| `tests/*` | xUnit v3 | — |

## Code rules

- Clarity before cleverness: explicit names, small classes, and comments that explain *intent*.
- Handle errors at system boundaries: ETW, WFP, CIM, files, pipe, database, rule creation. Never swallow an error; report degraded sources on the Coverage page.
- Treat process names, paths, command lines, DNS names and rule names as attacker-controlled. Never build commands or scripts by concatenation:
  - PowerShell single-quoted strings use `PsEscaper.SingleQuoted`, which handles `'` and the typographic quotes U+2018, U+2019, U+201A and U+201B.
  - HTML exports encode every value.
  - CSV exports encode every value and neutralise formula injection: a leading `= + - @ \t \r` gets a `'` prefix.
- Start child processes only by absolute path, e.g. `Path.Combine(Environment.SystemDirectory, "netsh.exe")`, with `UseShellExecute = false` and a trusted working directory. Never resolve through `PATH` or the current directory: the collector and RuleHelper run elevated (CWE-426).
- Do not store command lines by default. If enabled, redact secrets.
- Do not store WinINet query strings or headers. Strip them in the ETW handler.
- Process identity is always (PID, process start time). Never key on PID alone.
- Kernel-Network: use the **payload** `PID`, not the header PID. `daddr`/`dport` is the remote end for TCP events and UDP send; for **UDP receive** (events 43/59) `saddr`/`sport` is the remote end (sender) — use `AddressDecoding.OrientKernelNetwork`. IPv4 values are little-endian `uint32`.
- Store firewall **rule IDs**, never WFP filter IDs.
- Keep dependencies few. Check the licence, maintenance status and vulnerabilities before adding one, and record it in `docs/DEPENDENCIES.md`.
- Write tests first for Core.

## Commands

```powershell
dotnet build NetAuditor.slnx -c Debug
dotnet test  NetAuditor.slnx
dotnet run --project src/NetAuditor.Cli -- audit            # from Phase 2
dotnet build src/NetAuditor.App -p:Platform=x64             # WinUI app (x64 | ARM64)
# run the app on made-up data: src/NetAuditor.App/bin/x64/Debug/net10.0-windows10.0.22621.0/NetAuditor.exe --synthetic 50000
# VM only: $env:NETAUDITOR_ALLOW_FIREWALL_WRITES='1'; dotnet test --filter Category=FirewallWrite
```

## Process

Work one phase at a time, as in `docs/PLAN.md`. At the end of each phase, report what works, the test results, what could not be verified, and any deviation. Then **stop and wait for approval**.
