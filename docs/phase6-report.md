# Phase 6 report: single-rule builder, RuleHelper, backup, undo, PowerShell export

## What works

- **Rule model and checks (Core).**
  - `RuleDraft` is a rule the app can create.
  - `RuleDraftValidator` refuses anything that would be broader or riskier than intended:
    - wildcards and relative paths;
    - svchost rules without a service, and services `Any` or `*`;
    - script hosts allowed to any address, or to any range wider than IPv4 /16 or IPv6 /32;
    - a tag combined with a service;
    - control characters, and list entries containing commas.
  - `FromCreatedRule` reopens a rule this app created only when the builder can express it exactly. Otherwise editing could silently widen it.
- **Scope ladder.**
  - Outbound scopes run from narrow to broad: address+port → network+port (/24 or /48) → port → any. Inbound scopes are sender → local subnet → any.
  - Each scope comes with a recommendation and a reason. CDN or cloud destinations get the port scope; private senders get the local subnet.
- **Advice.** The builder warns about:
  - rules Windows would ignore (local rules off, outbound allow while the default is Allow);
  - block rules that override allow rules;
  - weak program binding, versioned paths and script hosts;
  - CDN addresses;
  - cutting DNS/DHCP or remote access (an error inside a remote session).
  - It also lists the prerequisites for FQDN rules.
- **History check.**
  - A new pipe verb, `draft-check`, replays 30 days of recorded connections against the draft. It shows how many connections would have matched and by which programs.
  - Connections whose program path is unverified are counted separately and never treated as the intended program.
  - It also lists existing rules that duplicate, cover, become redundant with, block or override the draft.
- **Change sets (Core).**
  - Operations: create, update or remove a rule we created; disable or enable a local rule; set a default action; restore a backup.
  - `ChangeSetValidator` enforces the hard boundaries a second time:
    - no inbound Allow default;
    - no change to settings or rules set by Group Policy or MDM;
    - remove and update only for rules carrying our group, name and marker;
    - no Hyper-V rules;
    - at most 500 operations.
  - `UndoPlanner` builds the reverse change set. When an exact reverse is impossible, it falls back to restoring the backup.
- **RuleHelper** (elevated, short-lived). It:
  - re-reads the PersistentStore through CIM and re-validates;
  - shows the change in words and the exact script;
  - backs up with `netsh advfirewall export` into an admin-only folder;
  - runs the script through `System32\WindowsPowerShell\v1.0\powershell.exe` by absolute path, with an allowlisted environment and a pinned module path;
  - re-reads the firewall and compares every change;
  - writes a change record that users can read.
- **Scripts.** `NetAuditor.Scripting` generates three kinds of script:
  - The **standalone export** has backup, idempotence, `-WhatIf`, `-Remove`, an optional rollback task and `-ConfirmWorking`. It applies default-deny last, and only when everything else succeeded.
  - The **change-set script** is what RuleHelper runs.
  - The **AppId tagging package** (new) has three parts:
    - an authoring script that builds the policy with Microsoft's ConfigCI cmdlets (`New-CIPolicy -AppIdTaggingPolicy`, `Set-CIPolicyIdInfo`, `ConvertFrom-CIPolicy`);
    - a deployment script that runs `CiTool --update-policy` by absolute path;
    - the rules script, which is a standard export with `-PolicyAppId`.
  - All values go through `PsEscaper`.
- **App:**
  - **Rule builder page.** It is opened from a connection ("Create a rule from this connection…") or empty. It shows the scope ladder, the rule form, the advice, a check against history and the related rules. It can then apply through RuleHelper or export a script.
  - **Changes page.** It lists every change with its status, problems and backup. "Undo this change…" sends the planned reverse to RuleHelper. "Edit this rule in the rule builder…" is offered for a create or update that is still in place.
  - **Firewall rules page.** Local rules get "Disable/Enable this rule…". Rules this app created also get "Remove this rule…".
  - **Synthetic mode** simulates applying and keeps the records in memory, so nothing is changed on the computer.

## Validation

- `dotnet build NetAuditor.slnx`: succeeds, with warnings as errors.
- `dotnet test NetAuditor.slnx`: **477 tests, 470 passed, 7 skipped, 0 failed.**
  - Core: 386.
  - Platform: 79, 1 skipped (needs elevation).
  - VmTests: 9 (3 run here: write gate, environment allowlist and the startup-variable tripwire; 6 need the VM).
  - ScriptParseTests parse every generator's output with the real PowerShell 5.1 parser, filled with hostile strings (quotes, U+2018–U+201B, `$()`, backticks, `#>`). They assert that only an allowlisted set of commands appears in the parse tree.
- **App UI Automation on synthetic data (50,000 rows):**
  1. Connections → msedge to download.windowsupdate.com → "Create a rule from this connection…".
  2. The builder opened with 4 scopes, "This port, any address (recommended)" because of the CDN, and the name "msedge.exe port 443 to any address".
  3. Check: 4,729 of 48,392 outbound connections would have matched; related rules were listed.
  4. Apply (simulated), then Changes: 1 row, "Applied and verified". The edit action was present.
  5. Undo: 2 rows, the undo and the original marked "undone".
  6. Firewall rules: local synthetic rules offer Disable; Remove is offered only for app-created rules.
- **Two automated security reviews** ran during this phase. All findings were fixed:
  - module path hijack;
  - a timeout skipped verification;
  - script-host bounds;
  - svchost `Any`;
  - widening on edit;
  - a rollback overwritten on re-run;
  - unverified paths merged with verified ones;
  - environment allowlist and tripwire;
  - the unverified label hidden in the builder;
  - every `DOTNET_*` variable now trips the wire.

## What could not be verified

- **Every firewall write.** This computer is the development computer, so no rule, default or policy was changed, and RuleHelper was never started elevated: it would raise UAC.
  - `tests/NetAuditor.VmTests` holds the write tests: create, verify, undo, restore, refusing Group Policy rules, and the rollback task. Run them in the disposable VM with `NETAUDITOR_ALLOW_FIREWALL_WRITES=1`.
- **The RuleHelper window and the real UAC flow** (app → `runas` → RuleHelper → exit code) were never exercised.
- **AppId tagging.** Two points in particular:
  - The PolicyAppId value the firewall expects (tag key or `key:value`) is not documented on the pages we could read. The package uses the key and says so.
  - The ConfigCI cmdlets are absent on Windows Home, so authoring must run on Pro or Enterprise.
  - Enforcement of tagged rules is untested.
- **The standalone export, rollback task and `-ConfirmWorking`** are only parse-tested, not run.

## Deviations

- **New project `NetAuditor.Scripting`.** It is text-only and shared by RuleHelper, the app and the CLI. `ArchitectureTests` exempts it from the forbidden-cmdlet scan, because it must emit `New-NetFirewallRule` as text. A purity test instead forbids process, file, registry, CIM and P/Invoke APIs in its code.
- **RuleHelper uses WinForms, not WinUI.** It is a short-lived elevated process, and WinForms has a smaller surface and no packaging or bootstrapper.
- **The write gate applies to Debug builds only**, as the plan says. Release builds of RuleHelper rely on UAC plus review.
- **The app starts RuleHelper with `UseShellExecute = true` and verb `runas`.** This is the only way to request elevation. The path is absolute: the app folder's `RuleHelper\` subfolder. In development builds that folder must be filled by hand; the Phase 9 installer will place a self-contained RuleHelper in Program Files.
- **Remaining risk:** RuleHelper runs as the same user, so another process of that user can still influence what RuleHelper loads. RuleHelper refuses to run when runtime-configuration variables are set, and children get an allowlisted environment, but that is a tripwire, not a guarantee.
  - The real fix is a self-contained or native launcher in a protected folder, planned for Phase 9.
  - It will also be documented in the threat model.
- **AppId tagging is delivered as a script package, not applied by RuleHelper.** CiTool changes a system-wide App Control policy, so the user reviews and runs it themselves. The ConfigCI cmdlets also do not exist on Windows Home.
