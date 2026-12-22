# Build prompt: Windows 11 network and firewall auditor

> Original specification as supplied on 2026-12-22. Deviations agreed later are recorded in `docs/PLAN.md` ("Deviations from the prompt"), not edited here.

Working title: **NetAuditor**. Put the name in one constant so it can be changed later.

You are building a native Windows 11 desktop app. Read this whole file first. Then do Phase 0 and stop for my approval.

## 1. Purpose

The app runs in the background, learns how the computer uses the network, and helps the user reach one end state: **Windows Firewall blocks both inbound and outbound traffic by default, and only explicit, narrow, understood rules allow anything.** Windows Firewall does all the enforcement. The app observes, explains, recommends and, when told to, configures it.

It answers these questions about the computer it runs on:

1. Which applications, services and binaries use the network, and where do they connect?
2. How is Windows Firewall configured right now, and which rules exist?
3. Which application uses which rule over time, and which rules are dangerous, redundant or unused?
4. What rule should I create, either on this computer or as a PowerShell script for another one?
5. What is the smallest ruleset that lets this computer work with default-deny in both directions, and what would break if it were enabled now?

The user is a blue team security professional. Use correct technical terms and do not explain basics, but always explain *why* something is flagged.

## 2. Hard boundaries

These apply in every phase. If a feature seems to need one of them broken, stop and ask.

- The app **never blocks, delays, intercepts or modifies traffic itself**. No kernel driver, no WFP filters or callouts, no proxy, no TLS interception, no DNS redirection.
- There is no "ask to connect" prompt. Observation produces rule *suggestions* only. No rule is ever created automatically.
- Every firewall change is a native Windows Firewall setting that the user reviewed and confirmed. The app may do exactly these things: create rules, edit or remove rules it created, **disable or re-enable** existing local rules, and set the default inbound and outbound action per profile.
- The app never turns the firewall off, never sets a default inbound action to allow (except when restoring a backup), never deletes a rule it did not create, and never changes rules from Group Policy or MDM.
- Every change is backed up first and can be undone.
- The app supports standalone, Group Policy managed and Intune managed computers. On managed computers it never tries to bypass or override central policy. It produces a package for the administrator to deploy.
- The app never signs in to Intune, Microsoft Graph or Active Directory and never assigns or links a policy. Only a script the user runs may do that, with the user's own sign-in.
- If the app is stopped or uninstalled, the firewall keeps working with the rules it has.
- Everything stays local. No telemetry and no cloud account. Any feature that contacts the internet is off by default, says what it sends and to whom, and is started by the user.
- Never present a guess as a fact. Location, hostname and rule matches carry their source and confidence in the UI.

## 3. Architecture

Technology: C#, .NET 10 (LTS), WinUI 3 on the current stable Windows App SDK, SQLite. Target Windows 11 x64, and keep the code ARM64-compatible.

Approaches considered:

| Approach | Trade-off | Decision |
|---|---|---|
| One elevated app | Simplest, but records only while open and runs the whole UI as administrator | Rejected |
| Read-only service, unelevated UI, elevated helper for writes | More parts, but continuous history and a small privileged surface | **Chosen** |
| WFP callout driver | Could intercept traffic, but needs driver signing and risks system stability | Rejected, out of scope |

Projects:

- **Core**: models, rule matching, assessment engine, script generation. No Windows calls, fully unit-testable.
- **Collector**: Windows service that starts with the computer, runs continuously in the background, and gathers connections and reads firewall configuration. It contains **no code that can change the firewall**.
- **App**: WinUI 3 interface with a notification area icon, runs unelevated. Closing it does not stop collection.
- **RuleHelper**: small executable that starts through UAC only when the firewall configuration is changed or restored. It validates its input again, shows the exact changes in its own window, applies them after confirmation, then exits.
- **Cli**: headless audit and export using the same Core.
- **Tests**

Security requirements for the app itself:

- The named pipe between App and Collector is read-only by design, versioned, size-limited, and has an ACL limited to administrators and the user who installed the app. Reject remote clients.
- The database lives under ProgramData with a restrictive ACL, because connection history is sensitive.
- Run the service with the least privilege that works. Document each privilege it needs.
- Treat process names, paths, command lines, DNS names and rule names as attacker-controlled. Never build a command or script by plain concatenation, and encode all values in HTML and CSV exports, including CSV formula injection.
- Command lines can contain secrets. Do not store them by default. If the user enables it, redact common secret patterns.

## 4. Network activity

Collect without a driver:

- **Connections and byte counts**: the `Microsoft-Windows-Kernel-Network` ETW provider through the TraceEvent library. Take the process ID from the event payload, not the event header. Reconcile with `GetExtendedTcpTable` and `GetExtendedUdpTable` snapshots, so connections that existed before startup and listening sockets are included.
- **DNS names**: the `Microsoft-Windows-DNS-Client` ETW provider. Correlate answers to connections by process, address and time.
- **Services**: map svchost processes to service names. If a process hosts several services, use owner-module information, and otherwise list all candidates as ambiguous.
- **Process identity**: key on process ID **plus start time**, because IDs are reused. Capture details at process start so short-lived processes are not lost.

Show per connection:

- Process, full path, service or package name, user, parent process chain, start time
- Authenticode publisher and validity, SHA-256, file version, first seen
- Direction, protocol, local and remote address and port, state, duration
- Hostname with its source, country, city, ASN and organisation
- Bytes up and down, live rate and totals, active network profile and interface
- The firewall rule or default action that applies (section 6)

Hostnames and URLs:

- Label the hostname source: observed DNS, DNS cache, reverse DNS or unknown. Reverse DNS is opt-in, because it sends queries.
- One address can serve many names. Show all candidates when correlation is ambiguous.
- Applications using their own DNS over HTTPS bypass the Windows resolver. Show "unknown", not a guess.
- Full URLs are generally not visible, because HTTPS encrypts the path. Say so in the UI. In Phase 0, test whether the WinINet and WinHTTP ETW providers can supply URLs for some applications. If useful, make it an opt-in extra and strip query strings before storing.

Known blind spots: list them on an in-app "Coverage" page, with the current state of each data source and any dropped events. Include WSL, Hyper-V and container traffic, VPN tunnels, raw sockets, and activity before the service started. UDP is connectionless, so group it into flows with a documented idle timeout.

History: keep detailed records for 30 days and hourly summaries for 12 months, both configurable. Batch the writes, and add a clear-history action. Rule usage summaries (section 6) are kept for as long as the rule exists.

## 5. Firewall inventory and assessment

Read the **effective** policy, not just local rules. Include rules from Group Policy and MDM and show each rule's origin. Use the `root\StandardCimv2` firewall classes against the ActiveStore. Query rules and filter classes in bulk and join them in memory, because per-rule lookups are very slow.

**Management state.** Detect and show who controls the firewall, with the evidence for it: Standalone, Group Policy, Intune or another MDM, or mixed. Being domain joined or enrolled does not prove that firewall settings are managed, so look at the effective settings and rule origins. For each profile show whether local rules are merged and whether the default actions are set by policy. Check these separately, because either one decides what can be done locally. Local Group Policy rules can still apply when merging is disabled. Report settings delivered by both Group Policy and MDM as a conflict to resolve: one authority should own the firewall.

Show the configuration of the Domain, Private and Public profiles: state, default inbound and outbound action, local rule merging, notifications, logging, and which profile is active on which interface. Also report whether the firewall service is running, whether a third-party firewall is registered, and whether separate Hyper-V firewall rules exist.

Assess with a catalogue of small, independently tested checks. Each has a stable ID, a severity (Critical, High, Medium, Low, Informational), evidence, impact, root cause and remediation. Start with:

**Configuration**
- Firewall disabled for a profile, or default inbound action set to allow
- Dropped-packet logging off, or log size too small
- Untrusted network classified as Private
- Outbound default is allow. Informational only: this is the Windows default, and CIS Benchmarks have recommended keeping it. Default-deny outbound is this user's stricter goal, so do not report the default as a compliance failure

**Rules**
- Inbound allow from any address, on any port, or for any program, weighted by profile and by whether something is listening
- Remote administration (RDP, SMB, WinRM, RPC, SSH) reachable from the Public profile or any address
- Program in a user-writable location
- Program or package no longer exists
- Program is unsigned, or its signature is invalid
- Broad allow for script hosts and commonly abused Windows binaries
- Edge traversal allowed without need
- Redundant rules: exact duplicates, rules fully covered by a broader rule, and groups of rules that could be merged without changing what is allowed. Name the rule that makes each one redundant, and prove the result with the rule-matching engine. When a broad rule covers a narrow one, recommend keeping the **narrow** rule if traffic shows it is enough
- Conflicts where a block rule overrides an allow rule
- Local rules that have no effect because policy disables local rule merging
- Program path contains a version number, so the rule will break at the next update
- Unused rules, based on the usage tracking in section 6

Group these in the interface as **Dangerous**, **Redundant**, **Unused** and **Broken**. A rule can be in several groups.

**Exposure view**: combine listening sockets with inbound rules to show what is actually reachable, on which profile and from which addresses. A broad rule with nothing listening ranks lower than one with an active listener.

Map findings to CIS Benchmark for Windows 11, CIS Controls, NIST and MITRE ATT&CK where a mapping truly applies. Look up current identifiers and record the framework version. Do not cite identifiers from memory, and leave the field empty if no mapping fits.

Do not reduce the result to a single score without showing how it was calculated.

## 6. Rule usage over time

Provide both directions: from a connection to the rule that applies, and from a rule to all traffic that matched it.

- **Evaluated match**: Core evaluates the effective rules using Windows Firewall precedence, including authenticated bypass, block over allow, and then the profile default. Cover program, service, package, user, protocol, ports, addresses, keywords such as `LocalSubnet`, interface type and profile.
- **Observed match**: in Phase 0, test how reliably WFP net events (`FwpmNetEventSubscribe`) and Security events 5156 and 5157 identify the actual rule without a driver. Known limits to design around: Microsoft documents that permitted TCP connections can report filter ID 0, and that filter IDs change even when the rule does not. Resolve a filter ID to a rule immediately and store the **rule ID**, never the filter ID. For blocked connections, use the Filter Origin field that Windows 11 adds to event 5157. If this needs a system setting or audit policy changed, make it opt-in, explain the effect, and restore the previous value afterwards.

Label each result **Observed**, **Evaluated** or **Unknown**. If both exist and disagree, show the disagreement. Most outbound traffic matches no rule and is allowed by the profile default, so show that as "Default outbound action: Allow", not as missing data.

**Usage tracking.** For every rule, record continuously:

- First and last use, number of connections, bytes, and days with activity
- Which applications, services, destinations and ports used it, on which network profile
- A usage timeline, and how much of the rule's scope is really used. Example: "allows any address and port; only 3 addresses on port 443 were used"

Several rules can allow the same connection while Windows credits only one. So classify each rule as:

- **Used**: observed or evaluated as the rule that applied
- **Covered**: it would have allowed real traffic, but another rule also does
- **No matching traffic**: nothing in the observation period matched it
- **Not measurable**: for example, disabled, wrong profile never active, or a data gap

Never call a rule unused without showing the observation period, collector uptime, and which network profiles were active in that time. Do not suggest disabling before 30 days of coverage. Warn about rules for rare events such as VPN, printing, backup, recovery, updates and annual software. Recommend disabling first, and removing only later.

If a rule changes, start a new usage period and keep the old one. Record all rule changes with time and, where Windows logs it, the responsible process, so rules added by installers become visible.

## 7. Creating rules

A rule can start from a connection, application, service, destination, assessment finding or blank form.

Support name, description, direction, action, enabled state, program, service, packaged app, protocol, local and remote ports, local and remote addresses (single, range, CIDR, keywords), profiles, interface type and ICMP type. Offer scope suggestions from narrow to broad, such as "this address and port", "this network" and "any destination".

Before creation, show:

- A plain-language summary and the equivalent PowerShell
- Which connections from history the rule would have matched, and which other applications it would affect
- Duplicates of, and conflicts with, existing rules

The builder must explain these Windows Firewall behaviours when they are relevant:

- An outbound **allow** rule changes nothing while the default outbound action is allow. Say so before the user creates it.
- Block overrides allow. "Block this application except for X" cannot be made with one block rule plus one allow rule. Offer to calculate the inverse address ranges, or explain that it requires default-deny outbound.
- Rules on addresses behind a CDN can break other services and become outdated when addresses change.
- FQDN rules need dynamic keywords with Defender Antivirus running, Network Protection in block or audit mode, and DNS over HTTPS disabled. They are outbound only. Offer them only when the prerequisites are met, and otherwise say which one is missing.

**Binding rules to a process.** Always suggest the tightest binding that is practical, and show its strength:

| Binding | Meaning | Note |
|---|---|---|
| App Control AppID tag (`-PolicyAppId`) | Processes identified by publisher or hash | Strongest native option |
| Packaged app SID | One packaged app | Survives updates |
| Program path plus service | One Windows service | Required for `svchost.exe` |
| Program path | Any file at that path | Weak if a normal user can write there |
| Port or address only | Any process | Flag as not bound |

Explain that a rule cannot target one running process ID, that ordinary rules do not check publisher or hash, and that wildcards in program paths are not supported. Never suggest a rule for `svchost.exe` without a service, or for a script host without a narrow destination. If an application installs into a folder with a version number, warn that the rule breaks at the next update.

AppID tagging uses an App Control for Business policy that tags processes and does not itself block applications from running. Test it in Phase 0. If it works, let the app generate the tagging policy, the matching firewall rules and a reviewable deployment script, but never deploy the policy itself. Verify which Windows editions and signature types are supported, state that running processes must be restarted before they are tagged, and keep path-based rules as the default.

Safety: before each change, RuleHelper exports the current policy to a timestamped backup. Tag created rules with a dedicated group and a unique ID, read them back to verify, and offer undo for rules this app created. Warn clearly if a block rule could cut off remote access, DNS or DHCP. If local rule merging is disabled by policy, explain that the rule will have no effect.

## 8. Ruleset builder: guided path to default-deny

This is the main workflow of the app. Steps 1 to 5 are the same for every computer. Step 6 depends on the management state from section 5. It guides the user through six steps and can be paused for days or weeks at any of them.

**Step 1: Observe.** Collect a baseline. Show coverage: days observed, network profiles seen, restarts, an update cycle, and which installed applications have not been used yet. Recommend at least 14 days, but let the user continue earlier with a clear warning.

**Step 2: Review applications.** List each application and service once, with its publisher, destinations, suggested rules and concerns. The user chooses **Allow**, **Do not allow** or **Decide later**. Never pre-approve an application because it was seen in the baseline: malware may already be present. Sort unsigned programs, user-writable paths, script hosts and unusual destinations first.

**Step 3: Build the ruleset.** Generate the fewest rules that cover the approved traffic without becoming broad.
- For each rule, offer Strict (observed addresses and ports), Balanced (observed ports, any address) and Broad, and recommend one with a reason. Addresses behind CDNs usually need Balanced.
- Start with a Windows essentials set: DHCP, DNS, IPv6 neighbour discovery and other core networking, time, Windows Update, Defender, certificate checks and network status detection. Add domain, Entra ID, Intune, Defender for Endpoint and VPN rules when the computer uses them. Prefer the predefined Windows rules, verify each against current Microsoft documentation, and test it in a VM.
- Windows Update may fail with service-bound `svchost.exe` rules. Test this specifically. If a broader rule is needed, show the extra exposure and let the user decide.
- Inbound needs its own review: start with no inbound rules except essentials, then add only what the Exposure view shows is needed.

**Step 4: Handle existing rules.** Default-deny is worthless if old broad allow rules stay active. For each existing rule recommend Keep, Replace with a narrower rule, or Disable, based on its usage and findings. List Group Policy and MDM rules separately, and turn recommendations about them into a change list for the administrator.

**Step 5: Simulate.** Replay the recorded history against the planned configuration. Show what would be allowed, what would be blocked per application, and what is unknown. Compare with the current configuration. Nothing has changed on the computer yet.

**Step 6: Enable and tune.** Choose the route automatically, explain why, and let the user select another valid one:

| State | Route |
|---|---|
| Standalone | **Local**: apply on this computer, as described below |
| Managed, but policy allows local rules and does not set the default actions | **Central package** recommended. A local pilot on this computer is possible, with a warning |
| Managed, and policy ignores local rules or sets the default actions | **Central package** only |

*Local route*
- Enable one profile at a time, with outbound and inbound as separate choices. Suggest starting with Public.
- Export a full backup first.
- **Automatic rollback**: before applying, RuleHelper registers a one-time SYSTEM scheduled task that restores the backup after 10 minutes. It is cancelled only when the user confirms that everything works. It must work after a restart, without network access and if the app has crashed. Store the backup and the task's script where only administrators can write, and refuse to continue if the task cannot be registered.
- Warn if the user is connected remotely.
- After enabling, show a **Blocked** list: what Windows blocked, by which application, to where, and because of which rule or default. The user can turn an entry into a rule or mark it as intentionally blocked. Group repeated entries, and send at most one quiet notification per new application.
- Offer "Return to the previous configuration" permanently.

*Central route (Group Policy or Intune)*
- Generate the package in section 9. The app changes nothing on the computer.
- **Automatic local rollback does not work here**, because central policy is applied again. A wrong default-deny policy can also cut the computer off from the domain or Intune, so that it never receives the correction. Treat this as the main risk.
- Split the package in two: **A** contains the allow rules, **B** contains the default-deny settings and, optionally, the setting that ignores local rules. B must only be deployed after A is confirmed on the devices.
- Always include rules for the management channel in A: domain controllers, DNS and SYSVOL access for Group Policy, and enrolment, sync, notification and Entra ID sign-in for Intune. Verify the current requirements in Microsoft documentation.
- Include a short rollout guide: test device, small pilot group, wider groups, what to check at each stage, how to withdraw B, and a tested offline recovery procedure for a device that has lost contact.
- After deployment, the app verifies on the device that every planned rule is present and active, reports missing or conflicting ones, and only then marks the device as ready for B. The Blocked list and drift check work as for standalone computers.

**Ongoing drift check.** Report new or changed rules, applications whose path, publisher or signature changed, rules that stopped being used, rules broader than their real use, and changed profile defaults. Installers can add allow rules by themselves, so highlight these. The app reports drift and does not reverse it automatically.

## 9. Export and deployment

One reviewed ruleset, three output formats. All use the same rule model as the interface. Every export includes a readable summary of the rules and lists anything the format cannot express. Never drop or widen a rule silently.

### Standalone: PowerShell script

Export the complete ruleset from section 8, or any selection of new and existing local rules, to one `.ps1` file that configures another Windows computer.

The script must:

- Work in Windows PowerShell 5.1 and PowerShell 7, use only the built-in NetSecurity module, and require administrator rights
- Support `-WhatIf`, `-Confirm`, `-Remove` (removes only rules with this export's ID)
- Back up the current policy before changing it
- Be safe to run repeatedly without creating duplicates
- Check that each program and service exists, warn if not, and print a summary of created, skipped and failed rules
- Stop with a clear explanation if the target ignores local rules, and point to the Group Policy or Intune export
- Be readable: one clear block per rule, with comments explaining what it does and why
- Never change profile defaults unless the user selected that separately. That option is off by default and has its own warning. When it is included, the script applies the allow rules first and the default-deny setting last, with the same timed rollback as section 8 and a `-ConfirmWorking` switch that cancels it
- List existing allow rules on the target that would weaken the ruleset. Disable them only with an explicit switch, and record them so `-Remove` can enable them again

### Group Policy: PowerShell script

- Write to a named GPO with `Open-NetGPO` and `Save-NetGPO`, so changes are saved as one batch. Explain the required rights and use a writable domain controller.
- By default, create new, **unlinked** GPOs, one for package A and one for package B. Never link them. Refuse to modify an existing GPO without an explicit switch and a GPO backup.
- Support `-WhatIf`, compare the saved GPO with the plan, and be safe to run again.

### Intune: policy files and import script

- Create Endpoint security firewall policies: Windows Firewall rules for package A, and Windows Firewall settings for package B. Provide JSON files and a separate import script using Microsoft Graph PowerShell.
- The import script uses interactive sign-in with the fewest permissions needed, stores no credentials, shows the target tenant for confirmation, and creates the policies **unassigned**.
- Intune supports up to 150 rules per rules profile. Split larger rulesets logically and show the count.
- Windows applies the rules in a policy as all-or-nothing, so one invalid rule can stop the whole set. Validate every rule against the Firewall CSP, and keep rules with special version requirements in their own policy.
- Service, program path and package name may not be combinable in one rule through Graph. Verify this, and if a rule must be changed, show the effect on its binding and ask the user.
- Verify the current Graph endpoint, policy template and schema in Phase 0. Do not write them from memory. If a beta endpoint is the only option, say so in the script and the guide.
- If AppID binding is used, include the tagging policy as a separate item that must be deployed first.

### Applies to all formats

Portability: replace machine-specific paths with variables the firewall service can resolve, such as `%ProgramFiles%` and `%SystemRoot%`. User-profile variables are not reliable in firewall rules, so flag those paths. Also flag user SIDs, interface names, local addresses and versioned paths, and let the user edit or exclude each one before export.

Escape every value with PowerShell's own escaping function for single-quoted strings, including typographic quotes. Save as UTF-8 with BOM. Tests must prove that the interface and all three formats produce equivalent rules, or list the documented difference.

## 10. Interface

Follow Windows 11 design with light, dark and high-contrast themes, full keyboard use and screen reader labels. Colour is never the only signal. Lists must stay responsive with 50,000 rows.

- **Overview**: active profile, firewall state, who manages the firewall, top findings, top talkers, new applications and destinations since the last visit
- **Connections**: live and historical list, grouped by application, service, domain, country or organisation. Traffic chart with time selection. Search such as `app:chrome country:US port:443`, with exclusions
- **Map**: world map with connections from the current location, filtered together with the list. Click a country or line to see its applications. Cluster nearby points
- **Firewall rules**: all effective rules with origin, binding strength, usage timeline, last use, applications that used them, and filters for Dangerous, Redundant, Unused and Broken
- **Assessment**: findings by severity, with evidence and a suggested fix
- **Exposure**: what is reachable from outside
- **Ruleset builder**: the six steps in section 8, with progress, plus the single-rule builder and export
- **Blocked**: traffic Windows blocked, and why
- **Coverage** and **Settings**

A details panel is shared by all views. For each application it explains what the program is, what the destination probably is, what rule applies, and what might stop working if it were blocked. Generate this from local data and a small editable knowledge file, state the basis for each explanation, and say "not known" when it is not.

Highlight for review, without calling anything malicious: unsigned programs, programs in user-writable paths, first-time destinations, unusual ports, regular beacon-like intervals, and an Office or script host process making external connections. Show the evidence for each.

Map and location data must work offline. Draw the map natively from Natural Earth data, not from online tiles. Use a local MMDB file for country, city and ASN. DB-IP Lite is the suggested source; verify its current licence and show the attribution. Let the user import or update the file. State that locations are approximate, and that CDN and anycast addresses may be shown in the wrong country.

## 11. Audit report

Export as self-contained HTML, plus CSV and JSON for raw data. Use formal third-person language ("The assessment identified…"). Include:

1. Executive Risk Summary
2. Scope, observation period, data sources and limitations
3. Assessment narrative
4. Findings, each with risk rating, description, evidence, impact, root cause and remediation
5. Rule usage: used, covered, unused and dangerous rules, with observation period
6. Progress towards default-deny, and remaining gaps
7. Firewall configuration, exposure, and an application and destination inventory

Offer redaction of usernames, hostname and internal addresses.

## 12. Code and test rules

- Clarity before cleverness. Explicit names, small classes, and inline comments that explain intent.
- Handle errors at system boundaries: ETW, WFP, CIM, files, pipe, database, and rule creation. Never swallow an error silently. Show degraded data sources on the Coverage page.
- Keep dependencies few. Check the licence, maintenance status and known vulnerabilities of each before adding it.
- Write tests first for Core: rule matching and precedence, address and port ranges, IPv6, coverage and duplicate detection, each assessment check, script escaping, and process ID reuse.
- **Never create, change or delete firewall rules, or change profile defaults, on the development computer.** Tests that write to the firewall run only in a disposable VM and require an explicit environment variable.
- Performance goals to measure and report: Collector below 2% average CPU and 150 MB memory during normal use, and 2,000 rules loaded and assessed in under 5 seconds.

## 13. Phases

Work through one phase at a time. At the end of each, show what works, the test results, what you could not verify and any deviation from this file. Then **stop and wait for my approval**.

0. **Feasibility.** Verify against current Microsoft documentation and small throwaway tests: ETW byte counts and process attribution, DNS correlation, effective rule reading, observed rule matching, AppID tagging with firewall rules, Windows Update under default-deny outbound, detection of the management state, the Intune policy schema, URL visibility and map rendering in WinUI 3. Report what works, what does not and what should change here. Create `CLAUDE.md` with the boundaries, code rules and commands, and `docs/PLAN.md` with a detailed plan.
1. **Collector and CLI.** Connections, processes, services, DNS, traffic and history. Compare with `netstat`, Resource Monitor and a known-size download, and report the difference.
2. **Firewall inventory and assessment**, available from the CLI.
3. **Rule usage tracking and exposure**, running continuously in the background. From here on I will leave it running to collect real data.
4. **Main interface**: Overview, Connections, Firewall rules, Assessment, Exposure and Coverage.
5. **Location data and map.**
6. **Single-rule builder, RuleHelper, backup, undo and PowerShell export**, tested in a VM.
7. **Ruleset builder**: steps 1 to 5, then step 6 with automatic rollback, then the drift check. Test rollback by cutting the network, killing the app and restarting during the countdown.
8. **Managed computers**: Group Policy export, Intune export, central rollout guide and on-device verification. Ask me for access to a test domain and a test tenant before this phase. Without them, deliver the files clearly marked as untested. Never use a production tenant or domain.
9. **Reports, installer and documentation.** The uninstaller removes the service and asks whether to keep history and created rules. Include a threat model of the app itself.

## 14. Done when

- Every connection in a test set is attributed to the right process and service, or is explicitly marked unknown.
- Every effective rule is listed with its correct origin, compared with `Get-NetFirewallRule -PolicyStore ActiveStore`.
- With no rule created, the firewall policy exported before installation and after a week of use is identical, apart from changes made by other software.
- An exported script run on a clean Windows 11 VM creates exactly the previewed rules, changes nothing on a second run, and removes only its own rules with `-Remove`.
- For a scripted test of rules and traffic, the app correctly identifies which rules were used, covered, unused and redundant.
- On a clean VM, the guided workflow ends with inbound and outbound default-deny, approved applications and Windows Update working, unapproved applications blocked, and no rule without a program, service, package or AppID binding unless the user accepted it.
- The management state is correct on a standalone, a Group Policy managed and an Intune managed test computer.
- The same ruleset deployed through each of the three routes gives equivalent effective rules on the test computers, and a pilot device keeps contact with its management service after default-deny is enabled.
- Automatic rollback on the local route restores the previous configuration in every failure test.
- The app makes no internet connections with default settings, verified with its own monitoring.

If something here is wrong, impossible or has a clearly better solution, say so before building around it.
