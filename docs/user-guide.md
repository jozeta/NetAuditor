# NetAuditor user guide

NetAuditor shows which programs on this computer use the network, explains what Windows Firewall does about it, and helps you move to **default deny**: block everything that is not explicitly allowed, inbound and outbound, with narrow rules you understand.

It never blocks, delays or changes traffic itself. Windows Firewall does all the enforcement. NetAuditor never creates a rule on its own. Every change is something you review and confirm, and every change can be undone.

## How it works

- **Collector service.** It observes connections (Kernel-Network ETW), DNS names and blocked traffic, and reads the firewall configuration. It keeps the history on this computer, in `%ProgramData%\NetAuditor`, readable by administrators only. It contains no code that can change the firewall.
- **App.** It runs as you, without administrator rights, and reads from the collector through a local read-only pipe.
- **RuleHelper.** It starts only when you apply a change, through the Windows administrator prompt. It checks the change again, shows you exactly what will change, backs up the firewall, applies the change, verifies it, records it and exits.

Nothing is sent over the internet. Internet features are off by default. Each says what it sends and to whom, and only you can start it.

## Pages

| Page | What it is for |
|---|---|
| **Overview** | Score, per-profile defaults, traffic over time, findings, top programs and destinations, what is new |
| **Connections** | Every observed connection, with program, service, remote address, host name and the rule that applies |
| **Map** | Where remote addresses are located, if you imported a location database (Settings) |
| **Firewall rules** | All effective rules with their origin (local, Group Policy, MDM) and how much they were used |
| **Assessment** | Configuration checks with evidence, impact and a suggested fix; **Export report…** |
| **Exposure** | Listening ports and whether another computer could reach them, per profile |
| **Blocked** | Traffic the firewall dropped (needs auditing, which is opt-in) |
| **Coverage** | Which data sources work, lost events, blind spots. A missing source means missing data, not a clean bill |
| **Rule editor** | Write one rule, check it against existing rules and observed traffic, apply it or export it as a script |
| **Rules builder** | Allow or block the apps seen on the network, turn off existing local rules in the plan, and see the combined effect on the recorded traffic; export the plan as a PowerShell script with backup, timed rollback and -Remove |
| **Changes** | Every change made through RuleHelper, with undo |
| **Ruleset** | Build a complete default-deny ruleset from what was observed, simulate it, apply it in stages, or produce a package for your administrator |
| **Settings** | Theme, notification area, location data, knowledge file, privacy, **Clear history…** |

## Confidence labels

Every statement about a location, a host name or a rule match carries where it came from:

- **Observed**: seen directly, for example a DNS answer for this connection.
- **Evaluated**: worked out from the firewall configuration, for example "this rule applies".
- **Unknown**: not enough information. NetAuditor says so instead of guessing.

## Moving to default deny

1. Let the collector observe normal use for at least a week, including updates, backups, VPN, printing and anything you only do now and then. The Ruleset page shows how ready the observation is.
2. On **Ruleset**, review the proposed rules. Each one is narrow (program, direction, protocol, port, remote addresses) and says which observed traffic it covers.
3. Simulate the ruleset. The simulation shows observed traffic that would be blocked.
4. Apply it in stages: first the allow rules, then the outbound default Block. Each stage has an automatic rollback that undoes it unless you confirm that everything still works.
   After applying, the app records the new state for the drift check. The collector reads the rules about once a minute, so keep the app open for a minute or two. If the state could not be recorded, the page says so, and you can accept it on the drift tab.
5. On a managed computer (Group Policy or Intune), NetAuditor does not change local policy, which central policy would override anyway. It produces a package for your administrator instead. A package that ignores local rules also turns off Windows' predefined rules, so it brings its own rules for DHCP, DNS and IPv6 neighbour discovery. Test it on a few devices first. NetAuditor never signs in to Intune, Graph or Active Directory.

## Audit report

Choose **Assessment → Export report…** (or run `netauditor report --out <folder>`). The export writes a new folder containing:

- `report.html`, a self-contained report to read and print;
- CSV tables (findings, rules, profiles, exposure, applications, destinations);
- `report.json` with all the data.

The report has seven sections:

1. executive risk summary;
2. scope and limitations;
3. narrative;
4. findings with evidence and remediation;
5. rule usage;
6. default-deny gaps;
7. configuration, exposure and inventory.

**Redaction.** In the app it is on by default. On the command line, use `--redact all`. It replaces:

- user and account names, and SIDs;
- the computer name;
- internal addresses, with consistent pseudonyms such as `[internal-1]`.

Check the report before you share it: redaction works on known patterns, and a program or rule name can contain anything.

## Privacy

- History stays on this computer and is kept for 30 days in detail and 12 months as summaries.
- Command lines are not stored.
- URL query strings and headers are removed as they are collected.
- **Clear history…** in Settings deletes the observed history. You can also uninstall and choose to delete it (see `install.md`).
