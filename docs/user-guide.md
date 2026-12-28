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
| **Blocked** | Traffic the firewall dropped. Select a row to see what stopped it and what would allow it. With block auditing on (Coverage page), Windows also names the program and rule |
| **Coverage** | Which data sources work, lost events, blind spots. A missing source means missing data, not a clean bill. Also turns Windows' auditing of blocked connections on, and back to what it was |
| **Rule editor** | Write one rule, check it against existing rules and observed traffic, apply it or export it as a script. **How long** makes the rule temporary (1 hour to 7 days) |
| **Rules builder** | Allow or block the apps seen on the network, turn off existing local rules in the plan, and see the combined effect on the recorded traffic; export the plan as a PowerShell script with backup, timed rollback and -Remove |
| **Changes** | Every change made through RuleHelper, with undo |
| **Ruleset** | Build a complete default-deny ruleset from what was observed, simulate it, apply it in stages, or produce a package for your administrator |
| **This week** | New programs and destinations, rule changes, allow rules that went unused, and allowed programs whose file was replaced in a way a signed update is not |
| **Clean up rules** | Local rules that are redundant, unused or too broad. Shows the effect of turning the chosen ones off, then does it as one change you can undo. It never deletes a rule |
| **Compare reports** | The differences between two exported `report.json` files: two dates or two computers |
| **Settings** | Theme, language, notifications, notification area, location data, knowledge file, privacy, **Clear history…** |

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

## Temporary rules

In the Rule editor, choose **How long** before you apply. RuleHelper first registers a Windows scheduled task (`\NetAuditor\Expire-…`) and creates the rule only if that worked. The task removes the rule when its time is up, whether or not the app is running. If the computer is off then, the task runs when it is back on. The end is written in the rule's description, and only a rule that this app created and marked that way is ever removed. A temporary rule cannot be exported as a script, because the script could not register the task.

## Block auditing

Windows can record each blocked connection with its program and rule, but does not by default. **Coverage → Turn on block auditing…** turns on failure auditing for one Windows setting (Filtering Platform Connection). RuleHelper asks first and backs up the whole audit policy. The Security log then fills faster, so older events in it are overwritten sooner. **Put the earlier setting back…** undoes it. On a centrally managed computer the app only tells you what to ask your administrator for.

## Notifications

The app can show quiet notifications from the notification area: blocked traffic, an allowed program whose file was replaced suspiciously (on by default), and a weekly reminder of the summary (off by default). They only inform; none of them asks you to allow anything.

## Language

Settings → Language offers English and Swedish. The Swedish translation covers menus, headings, buttons and help texts. Findings, explanations, reports and RuleHelper are in English.

## How the score works

The score starts at 100. Findings lower it per *kind* of problem, not per rule, so 200 similar rules do not cost 200 times as much as one. The Assessment page shows each deduction. While program files are still being checked, the page shows the configuration findings and says that the score is not final.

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
