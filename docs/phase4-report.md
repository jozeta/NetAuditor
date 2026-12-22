# Phase 4 report: main interface

Date: 2026-12-22. Under the user's instruction "continue with all phases, don't stop and ask for my approval", this report closes Phase 4 and work goes on to Phase 5.

Nothing on the development computer was changed. The real-data check ran the collector elevated, read-only, against a scratch database.

## What works

`src/NetAuditor.App`: a WinUI 3 app, unpackaged and self-contained. It runs unelevated (`asInvoker`) and reads the collector through the read-only pipe. It contains no code that can change the firewall.

| Area | Notes |
|---|---|
| **Overview** | Firewall state per profile (on/off, default inbound and outbound, which profile is active), who manages the firewall with evidence, the score and top findings, top talkers over 24 hours, programs and destinations that are new since the last visit, and "Worth a look" highlights. |
| **Connections** | History over the last hour, 24 hours, 7 days or 30 days. Search language (`app:chrome port:443 -dir:in`, `host:*.google.com`, `signed:no`, `rule:default` …); unknown keys and bad values are reported, not ignored. Grouping by application, service, domain, country or organisation; selecting a group filters by it. Four sort orders. Traffic per hour as a native bar chart whose accessible name states the same facts. Loads in pages of 2,000 rows (the pipe caps a response at 4 MiB) up to a limit set in Settings (default 50,000). |
| **Firewall rules** | All effective rules with origin, **binding strength** and usage class. Filters: Dangerous, Redundant, Unused, Broken, direction, enabled only. Details show the binding reasons, usage over the observation period, linked findings, recent matching traffic, and a per-day timeline. |
| **Assessment** | The score with its full calculation, a warning when the assessment is incomplete, and findings by severity with a severity filter. Each finding's details give evidence, impact, root cause, the suggested fix ("nothing is changed automatically") and references. Each severity has its own icon as well as its name, so colour is never the only signal. |
| **Exposure** | Listening ports and whether each is reachable per profile. "Reachable / Blocked / Not known" is shown with the basis. |
| **Blocked** | WFP drops and 5157/5152 events with the basis of the attribution and search. |
| **Coverage** | Every data source with its state, counts and losses, the known blind spots, and the knowledge file in use. |
| **Settings** | Theme (System, Light or Dark; high contrast comes from Windows). Keep running in the notification area. Connection limit. Edit or reload the knowledge file (Notepad is started by absolute path). Privacy statement and About. |
| **Details panel** | Shared by all views. For a connection it gives: the program (with "[unverified]" for paths known only from events), the signature, what the program probably is and what might stop working if blocked, the destination and what it probably is, the firewall rule with how it was evaluated, traffic, and highlights. Every section states its basis; anything not known says "not known". |
| **Knowledge file** | `knowledge.json` with 23 programs and 12 destinations. Matching rules: a publisher counts only with a valid signature on a verified path, and "System" matches only the kernel pseudo-process. Users edit their own copy in `%LOCALAPPDATA%\NetAuditor`; a broken copy is reported and the shipped file is used instead. |
| **Highlights** (Core `ReviewHighlighter`) | Unsigned or invalid signature (not-checked and errors are not "unsigned"), user-writable folder (judged by location and said so), first-time destinations, uncommon ports, regular intervals (at least 6 samples, coefficient of variation ≤ 0.1, interval ≥ 10 s), and Office or script hosts talking to *public* addresses. The evidence is always given; the word "malicious" never appears. |
| **Binding strength** (Core `RuleBindingRater`) | Strong: package, App Control tag, or a service plus a protected program. Moderate: a service name, or a path shown to be protected. Weak: user-writable, unresolved or unchecked paths, any service, owner only. None: any program. Unknown write access is rated Weak, never assumed protected. |
| **Notification-area icon** | `Shell_NotifyIcon` with a native Open/Exit menu. It is re-added when Explorer restarts. Closing the window hides it to the icon (configurable). It shows no balloons and no prompts. |
| **Keyboard** | Ctrl+1…7 switch pages, Ctrl+F focuses the page's search, F5 refreshes, Ctrl+D shows or hides details. Tab order runs through every control. |
| **Errors** | A missing collector shows "not running or not reachable" within about 4 s; after one timeout, requests fail fast for 5 s. Unexpected errors in event handlers are written to `%LOCALAPPDATA%\NetAuditor\app-errors.log` and shown in the status bar; they are not dropped and do not end the app. |
| **New pipe verbs** (all read-only) | `assessment` (computed by the collector from its elevated read, cached per rule version for at most 5 min, file facts fresh each time), `rules`, `new-since` (by address, with unverified programs listed separately), `traffic`, and `connections` paging with `offset`. Connection rows now carry profile, rule outcome, credited rules, signature (only when the path matched the running process) and user. |

## Validation

**50,000 synthetic rows** (`NetAuditor.exe --synthetic 50000`), driven through UI Automation:

| Measurement | Result |
|---|---|
| Window shown | 0.6–0.7 s after start |
| Connections, 30 days, 50,000 rows loaded and shown | ~0.3 s |
| Search over 50,000 rows (`app:chrome`, `app:chrome port:443 -dir:in`, `port:4444`, `signed:no`, `host:*.google.com`) | 5–12 ms filter time; ~350–400 ms from typing to the updated list, including the 250 ms typing debounce |
| Group 50,000 rows by application | 31–63 ms |
| Working set with 50,000 rows | ~340 MB |
| Unknown search key | error text shown ("Unknown filter …") |

**All pages, synthetic and real data:**
- Each page loads, and selecting the first item fills the details panel with its basis.
- Keyboard: Ctrl+2 / Ctrl+3 navigate; Ctrl+F focuses "Search connections" / "Search rules"; Tab reaches the details panel; Ctrl+D hides and shows it.
- Every keyboard-focusable control has an accessible name: 24 on Connections and 17 on Settings, none unnamed. Each list row exposes one readable name, e.g. "msedge.exe, Out TCP to www.google.com, 29 MB, 16:28:04".

**Real data** (one UAC prompt; the collector ran elevated for 4 minutes):
- 811 rules, an assessment with 570 findings, exposure for the Private and Public profiles, blocked drops, coverage, and 632 connections were all shown.
- A real Edge connection was explained from the knowledge file through its valid Microsoft signature.

**Tests:** 345 pass (Core 280, Platform 65). New tests cover:
- highlights (including the not-checked and invalid signature cases, and location-based writability);
- knowledge matching (forged publisher, unverified path, pseudo-processes);
- binding strength;
- host wildcards;
- UDP-receive orientation;
- multicast profile resolution;
- loopback;
- connection paging and evaluation fields, and new-since.

**Problems found and fixed during validation:**
- The Rules page crashed. `Tag=""` in XAML arrives as null, and the exception escaped an `async void` handler.
- Columns collapsed at normal window widths.
- The column headers were offset from the rows.
- The status bar's accessible name hid its text.
- A missing collector took 10 s to report.
- Fifteen automatic security-review findings across the Phase 3 and 4 commits, all fixed. Among them:
  - a knowledge-file publisher match is not trusted from a bad signature or an unverified path;
  - a multicast profile is not chosen from a spoofable sender;
  - unknown write access no longer counts as protected;
  - file facts no longer go stale;
  - a forged hostname cannot hide a new address;
  - event-only (unverified) program paths are never grouped with verified ones, and keep their "[unverified]" marker in every list;
  - the signature highlight uses the worst signature across a program's instances;
  - a cut-off new-destination list is reported as an incomplete check;
  - only loopback addresses are called "not reachable from other computers" (link-local addresses get their own text).

## What could not be verified

- **High-contrast themes.** Only theme resources are used, with no fixed colours, and severity has icons as well as text. Switching this computer to a contrast theme is a system setting change, so it was not tested. To check: Settings › Accessibility › Contrast themes, then open the app.
- **Narrator and other screen readers.** Checked through UI Automation names, live regions and heading levels, not with Narrator itself.
- **ARM64.** The project targets x64 and ARM64; only x64 was built and run.
- **Notification-area icon.** Created and used during every run; the Open and Exit menu was not clicked by automation.
- **Country, organisation and ASN.** These are empty until Phase 5; grouping by them shows "Not known".

## Observation for the user

**The score is 0/100 on this computer.** That comes from 4 High, 126 Medium and 396 Low findings, mostly per rule:
- RUL-01: 192 inbound rules open to any program of one account or app, many of them Store-app and Windows defaults;
- RUL-03: Steam in a user-writable folder;
- RUL-04: rules for programs that no longer exist.

Each finding is accurate, but subtracting points per rule means any real ruleset scores near 0. Capping deductions per check would still give about 0 here. The weighting is a design choice, so it is unchanged. Options for later: score by check instead of by rule, or show the score per category.

## Deviations

- **D17:** The traffic chart uses the hourly summary table. Bytes are counted in the hour they were seen, which is stated on the chart.
- **D18:** Location fields (country, organisation, ASN) exist in the search language and grouping, but stay "not known" until Phase 5.
- **D19:** The Ruleset builder and the single-rule builder are not in the navigation yet. They arrive with RuleHelper in Phases 6–7.
- **D20:** Only `Microsoft.WindowsAppSDK.WinUI` is referenced, not the metapackage (see `DEPENDENCIES.md`).
