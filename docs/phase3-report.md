# Phase 3 report: rule usage and exposure (continuous)

Date: 2026-12-22. Under the user's instruction "continue with all phases, don't stop and ask for my approval", this report closes Phase 3 and work goes straight on to Phase 4.

Nothing on the development computer was changed: no firewall, WFP or audit setting. The elevated validation was read-only.

## What works

| Area | Where | Notes |
|---|---|---|
| Rule versions and change journal | `Core/Firewall/RuleChanges.cs`, `Collector/Storage/HistoryStore.Firewall.cs` | **Fingerprint:** a SHA-256 of everything the rule does, with sets in normal form. Names and descriptions are excluded.<br>**Versions:** a changed fingerprint closes the old version and opens a new one, and its usage period starts over.<br>**Journal:** every change records the changed fields (before → after), the time it was detected and the detection window. The first snapshot is a baseline and makes no journal entries. |
| Who made a change | `Platform/Firewall/FirewallEventLogReader.cs`, `Core ChangeAttribution` | Firewall operational log events 2097 (added), 2099 (modified) and 2052 (deleted). These fields are verified on this build: `RuleId`, `ModifyingUser`, `ModifyingApplication`. A change is attributed only to a log entry with the same rule ID inside the window; otherwise it shows "not logged", never a guess. |
| From connection to rule | `Core/Usage/FlowRuleMatcher.cs` | Each flow is evaluated once against the rules current at the time:<br>• **Sole:** the only allow rule that matched.<br>• **Shared:** one of several; Windows uses one but does not say which.<br>• **Possible:** the rule's conditions can't be decided.<br>"Default outbound action: Allow" is shown as such, not as missing data. Observed traffic that the evaluation says would be blocked is a **Disagreement** and is counted. Loopback is **NotFiltered**. Program paths that are known only from an ETW event are treated as unknown. |
| From rule to traffic | `flow_rule` table, `rule-traffic` verb | The connections each rule was credited with, including the credit kind and profile. |
| Usage tracking | `Core/Usage/RuleUsage.cs`, `rule_usage_daily` | Kept per rule version and day: connections (sole/shared/possible), bytes, first and last use, active days, programs, remote addresses, ports, profiles and co-matching rules. Detail lists are capped; counts are exact. Kept for as long as the rule exists. |
| Classification | `RuleUsageClassifier` | Classes: **Used**, **Covered**, **No matching traffic**, **Not measurable**.<br>**Not measurable** covers: disabled, not enforced, not TCP/UDP, authenticated bypass, block rules without blocked-traffic observation, profile never active, only "possible" matches, and no uptime.<br>Every result shows its observation period, uptime and active profiles.<br>Disabling is suggested only after **30 days** of observation with no lost events. The advice is "disable first, remove later".<br>Rules that look tied to rare events (VPN, printing, backup, recovery, updates, …) get a warning. Policy rules are routed to the administrator.<br>Scope use reads like: "allows any remote address and any local port; 3 remote addresses on port 443 were used by 1 program". |
| Observation coverage | `observation_day` | Per day: uptime, seconds per active profile, events lost, and blocked-traffic observation time with its losses. Block rules are measured only over the time blocked traffic was really observed. |
| Blocked traffic | `WfpNetEventReader`, `BlockAttributor` | WFP classify-drop events, read through the read-only enumeration API. Engine options are never changed. Filter IDs are resolved to the filter name and provider at once.<br>**Attribution:** ObservedRule (Filter Origin = a rule ID), ObservedNameOnly (with every candidate rule), ObservedDefault (default or system filter), Evaluated, or Unknown.<br>Security events 5157/5152 are read **only if** auditing is already on. The audit state is read with `AuditQuerySystemPolicy` and shown on the Coverage page. |
| Network profile per flow | `Core/Usage/NetworkContext.cs` | Local address → interface → that interface's network profile. A received multicast datagram is resolved by the sender's subnet, but only when exactly one interface matches. Otherwise the profile is unknown and the flow is not evaluated. |
| Exposure | `exposure` verb | Listening sockets combined with the inbound rules, per active profile, refreshed from the collector's own reads. |
| Unused-rule finding | `RUL-11` (Unused), `RUL-12` (only ever matched together with other rules) | `netauditor audit` reads usage from the collector when it is running, and says so on stderr when it isn't. |
| Pipe and CLI | verbs `rule-usage`, `rule-changes`, `rule-traffic`, `blocked`, `exposure`; CLI `usage`, `changes`, `rule-traffic`, `blocked`, `exposure` | Every verb is read-only. A test pins the full verb list. |
| Service environment | `ProgramPaths.WithoutPerUserVariables` | The SYSTEM service never resolves `%LOCALAPPDATA%` and similar variables against its own profile. Such rule paths stay Unknown instead of turning into false "no match" results. |

## Test results

**330 tests pass**: Core 266, Platform 64.

Phase 3 added tests for:
- fingerprints and the change diff;
- log attribution;
- flow credit;
- daily accumulation with caps;
- every classification path, the 30-day rule, rare-event warnings, lost events, and block rules measured only over blocked-observation time;
- block attribution for every basis;
- profile resolution, including multicast and ambiguous link-local;
- UDP-receive orientation;
- loopback;
- schema v2 round trips: the journal with the responsible program, usage merging, coverage, blocked events, rule traffic, and the in-place upgrade from v1;
- live read-only checks: Firewall log, network context, package SID, and WFP/audit failing loudly when not elevated.

## Validation on the development computer

**Unelevated smoke run** (collector in console mode, scratch database):
- Every source reported its state. ETW, WFP and audit showed "Unavailable" with the reason.
- 807 rules were read, but port and address filters were "Access denied", so connections were mostly matched as "possible". That is the expected, honest degradation.

**Elevated read-only run** (one UAC prompt, 3 minutes, scratch database, nothing generated or changed):
- Every source was OK.
- 29,740 network events, 146 DNS answers and 849 process events were read.
- 807 rules were read with ports and addresses.
- 80 WFP drop events were read, all from the default "Query User" filter (ObservedDefault).
- **The WFP drop decoding matches `netsh wfp show netevents` exactly** for the same events: time, protocol, local and remote IPv4 address and port. This confirms the struct layout and the host-byte-order IPv4 decoding.
- It also showed that 401 of 788 flows had not been evaluated. That uncovered the next item.

## Problem found by validation and fixed

**Kernel-Network UDP receive events (43/59) report the sender as `saddr`.** CLAUDE.md said "daddr is the remote end in both directions". Phase 0 checked that only for TCP.

As a result, every received UDP datagram was stored as its own "inbound" flow with the ends swapped:
- DNS replies became `192.168.0.1:53 → this PC`;
- QUIC traffic was split the same way;
- mDNS showed the group address as remote.

Received UDP bytes were therefore missing from the real flows, and those flows couldn't be evaluated.

Fixes:
- `AddressDecoding.OrientKernelNetwork` now orients endpoints per event kind, with tests.
- CLAUDE.md is corrected.
- Loopback flows are reported as "not filtered", not as evaluation errors.

**Effect on Phase 1 data:** UDP byte counts and flow counts in histories collected before this fix are wrong for received datagrams. Only scratch databases exist, so nothing needs migrating.

## What could not be verified

- **Security 5157/5152, Filter Origin, and whether 5156 carries Filter Origin on this build.** These need the audit policy turned on, which is not allowed on this computer. Turning it on is opt-in in RuleHelper (Phase 6), with `auditpol /backup` and restore. Testing it is a VM task.
- **The meaning of Source and Destination in 5157 events.** It follows the documentation; given the UDP finding above, it must be checked in the VM before it is trusted.
- **The 30-day suggestion and multi-day coverage** are tested only with synthetic data. The collector has not run for days here yet: it is not installed as a service.
- **Attribution of a real installer.** No rule change happened during the elevated run. The log reader and attribution are tested with this computer's real 2097/2099/2052 events and with unit tests.
- **The collector as an installed service** (least privilege) is still a VM task from Phase 1.

## Deviations

- **D13:** Phase 3 does not turn on audit-policy auditing. The collector contains no code that changes system settings. The opt-in lives in RuleHelper (Phase 6), the only elevated component allowed to change settings.
- **D14:** "Covered" means a rule only ever matched together with other rules. Windows does not say which matching rule it used, so a rule is "Used" only when it was the sole match.
- **D15:** Block-rule usage comes from blocked-traffic events. They name a WFP filter by display name, or, with auditing, a rule ID. Credit is shared when the name fits several rules.
- **D16:** The CLAUDE.md rule on Kernel-Network address orientation is corrected (see above).
