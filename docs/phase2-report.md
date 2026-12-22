# Phase 2 report: firewall inventory and assessment (CLI)

Date: 2026-12-22. Development computer: Windows 11 Home 26300, standalone, 807 firewall rules (all Local).
Nothing on the development computer was changed: every firewall access is a CIM query or a read-only cmdlet.

## What works

| Area | Where | Notes |
|---|---|---|
| Address and port model | `Core/Firewall/IntervalSet, PortSet, AddressSet` | Exact interval sets for ports, IPv4 and IPv6; CIDR, mask, range and keyword forms. Run-time keywords (`LocalSubnet`, `RPC`, …) are opaque, so they answer Unknown. |
| Rule and profile model | `Core/Firewall/FirewallModel`, `FirewallRuleMapper` | Enum values verified from the CIM class qualifiers. A value that can't be interpreted marks that rule part Unreadable and is reported. |
| Rule evaluator | `Core/Firewall/RuleEvaluator` | Windows precedence: authenticated bypass, block, allow, profile default. Handles firewall off, "block all inbound", and local-rule merging turned off. Three-valued: the verdict is Unknown only when the unknown could change the outcome. |
| Coverage, duplicates, conflicts, merges | `Core/Firewall/RuleRelations, RuleSetAnalyzer` | Each conclusion is proven by set operations and checked against a brute-force evaluation by seeded property tests. The covered-rule advice is to keep the narrow rule. |
| CIM reader | `Platform/Firewall/CimFirewallReader` | System.Management. Bulk read of ActiveStore with an in-memory join. Also reads profiles from ActiveStore, PersistentStore and RSOP; the profile of each connection; the mpssvc and BFE services; Security Center; Hyper-V firewall counts; and registry policy evidence. |
| Management state | `Core/Firewall/ManagementDetector` | Standalone, Group Policy, MDM or Mixed (Group Policy plus MDM is reported as a conflict), each with evidence. For each profile it shows where the default actions and local-rule merging are set. |
| Check catalogue | `Core/Assessment/*Checks` | 12 configuration checks (CFG-00 to CFG-11) and 10 rule checks (RUL-01 to RUL-10), each with severity, group, confidence, evidence, impact, root cause, remediation and framework references from `docs/framework-mappings.md`. On a managed computer, remediation points to an administrator package. |
| File facts | `Platform/Firewall/FileFactsProvider` | Existence, signature and write access by non-administrative accounts. Reads go only through handles opened with `OBJ_DONT_REPARSE`, on local drives only. |
| Exposure view and score | `Core/Assessment/Assessor` | Each listening socket is evaluated against the inbound rules for every profile in use. The score always comes with its calculation and is marked incomplete when a source couldn't be read. A check that fails is reported, never silently skipped. |
| CLI | `netauditor audit [--json] [--no-files] [--no-sockets]`, `netauditor rules [--origin X] [--direction in\|out] [--enabled] [--json]` | Text output strips control characters and Unicode format characters (bidi overrides). |

## Test results

**230 tests pass** (Core 175, Platform 55). They include:
- property tests (three seeds for "covers", two for "overlaps");
- a test that assesses 2,000 synthetic rules: it runs well under 5 s, and the six slow tests together take 2.6 s;
- live read-only tests against this computer: rule counts per origin, the full assessment, and file facts (network paths, junctions, drive root, Entra ID SIDs).

## Validation on the development computer

| Criterion | Result |
|---|---|
| Rule count and origins equal `Get-NetFirewallRule -PolicyStore ActiveStore` | **807 = 807**, Local 807 (unelevated live test) |
| Every port and address value parsed as Windows reports it (elevated, read-only, with the user's OK) | **0 mismatches** on 807 rules for protocol, local and remote ports, and local and remote addresses, compared as intervals with `Get-NetFirewallPortFilter` / `Get-NetFirewallAddressFilter -All` |
| 2,000 synthetic rules assessed in under 5 s | Yes |
| Time on the real computer | `rules` 1.6 s and `audit --no-files` 1.8 s elevated; `audit` with file checks about 9 s (hashing and signatures of each program) |

Live findings on this computer that I checked by hand:
- **76 programs in user-writable folders.** Most are in the Steam library on `D:`, where Authenticated Users have Modify (ACL confirmed).
- **Rules left behind by old WebView2 versions.** They name deleted, versioned folders, which triggers RUL-04 and RUL-10. Every reported missing file is really missing.
- **SSDP open on Public networks.** The Windows rule "Network Discovery for Teredo (SSDP-In)" allows the SSDP service on any UDP port on Public. This is correct.

## Problems found by validation and fixed

1. Unelevated, a bulk enumeration of the interface filters returned 708 of 807 rows together with "Access denied". A missing filter row is now treated as unknown, never as "no condition".
2. ActiveStore fills in Windows defaults, so the detector at first reported this standalone computer as MDM-managed. "Nothing configured locally, and the effective value equals the Windows default" now counts as the Windows default.
3. RSOP returns no profiles when Group Policy configures nothing. That now means "not configured" instead of unknown.
4. Windows keeps enrollment entries without an account ("Deploy Authority", "Cloud Authority", "Local Authority") on this unmanaged computer. Only an enrollment with an account, or the Intune provider ID, counts as evidence of management.
5. Windows exposes neither the package nor the capability condition of Store-app rules (IDs ending `-In-Allow-ServerCapability`); only `Owner` is visible. This caused 9 High findings that called them "any program", and false duplicates between different apps. Rules with an owner but no program or package are now excluded from set proofs, so they are never called duplicates. They are still reported as broad, with confidence Unknown: an owner alone doesn't limit the program, and a rule's ID can be spoofed.
6. Background security reviews raised 20 more findings, all fixed with tests:
   - unresolved program paths, an undecided bypass rule, and "block all inbound" combined with a default Allow, in the evaluator;
   - ranges equivalent to "any", and IPv6 measured against 2000::/3;
   - profiles that couldn't be read, and incomplete results;
   - UNC and link following in file checks, NULL DACLs, drive roots, Entra ID SIDs, and unknown write access;
   - duplicate or missing CIM rows.

## What could not be verified

- **Group Policy, MDM and Mixed detection** are tested only with synthetic data. This computer is standalone; it needs a domain-joined or Intune-enrolled VM.
- **Fix 5 was not re-run elevated.** It was found in the elevated validation output and is covered by unit tests, but the duplicate count after the fix was not measured on real data (that needs another UAC prompt).
- **`productState` decoding for third-party firewalls** follows an undocumented, widely used reading, and is labelled that way in the output. No third-party firewall is installed here.
- **Hyper-V firewall:** only counts are read (4 rules, 1 VM setting). Its rules are not assessed.
- **A NULL DACL** is handled in code but has no automated test: creating one would mean changing file permissions on this computer.
- **CIS benchmark numbers** come from Tenable's v5.1.1 audit, not the CIS PDF (which needs registration).
- **RUL-11, unused rules,** needs observed traffic and is planned for Phase 3.

## Deviations from the plan

- **D8:** System.Management 11.0.1 instead of Microsoft.Management.Infrastructure (archived). The spike showed the same rule counts and speed; it's recorded in `docs/DEPENDENCIES.md`.
- **D9:** ATT&CK T1562.004 is revoked in v20.1, so T1686.003 is used instead. CIS Win11 v5.1.1 has no outbound recommendation, so CFG-06 is Informational only. The local-merge check (CFG-07) cites CIS 9.3.4 as the recommended state, never as a failure.
- **D10:** Added checks beyond the specification: CFG-00 (profiles unreadable), CFG-09 (firewall services not running), CFG-10 (third-party firewall) and CFG-11 (Group Policy and MDM conflict).
- **D11:** Program findings are one per file, listing all the rules that name the file. Per rule they inflated the count by about 2×.
- **D12:** The score is 100 minus weighted deductions (Critical 25, High 10, Medium 4, Low 1; Unknown counts half), shown with its calculation. On a real computer with many Low findings it reaches 0 quickly; a better scale can be chosen in Phase 4 (UI).
