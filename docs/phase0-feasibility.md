# Phase 0 — Feasibility report

Date: 2026-12-22. Test machine: Windows 11 **Home**, build 26300, x64, workgroup (not domain joined, not MDM enrolled; Entra "workplace joined" only). .NET SDK 10.0.300, Visual Studio 2026.

Method: small throwaway probes in `spikes/` (read-only, no setting changed) plus documentation research on Microsoft Learn and package registries. Nothing on this machine's firewall, audit policy or WFP options was changed. The ETW, CIM and WFP probes ran elevated through UAC.

Legend: **VERIFIED** = measured on this machine. **DOCUMENTED** = stated in current Microsoft documentation (URL given). **UNVERIFIED** = neither yet; needs a test, usually in a VM.

## Summary

| Area | Result | Basis |
|---|---|---|
| ETW byte counts | Works. 10,000,000-byte HTTPS download: Kernel-Network counted 10,031,529 bytes received (+0.32 %, TLS/HTTP overhead). 0 events lost. | VERIFIED |
| ETW process attribution | Works only with the **payload** PID: the header PID differed from the payload PID in 18,923 of 21,301 Kernel-Network events (89 %). | VERIFIED |
| Short-lived processes | A `curl.exe` that ran for under a second was captured: Kernel-Process start with image name, and its bytes attributed to its PID. | VERIFIED |
| Socket table reconciliation | `GetExtendedTcpTable` / `GetExtendedUdpTable` row counts equal `netstat -ano` exactly (236 TCP, 153 UDP). | VERIFIED |
| svchost → service | `GetOwnerModuleFromTcpEntry` returns the service name (`DoSvc`, `BITS`, `RpcEptMapper`, `CDPUserSvc_…`). It failed for 9 rows elevated and 50 unelevated (protected or exited processes). | VERIFIED |
| DNS correlation | Works. DNS-Client 3008/3018/3020 carry `QueryName` + `QueryResults`, and 3018/3020 carry `ClientPID`. The probe's remote addresses were present in the observed answers. Answers appear both in the caller's context and in Dnscache's svchost. | VERIFIED |
| URL visibility | **WinINet: full URL including query string, and full request headers**, from several event IDs (102, 104, 210, 1007, 1057, 1177). **WinHTTP: no URL** in any payload. .NET `HttpClient`, browsers and curl use neither. | VERIFIED |
| Effective rule reading | Works. Bulk CIM (`root\StandardCimv2`, `PolicyStore=ActiveStore`), 807 rules + 7 filter classes in **0.83 s**. Every filter class joins 1:1 to its rule on `InstanceID`. | VERIFIED |
| Rule reading without admin | Rules, application, service and IPsec filters: yes. **Address, port, interface and interface-type filters: Access denied.** The collector must read them. | VERIFIED |
| Observed rule match, allowed traffic | **Not reliably possible without a driver.** See section 3. | VERIFIED + DOCUMENTED |
| Observed rule match, blocked traffic | Possible: WFP drop net events are already collected by default (179 present), and 5157/5152 carry Filter Origin = rule ID. | VERIFIED (drops) / DOCUMENTED (Filter Origin) |
| Management state detection | Evidence is available, but naive signals mislead. See section 5. | VERIFIED |
| AppID tagging + firewall | `New-NetFirewallRule -PolicyAppId` and `CiTool.exe` are present on Home. The policy **authoring cmdlets (`New-CIPolicy`) are not**. Enforcement on Home is documented but untested. | Partly VERIFIED |
| Windows Update under default-deny | No Microsoft guidance exists. Community reports say service-bound svchost rules break downloads. | UNVERIFIED, needs a VM |
| Intune schema | Only via the Graph **beta** endpoint. Template IDs are not on Microsoft Learn. | DOCUMENTED |
| Map in WinUI 3 | Works. Natural Earth 1:110m (177 countries, 10,654 points) drawn as XAML Paths: tree built in 123 ms, first layout at 171 ms, with hover hit-testing and screen-reader names. | VERIFIED |

## 1. Network activity collection

Kernel-Network event shapes (manifest on build 26300):

| ID | Event | Fields used |
|---|---|---|
| 10 / 11 | TCP data sent / received | `PID, size, daddr, saddr, dport, sport, connid` |
| 12 / 15 | TCP connect attempted / accepted | as above + TCP options |
| 13 | TCP disconnect | |
| 16 | Reconnect attempted | |
| 18 | Protocol copied data on behalf of user | |
| 42 / 43 / 59 | UDP sent / received | as above |

Facts the implementation must respect:

- `daddr`/`dport` is the **remote** end for both send and receive. (My first probe assumed otherwise and mislabelled the remote.)
- IPv4 addresses arrive as `uint32` in little-endian byte order. Decode with `new IPAddress(BitConverter.GetBytes(value))`.
- Volume: about 21,000 events in 45 s during one 10 MB download. Events are per segment batch, not per connection. The collector must aggregate in memory by (PID + start time, 5-tuple) and write to SQLite in batches. CPU and memory will be measured in Phase 1.
- Kernel-Process start events carry `ProcessID`, `CreateTime`, `ParentProcessID` and `ImageName`, which is enough for the (PID, start time) identity key and the parent chain.
  - **Correction (Phase 1):** the name the probe captured came from the *stop* event, which has only the file name (`cmd.exe`). TraceEvent 4.0.2 stops decoding the version 4 *start* event at the variable-length `MandatoryLabel` SID, so `ImageName` is missing there. `KernelProcessLayout` now reads it from the raw payload; see `docs/phase1-report.md`.

DNS: DNS-Client events 3006 (query start), 3008 (query complete, `QueryResults`), 3018/3020 (cache or network result with `ClientPID`). `QueryResults` is a `;`-separated list and can contain IPv4-mapped IPv6 (`::ffff:104.20.23.154`), which must be normalised. Event IDs are not documented by Microsoft; their shapes were read from the local manifest (`wevtutil gp Microsoft-Windows-DNS-Client`).

This machine uses Windows' **own** DNS over HTTPS (Quad9 template, UDP fallback off). The DNS-Client provider still sees the names, because Windows is the resolver. The real blind spot is applications that do their own DoH, such as browsers with secure DNS enabled.

## 2. URL visibility

WinINet exposes the full URL, including the query string, and the **raw request headers**: event 210 `WININET_REQUEST_HEADER` and 1057 `RequestHeaders`. These can contain `Cookie` and `Authorization` values. WinHTTP exposes nothing. Few modern applications use WinINet, mostly older Microsoft components and parts of Office.

Recommendation: offer it as an opt-in "WinINet URL capture" that keeps only the scheme, host and path, strips the query string and fragment **in the event handler before the value reaches any buffer**, and never reads header fields. The UI states that it covers WinINet applications only.

## 3. Observed rule matching

Findings:

1. WFP net-event keywords on this machine are `none`, so only drops are collected (`netsh wfp show options optionsfor=keywords`). Collecting allow events requires changing `FwpmEngineSetOption`, which is **persistent and system-wide** ("Network event collection settings persist across reboots", <https://learn.microsoft.com/en-us/windows/win32/api/fwpmu/nf-fwpmu-fwpmenginesetoption0>). The allow keyword itself is not documented on that page.
2. Even with allow events, the filter ID does not identify the rule:
   - "The FilterID for TCP will be 0 unless a subset of these filtering conditions are used: UserID, AppID, Protocol, Remote Port." (<https://learn.microsoft.com/en-us/windows/win32/fwp/auditing-and-logging>)
   - "the filter ID can change for many reasons despite the rule not changing at all." (<https://learn.microsoft.com/en-us/windows/security/operating-system-security/network-security/windows-firewall/filter-origin-documentation>)
3. **New finding:** mpssvc WFP filters do not carry the rule ID. They carry only the rule's *display name* and 8 opaque bytes of provider data. Display names are not unique: there were 4,173 mpssvc filters for 807 rules, 504 of them named "Microsoft Edge (mDNS-In)". So the ID that `FwpmNetEventSubscribe` returns cannot be mapped to a rule ID reliably.
4. Blocks are different. Event 5157 (connection blocked) and 5152 (packet dropped) carry **Filter Origin**, which is either the rule ID or the name of a default block filter ("Query User Default", "Boot Time Default", "Stealth", …). This needs the audit subcategory "Filtering Platform Connection" (failure) or "Filtering Platform Packet Drop". Both are **No Auditing** here.

**Proposed change to section 6 of the prompt:**

- *Allowed* traffic: **Evaluated** only. Use Observed when the evaluation is unambiguous and a 5156 event exists, but never claim a rule ID from it. Phase 3 will test whether 5156 carries Filter Origin on this build.
- *Blocked* traffic: **Observed** from 5157 Filter Origin, opt-in. The option enables *failure-only* auditing for "Filtering Platform Connection", records the previous `auditpol /backup` value, and restores it when disabled or on uninstall. Without the opt-in, use WFP drop net events, which need no setting change, and report default-filter names as Observed. Report rule display names as "Observed (name only)", with every candidate rule listed.
- The app never changes the WFP engine keyword option.

## 4. Effective rules and inventory

- Bulk CIM with `CimOperationOptions.SetCustomOption("PolicyStore","ActiveStore")` via `Microsoft.Management.Infrastructure` 3.0.0 works on .NET 10. MMI's source repository was archived in 2024. The fallback is `System.Management` with an `IWbemContext` value, to be spiked in Phase 2 behind an `IFirewallReader` interface. **Phase 2 result:** System.Management 11.0.1 was chosen; both libraries returned 807 rules in about 290 ms and the RSOP context returned 0, which shows that store selection works.
- Performance: 807 rules with all 7 filter classes took 0.83 s. Extrapolating, 2,000 rules should load in about 2 s, which leaves room for assessment within the 5 s goal.
- Rule properties include `PolicyStoreSourceType`, `PolicyAppId`, `Owner` (package SID), `PackageFamilyName`, `RemoteDynamicKeywordAddresses`, `EdgeTraversalPolicy` and `Status`. Origin per rule comes from `PolicyStoreSourceType` and `PolicyStoreSource`.
- Stores: `PersistentStore` and `RSOP` are readable. `RSOP` returned 0 rules and 0 profiles, which is evidence of no Group Policy firewall settings. `MDM` returned Access denied even elevated, so Phase 2 will test it as LocalSystem; registry evidence is the fallback.
- **Hyper-V firewall** is active on this Home machine for WSL: 4 rules, VMCreatorId `{40E0AC32-…}`. Host rules apply to WSL only if they are 5-tuple rules without program, service or package conditions (DOCUMENTED, <https://learn.microsoft.com/en-us/powershell/module/netsecurity/set-netfirewallhypervvmsetting>). Program-bound host rules therefore do not constrain WSL. The Hyper-V firewall has its own default actions.

## 5. Management state

Misleading signals seen on this standalone machine:

- `HKLM\…\FirewallPolicy\Mdm` exists, but contains only `DynamicKeywords` and `HyperVFirewallPolicy`.
- `HKLM\SOFTWARE\Microsoft\Enrollments` has 30+ entries, mostly system types.
- `dsregcmd`: `WorkplaceJoined : YES` with no MDM URL.

None of these mean the firewall is managed. Detection will use only effective-policy evidence, with each item shown in the UI:

- rule origins (`PolicyStoreSourceType`)
- RSOP store profiles and rules (Group Policy)
- the MDM store, or `FirewallPolicy\Mdm\{Domain,Standard,Public}Profile` and `Mdm\FirewallRules` (Intune or other MDM)
- `AllowLocalFirewallRules` and the default actions per profile, compared between ActiveStore and PersistentStore

Enrolment and join state is shown only as context.

## 6. AppID tagging

- DOCUMENTED: "App Control PowerShell cmdlets aren't available on Home edition, but policies are effective on all editions." AppId tagging is supported on Windows 11. It tags only processes started after deployment; it does not block anything. Deployment is with `CiTool --update-policy` (22H2 and later). (<https://learn.microsoft.com/en-us/windows/security/application-security/application-control/app-control-for-business/feature-availability>, `…/appidtagging/*`)
- VERIFIED here: `-PolicyAppId` exists on `New-NetFirewallRule`, and `CiTool.exe` is present. `New-CIPolicy` and `ConvertFrom-CIPolicy` are absent.
- **Constraint for the binding table:** "A PolicyAppId and ServiceName can't be specified in the same rule" (Firewall CSP). AppID binding therefore cannot apply to svchost services, so the service binding remains the strongest option for those.
- Consequence: on Home, the app can generate the policy XML, but compiling it to a `.cip` needs `ConvertFrom-CIPolicy` on Pro or higher, or the App Control Wizard. The deployment script must say so.
- End-to-end enforcement on Home is UNVERIFIED. It can be tested only by deploying a CI policy, which is not allowed on this computer, so a VM is needed.

## 7. FQDN rules

The prerequisites are DOCUMENTED: Defender AV, Network Protection in block or audit, DoH **disabled**, and outbound only (<https://learn.microsoft.com/en-us/windows/security/operating-system-security/network-security/windows-firewall/dynamic-keywords>). On this machine Defender is on (4.18.26110.10), **Network Protection is off (0)**, and **DoH is on**. The rule builder must therefore refuse FQDN rules here and name both missing prerequisites. Network Protection is also a Defender for Endpoint/enterprise feature, so on Home it may be configurable only through `Set-MpPreference`. That is UNVERIFIED.

## 8. Windows Update under default-deny outbound

There is no Microsoft guidance. Two community threads report that svchost rules bound to wuauserv, BITS and DoSvc let an update start but not download, and that allowing svchost or 80/443 broadly fixed it. Delivery Optimization's own FAQ says an IP-based list is not feasible. **This must be tested in a VM before Phase 7's essentials set is designed.** Plan: capture all processes and services that make connections during a full update cycle, then try the narrowest working combination.

## 9. Intune and Group Policy export (documentation only; nothing contacted)

- Graph: `POST /beta/deviceManagement/configurationPolicies`. There is **no v1.0** endpoint. The legacy `intents` API stopped accepting firewall policies in March 2025.
- Template IDs come from Microsoft365DSC, not from Learn:
  - Windows Firewall `6078910e-d808-4a9f-a51d-1b8a7bacb7c0_1`
  - Windows Firewall Rules `19c8aa67-f286-4861-9aa0-f23541d31680_1`
  - Hyper-V Firewall Rules `a5481c22-7a2a-4f59-a33e-6eee30d02f94_1`
  - The import script will look them up at run time from `/beta/deviceManagement/configurationPolicyTemplates` and stop if they differ.
- settingDefinitionIds (`vendor_msft_firewall_mdmstore_firewallrules_{name}_app_filepath`, …) are not documented. They will be read from `/beta/deviceManagement/configurationSettings` during Phase 8.
- Permission: `DeviceManagementConfiguration.ReadWrite.All` (delegated). A POST with no assignments creates an unassigned policy.
- Limits: 150 rules per profile. On current Windows builds, application is all-or-nothing per Atomic block, and "Intune cannot identify which individual rule failed". Validation rules: port ranges ascending, ports only with TCP/UDP, EdgeTraversal only inbound, InterfaceType "All" not combined.
- **Correction to the prompt:** the Firewall CSP says the App conditions are an *intersection*, so FilePath + ServiceName + PackageFamilyName **can** be combined. The only stated exclusion is PolicyAppId + ServiceName. Whether the Intune *settings catalog* accepts all combinations is UNVERIFIED until Phase 8.
- Group Policy: `Open-NetGPO -PolicyStore domain\GPO -DomainController <writable DC>` with `Save-NetGPO`. Domain admin rights are required. `New-GPO` creates **unlinked** GPOs by default. `Save-NetGPO` overwrites concurrent changes to the same GPO.
- Management channel: Intune publishes FQDNs and some IP ranges, and WNS is FQDN-only. Group Policy needs Kerberos 88, LDAP 389, SMB 445, RPC 135 + 49152–65535, and DNS 53 to the DCs (KB 832017).

## 10. Dependencies (checked on nuget.org and GitHub, 2026-12-22)

| Package | Version | Licence | Note |
|---|---|---|---|
| Microsoft.WindowsAppSDK | 2.7.2 | MIT | 1.8 is out of servicing. Unpackaged and self-contained built and ran here with .NET 10. |
| Microsoft.Diagnostics.Tracing.TraceEvent | 4.0.2 | MIT | Ships x64 and ARM64 native helpers. Needs elevation to start sessions. |
| Microsoft.Management.Infrastructure | 3.0.0 | MIT | Repository archived; works; keep behind an interface. |
| Microsoft.Data.Sqlite | 11.0.1 | MIT | **Pin the `SQLite` native package to 3.55.0.** The default resolution is 3.53.4, which the research reported as missing CVE fixes released in 3.54.0. Re-check against sqlite.org/cves.html in Phase 1. |
| MaxMind.Db | 5.3.0 | Apache-2.0 | MMDB reader for DB-IP Lite |
| CommunityToolkit.Mvvm | 8.4.2 | MIT | |
| H.NotifyIcon.WinUI | 2.4.1 | MIT | No stable release in 12 months; untested with WinAppSDK 2.x. The fallback is a P/Invoke of `Shell_NotifyIcon`. |
| xunit.v3 | 4.0.4 | Apache-2.0 | |
| Win2D | 1.4.0 | MIT source, EULA binary | **Not needed**: XAML Paths were fast enough for the map. |
| DB-IP Lite (data) | monthly | CC BY 4.0 | Attribution "IP Geolocation by DB-IP" with a link |
| Natural Earth (data) | — | Public domain | 1:110m for the overview, 1:50m when zoomed |

There is no first-party WinUI 3 DataGrid. For 50,000 rows the plan uses a virtualized `ListView`/`ItemsView` with fixed-height rows and SQLite paging.

Framework versions for mappings: CIS Microsoft Windows 11 Stand-alone Benchmark v5.0.1, CIS Microsoft Windows 11 Enterprise v5.1.1, CIS Controls v8.1, MITRE ATT&CK v20.1. Individual identifiers will be looked up when each check is written, never from memory.

## 11. Blockers and decisions needed

1. **No VM platform on this machine.** Windows 11 Home has no Hyper-V and no Windows Sandbox. Phases 6–8 and the AppID and Windows Update tests need a disposable Windows 11 VM. Options: VirtualBox or VMware Workstation on this PC, or a separate test machine. A Pro or Enterprise guest is needed for App Control authoring and Group Policy tests.
2. **Approve the change to observed rule matching** (section 3).
3. **Hyper-V firewall (WSL) scope:** in the plan, it is read and reported in Phases 2–5, and the default-deny workflow warns that WSL is governed separately. Managing it would be a scope extension.
4. **Collector privilege:** ETW sessions, address and port filter classes and WFP net events all need administrator rights. Phase 1 will try a virtual service account (`NT SERVICE\…`) in *Performance Log Users* and *Network Configuration Operators*. If that cannot read everything, it falls back to LocalSystem with a restricted service SID and an explicit `RequiredPrivileges` list, documented per privilege.
