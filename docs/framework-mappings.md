# Framework mappings for assessment checks

Researched 2026-12-22 against the sources below; never filled in from memory. A check with no fitting
identifier leaves the field empty. Confidence: **verified** = identifier and title checked against the
source; **moderate/weak** = the identifier is verified, but whether it applies is a judgement.

| Framework | Version | Source |
|---|---|---|
| CIS Microsoft Windows 11 Enterprise Benchmark | v5.1.1 | cisecurity.org benchmark list; numbering and titles from Tenable audit "CIS_Microsoft_Windows_11_Enterprise_v5.1.1_L1" (the PDF needs registration and was not read) |
| CIS Critical Security Controls | v8.1 | https://www.cisecurity.org/controls/v8-1 |
| NIST SP 800-53 | Rev. 5, release 5.2.0 | https://csrc.nist.gov/pubs/sp/800/53/r5/upd1/final and the NIST OSCAL catalog |
| MITRE ATT&CK Enterprise | v20.1 | https://attack.mitre.org/resources/versions/ and MITRE attack-stix-data |

Notes:
- **T1562.004 is revoked** in ATT&CK v20.1; use **T1686.003** "Windows Host Firewall" (parent T1686, tactic Defense Impairment TA0112).
- CIS Win11 Enterprise v5.1.1 L1 has **no default-outbound recommendation**, so outbound Allow is Informational, never a CIS failure.
- CIS **recommends** "Apply local firewall rules: No" on Public (9.3.4/9.3.5). The local-merge check is an effectiveness warning, not a CIS failure.
- Stand-alone benchmark v5.0.1 numbers differ; the numbers below are for Enterprise only.

| Check | CIS-B v5.1.1 | CSC v8.1 | 800-53 r5 | ATT&CK v20.1 |
|---|---|---|---|---|
| Firewall off | 9.1.1 / 9.2.1 / 9.3.1 | 4.5 | SC-7, SC-7(5), SC-7(12) | T1686.003 |
| Default inbound Allow | 9.1.2 / 9.2.2 / 9.3.2 | 4.5 | SC-7, SC-7(5) | T1686.003 |
| Dropped-packet logging off | 9.1.6 / 9.2.6 / 9.3.8 | 8.2 | AU-2, AU-12 | — |
| Log too small (< 16,384 KB) | 9.1.5 / 9.2.5 / 9.3.7 | 8.3 | AU-4 | — |
| Untrusted network as Private | — | 4.5 (weak) | CM-6 (weak) | — |
| Default outbound Allow (informational) | — | 4.5 | SC-7(5) | — |
| Local rules without effect (merge off) | 9.3.4, 9.3.5 (recommended state) | — | CM-5 | — |
| Notifications on listen | 9.1.3 / 9.2.3 / 9.3.3 | — | SC-7(12) | — |
| Inbound allow any | — | 4.5 | SC-7(5), CM-7 | T1190, T1210 (moderate) |
| Remote administration exposed | — | 4.5 | AC-17, SC-7(5), CM-7 | T1021.001 (RDP), T1021.002 (SMB), T1021.006 (WinRM), T1021.004 (SSH), T1021.003 (RPC/DCOM, moderate), T1133, T1210 |
| Program in user-writable path | — | — | CM-5 (moderate) | — |
| Program or package missing | — | — | CM-7(1) (moderate) | — |
| Program unsigned / invalid | — | — | CM-14, SI-7(15) (weak) | — |
| Script host / LOLBin allowed | — | 4.5 | CM-7, SC-7(5) | T1059.001/.003/.005/.007, T1218, T1218.005/.010/.011, T1105, T1197 |
| Edge traversal | — | 4.5 | SC-7, SC-7(5) | T1190, T1133 (moderate) |
| Redundant / block overrides allow / versioned path | — | — | — | — |
| Unused rule (Phase 3) | — | — | CM-7(1) (moderate) | — |
