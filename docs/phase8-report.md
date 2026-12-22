# Phase 8 report: managed computers (Group Policy and Intune packages)

**Every generated file is UNTESTED.** No test domain or test tenant was available, and none was contacted. The files say so in their headers, and so does the rollout guide.

## What works

- **Package model (Core, `CentralPackage`).**
  - Package A holds the allow rules, with the management channel first.
  - Package B holds default-deny per chosen profile. Block is the only action ever planned; inbound Allow is impossible. B can optionally ignore local rules (AllowLocalPolicyMerge off), which is off by default and comes with a warning.
  - The package states that automatic local rollback does not work under central policy, lists the existing rules it cannot disable centrally, and repeats every unverified assumption.
- **Management channel** (`ManagementChannel`).
  - **Group Policy:** TCP 53, 88, 135, 389, 445, 464, 636, 3268, 3269 and 49152–65535, and UDP 53, 88, 123, 389, 464, to the domain controllers only (KB 832017). The rules are bound to the destination because several system components use these ports. The domain controllers must be entered as addresses; keywords are refused.
  - **Intune:** TCP 443 for omadmclient.exe, deviceenroller.exe, the Intune Management Extension, WpnService, dmwappushservice and lsass (Entra ID device sign-in).
    - Microsoft publishes the Intune endpoints only as host names, which firewall rules cannot match, so the rules are bound to programs instead.
    - The list of processes is marked **UNVERIFIED**. Confirm it with the Blocked list on the test device.
- **Group Policy scripts** (`GPO-A-Rules.ps1`, `GPO-B-DefaultDeny.ps1`).
  - Both use Open-NetGPO and Save-NetGPO against a named, writable domain controller. They create a **new, unlinked** GPO and never link one.
  - An existing GPO is changed only if this package created it (its comment carries a marker), or with `-UseExistingGpo -BackupPath`, which takes a `Backup-GPO` first.
  - `-WhatIf` and `-Confirm` work. The scripts are safe to run again: planned rules are replaced with the exact definition, and this package's rules that are no longer planned are removed.
  - After saving, the script compares the GPO with the plan and exits with code 2 if anything is missing.
  - B refuses to run without `-PackageAVerified`.
  - The modules load only from System32, as in the other scripts.
- **Intune files.**
  - `A01-rules.json`… hold at most 150 rules each: management channel first, then outbound, then inbound. Rules that need a newer Windows build (ICMP types: 10.0.20348; PolicyAppId: 22H2 with KB5025297) get their own policy.
  - `B-settings.json` holds the per-profile settings.
  - The files are tenant-neutral and use **Firewall CSP node names**. The nodes, values, separators and restrictions were verified against learn.microsoft.com (Firewall CSP, page dated 2026-12-07).
  - Every rule is checked against the CSP. A rule that cannot be expressed exactly is left out and listed in the guide, never widened. Rules are left out for any of these reasons:
    - a package SID (the CSP needs a package family name);
    - PolicyAppId together with ServiceName;
    - port keywords;
    - ports without TCP or UDP;
    - address keywords the CSP does not document;
    - ICMP wildcard types;
    - `/` or `|` in the name.
- **Import script** (`Import-IntunePolicies.ps1`).
  1. It signs in interactively with `DeviceManagementConfiguration.ReadWrite.All` only, verified on Graph's create page. The sign-in lasts only for this process, and no credentials are stored.
  2. It shows the tenant and account, and continues only when the tenant ID is typed back.
  3. It finds the "Windows Firewall Rules" and "Windows Firewall" templates in the tenant, and stops if their IDs differ from the expected ones unless `-AcceptTemplateIds` is given.
  4. It builds every setting from **the tenant's own setting definitions**, found by CSP node path, and stops if any setting is missing or ambiguous. No setting ID is written from memory.
  5. It saves every request body in `.\requests` for review.
  6. Only with `-Send` does it create the policies, unassigned. Package B is created only with `-IncludePackageB`. The script never calls an assignment API.

  It uses the Graph **beta** endpoint, the only one available, and says so.
- **Rollout guide** (`RolloutGuide.md`).
  - It covers the main risk, the files, the stages (test device, pilot, wider groups, each with what to check), and how to withdraw B.
  - It includes an offline recovery procedure for a device that has lost contact, marked **UNTESTED**.
  - Text from the package is escaped for Markdown.
- **On-device verification.** The read-only pipe verb `package-verify` and "Verify package A on this device" (Ruleset → 6 Apply) check each planned rule:
  - Present, Disabled, Different (with the differences) or Missing;
  - an enabled block rule that could cancel a management-channel rule.

  The device is reported ready for B only when every rule is present and enabled and nothing conflicts.
- **App.** Ruleset → 6 Apply → "Package for the administrator":
  - choose Group Policy or Intune, the domain controllers, the profiles and the B options;
  - "Export the package…" writes the files, UTF-8 with BOM, into a new folder per package;
  - the last package is remembered for verification.

## Tests

- `dotnet test NetAuditor.slnx`: **525 total, 518 passed, 7 skipped** (VM and elevation).
- **Core:**
  - A starts with the channel; B only blocks;
  - the GP channel is bound to the domain controllers and refuses keywords and an empty list;
  - the channel rules pass the draft validator;
  - the 150-rule split (320 rules become 3 outbound policies plus the channel);
  - CSP conversion: exact values, every documented refusal, ICMP `8` becomes `8:*` with a version note;
  - verification: present, missing, disabled, conflicting block rule.
- **Writers:**
  - the GPO scripts contain Open/Save-NetGPO, New-GPO, Backup-GPO and ShouldProcess, and never New-GPLink or Set-GPLink;
  - B needs `-PackageAVerified`;
  - the import script asks for the tenant, uses beta, never assigns, and needs `-Send`;
  - the policy JSON parses.
- **The real PowerShell 5.1 and 7 parsers** read both GPO scripts and the import script, generated from a package whose title and rules carry injection attempts. They report no parse errors and only the expected commands.
- **UI automation (synthetic data):** the package section is present. Verify without a package says so.

## Could not be verified

- **Any run of the scripts.** There was no domain, no tenant and no RSAT here.
- **The settings-catalog setting IDs and template IDs.** The fetch of Microsoft365DSC failed with a 404. The import script therefore discovers them from the tenant at run time and stops on any mismatch.
- **Settings-catalog details:** whether it accepts every CSP combination (FilePath with ServiceName), how the rule-name key is expressed, and how the per-profile settings must be nested. The script nests the default actions under Enable Firewall, as the CSP's dependency says.
- **The Intune management-channel processes**, and whether the Group Policy port list is complete for the domain's setup (for example LDAPS only, or a fixed RPC port).
- **The offline recovery procedure.**
- **On-device verification of MDM-delivered rules.** Rules are matched by name, or by display name with an exact definition. How Intune names rules on the device is unverified.

## Deviations

- **Spec claim on binding:** the spec said service, program path and package may not be combinable through Graph. The Firewall CSP says the App conditions are combined as an intersection; the only stated exclusion is PolicyAppId with ServiceName. The converter follows the CSP. Package-SID rules are left out because the CSP binds by package family name.
- **No Hyper-V firewall rules in the packages.**
- **The AppID tagging policy** for central deployment is not part of the package yet. Rules with a PolicyAppId go into their own policy with a note to deploy the tagging policy first. The tagging scripts from Phase 6 can produce that policy.
