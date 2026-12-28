using System.Globalization;
using System.Text;
using System.Text.Encodings.Web;
using System.Text.Json;
using System.Text.Json.Serialization;
using NetAuditor.Core;
using NetAuditor.Core.Export;
using NetAuditor.Core.Firewall;
using NetAuditor.Core.Ruleset;

namespace NetAuditor.Scripting;

/// <summary>One file of the administrator's package: its name and text (saved with <see cref="PowerShellWriter.FileEncoding"/>).</summary>
public sealed record PackageFile(string Name, string Text);

/// <summary>
/// Writes the administrator's package for a managed computer (prompt §8 central route and §9): Group Policy
/// scripts or Intune policy files with an import script, plus the rollout guide. Text only: the administrator
/// runs the scripts with their own rights and sign-in. Nothing here links a GPO or assigns a policy.
/// </summary>
public static class CentralPackageWriter
{
    public const string Untested = "UNTESTED: generated without access to a test domain or test tenant. Try it on a test device first.";

    public static IReadOnlyList<PackageFile> Files(CentralPackage package, IntuneExportResult? intune = null)
    {
        ArgumentNullException.ThrowIfNull(package);
        var files = new List<PackageFile>();
        if (package.Target == CentralTarget.GroupPolicy)
        {
            files.Add(new("GPO-A-Rules.ps1", GroupPolicyRulesScript(package)));
            files.Add(new("GPO-B-DefaultDeny.ps1", GroupPolicyDefaultsScript(package)));
            files.Add(new("RolloutGuide.md", RolloutGuide(package, null)));
        }
        else
        {
            intune ??= IntuneExport.Build(package);
            files.AddRange(intune.Policies.Select(p => new PackageFile(p.FileName, IntunePolicyJson(package, p))));
            files.Add(new("Import-IntunePolicies.ps1", IntuneImportScript(package)));
            files.Add(new("RolloutGuide.md", RolloutGuide(package, intune)));
        }
        return files;
    }

    // ------------------------------------------------------------------ Group Policy

    private static string Marker(CentralPackage p, string part) => $"[{ProductInfo.Name} package={p.PackageId} part={part}]";

    private static void GpoHeader(StringBuilder sb, CentralPackage p, string part, string synopsis, string defaultName)
    {
        sb.AppendLine("#Requires -Version 5.1");
        sb.AppendLine("<#");
        sb.AppendLine(".SYNOPSIS");
        sb.Append("    ").AppendLine(PsEscaper.Comment(synopsis));
        sb.AppendLine(".DESCRIPTION");
        sb.Append("    ").AppendLine(Untested);
        sb.Append("    Package ").Append(p.PackageId).Append(", created ").Append(p.CreatedUtc.ToString("yyyy-MM-dd HH:mm 'UTC'", CultureInfo.InvariantCulture)).AppendLine(" by " + ProductInfo.Name + ".");
        sb.AppendLine("    Writes to a Group Policy object with Open-NetGPO and Save-NetGPO, so all changes are saved as one batch.");
        sb.AppendLine("    By default it creates a NEW, UNLINKED GPO. It never links a GPO: link it yourself, to a test OU first.");
        sb.AppendLine("    An existing GPO is changed only with -UseExistingGpo and -BackupPath (a GPO backup is taken first),");
        sb.AppendLine("    or when the GPO was created by this package (its comment carries the package marker).");
        sb.AppendLine("    Rights: edit rights on the GPO (Group Policy Creator Owners to create one), on a writable domain controller.");
        sb.AppendLine("    Needs the GroupPolicy module (RSAT: Group Policy Management Tools). Safe to run again. Supports -WhatIf.");
        sb.AppendLine(".PARAMETER Domain");
        sb.AppendLine("    The DNS name of the domain, for example corp.example.com.");
        sb.AppendLine(".PARAMETER DomainController");
        sb.AppendLine("    A writable domain controller. Save-NetGPO overwrites concurrent edits of the same GPO made elsewhere.");
        sb.AppendLine("#>");
        sb.AppendLine("[CmdletBinding(SupportsShouldProcess = $true, ConfirmImpact = 'High')]");
        sb.AppendLine("param(");
        sb.AppendLine("    [Parameter(Mandatory = $true)] [string]$Domain,");
        sb.AppendLine("    [Parameter(Mandatory = $true)] [string]$DomainController,");
        sb.Append("    [string]$GpoName = ").Append(PsEscaper.SingleQuoted(defaultName)).AppendLine(",");
        sb.AppendLine("    [switch]$UseExistingGpo,");
        sb.Append("    [string]$BackupPath");
        if (part == "B") sb.AppendLine(",").Append("    [switch]$PackageAVerified");
        sb.AppendLine();
        sb.AppendLine(")");
        sb.AppendLine("Set-StrictMode -Version 2.0");
        sb.AppendLine("$ErrorActionPreference = 'Stop'");
        sb.AppendLine(PowerShellWriter.SafeModules);
        sb.AppendLine("Import-Module ([IO.Path]::Combine($SystemModules, 'GroupPolicy')) -ErrorAction Stop");
        sb.Append("$Marker = ").AppendLine(PsEscaper.SingleQuoted(Marker(p, part)));
        if (part == "B")
            sb.AppendLine("""

                # Checked before anything is created or backed up.
                if (-not $PackageAVerified) {
                    throw "Package B blocks everything package A does not allow, and automatic local rollback does not work under Group Policy. Run this only after the app reports every package-A rule as present on the test devices, then add -PackageAVerified."
                }
                """);
        sb.AppendLine("""

            # ---- the GPO: new and unlinked, or an existing one only with a backup
            $gpo = Get-GPO -Name $GpoName -Domain $Domain -Server $DomainController -ErrorAction SilentlyContinue
            if ($gpo) {
                $ours = $gpo.Description -and $gpo.Description.Contains($Marker)
                if (-not $ours -and -not $UseExistingGpo) {
                    throw "The GPO '$GpoName' already exists and was not created by this package. Use -UseExistingGpo with -BackupPath to change it, or choose another -GpoName."
                }
                if (-not $ours -and -not $BackupPath) { throw "-UseExistingGpo needs -BackupPath: the GPO is backed up before it is changed." }
                if ($BackupPath -and $PSCmdlet.ShouldProcess($GpoName, 'Back up the GPO')) {
                    if (-not (Test-Path -LiteralPath $BackupPath)) { New-Item -ItemType Directory -Path $BackupPath | Out-Null }
                    Backup-GPO -Guid $gpo.Id -Path $BackupPath -Domain $Domain -Server $DomainController | Out-Null
                    Write-Host "Backed up '$GpoName' to $BackupPath"
                }
            } elseif ($PSCmdlet.ShouldProcess($GpoName, 'Create a new, unlinked GPO')) {
                $gpo = New-GPO -Name $GpoName -Domain $Domain -Server $DomainController -Comment $Marker
                Write-Host "Created the GPO '$GpoName' (not linked)."
            } else {
                Write-Host "WhatIf: the GPO '$GpoName' would be created (not linked); nothing else can be shown before it exists."
                return
            }
            $Store = "$Domain\$GpoName"
            $GpoSession = Open-NetGPO -PolicyStore $Store -DomainController $DomainController
            """);
    }

    /// <summary>Package A: the allow rules, management channel first. Rules of this package no longer in the plan are removed from the GPO.</summary>
    public static string GroupPolicyRulesScript(CentralPackage p)
    {
        ArgumentNullException.ThrowIfNull(p);
        var sb = new StringBuilder();
        GpoHeader(sb, p, "A", $"{p.Title}: package A, {p.Rules.Length} allow rule(s) for Windows Firewall through Group Policy.", p.Title + " - A rules");
        sb.Append("$Planned = ").AppendLine(PsEscaper.Array(p.Rules.Select(r => r.RuleName)));
        sb.AppendLine("$Created = 0; $Replaced = 0; $Removed = 0");
        sb.AppendLine("""

            # Rules of this package in the GPO that are no longer planned are removed. Only rules this app wrote: its group and its
            # exact name pattern (which also keeps wildcards out of -Name below).
            foreach ($old in @(Get-NetFirewallRule -GPOSession $GpoSession -ErrorAction SilentlyContinue | Where-Object { $_.Group -eq
            """.TrimEnd() + " " + PsEscaper.SingleQuoted(ProductInfo.FirewallRuleGroup) + " -and $_.Name -cmatch '^" + ProductInfo.Name + "-[0-9a-f]{32}$' -and $Planned -notcontains $_.Name })) {");
        sb.AppendLine("    if ($PSCmdlet.ShouldProcess($old.DisplayName, 'Remove from the GPO (no longer planned)')) { Remove-NetFirewallRule -GPOSession $GpoSession -Name $old.Name; $Removed++ }");
        sb.AppendLine("}");
        int i = 0;
        var channel = new HashSet<string>(p.ChannelRuleIds, StringComparer.Ordinal);
        foreach (var d in p.Rules)
        {
            i++;
            sb.AppendLine();
            sb.Append("# ---- rule ").Append(i.ToString(CultureInfo.InvariantCulture)).Append(" of ").Append(p.Rules.Length.ToString(CultureInfo.InvariantCulture))
              .Append(channel.Contains(d.Id) ? " (management channel)" : "").Append(": ").AppendLine(PsEscaper.Comment(d.DisplayName));
            if (!string.IsNullOrWhiteSpace(d.Description)) sb.Append("# ").AppendLine(PsEscaper.Comment(d.Description));
            sb.Append("$name = ").AppendLine(PsEscaper.SingleQuoted(d.RuleName));
            sb.AppendLine("if (Get-NetFirewallRule -GPOSession $GpoSession -Name $name -ErrorAction SilentlyContinue) {");
            sb.AppendLine("    # Replaced so the GPO always holds exactly the planned definition.");
            sb.AppendLine("    if ($PSCmdlet.ShouldProcess($name, 'Replace in the GPO')) { Remove-NetFirewallRule -GPOSession $GpoSession -Name $name; $Replaced++ ; $Created-- }");
            sb.AppendLine("}");
            sb.Append("if ($PSCmdlet.ShouldProcess($name, 'Add to the GPO')) { ")
              .Append(PowerShellWriter.NewRuleCommand(d).Replace("New-NetFirewallRule ", "New-NetFirewallRule -GPOSession $GpoSession ", StringComparison.Ordinal))
              .AppendLine(" | Out-Null; $Created++ }");
        }
        sb.AppendLine("""

            if ($PSCmdlet.ShouldProcess($GpoName, 'Save the GPO')) {
                Save-NetGPO -GPOSession $GpoSession
                # Compare the saved GPO with the plan.
                $saved = @(Get-NetFirewallRule -PolicyStore $Store | ForEach-Object { $_.Name })
                $missing = @($Planned | Where-Object { $saved -notcontains $_ })
                Write-Host ("Saved: {0} new, {1} replaced, {2} removed. {3} of {4} planned rule(s) are in the GPO." -f [Math]::Max(0, $Created), $Replaced, $Removed, ($Planned.Count - $missing.Count), $Planned.Count)
                if ($missing.Count -gt 0) { Write-Warning ("Missing in the saved GPO: " + ($missing -join ', ')); exit 2 }
                Write-Host "The GPO is NOT linked. Link it to a test OU, then check the devices with the app before package B."
            }
            """);
        return sb.ToString();
    }

    /// <summary>Package B: the default-deny settings (never Allow inbound) and optionally ignoring local rules.</summary>
    public static string GroupPolicyDefaultsScript(CentralPackage p)
    {
        ArgumentNullException.ThrowIfNull(p);
        if (p.Defaults.Any(d => d.Action != DefaultAction.Block)) throw new ArgumentException("Package B only ever sets Block.", nameof(p));
        var sb = new StringBuilder();
        GpoHeader(sb, p, "B", $"{p.Title}: package B, default-deny settings through Group Policy. Deploy only after package A is confirmed on the devices.", p.Title + " - B default-deny");
        foreach (var profile in new[] { FirewallProfiles.Domain, FirewallProfiles.Private, FirewallProfiles.Public })
        {
            bool outbound = p.Defaults.Any(d => d.Profile == profile && d.Direction == RuleDirection.Outbound);
            bool inbound = p.Defaults.Any(d => d.Profile == profile && d.Direction == RuleDirection.Inbound);
            if (!outbound && !inbound && !p.IgnoreLocalRules) continue;
            sb.AppendLine();
            sb.Append("# ---- ").Append(profile.ToString()).AppendLine(" profile");
            sb.Append("if ($PSCmdlet.ShouldProcess(").Append(PsEscaper.SingleQuoted(profile.ToString())).Append(", 'Set the profile in the GPO')) { Set-NetFirewallProfile -GPOSession $GpoSession -Profile ")
              .Append(profile.ToString()).Append(" -Enabled True");
            if (outbound) sb.Append(" -DefaultOutboundAction Block");
            if (inbound) sb.Append(" -DefaultInboundAction Block");
            if (p.IgnoreLocalRules) sb.Append(" -AllowLocalFirewallRules False");
            sb.AppendLine(" }");
        }
        sb.AppendLine("""

            if ($PSCmdlet.ShouldProcess($GpoName, 'Save the GPO')) {
                Save-NetGPO -GPOSession $GpoSession
                Get-NetFirewallProfile -PolicyStore $Store | ForEach-Object { Write-Host ("{0}: outbound {1}, inbound {2}, local rules {3}" -f $_.Name, $_.DefaultOutboundAction, $_.DefaultInboundAction, $_.AllowLocalFirewallRules) }
                Write-Host "The GPO is NOT linked. Link it to the test OU only, and follow the rollout guide."
            }
            """);
        return sb.ToString();
    }

    // ------------------------------------------------------------------ Intune

    private static readonly JsonSerializerOptions Json = new(JsonSerializerDefaults.Web)
    {
        WriteIndented = true, DefaultIgnoreCondition = JsonIgnoreCondition.WhenWritingNull,
        // Values stay readable; JSON escaping still applies to quotes and control characters.
        Encoder = JavaScriptEncoder.UnsafeRelaxedJsonEscaping,
    };

    /// <summary>
    /// One policy as a tenant-neutral file: the rules use Firewall CSP node names. The import script maps them
    /// to the settings catalog of the tenant's own template at run time.
    /// </summary>
    public static string IntunePolicyJson(CentralPackage package, IntunePolicy policy)
    {
        ArgumentNullException.ThrowIfNull(package);
        ArgumentNullException.ThrowIfNull(policy);
        if (policy.Rules.Count > IntuneExport.MaxRulesPerPolicy) throw new ArgumentException("More than 150 rules in one policy.", nameof(policy));
        return JsonSerializer.Serialize(new
        {
            format = ProductInfo.Name + ".IntunePolicy/1",
            status = Untested,
            package = package.PackageId,
            part = policy.Kind == "rules" ? "A" : "B",
            name = policy.Name,
            kind = policy.Kind,
            nodes = "Firewall CSP: MdmStore/FirewallRules/{FirewallRuleName}/... and MdmStore/{Domain,Private,Public}Profile/...",
            ruleCount = policy.Rules.Count,
            rules = policy.Kind == "rules" ? policy.Rules : null,
            settings = policy.Kind == "settings" ? policy.Settings : null,
        }, Json);
    }

    /// <summary>
    /// The import script. It signs in interactively with one delegated permission, shows the tenant and waits
    /// for it to be typed back, finds the firewall templates in the tenant and stops if they are not the expected
    /// ones, builds every request from the template's own setting definitions, saves the requests for review,
    /// and only with -Send creates the policies, unassigned.
    /// </summary>
    public static string IntuneImportScript(CentralPackage p)
    {
        ArgumentNullException.ThrowIfNull(p);
        var sb = new StringBuilder();
        sb.AppendLine("#Requires -Version 5.1");
        sb.AppendLine("<#");
        sb.AppendLine(".SYNOPSIS");
        sb.Append("    ").AppendLine(PsEscaper.Comment($"{p.Title}: creates the Intune firewall policies of package {p.PackageId}, unassigned."));
        sb.AppendLine(".DESCRIPTION");
        sb.Append("    ").AppendLine(Untested);
        sb.AppendLine("""
                Uses the Microsoft Graph BETA endpoint (POST /beta/deviceManagement/configurationPolicies): Endpoint
                security firewall policies have no v1.0 endpoint. Beta APIs can change without notice.

                What it does:
                  1. Signs in interactively (Connect-MgGraph) with DeviceManagementConfiguration.ReadWrite.All only.
                     No credentials are stored; the sign-in lasts for this PowerShell process.
                  2. Shows the tenant and account and continues only when you type the tenant ID back.
                  3. Finds the 'Windows Firewall Rules' and 'Windows Firewall' templates in your tenant and stops if
                     their IDs differ from the expected ones (use -AcceptTemplateIds after checking them).
                  4. Builds every request from the template's own setting definitions. If any setting cannot be found,
                     it stops: nothing is sent with guessed IDs.
                  5. Saves every request body in .\requests for you to read.
                  6. Only with -Send: creates each policy WITHOUT assignments. It never assigns a policy.
                     Create package B only after package A is confirmed on the test devices (-IncludePackageB).

                Needs the Microsoft.Graph.Authentication module (Install-Module Microsoft.Graph.Authentication -Scope CurrentUser).
                Does not need administrator rights on this computer.
            #>
            [CmdletBinding(SupportsShouldProcess = $true, ConfirmImpact = 'High')]
            param(
                [string]$Folder = $PSScriptRoot,
                [switch]$Send,
                [switch]$IncludePackageB,
                [switch]$AcceptTemplateIds
            )
            Set-StrictMode -Version 2.0
            $ErrorActionPreference = 'Stop'
            Import-Module Microsoft.Graph.Authentication -ErrorAction Stop

            # Template IDs as published by Microsoft365DSC (not on Microsoft Learn); checked against the tenant below.
            $Expected = @{ Rules = '19c8aa67-f286-4861-9aa0-f23541d31680_1'; Settings = '6078910e-d808-4a9f-a51d-1b8a7bacb7c0_1' }
            $Beta = 'https://graph.microsoft.com/beta/deviceManagement'

            function Get-All([string]$Uri) {
                $items = @()
                while ($Uri) { $r = Invoke-MgGraphRequest -Method GET -Uri $Uri; $items += @($r.value); $Uri = $r.'@odata.nextLink' }
                return $items
            }

            function Find-Template([string]$DisplayName, [string]$ExpectedId) {
                $t = @(Get-All "$Beta/configurationPolicyTemplates?`$top=500" | Where-Object { $_.displayName -eq $DisplayName -and $_.lifecycleState -eq 'active' -and $_.platforms -match 'windows10' })
                if ($t.Count -ne 1) { throw "Expected one active template named '$DisplayName', found $($t.Count). Stopping." }
                if ($t[0].id -ne $ExpectedId -and -not $AcceptTemplateIds) {
                    throw "The '$DisplayName' template in this tenant is $($t[0].id), not $ExpectedId. Check it, then run again with -AcceptTemplateIds."
                }
                $settingTemplates = @(Get-All "$Beta/configurationPolicyTemplates('$($t[0].id)')/settingTemplates?`$expand=settingDefinitions&`$top=1000")
                return @{ Template = $t[0]; SettingTemplates = $settingTemplates; Definitions = @($settingTemplates | ForEach-Object { $_.settingDefinitions }) }
            }

            # One definition whose ID ends with the CSP node path (lower case, '/' as '_'). None or several: stop.
            function Find-Definition($T, [string]$Suffix) {
                $d = @($T.Definitions | Where-Object { $_.id -like "*_$Suffix" })
                if ($d.Count -ne 1) { throw "The template has $($d.Count) setting(s) ending in '_$Suffix' (expected one). Stopping: no request is sent with a guessed setting." }
                return $d[0]
            }

            function Find-Option($Definition, [string[]]$Values) {
                foreach ($v in $Values) {
                    $o = @($Definition.options | Where-Object { "$($_.optionValue.value)" -eq $v -or $_.itemId -like "*_$v" })
                    if ($o.Count -eq 1) { return $o[0] }
                }
                throw "No option '$($Values -join "' or '")' for $($Definition.id). Stopping."
            }

            # A setting instance built from the definition's own type.
            function New-Instance($Definition, $Value, [object[]]$Children = @()) {
                $type = $Definition.'@odata.type'
                $base = @{ settingDefinitionId = $Definition.id }
                switch -Wildcard ($type) {
                    '*ChoiceSettingCollectionDefinition' {
                        $base['@odata.type'] = '#microsoft.graph.deviceManagementConfigurationChoiceSettingCollectionInstance'
                        $base.choiceSettingCollectionValue = @(@($Value | ForEach-Object { "$_".Split(',') }) | ForEach-Object { @{ value = (Find-Option $Definition @("$_")).itemId; children = @() } })
                    }
                    '*ChoiceSettingDefinition' {
                        $base['@odata.type'] = '#microsoft.graph.deviceManagementConfigurationChoiceSettingInstance'
                        $values = if ($Value -is [bool]) { if ($Value) { @('true', '1') } else { @('false', '0') } } else { @("$Value") }
                        $base.choiceSettingValue = @{ value = (Find-Option $Definition $values).itemId; children = @($Children) }
                    }
                    '*SimpleSettingCollectionDefinition' {
                        $base['@odata.type'] = '#microsoft.graph.deviceManagementConfigurationSimpleSettingCollectionInstance'
                        $base.simpleSettingCollectionValue = @("$Value".Split(',') | ForEach-Object { @{ '@odata.type' = '#microsoft.graph.deviceManagementConfigurationStringSettingValue'; value = $_ } })
                    }
                    '*SimpleSettingDefinition' {
                        $base['@odata.type'] = '#microsoft.graph.deviceManagementConfigurationSimpleSettingInstance'
                        $isInt = $Definition.valueDefinition.'@odata.type' -like '*Integer*'
                        $base.simpleSettingValue = if ($isInt) { @{ '@odata.type' = '#microsoft.graph.deviceManagementConfigurationIntegerSettingValue'; value = [int]$Value } }
                                                   else { @{ '@odata.type' = '#microsoft.graph.deviceManagementConfigurationStringSettingValue'; value = "$Value" } }
                    }
                    default { throw "Setting $($Definition.id) has an unexpected type $type. Stopping." }
                }
                return $base
            }

            function Get-InstanceTemplateId($T, [string]$DefinitionId) {
                $st = @($T.SettingTemplates | Where-Object { $_.settingInstanceTemplate.settingDefinitionId -eq $DefinitionId })
                if ($st.Count -ne 1) { throw "No setting template for $DefinitionId. Stopping." }
                return $st[0].settingInstanceTemplate.settingInstanceTemplateId
            }

            # CSP node -> the end of the setting ID, and how to read the value from the file.
            $RuleNodes = [ordered]@{
                Name = 'name'; Description = 'description'; Direction = 'direction'; ActionType = 'action_type'; Enabled = 'enabled'
                Profiles = 'profiles'; Protocol = 'protocol'; FilePath = 'app_filepath'; ServiceName = 'app_servicename'
                PackageFamilyName = 'app_packagefamilyname'; PolicyAppId = 'policyappid'; LocalPortRanges = 'localportranges'
                RemotePortRanges = 'remoteportranges'; LocalAddressRanges = 'localaddressranges'; RemoteAddressRanges = 'remoteaddressranges'
                IcmpTypesAndCodes = 'icmptypesandcodes'; InterfaceTypes = 'interfacetypes'
            }

            function New-RuleChildren($T, $Rule) {
                $children = @()
                foreach ($key in $RuleNodes.Keys) {
                    $value = $Rule.PSObject.Properties[$key.Substring(0,1).ToLowerInvariant() + $key.Substring(1)]
                    if (-not $value -or $null -eq $value.Value) { continue }
                    $v = $value.Value
                    $def = Find-Definition $T ('firewallrules_{firewallrulename}_' + $RuleNodes[$key])
                    if ($key -eq 'Direction') { $v = "$v".ToLowerInvariant() }
                    if ($key -eq 'Profiles' -and $def.'@odata.type' -like '*Collection*') {
                        $v = if ($v -eq 2147483647) { @(1, 2, 4) } else { @(1, 2, 4 | Where-Object { $v -band $_ }) }
                    }
                    $children += New-Instance $def $v
                }
                return $children
            }

            # ---- sign in and confirm the tenant
            Connect-MgGraph -Scopes 'DeviceManagementConfiguration.ReadWrite.All' -ContextScope Process -NoWelcome
            $ctx = Get-MgContext
            Write-Host "Tenant:  $($ctx.TenantId)"
            Write-Host "Account: $($ctx.Account)"
            $typed = Read-Host 'Type the tenant ID shown above to continue (anything else stops)'
            if ($typed -ne $ctx.TenantId) { Disconnect-MgGraph | Out-Null; Write-Host 'Stopped: the tenant was not confirmed.'; return }

            $requests = Join-Path $Folder 'requests'
            if (-not (Test-Path -LiteralPath $requests)) { New-Item -ItemType Directory -Path $requests | Out-Null }
            $files = @(Get-ChildItem -LiteralPath $Folder -Filter '*.json' | Where-Object { $_.Name -match '^(A\d\d-rules|B-settings)\.json$' } | Sort-Object Name)
            $rulesT = $null; $settingsT = $null
            try {
                foreach ($file in $files) {
                    $policy = Get-Content -LiteralPath $file.FullName -Raw -Encoding UTF8 | ConvertFrom-Json
            """);
        sb.Append("            if ($policy.package -ne ").Append(PsEscaper.SingleQuoted(p.PackageId)).AppendLine(") { throw \"$($file.Name) belongs to another package. Stopping.\" }");
        sb.AppendLine("""
                    if ($policy.part -eq 'B' -and -not $IncludePackageB) { Write-Host "Skipped $($file.Name): package B is created only with -IncludePackageB, after package A is confirmed."; continue }
                    if ($policy.kind -eq 'rules') {
                        if (@($policy.rules).Count -gt 150) { throw "$($file.Name) has more than 150 rules. Stopping." }
                        if (-not $rulesT) { $rulesT = Find-Template 'Windows Firewall Rules' $Expected.Rules }
                        $group = Find-Definition $rulesT 'firewallrules_{firewallrulename}'
                        $setting = @{
                            '@odata.type' = '#microsoft.graph.deviceManagementConfigurationSetting'
                            settingInstance = @{
                                '@odata.type' = '#microsoft.graph.deviceManagementConfigurationGroupSettingCollectionInstance'
                                settingDefinitionId = $group.id
                                settingInstanceTemplateReference = @{ settingInstanceTemplateId = (Get-InstanceTemplateId $rulesT $group.id) }
                                groupSettingCollectionValue = @(@($policy.rules) | ForEach-Object { @{ children = @(New-RuleChildren $rulesT $_) } })
                            }
                        }
                        $template = $rulesT.Template
                        $settings = @($setting)
                    } else {
                        if (-not $settingsT) { $settingsT = Find-Template 'Windows Firewall' $Expected.Settings }
                        $settings = @()
                        foreach ($s in @($policy.settings)) {
                            $prefix = 'mdmstore_' + $s.profile.ToLowerInvariant() + 'profile_'
                            $children = @()
                            if ($null -ne $s.defaultOutboundAction) { $children += New-Instance (Find-Definition $settingsT ($prefix + 'defaultoutboundaction')) $s.defaultOutboundAction }
                            if ($null -ne $s.defaultInboundAction) {
                                if ($s.defaultInboundAction -ne 1) { throw 'Package B never sets inbound to allow. Stopping.' }
                                $children += New-Instance (Find-Definition $settingsT ($prefix + 'defaultinboundaction')) $s.defaultInboundAction
                            }
                            if ($null -ne $s.allowLocalPolicyMerge) { $children += New-Instance (Find-Definition $settingsT ($prefix + 'allowlocalpolicymerge')) ([bool]$s.allowLocalPolicyMerge) }
                            # The default actions depend on 'Enable Firewall' (Firewall CSP), so they are its children.
                            $enable = Find-Definition $settingsT ($prefix + 'enablefirewall')
                            $instance = New-Instance $enable $true $children
                            $instance.settingInstanceTemplateReference = @{ settingInstanceTemplateId = (Get-InstanceTemplateId $settingsT $enable.id) }
                            $settings += @{ '@odata.type' = '#microsoft.graph.deviceManagementConfigurationSetting'; settingInstance = $instance }
                        }
                        $template = $settingsT.Template
                    }
                    $body = @{
                        name = $policy.name
                        description = "Created by the $($policy.format) import script. Package $($policy.package), part $($policy.part). Not assigned."
                        platforms = $template.platforms
                        technologies = $template.technologies
                        templateReference = @{ templateId = $template.id }
                        settings = $settings
                    }
                    $json = $body | ConvertTo-Json -Depth 30
                    $out = Join-Path $requests ($file.BaseName + '.request.json')
                    Set-Content -LiteralPath $out -Value $json -Encoding UTF8
                    Write-Host "Prepared $($file.Name) -> $out"
                    if ($Send -and $PSCmdlet.ShouldProcess($policy.name, 'Create the Intune policy (unassigned)')) {
                        $created = Invoke-MgGraphRequest -Method POST -Uri "$Beta/configurationPolicies" -Body $json -ContentType 'application/json'
                        Write-Host "Created '$($policy.name)' ($($created.id)), unassigned. Assign it yourself, to a test group first."
                    }
                }
                if (-not $Send) { Write-Host 'Nothing was created. Read the requests, then run again with -Send.' }
            } finally {
                Disconnect-MgGraph | Out-Null
            }
            """);
        return sb.ToString();
    }

    // ------------------------------------------------------------------ rollout guide

    public static string RolloutGuide(CentralPackage p, IntuneExportResult? intune)
    {
        ArgumentNullException.ThrowIfNull(p);
        bool gp = p.Target == CentralTarget.GroupPolicy;
        var sb = new StringBuilder();
        sb.Append("# Rollout guide: ").AppendLine(Md(p.Title));
        sb.AppendLine();
        sb.Append("Package `").Append(p.PackageId).Append("`, created ").Append(p.CreatedUtc.ToString("yyyy-MM-dd HH:mm 'UTC'", CultureInfo.InvariantCulture))
          .Append(" by ").Append(ProductInfo.Name).Append(" for ").Append(gp ? "Group Policy" : "Intune").AppendLine(".");
        sb.AppendLine();
        sb.Append("> **").Append(Untested).AppendLine("**");
        sb.AppendLine();
        sb.AppendLine("## The main risk");
        sb.AppendLine();
        sb.AppendLine("Automatic local rollback does not work here: central policy is applied again. A wrong default-deny policy can also cut a device off from " +
                      (gp ? "the domain" : "Intune") + ", so it never receives the correction. That is why the package comes in two parts:");
        sb.AppendLine();
        sb.Append("- **Package A**: ").Append(p.Rules.Length.ToString(CultureInfo.InvariantCulture)).Append(" allow rule(s), including ")
          .Append(p.ChannelRuleIds.Length.ToString(CultureInfo.InvariantCulture)).AppendLine(" for the management channel. It changes nothing while the defaults are Allow.");
        sb.Append("- **Package B**: ").AppendLine(p.Defaults.Length == 0 ? "no default action changes." :
            string.Join(", ", p.Defaults.Select(d => $"{d.Profile} {d.Direction.ToString().ToLowerInvariant()} Block")) + (p.IgnoreLocalRules ? "; local rules ignored." : "."));
        sb.AppendLine();
        sb.AppendLine("Deploy B to a device only after the app on that device reports every package-A rule as present (Ruleset → Apply → Verify package A).");
        sb.AppendLine();
        if (gp)
        {
            sb.AppendLine("## Files");
            sb.AppendLine();
            sb.AppendLine("- `GPO-A-Rules.ps1`: creates the unlinked GPO for package A. Try it first with `-WhatIf`.");
            sb.AppendLine("- `GPO-B-DefaultDeny.ps1`: creates the unlinked GPO for package B. It refuses to run without `-PackageAVerified`.");
        }
        else
        {
            sb.AppendLine("## Files");
            sb.AppendLine();
            foreach (var pol in intune!.Policies) sb.Append("- `").Append(pol.FileName).Append("`: ").AppendLine(Md(pol.Name));
            sb.AppendLine("- `Import-IntunePolicies.ps1`: creates the policies, unassigned (Graph beta). Without `-Send` it only prepares the requests for you to read.");
            if (intune.Limitations.Count > 0)
            {
                sb.AppendLine();
                sb.AppendLine("### Rules the Intune format cannot express (left out, never widened)");
                sb.AppendLine();
                foreach (var l in intune.Limitations) sb.Append("- ").AppendLine(Md(l));
            }
            sb.AppendLine();
            sb.AppendLine("Windows applies the rules of one policy all or nothing: one invalid rule stops the whole policy, and Intune does not say which. Every rule was checked against the Firewall CSP, and rules that need newer Windows builds are in their own policy.");
        }
        sb.AppendLine();
        sb.AppendLine("## Stages");
        sb.AppendLine();
        sb.AppendLine("1. **Test device** (one, with local console access).");
        sb.AppendLine(gp ? "   - Link GPO A to an OU that contains only the test device. Run `gpupdate /force` on it." : "   - Assign the package-A policies to a group that contains only the test device. Sync it.");
        sb.AppendLine("   - In the app: Ruleset → Apply → Verify package A. Continue only when it says the device is ready for package B.");
        sb.AppendLine(gp ? "   - Link GPO B to the same OU. Run `gpupdate /force`." : "   - Assign the package-B policy to the same group. Sync it.");
        sb.AppendLine("   - Check: sign-in, " + (gp ? "`gpupdate /force` succeeds, SYSVOL is readable, " : "Intune sync succeeds (Settings → Accounts → Access work or school → Sync), ") +
                      "Windows Update, Defender updates, the applications you use. Watch the app's Blocked list for a day.");
        sb.AppendLine("2. **Pilot group** (a few devices of different kinds and locations, including one that works remotely or over VPN). Same checks, for at least a week.");
        sb.AppendLine("3. **Wider groups**, in steps. Keep package A applied everywhere before B; check the Blocked list and the drift check after each step.");
        sb.AppendLine();
        sb.AppendLine("## Withdrawing package B");
        sb.AppendLine();
        sb.AppendLine(gp ? "Remove the link of GPO B (or the device's OU from its scope). At the next Group Policy refresh the defaults return to what the other policies set."
                         : "Remove the assignment of the package-B policy. At the next sync the settings are removed.");
        sb.AppendLine("A device that has lost contact does not receive this. Use the offline recovery below.");
        sb.AppendLine();
        sb.AppendLine("## Offline recovery (device without contact) — UNTESTED");
        sb.AppendLine();
        sb.AppendLine("Withdraw package B centrally first, or the device gets it again as soon as it reconnects. Then, at the device, as a local administrator:");
        sb.AppendLine();
        sb.AppendLine("```powershell");
        if (gp)
        {
            sb.AppendLine("# Group Policy firewall settings are stored here; removing the default actions lets the local defaults apply again.");
            sb.AppendLine("foreach ($p in 'DomainProfile', 'PrivateProfile', 'PublicProfile') {");
            sb.AppendLine("    Remove-ItemProperty -Path \"HKLM:\\SOFTWARE\\Policies\\Microsoft\\WindowsFirewall\\$p\" -Name DefaultOutboundAction -ErrorAction SilentlyContinue");
            sb.AppendLine("}");
        }
        else
        {
            sb.AppendLine("# The MDM firewall store; 0 = allow outbound by default (Firewall CSP).");
            sb.AppendLine("foreach ($p in 'DomainProfile', 'PrivateProfile', 'PublicProfile') {");
            sb.AppendLine("    $key = \"HKLM:\\SYSTEM\\CurrentControlSet\\Services\\SharedAccess\\Parameters\\FirewallPolicy\\Mdm\\$p\"");
            sb.AppendLine("    if (Test-Path $key) { Set-ItemProperty -Path $key -Name DefaultOutboundAction -Value 0 }");
            sb.AppendLine("}");
        }
        sb.AppendLine("Restart-Computer");
        sb.AppendLine("```");
        sb.AppendLine();
        sb.AppendLine("Then reconnect the device and let it " + (gp ? "refresh Group Policy" : "sync") + ". Test this procedure on the test device before the pilot: it could not be tested when this package was made.");
        sb.AppendLine();
        sb.AppendLine("## Notes");
        sb.AppendLine();
        foreach (var n in p.Notes) sb.Append("- ").AppendLine(Md(n));
        return sb.ToString();
    }

    /// <summary>Markdown text from untrusted values: no HTML, no links, no line breaks.</summary>
    private static string Md(string text) =>
        string.Join(' ', text.Split((char[])['\r', '\n'], StringSplitOptions.RemoveEmptyEntries))
            .Replace("<", "&lt;", StringComparison.Ordinal).Replace(">", "&gt;", StringComparison.Ordinal)
            .Replace("[", "\\[", StringComparison.Ordinal).Replace("]", "\\]", StringComparison.Ordinal).Replace("`", "'", StringComparison.Ordinal);
}
