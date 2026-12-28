using System.Collections.Immutable;
using System.Text;
using NetAuditor.Core;
using NetAuditor.Core.Export;
using NetAuditor.Core.Planning;

namespace NetAuditor.Scripting;

/// <summary>One program to tag: a reference copy of the file (for its publisher or hash) and the tag to give it.</summary>
public sealed record AppIdTagTarget(string ReferenceFile, string TagKey, string TagValue);

/// <summary>
/// An App Control for Business AppId tagging package (prompt §7): an authoring script that builds the
/// policy with Microsoft's own ConfigCI cmdlets, and a deployment script that installs it with CiTool and
/// creates the matching firewall rules. Nothing is deployed by the app; the user reviews and runs both.
/// The policy XML is produced by New-CIPolicy, never written by hand here, so no schema is assumed.
/// </summary>
public static class AppIdTaggingWriter
{
    /// <summary>
    /// Facts the scripts state, with their basis. "Documented" items are quoted from Microsoft Learn;
    /// "Unverified" items still need the VM test.
    /// </summary>
    public static readonly ImmutableArray<string> Notes =
    [
        "Documented: tagging does not block anything; it marks processes that match the policy (App Control AppId Tagging guide).",
        "Documented: only processes created after the policy is deployed are tagged; restart the tagged programs (AppId tagging debugging guide).",
        "Documented: CiTool is included from Windows 11 22H2 and Windows Server 2025 (CiTool commands).",
        "Documented: the policy authoring cmdlets (New-CIPolicy, ConvertFrom-CIPolicy) are not available on Windows Home; run the authoring script on Pro, Enterprise or Education (verified absent on this Home computer in Phase 0).",
        "Documented: a PolicyAppId and a service cannot be in the same firewall rule (Firewall CSP).",
        "Unverified: whether the firewall rule's PolicyAppId must be the tag key or 'key:value'. This package uses the tag key. Test in a VM before relying on it.",
        "Unverified: enforcement of AppId-tagged firewall rules on Windows Home.",
    ];

    /// <summary>Script that builds the tagging policy (.xml and .cip) from reference files. Run on Pro/Enterprise.</summary>
    public static string AuthoringScript(string policyName, IReadOnlyList<AppIdTagTarget> targets)
    {
        ArgumentNullException.ThrowIfNull(policyName);
        ArgumentNullException.ThrowIfNull(targets);
        if (targets.Count == 0) throw new ArgumentException("Name at least one program to tag.", nameof(targets));
        foreach (var t in targets)
            if (!RuleDraftValidator.TagPattern().IsMatch(t.TagKey) || !RuleDraftValidator.TagPattern().IsMatch(t.TagValue))
                throw new ArgumentException($"The tag {t.TagKey}={t.TagValue} may contain only letters, digits and _ . : /.", nameof(targets));
        if (targets.Select(t => (t.TagKey, t.TagValue)).Distinct().Count() != 1)
            throw new ArgumentException("New-CIPolicy takes one tag key and value per policy: build one policy per tag.", nameof(targets));

        var sb = new StringBuilder();
        sb.AppendLine("#Requires -Version 5.1");
        sb.AppendLine("<#");
        sb.AppendLine(".SYNOPSIS");
        sb.Append("    ").AppendLine(PsEscaper.Comment($"Builds the App Control AppId tagging policy \"{policyName}\" ({ProductInfo.Name})."));
        sb.AppendLine(".DESCRIPTION");
        sb.AppendLine("    Creates <name>.xml and {PolicyID}.cip in the current folder. It changes nothing on this computer.");
        sb.AppendLine("    Review the XML, then copy the .cip and the deployment script to the target computer.");
        foreach (var n in Notes) sb.Append("    ").AppendLine(PsEscaper.Comment(n));
        sb.AppendLine("#>");
        sb.AppendLine("[CmdletBinding()] param([string]$OutputFolder = (Get-Location).Path)");
        sb.AppendLine("Set-StrictMode -Version 2.0");
        sb.AppendLine("$ErrorActionPreference = 'Stop'");
        sb.AppendLine(PowerShellWriter.SafeModules);
        sb.AppendLine("Import-Module ([IO.Path]::Combine($SystemModules, 'ConfigCI')) -ErrorAction SilentlyContinue");
        sb.AppendLine("if (-not (Get-Command New-CIPolicy -ErrorAction SilentlyContinue)) {");
        sb.AppendLine("    throw 'The ConfigCI cmdlets are not available here (they are missing on Windows Home). Run this script on Windows Pro, Enterprise or Education.'");
        sb.AppendLine("}");
        sb.Append("$PolicyName = ").AppendLine(PsEscaper.SingleQuoted(policyName));
        sb.Append("$TagKey = ").AppendLine(PsEscaper.SingleQuoted(targets[0].TagKey));
        sb.Append("$TagValue = ").AppendLine(PsEscaper.SingleQuoted(targets[0].TagValue));
        sb.AppendLine("$rules = @()");
        foreach (var t in targets)
        {
            sb.Append("# ").AppendLine(PsEscaper.Comment($"Tag {t.ReferenceFile}: by publisher, or by hash when the file is unsigned."));
            sb.Append("$rules += New-CIPolicyRule -Level Publisher -Fallback Hash -DriverFilePath ").AppendLine(PsEscaper.SingleQuoted(t.ReferenceFile));
        }
        sb.AppendLine("""
            $xml = Join-Path $OutputFolder ($PolicyName + '.xml')
            New-CIPolicy -Rules $rules -FilePath $xml -AppIdTaggingPolicy -AppIdTaggingKey $TagKey -AppIdTaggingValue $TagValue
            Set-RuleOption -FilePath $xml -Option 0     # user-mode code integrity: tags user-mode programs
            Set-RuleOption -FilePath $xml -Option 16    # refresh policy without a restart
            $policyId = Set-CIPolicyIdInfo -FilePath $xml -ResetPolicyId -PolicyName $PolicyName -AppIdTaggingPolicy
            $id = [regex]::Match([string]$policyId, '\{[0-9A-Fa-f-]{36}\}').Value
            if (-not $id) { throw "Could not read the policy ID from Set-CIPolicyIdInfo: $policyId" }
            $cip = Join-Path $OutputFolder ($id + '.cip')
            ConvertFrom-CIPolicy -XmlFilePath $xml -BinaryFilePath $cip | Out-Null
            Write-Host "Policy: $xml"
            Write-Host "Binary: $cip  (copy it with the deployment script to the target computer)"
            """);
        return sb.ToString();
    }

    /// <summary>File name of the firewall-rules script that sits next to the deployment script.</summary>
    public const string RulesScriptName = "AppId-FirewallRules.ps1";

    /// <summary>
    /// The firewall rules that use the tag: a standard export (backup, idempotent, -WhatIf, -Remove), saved as
    /// <see cref="RulesScriptName"/> next to the deployment script.
    /// </summary>
    public static string RulesScript(IReadOnlyList<RuleDraft> rules, string exportId)
    {
        ArgumentNullException.ThrowIfNull(rules);
        if (rules.Count == 0 || rules.Any(r => string.IsNullOrEmpty(r.PolicyAppId)))
            throw new ArgumentException("Every rule in an AppId package must use the tag (PolicyAppId).", nameof(rules));
        return PowerShellWriter.StandaloneExport(new ExportRequest { ExportId = exportId, Title = "AppId tagged rules", Rules = [.. rules] });
    }

    /// <summary>
    /// Script for the target computer: deploys the .cip with CiTool, then runs <see cref="RulesScriptName"/> from the
    /// same folder. Both files are reviewed by the user, who chooses where they are kept.
    /// </summary>
    public static string DeploymentScript(string cipFileName)
    {
        ArgumentNullException.ThrowIfNull(cipFileName);
        if (!System.Text.RegularExpressions.Regex.IsMatch(cipFileName, @"^\{[0-9A-Fa-f-]{36}\}\.cip\z"))
            throw new ArgumentException("The policy file is named {PolicyID}.cip.", nameof(cipFileName));

        var sb = new StringBuilder();
        sb.AppendLine("#Requires -RunAsAdministrator");
        sb.AppendLine("<#");
        sb.AppendLine(".SYNOPSIS");
        sb.Append("    ").AppendLine(PsEscaper.Comment($"Deploys an App Control AppId tagging policy and its firewall rules ({ProductInfo.Name})."));
        sb.AppendLine(".DESCRIPTION");
        sb.Append("    1. Installs the tagging policy with CiTool. 2. Runs ").Append(RulesScriptName).AppendLine(" from this folder to create the firewall rules.");
        sb.AppendLine("    Restart the tagged programs afterwards: only processes started after deployment are tagged.");
        sb.AppendLine("    To take it away: run the rules script with -Remove, then CiTool --remove-policy {PolicyID}.");
        foreach (var n in Notes) sb.Append("    ").AppendLine(PsEscaper.Comment(n));
        sb.AppendLine("#>");
        sb.AppendLine("[CmdletBinding(SupportsShouldProcess = $true, ConfirmImpact = 'Medium')] param()");
        sb.AppendLine("Set-StrictMode -Version 2.0");
        sb.AppendLine("$ErrorActionPreference = 'Stop'");
        sb.AppendLine(PowerShellWriter.SafeModules);
        sb.Append("$Cip = Join-Path $PSScriptRoot ").AppendLine(PsEscaper.SingleQuoted(cipFileName));
        sb.Append("$Rules = Join-Path $PSScriptRoot ").AppendLine(PsEscaper.SingleQuoted(RulesScriptName));
        sb.AppendLine("""
            $CiTool = Join-Path ([Environment]::SystemDirectory) 'CiTool.exe'
            if (-not (Test-Path -LiteralPath $CiTool)) { throw 'CiTool.exe is not available (it ships with Windows 11 22H2 and later).' }
            foreach ($f in $Cip, $Rules) { if (-not (Test-Path -LiteralPath $f)) { throw "$f is missing; keep it next to this script." } }
            if ($PSCmdlet.ShouldProcess($Cip, 'Deploy the App Control AppId tagging policy')) {
                & $CiTool --update-policy $Cip
                if ($LASTEXITCODE -ne 0) { throw "CiTool could not deploy the policy (exit code $LASTEXITCODE). No firewall rule was created." }
                Write-Host 'Policy deployed. Restart the tagged programs so that they receive the tag.'
            }
            & $Rules -WhatIf:$WhatIfPreference
            """);
        return sb.ToString();
    }
}
