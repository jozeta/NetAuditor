using System.Collections.Immutable;
using System.Text.RegularExpressions;
using NetAuditor.Core.Assessment;
using NetAuditor.Core.Firewall;
using Match = NetAuditor.Core.Firewall.Match;

namespace NetAuditor.Core.Planning;

public enum AdviceKind
{
    OutboundAllowNoEffect, BlockOverridesAllow, LocalRulesIgnored, InboundRulesIgnored, VersionedPath, WeakBinding, NotBound,
    MayCutEssentials, MayCutRemoteAccess, CdnAddresses, ScriptHost, PathOnly,
}

public enum AdviceSeverity { Info, Warning, Error }

public sealed record Advice(AdviceKind Kind, AdviceSeverity Severity, string Title, string Text);

/// <summary>What the advice needs to know about this computer. Anything left null is "not known" and produces no claim.</summary>
public sealed record AdviceContext
{
    public ImmutableArray<FirewallProfileSettings> Profiles { get; init; } = [];
    public bool RemoteSession { get; init; }
    public IFileFacts? Files { get; init; }
    public Func<string, string?> Environment { get; init; } = _ => null;
    public string? DestinationOrganisation { get; init; }
    public string? DestinationHostname { get; init; }
}

public sealed record FqdnPrerequisiteState(bool? DefenderRunning, string? NetworkProtection, bool? DohEnabled);

public sealed record FqdnPrerequisiteResult(bool Met, IReadOnlyList<string> Missing);

/// <summary>
/// The Windows Firewall behaviours the builder must explain before a rule is created (prompt §7).
/// Each piece of advice says what happens and why; none of it changes the draft.
/// </summary>
public static partial class BuilderAdvice
{
    private static readonly int[] EssentialPorts = [53, 67, 68, 546, 547];
    private static readonly int[] RemoteAccessPorts = [22, 3389, 5900, 5985, 5986];

    public static IReadOnlyList<Advice> For(RuleDraft d, AdviceContext c)
    {
        ArgumentNullException.ThrowIfNull(d);
        ArgumentNullException.ThrowIfNull(c);
        var list = new List<Advice>();
        var targeted = c.Profiles.Where(p => (p.Profile & d.Profiles) != 0).ToList();

        if (targeted.Count > 0 && targeted.All(p => !p.EffectiveAllowLocalRules))
            list.Add(new(AdviceKind.LocalRulesIgnored, AdviceSeverity.Error, "This rule would have no effect",
                "Central policy (Group Policy or MDM) tells Windows to ignore local rules for the chosen profiles. Ask the administrator to add the rule centrally; the Managed computers export can prepare it."));
        else if (targeted.Any(p => !p.EffectiveAllowLocalRules))
            list.Add(new(AdviceKind.LocalRulesIgnored, AdviceSeverity.Warning, "Ignored on some profiles",
                $"Local rules are ignored on: {string.Join(", ", targeted.Where(p => !p.EffectiveAllowLocalRules).Select(p => p.Profile))}."));

        if (d.Direction == RuleDirection.Outbound && d.Action == RuleAction.Allow && targeted.Count > 0 && targeted.All(p => p.EffectiveOutbound == DefaultAction.Allow))
            list.Add(new(AdviceKind.OutboundAllowNoEffect, AdviceSeverity.Warning, "Changes nothing yet",
                "The default outbound action is Allow on every chosen profile, so this allow rule changes nothing today. It matters once outbound traffic is blocked by default (the Ruleset builder prepares that)."));

        if (d.Direction == RuleDirection.Inbound && d.Action == RuleAction.Allow && targeted.Any(p => !p.EffectiveAllowInboundRules))
            list.Add(new(AdviceKind.InboundRulesIgnored, AdviceSeverity.Warning, "Inbound allow rules are switched off",
                $"The profile setting \"block all inbound connections\" ignores allow rules on: {string.Join(", ", targeted.Where(p => !p.EffectiveAllowInboundRules).Select(p => p.Profile))}."));

        if (d.Action == RuleAction.Block)
            list.Add(new(AdviceKind.BlockOverridesAllow, AdviceSeverity.Info, "Block wins over allow",
                "A block rule overrides every allow rule that matches the same traffic. \"Block this program except for X\" cannot be made with a block rule plus an allow rule: " +
                "either block everything except X's addresses (the builder can calculate the inverse ranges), or block outbound traffic by default and allow only X."));

        AddBindingAdvice(d, c, list);

        if (d.Program is { } program && VersionPattern().IsMatch(program))
            list.Add(new(AdviceKind.VersionedPath, AdviceSeverity.Warning, "The path contains a version number",
                "The program lives in a folder named after its version. The next update installs to a new folder and this rule stops matching."));

        if (d.RemoteAddresses.Length > 0 && !d.RemoteAddresses.All(a => AddressSet.KnownKeywords.Contains(a))
            && ScopeLadder.LooksLikeCdn(c.DestinationOrganisation, c.DestinationHostname))
            list.Add(new(AdviceKind.CdnAddresses, AdviceSeverity.Warning, "Addresses behind a CDN",
                "The destination looks like a CDN or large cloud. Its addresses are shared with many other services and change without notice: " +
                "a rule on them can allow or block unrelated services, and can stop matching after the addresses change."));

        AddCutOffAdvice(d, c, list);
        return list;
    }

    private static void AddBindingAdvice(RuleDraft d, AdviceContext c, List<Advice> list)
    {
        FirewallRule rule;
        try { rule = d.ToFirewallRule(); }
        catch (FormatException) { return; } // the validator reports it
        var binding = RuleBindingRater.Rate(rule, c.Environment, c.Files);
        if (binding.Strength == BindingStrength.None && d.Action == RuleAction.Allow)
            list.Add(new(AdviceKind.NotBound, AdviceSeverity.Warning, "Not bound to a program",
                "The rule names no program, service or app, so any program can use it."));
        else if (binding.Strength == BindingStrength.Weak && d.Action == RuleAction.Allow)
            list.Add(new(AdviceKind.WeakBinding, AdviceSeverity.Warning, "Weak binding", string.Join(" ", binding.Reasons)));
        if (d.Program is not null && d.PackageSid is null && string.IsNullOrEmpty(d.PolicyAppId))
            list.Add(new(AdviceKind.PathOnly, AdviceSeverity.Info, "How Windows matches the program",
                "Windows matches the program by its path only: it does not check a publisher, signature or hash, a rule cannot target one running process, and wildcards are not supported."));
        if (RuleDraftValidator.IsScriptHost(d.Program) && d.Action == RuleAction.Allow)
            list.Add(new(AdviceKind.ScriptHost, AdviceSeverity.Warning, "Script host",
                "This program runs scripts and other programs' code. Any script can use the rule, so keep the destinations as narrow as possible."));
    }

    private static void AddCutOffAdvice(RuleDraft d, AdviceContext c, List<Advice> list)
    {
        if (d.Action != RuleAction.Block) return;
        PortSet ports, local;
        try { ports = PortSet.Parse(d.RemotePorts); local = PortSet.Parse(d.LocalPorts); }
        catch (FormatException) { return; }
        bool anyProgram = d.Program is null || RuleDraftValidator.FileName(d.Program).Equals("svchost.exe", StringComparison.OrdinalIgnoreCase);
        if (d.Direction == RuleDirection.Outbound && anyProgram && d.RemoteAddresses.Length == 0
            && (ports.IsAny || EssentialPorts.Any(p => ports.Contains(p) != Match.No)))
            list.Add(new(AdviceKind.MayCutEssentials, AdviceSeverity.Warning, "May cut off DNS or DHCP",
                "This block rule can match name resolution (DNS, port 53) or address assignment (DHCP, ports 67/68 and 546/547). Without them the computer loses its network connection."));
        if (d.Direction == RuleDirection.Inbound && (local.IsAny || RemoteAccessPorts.Any(p => local.Contains(p) != Match.No)))
            list.Add(new(AdviceKind.MayCutRemoteAccess, c.RemoteSession ? AdviceSeverity.Error : AdviceSeverity.Warning, "May cut off remote access",
                (c.RemoteSession ? "You are connected to this computer remotely. " : "") +
                "This block rule can match Remote Desktop (3389), SSH (22), VNC (5900) or PowerShell remoting (5985/5986). A remote session would be cut off with no way back in."));
    }

    /// <summary>FQDN (dynamic keyword) rules need all of these (Microsoft Learn, "dynamic keywords"). Outbound only.</summary>
    public static FqdnPrerequisiteResult FqdnPrerequisites(FqdnPrerequisiteState s)
    {
        ArgumentNullException.ThrowIfNull(s);
        var missing = new List<string>();
        if (s.DefenderRunning != true) missing.Add(s.DefenderRunning is null ? "Microsoft Defender Antivirus: could not be checked; it must be running." : "Microsoft Defender Antivirus is not running.");
        if (s.NetworkProtection is not ("Block" or "Audit" or "Enabled" or "AuditMode"))
            missing.Add(s.NetworkProtection is null ? "Network Protection: could not be checked; it must be in block or audit mode." : $"Network Protection is {s.NetworkProtection}; it must be in block or audit mode.");
        if (s.DohEnabled != false) missing.Add(s.DohEnabled is null ? "DNS over HTTPS: could not be checked; it must be turned off." : "DNS over HTTPS is turned on; it must be turned off.");
        return new(missing.Count == 0, missing);
    }

    // A path segment that is or contains a version: "2.3.1", "App 12.0", "v1.2".
    [GeneratedRegex(@"\\[^\\]*\d+\.\d+[^\\]*\\", RegexOptions.IgnoreCase)]
    private static partial Regex VersionPattern();
}

/// <summary>Address arithmetic for "block everything except X".</summary>
public static class AddressRanges
{
    /// <summary>Every address (IPv4 and IPv6) except the given ones, as ranges Windows accepts.</summary>
    /// <exception cref="FormatException">A value is invalid, or is a keyword (keywords cannot be inverted).</exception>
    public static IReadOnlyList<string> Inverse(IEnumerable<string> addresses)
    {
        var set = AddressSet.Parse(addresses);
        if (set.IsAny) return [];
        if (!set.Keywords.IsEmpty) throw new FormatException("Address keywords (such as LocalSubnet) cannot be inverted.");
        var v4 = IntervalSet.Range(0, uint.MaxValue).Except(set.V4);
        var v6 = IntervalSet.Range(0, UInt128.MaxValue).Except(set.V6);
        string text = AddressSet.Of(v4, v6).ToString();
        return text.Length == 0 ? [] : text.Split(',');
    }
}
