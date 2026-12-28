using System.Collections.Immutable;
using System.Globalization;
using System.Text.RegularExpressions;
using NetAuditor.Core.Changes;
using NetAuditor.Core.Firewall;
using NetAuditor.Core.Planning;

namespace NetAuditor.Core.Ruleset;

/// <summary>Which central system the administrator deploys the package with.</summary>
public enum CentralTarget { GroupPolicy, Intune }

/// <summary>
/// The package for a managed computer (prompt §8, central route). Package A holds the allow rules, always
/// including the management channel; package B holds the default-deny settings and, optionally, the setting
/// that ignores local rules. B is deployed only after A is confirmed on the devices. The app deploys nothing.
/// </summary>
public sealed record CentralPackage
{
    public required string PackageId { get; init; }
    public required string Title { get; init; }
    public required CentralTarget Target { get; init; }
    public DateTime CreatedUtc { get; init; }
    /// <summary>Package A: every allow rule, management channel first.</summary>
    public ImmutableArray<RuleDraft> Rules { get; init; } = [];
    /// <summary>IDs of the management-channel rules within <see cref="Rules"/>.</summary>
    public ImmutableArray<string> ChannelRuleIds { get; init; } = [];
    /// <summary>Package B: default actions per profile. Only Block is ever planned.</summary>
    public ImmutableArray<PlannedDefault> Defaults { get; init; } = [];
    /// <summary>Package B option: local rules are ignored (AllowLocalPolicyMerge off). Off unless chosen.</summary>
    public bool IgnoreLocalRules { get; init; }
    public ImmutableArray<string> Notes { get; init; } = [];
}

/// <summary>A rule of the management channel, with what it is based on.</summary>
public sealed record ChannelRule(RuleDraft Draft, string Basis, bool Verified);

/// <summary>
/// Rules that keep a managed computer reachable by its management system under default-deny outbound.
/// A wrong default-deny policy can cut a computer off so it never receives the correction: these rules go
/// into package A, always.
/// </summary>
public static class ManagementChannel
{
    private const string Kb832017 = "Ports from Microsoft KB 832017 (service overview and network port requirements for Windows).";

    /// <summary>
    /// Group Policy and domain membership: DNS, Kerberos, LDAP, SMB (SYSVOL), RPC and the RPC dynamic range,
    /// to the domain controllers only. Bound to the destination, not to a program: several system components
    /// (lsass, the Group Policy client, the SMB client in the kernel) use these ports.
    /// </summary>
    public static IReadOnlyList<ChannelRule> ForGroupPolicy(IReadOnlyList<string> domainControllers)
    {
        ArgumentNullException.ThrowIfNull(domainControllers);
        if (domainControllers.Count == 0) throw new ArgumentException("Enter the addresses of the domain controllers.", nameof(domainControllers));
        foreach (var dc in domainControllers)
        {
            try { AddressSet.Parse([dc]); }
            catch (FormatException) { throw new ArgumentException($"\"{dc}\" is not an address or range.", nameof(domainControllers)); }
            if (AddressSet.KnownKeywords.Contains(dc) || dc == "*") throw new ArgumentException("Domain controllers must be addresses, not keywords.", nameof(domainControllers));
        }
        ImmutableArray<string> dcs = [.. domainControllers];
        RuleDraft Rule(string key, string name, string proto, ImmutableArray<string> ports) => new()
        {
            Id = RulesetGenerator.StableId("channel-gp|" + key + "|" + string.Join(',', dcs)),
            DisplayName = name, Description = "Management channel for Group Policy, added by the " + ProductInfo.Name + " package. " + Kb832017,
            Direction = RuleDirection.Outbound, Protocol = proto, RemotePorts = ports, RemoteAddresses = dcs,
        };
        return
        [
            new(Rule("tcp", "Group Policy: TCP to domain controllers", "TCP", ["53", "88", "135", "389", "445", "464", "636", "3268", "3269", "49152-65535"]), Kb832017, true),
            new(Rule("udp", "Group Policy: UDP to domain controllers", "UDP", ["53", "88", "123", "389", "464"]), Kb832017, true),
        ];
    }

    /// <summary>
    /// Intune: enrolment, check-in, push notification and Entra ID sign-in. Microsoft publishes these endpoints
    /// as host names, which firewall rules cannot match, so the rules are bound to the programs and services
    /// instead, on TCP 443. Which processes make these connections is not fully documented: verify on the pilot.
    /// </summary>
    public static IReadOnlyList<ChannelRule> ForIntune()
    {
        const string basis = "Intune network endpoints are published as host names (learn.microsoft.com: Network endpoints for Microsoft Intune). The processes are UNVERIFIED: confirm on the test device with the Blocked list.";
        RuleDraft Rule(string key, string name, string? program, string? service) => new()
        {
            Id = RulesetGenerator.StableId("channel-intune|" + key),
            DisplayName = name, Description = "Management channel for Intune, added by the " + ProductInfo.Name + " package.",
            Direction = RuleDirection.Outbound, Protocol = "TCP", RemotePorts = ["443"], Program = program, Service = service,
        };
        return
        [
            new(Rule("omadm", "Intune: device management client (check-in)", @"%SystemRoot%\System32\omadmclient.exe", null), basis, false),
            new(Rule("enroll", "Intune: device enrolment", @"%SystemRoot%\System32\deviceenroller.exe", null), basis, false),
            new(Rule("ime", "Intune: management extension (apps and scripts)",
                @"%ProgramFiles(x86)%\Microsoft Intune Management Extension\Microsoft.Management.Services.IntuneWindowsAgent.exe", null), basis, false),
            new(Rule("wns", "Intune: push notifications (WNS)", @"%SystemRoot%\System32\svchost.exe", "WpnService"), basis, false),
            new(Rule("dmwap", "Intune: device management push routing", @"%SystemRoot%\System32\svchost.exe", "dmwappushservice"), basis, false),
            new(Rule("entra", "Entra ID: device sign-in (primary refresh token)", @"%SystemRoot%\System32\lsass.exe", null), basis, false),
        ];
    }
}

public static class CentralPackageBuilder
{
    /// <param name="plan">The composed ruleset; its rule disables are not carried (central policy cannot disable local rules; they go on the change list).</param>
    public static CentralPackage Build(
        RulesetPlan plan, CentralTarget target, IReadOnlyList<ChannelRule> channel,
        FirewallProfiles profiles, bool outbound, bool inbound, bool ignoreLocalRules, string title, DateTime nowUtc)
    {
        ArgumentNullException.ThrowIfNull(plan);
        ArgumentNullException.ThrowIfNull(channel);
        if (channel.Count == 0) throw new ArgumentException("Package A must include the management channel.", nameof(channel));
        if ((profiles & FirewallProfiles.All) == FirewallProfiles.None) throw new ArgumentException("Choose at least one profile.", nameof(profiles));

        var notes = new List<string>
        {
            "Deploy package A first. Deploy package B only after the app on each test device reports every package-A rule as present.",
            "Automatic local rollback does not work under central policy: the policy is applied again. Withdraw package B centrally to go back.",
        };
        notes.AddRange(channel.Where(c => !c.Verified).Select(c => $"Unverified management-channel rule \"{c.Draft.DisplayName}\": {c.Basis}"));
        if (plan.DisableRuleIds.Count > 0)
            notes.Add($"{plan.DisableRuleIds.Count} existing rule(s) were chosen to be disabled. Central policy cannot disable rules on the device: use the administrator's change list.");
        if (ignoreLocalRules)
            notes.Add("Package B ignores local rules (AllowLocalPolicyMerge off): every rule a program or the user added locally stops working, and so do Windows' own predefined rules. Package A therefore brings rules for DHCP, DNS and IPv6 neighbour discovery; they are NOT TESTED on every network, so check them on the test devices. Include everything else the devices need in package A.");
        if (plan.EnableRuleIds.Count > 0)
            notes.Add("The plan counts on predefined Windows rules that are disabled on this computer. A package cannot enable them; check that they are enabled on the devices"
                      + (ignoreLocalRules ? ", or add rules of your own" : "") + $": {string.Join(", ", plan.EnableRuleIds.Distinct(StringComparer.OrdinalIgnoreCase))}.");

        var defaults = new List<PlannedDefault>();
        foreach (var p in new[] { FirewallProfiles.Domain, FirewallProfiles.Private, FirewallProfiles.Public }.Where(p => profiles.HasFlag(p)))
        {
            if (outbound) defaults.Add(new(p, RuleDirection.Outbound, DefaultAction.Block));
            if (inbound) defaults.Add(new(p, RuleDirection.Inbound, DefaultAction.Block));
        }
        if (defaults.Count == 0) notes.Add("Package B changes no default action.");

        var rules = channel.Select(c => c.Draft).Concat(plan.NewRules).Concat(ignoreLocalRules ? WindowsEssentials.WithoutLocalRules : []).DistinctBy(d => d.Id).ToImmutableArray();
        return new CentralPackage
        {
            PackageId = RuleDraft.NewId(), Title = title, Target = target, CreatedUtc = nowUtc, Rules = rules,
            ChannelRuleIds = [.. channel.Select(c => c.Draft.Id)], Defaults = [.. defaults], IgnoreLocalRules = ignoreLocalRules, Notes = [.. notes],
        };
    }
}

// ------------------------------------------------------------------------- Intune (Firewall CSP)

/// <summary>
/// One rule in Firewall CSP terms (node names from learn.microsoft.com, Firewall CSP,
/// <c>MdmStore/FirewallRules/{FirewallRuleName}</c>). Null means the node is not set.
/// </summary>
public sealed record CspRule
{
    /// <summary>The <c>{FirewallRuleName}</c> node: our rule name (no '/' or '|').</summary>
    public required string RuleKey { get; init; }
    public required string Name { get; init; }
    public string? Description { get; init; }
    /// <summary>IN or OUT.</summary>
    public required string Direction { get; init; }
    /// <summary>Action/Type: 0 Block, 1 Allow.</summary>
    public int ActionType { get; init; } = 1;
    public bool Enabled { get; init; } = true;
    /// <summary>Bitmask: 1 Domain, 2 Private, 4 Public; 0x7FFFFFFF all.</summary>
    public int Profiles { get; init; }
    public int? Protocol { get; init; }
    public string? FilePath { get; init; }
    public string? ServiceName { get; init; }
    public string? PackageFamilyName { get; init; }
    public string? PolicyAppId { get; init; }
    public string? LocalPortRanges { get; init; }
    public string? RemotePortRanges { get; init; }
    public string? LocalAddressRanges { get; init; }
    public string? RemoteAddressRanges { get; init; }
    public string? IcmpTypesAndCodes { get; init; }
    public string? InterfaceTypes { get; init; }
    /// <summary>Set when a node needs a newer Windows build than the rest; such rules get their own policy.</summary>
    public string? Requires { get; init; }
}

/// <summary>One Intune policy: a rules profile (at most 150 rules) or the firewall settings for package B.</summary>
public sealed record IntunePolicy(string FileName, string Name, string Kind, List<CspRule> Rules, List<IntuneProfileSettings> Settings);

/// <summary>Per-profile settings for package B, in Firewall CSP terms (MdmStore/{Domain,Private,Public}Profile).</summary>
/// <param name="DefaultOutboundAction">0 allow, 1 block; null = not set.</param>
/// <param name="DefaultInboundAction">1 block; null = not set. 0 (allow) is never produced.</param>
public sealed record IntuneProfileSettings(string Profile, bool EnableFirewall, int? DefaultOutboundAction, int? DefaultInboundAction, bool? AllowLocalPolicyMerge);

public sealed record IntuneExportResult(List<IntunePolicy> Policies, List<string> Limitations);

public static partial class IntuneExport
{
    public const int MaxRulesPerPolicy = 150;

    // CSP: LocalPortRanges/RemotePortRanges ^[0-9,-]+$ ; rule name ^[^|/]*$ ; PolicyAppId ^[A-Za-z0-9_.:/]+$
    [GeneratedRegex(@"^[0-9,-]+\z")] private static partial Regex PortPattern();
    [GeneratedRegex(@"^[A-Za-z0-9_.:/]+\z")] private static partial Regex AppIdPattern();

    /// <summary>RemoteAddressRanges keywords the Firewall CSP documents (case-insensitive).</summary>
    public static readonly ImmutableHashSet<string> CspKeywords = ImmutableHashSet.Create(StringComparer.OrdinalIgnoreCase,
        "Defaultgateway", "DHCP", "DNS", "WINS", "Intranet", "RemoteCorpNetwork", "Internet", "PlayToRenderers", "CaptivePortal", "LocalSubnet");

    /// <summary>Converts one draft. Null with a reason when the CSP cannot express it exactly (never widened).</summary>
    public static (CspRule? Rule, string? Problem) Convert(RuleDraft d)
    {
        ArgumentNullException.ThrowIfNull(d);
        string who = d.DisplayName;
        if (d.RuleName.Contains('/') || d.RuleName.Contains('|')) return (null, $"{who}: the rule name contains '/' or '|'.");
        if (!string.IsNullOrEmpty(d.PackageSid))
            return (null, $"{who}: bound to a package SID. The CSP binds packages by package family name, which the rule does not carry. Left out.");
        if (!string.IsNullOrEmpty(d.PolicyAppId) && !string.IsNullOrEmpty(d.Service))
            return (null, $"{who}: the CSP does not allow PolicyAppId and ServiceName in the same rule. Left out.");
        if (!string.IsNullOrEmpty(d.PolicyAppId) && !AppIdPattern().IsMatch(d.PolicyAppId))
            return (null, $"{who}: the tag \"{d.PolicyAppId}\" does not match the CSP pattern ^[A-Za-z0-9_.:/]+$. Left out.");

        IpProtocol proto;
        try { proto = IpProtocol.Parse(d.Protocol); }
        catch (FormatException) { return (null, $"{who}: protocol \"{d.Protocol}\" is not understood. Left out."); }
        int? protocol = proto.IsAny ? null : proto.Number;
        bool ports = d.LocalPorts.Length > 0 || d.RemotePorts.Length > 0;
        if (ports && protocol is not (6 or 17)) return (null, $"{who}: the CSP allows ports only with TCP or UDP. Left out.");

        string? Ports(ImmutableArray<string> list, string side)
        {
            if (list.IsDefaultOrEmpty) return null;
            foreach (var p in list)
            {
                if (!PortPattern().IsMatch(p)) throw new FormatException($"{who}: {side} port \"{p}\" is a keyword or not a number; the CSP accepts only numbers and ranges.");
                var parts = p.Split('-');
                if (parts.Length == 2 && int.Parse(parts[0], CultureInfo.InvariantCulture) > int.Parse(parts[1], CultureInfo.InvariantCulture))
                    throw new FormatException($"{who}: {side} port range \"{p}\" is not ascending.");
            }
            return string.Join(',', list);
        }

        string? Addresses(ImmutableArray<string> list, string side)
        {
            if (list.IsDefaultOrEmpty) return null;
            foreach (var a in list)
                if (AddressSet.KnownKeywords.Contains(a) && !CspKeywords.Contains(a.Replace(" ", "", StringComparison.Ordinal)))
                    throw new FormatException($"{who}: {side} address keyword \"{a}\" is not a Firewall CSP keyword.");
            if (side == "local" && list.Any(AddressSet.KnownKeywords.Contains))
                throw new FormatException($"{who}: the CSP documents no keywords for local addresses.");
            return string.Join(',', list.Select(a => a.Replace(" ", "", StringComparison.Ordinal)));
        }

        string? icmp = null, requires = null;
        if (!d.IcmpTypes.IsDefaultOrEmpty && !(d.IcmpTypes.Length == 1 && d.IcmpTypes[0].Equals("Any", StringComparison.OrdinalIgnoreCase)))
        {
            if (protocol is not (1 or 58)) return (null, $"{who}: ICMP types need protocol ICMPv4 or ICMPv6. Left out.");
            var items = new List<string>();
            foreach (var t in d.IcmpTypes)
            {
                var parts = t.Split(':');
                if (parts[0] == "*" || !int.TryParse(parts[0], NumberStyles.None, CultureInfo.InvariantCulture, out _))
                    return (null, $"{who}: ICMP type \"{t}\" cannot be expressed (the CSP has no wildcard type). Left out.");
                items.Add(parts.Length == 1 ? parts[0] + ":*" : t);
            }
            icmp = string.Join(',', items);
            requires = "Windows build 10.0.20348 or later (IcmpTypesAndCodes)";
        }
        if (!string.IsNullOrEmpty(d.PolicyAppId)) requires = "Windows 10 22H2 with KB5025297 or later (PolicyAppId); deploy the AppID tagging policy first";

        string? iface = d.InterfaceTypes == Firewall.InterfaceTypes.Any ? null : string.Join(',', new[]
        {
            d.InterfaceTypes.HasFlag(Firewall.InterfaceTypes.Wired) ? "Lan" : null,
            d.InterfaceTypes.HasFlag(Firewall.InterfaceTypes.Wireless) ? "Wireless" : null,
            d.InterfaceTypes.HasFlag(Firewall.InterfaceTypes.RemoteAccess) ? "RemoteAccess" : null,
        }.OfType<string>());

        try
        {
            return (new CspRule
            {
                RuleKey = d.RuleName, Name = d.DisplayName, Description = d.FullDescription,
                Direction = d.Direction == RuleDirection.Inbound ? "IN" : "OUT", ActionType = d.Action == RuleAction.Allow ? 1 : 0, Enabled = d.Enabled,
                Profiles = (d.Profiles & FirewallProfiles.All) == FirewallProfiles.All ? 0x7FFFFFFF : (int)(d.Profiles & FirewallProfiles.All),
                Protocol = protocol, FilePath = d.Program, ServiceName = d.Service, PolicyAppId = d.PolicyAppId,
                LocalPortRanges = Ports(d.LocalPorts, "local"), RemotePortRanges = Ports(d.RemotePorts, "remote"),
                LocalAddressRanges = Addresses(d.LocalAddresses, "local"), RemoteAddressRanges = Addresses(d.RemoteAddresses, "remote"),
                IcmpTypesAndCodes = icmp, InterfaceTypes = iface, Requires = requires,
            }, null);
        }
        catch (FormatException e) { return (null, e.Message + " Left out."); }
    }

    /// <summary>
    /// Package A as rules profiles of at most 150 rules (management channel first, then outbound, then inbound),
    /// rules with special version needs in their own profile, and package B as one settings policy.
    /// </summary>
    public static IntuneExportResult Build(CentralPackage package)
    {
        ArgumentNullException.ThrowIfNull(package);
        var limitations = new List<string>();
        var converted = new List<(CspRule Rule, bool Channel)>();
        var channel = new HashSet<string>(package.ChannelRuleIds, StringComparer.Ordinal);
        foreach (var d in package.Rules)
        {
            var (rule, problem) = Convert(d);
            if (rule is null) { limitations.Add(problem!); if (channel.Contains(d.Id)) throw new InvalidOperationException("A management-channel rule cannot be expressed for Intune: " + problem); continue; }
            converted.Add((rule, channel.Contains(d.Id)));
        }

        var policies = new List<IntunePolicy>();
        void AddGroup(string label, IEnumerable<CspRule> rules)
        {
            var list = rules.ToList();
            int parts = (list.Count + MaxRulesPerPolicy - 1) / MaxRulesPerPolicy;
            for (int i = 0; i < parts; i++)
            {
                var chunk = list.Skip(i * MaxRulesPerPolicy).Take(MaxRulesPerPolicy).ToList();
                string suffix = parts > 1 ? $" ({i + 1} of {parts})" : "";
                int n = policies.Count + 1;
                policies.Add(new IntunePolicy($"A{n:00}-rules.json", $"{package.Title} - A{n:00} {label}{suffix} ({chunk.Count} rules)", "rules", chunk, []));
            }
        }
        AddGroup("management channel", converted.Where(c => c.Channel).Select(c => c.Rule));
        AddGroup("outbound", converted.Where(c => !c.Channel && c.Rule.Requires is null && c.Rule.Direction == "OUT").Select(c => c.Rule));
        AddGroup("inbound", converted.Where(c => !c.Channel && c.Rule.Requires is null && c.Rule.Direction == "IN").Select(c => c.Rule));
        foreach (var g in converted.Where(c => !c.Channel && c.Rule.Requires is not null).GroupBy(c => c.Rule.Requires!))
            AddGroup("needs " + g.Key, g.Select(c => c.Rule));
        policies.RemoveAll(p => p.Rules.Count == 0);

        var settings = new[] { FirewallProfiles.Domain, FirewallProfiles.Private, FirewallProfiles.Public }
            .Select(p => new IntuneProfileSettings(p.ToString(), true,
                package.Defaults.Any(d => d.Profile == p && d.Direction == RuleDirection.Outbound) ? 1 : null,
                package.Defaults.Any(d => d.Profile == p && d.Direction == RuleDirection.Inbound) ? 1 : null,
                package.IgnoreLocalRules ? false : null))
            .Where(s => s.DefaultOutboundAction is not null || s.DefaultInboundAction is not null || s.AllowLocalPolicyMerge is not null)
            .ToList();
        if (settings.Count > 0) policies.Add(new IntunePolicy("B-settings.json", $"{package.Title} - B default-deny settings", "settings", [], settings));
        return new IntuneExportResult(policies, limitations);
    }
}

// ------------------------------------------------------------------------- on-device verification

public enum PackageRuleState { Present, Disabled, Different, Missing }

public sealed record PackageRuleCheck(string RuleId, string DisplayName, PackageRuleState State, string Detail, bool Channel);

public sealed record PackageVerification(List<PackageRuleCheck> Rules, List<string> Conflicts, bool ReadyForB, string Summary);

/// <summary>
/// After package A is deployed, checks on the device that every planned rule is present, enabled and exactly as
/// planned, and that no block rule cancels a channel rule. Only then is the device ready for package B.
/// </summary>
public static class PackageVerifier
{
    public static PackageVerification Verify(IReadOnlyList<RuleDraft> planned, IReadOnlySet<string> channelIds,
        IReadOnlyCollection<FirewallRule> live, Func<string, string?> environment)
    {
        ArgumentNullException.ThrowIfNull(planned);
        ArgumentNullException.ThrowIfNull(live);
        var checks = new List<PackageRuleCheck>();
        foreach (var d in planned)
        {
            bool channel = channelIds.Contains(d.Id);
            // Only centrally delivered rules count: a local rule with the same name proves nothing about the package.
            // Group Policy keeps the rule name; MDM may not, so a rule with the same display name and definition also counts.
            var named = live.Where(r => string.Equals(r.Id, d.RuleName, StringComparison.OrdinalIgnoreCase)
                                        || string.Equals(r.DisplayName, d.DisplayName, StringComparison.Ordinal)).ToList();
            var candidates = named.Where(r => r.Origin is RuleOrigin.GroupPolicy or RuleOrigin.Mdm).ToList();
            if (candidates.Count == 0)
            {
                checks.Add(new(d.Id, d.DisplayName, PackageRuleState.Missing,
                    named.Count > 0 ? "Present only as a rule that was not delivered by Group Policy or MDM." : "Not found on this device.", channel));
                continue;
            }
            var exact = candidates.FirstOrDefault(r => ChangeVerifier.Differences(d with { Enabled = r.Enabled }, r, environment).Count == 0);
            if (exact is null)
            {
                var diff = ChangeVerifier.Differences(d with { Enabled = candidates[0].Enabled }, candidates[0], environment);
                checks.Add(new(d.Id, d.DisplayName, PackageRuleState.Different, string.Join("; ", diff.Take(3)), channel));
            }
            else if (!exact.Enabled) checks.Add(new(d.Id, d.DisplayName, PackageRuleState.Disabled, $"Present ({exact.Origin}) but disabled.", channel));
            else checks.Add(new(d.Id, d.DisplayName, PackageRuleState.Present, $"Present and enabled ({exact.Origin}).", channel));
        }

        // An enabled block rule for the same program and direction wins over the allow rule. Paths are compared
        // normalised (%SystemRoot% and C:\Windows are the same file); a block rule whose conditions could not be
        // read counts as a possible conflict.
        var conflicts = new List<string>();
        foreach (var d in planned.Where(p => channelIds.Contains(p.Id)))
            foreach (var b in live.Where(r => r.Enabled && !r.IsAllow && r.Direction == d.Direction
                                             && (r.Unreadable != UnreadableParts.None
                                                 || (ProgramsOverlap(r.Program, d.Program, environment)
                                                     && (r.Service is null or "*" || d.Service is null || string.Equals(r.Service, d.Service, StringComparison.OrdinalIgnoreCase))))))
                conflicts.Add($"Block rule \"{b.DisplayName}\" ({b.Origin}) may cancel the management-channel rule \"{d.DisplayName}\"."
                              + (b.Unreadable != UnreadableParts.None ? " Its conditions could not be read." : ""));

        bool ready = checks.All(c => c.State == PackageRuleState.Present) && conflicts.Count == 0;
        int present = checks.Count(c => c.State == PackageRuleState.Present);
        string summary = ready
            ? $"All {checks.Count} package-A rule(s) are present and enabled. This device is ready for package B."
            : $"{present} of {checks.Count} package-A rule(s) are present and enabled; {conflicts.Count} conflict(s). Do not deploy package B to this device yet.";
        return new PackageVerification(checks, conflicts, ready, summary);
    }

    /// <summary>
    /// Whether a block rule's program can cover the planned rule's program. "Any" on either side overlaps;
    /// paths that cannot be compared exactly (unresolved variables, short 8.3 names) count as overlapping so
    /// the check fails safe.
    /// </summary>
    private static bool ProgramsOverlap(string? block, string? planned, Func<string, string?> environment)
    {
        if (block is null || planned is null) return true;
        string? a = ProgramPaths.Normalize(block, environment), b = ProgramPaths.Normalize(planned, environment);
        if (a is null || b is null || a.Contains('%', StringComparison.Ordinal) || b.Contains('%', StringComparison.Ordinal)
            || a.Contains('~', StringComparison.Ordinal) || b.Contains('~', StringComparison.Ordinal)) return true;
        return string.Equals(a, b, StringComparison.OrdinalIgnoreCase);
    }
}
