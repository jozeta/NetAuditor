using System.Collections.Immutable;
using System.Globalization;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization;
using NetAuditor.Core.Firewall;
using NetAuditor.Core.Planning;
using NetAuditor.Core.Ruleset;

namespace NetAuditor.Core.Builder;

/// <summary>
/// Turns rules-builder rules into firewall rule drafts and a ruleset plan. "Internet" and "local network" are
/// written as explicit address ranges rather than Windows keywords (Internet, LocalSubnet): the keywords depend on
/// network-isolation settings and the current interface, so neither the simulation nor the reader of an exported
/// script could tell what they cover.
/// </summary>
public static class BuilderPlanner
{
    /// <summary>
    /// Private (RFC 1918), CGNAT (100.64/10), link-local and multicast/broadcast for IPv4; unique-local, link-local,
    /// site-local and multicast for IPv6. The same split as <see cref="Network.AddressDecoding.IsPublic"/>.
    /// </summary>
    public static readonly ImmutableArray<string> LocalNetworkRanges =
    [
        "10.0.0.0/8", "100.64.0.0/10", "169.254.0.0/16", "172.16.0.0/12", "192.168.0.0/16", "224.0.0.0-255.255.255.255",
        "fc00::/7", "fe80::/10", "fec0::/10", "ff00::/8",
    ];

    /// <summary>Every public IPv4 address (the complement of the local ranges, 0/8 and loopback) and IPv6 global unicast.</summary>
    public static readonly ImmutableArray<string> InternetRanges =
    [
        "1.0.0.0-9.255.255.255", "11.0.0.0-100.63.255.255", "100.128.0.0-126.255.255.255", "128.0.0.0-169.253.255.255",
        "169.255.0.0-172.15.255.255", "172.32.0.0-192.167.255.255", "192.169.0.0-223.255.255.255",
        // IPv6: everything except unspecified (::), loopback (::1), IPv4-mapped (::ffff:0:0/96, matched as IPv4),
        // unique-local, link-local, site-local and multicast: the exact complement, so NAT64 (64:ff9b::/96) and
        // any newly allocated range count as internet, as AddressDecoding.IsPublic says.
        "::2-::fffe:ffff:ffff", "::1:0:0:0-fbff:ffff:ffff:ffff:ffff:ffff:ffff:ffff", "fe00::-fe7f:ffff:ffff:ffff:ffff:ffff:ffff:ffff",
    ];

    /// <summary>Most rules one plan may hold; the simulation and the pipe request stay bounded.</summary>
    public const int MaxRules = 300;
    /// <summary>Most existing rules one plan may turn off, and the longest rule ID accepted.</summary>
    public const int MaxTurnOff = 2000, MaxRuleIdLength = 1024;

    private static readonly JsonSerializerOptions JsonOptions = new(Pipe.PipeJson.Options) { DefaultIgnoreCondition = JsonIgnoreCondition.WhenWritingNull };

    public static string PlanToJson(BuilderPlan plan) => JsonSerializer.Serialize(plan, JsonOptions);

    /// <summary>
    /// Reads a plan that came from another process (the pipe) or a file, and checks it as strictly as the app does:
    /// valid IDs, at most <see cref="MaxRules"/> rules, known profiles, and no rule with an error.
    /// </summary>
    /// <exception cref="InvalidDataException">The plan is malformed or contains an invalid rule.</exception>
    public static BuilderPlan ParsePlan(string json)
    {
        ArgumentNullException.ThrowIfNull(json);
        BuilderPlan plan;
        try { plan = JsonSerializer.Deserialize<BuilderPlan>(json, JsonOptions) ?? throw new InvalidDataException("The plan is empty."); }
        catch (JsonException e) { throw new InvalidDataException("The plan is not valid: " + e.Message, e); }
        if (plan.Rules.IsDefault) plan = plan with { Rules = [] };
        if (plan.Rules.Length > MaxRules) throw new InvalidDataException($"The plan has more than {MaxRules} rules.");
        if ((plan.DefaultDenyOutbound & ~FirewallProfiles.All) != 0 || (plan.DefaultDenyInbound & ~FirewallProfiles.All) != 0)
            throw new InvalidDataException("The plan names an unknown profile.");
        if (plan.TurnOffRuleIds.IsDefault) plan = plan with { TurnOffRuleIds = [] };
        if (plan.TurnOffRuleIds.Length > MaxTurnOff) throw new InvalidDataException($"The plan turns off more than {MaxTurnOff} rules.");
        if (plan.TurnOffRuleIds.Any(id => string.IsNullOrWhiteSpace(id) || id.Length > MaxRuleIdLength || id.Any(char.IsControl))
            || plan.TurnOffRuleIds.Distinct(StringComparer.OrdinalIgnoreCase).Count() != plan.TurnOffRuleIds.Length)
            throw new InvalidDataException("A rule the plan turns off has a missing, invalid or repeated ID.");
        var ids = new HashSet<string>(StringComparer.Ordinal);
        foreach (var rule in plan.Rules)
        {
            // JSON can carry nulls the record's types do not allow, and enum numbers that name no value: both are refused
            // here, so nothing later (ToDrafts maps an unknown scope to "any address") ever sees them.
            if (rule is null) throw new InvalidDataException("The plan has an empty rule.");
            if (!RuleDraft.IsValidId(rule.Id) || !ids.Add(rule.Id)) throw new InvalidDataException("A rule in the plan has a missing, invalid or repeated ID.");
            if (!Enum.IsDefined(rule.Action) || !Enum.IsDefined(rule.Direction) || !Enum.IsDefined(rule.Scope) || (rule.Profiles & ~FirewallProfiles.All) != 0)
                throw new InvalidDataException("A rule in the plan has an unknown action, direction, scope or profile.");
            if (rule.Protocol is null || rule.AppLabel is null
                || (!rule.Destinations.IsDefault && rule.Destinations.Any(d => d is null)) || (!rule.Ports.IsDefault && rule.Ports.Any(p => p is null)))
                throw new InvalidDataException("A rule in the plan has an empty value.");
            var normalized = rule with
            {
                Destinations = rule.Destinations.IsDefault ? [] : rule.Destinations,
                Ports = rule.Ports.IsDefault ? [] : rule.Ports,
            };
            if (Validate(normalized).FirstOrDefault(p => p.IsError) is { } error) throw new InvalidDataException($"\"{Describe(normalized)}\": {error.Text}");
        }
        return plan with { Rules = [.. plan.Rules.Select(r => r with { Destinations = r.Destinations.IsDefault ? [] : r.Destinations, Ports = r.Ports.IsDefault ? [] : r.Ports })] };
    }

    /// <summary>The firewall rules one builder rule becomes: one, or one each for TCP and UDP when ports are set without a protocol.</summary>
    public static IReadOnlyList<RuleDraft> ToDrafts(BuilderRule rule)
    {
        ArgumentNullException.ThrowIfNull(rule);
        var addresses = rule.Scope switch
        {
            BuilderScope.Internet => InternetRanges,
            BuilderScope.LocalNetwork => LocalNetworkRanges,
            BuilderScope.Destinations => rule.Destinations,
            _ => [],
        };
        bool split = !rule.Ports.IsDefaultOrEmpty && rule.Protocol.Equals("Any", StringComparison.OrdinalIgnoreCase);
        string[] protocols = split ? ["TCP", "UDP"] : [rule.Protocol];
        var drafts = new List<RuleDraft>();
        for (int i = 0; i < protocols.Length; i++)
        {
            string protocol = protocols[i];
            drafts.Add(new RuleDraft
            {
                Id = i == 0 ? rule.Id : DerivedId(rule.Id, protocol),
                DisplayName = Describe(rule, split ? protocol : null),
                Description = "Rules builder" + (string.IsNullOrWhiteSpace(rule.Note) ? "." : ": " + rule.Note.Trim()),
                Direction = rule.Direction, Action = rule.Action, Enabled = true,
                Program = rule.Program, Service = rule.Service, PackageSid = rule.PackageSid,
                Protocol = protocol,
                RemotePorts = rule.Direction == RuleDirection.Outbound ? rule.Ports.IsDefault ? [] : rule.Ports : [],
                LocalPorts = rule.Direction == RuleDirection.Inbound ? rule.Ports.IsDefault ? [] : rule.Ports : [],
                RemoteAddresses = addresses.IsDefault ? [] : addresses,
                Profiles = rule.Profiles,
            });
        }
        return drafts;
    }

    /// <summary>The plan in the form the simulator and the ruleset tools use. Switched-off rules are left out.</summary>
    public static RulesetPlan ToRulesetPlan(BuilderPlan plan)
    {
        ArgumentNullException.ThrowIfNull(plan);
        var defaults = new List<PlannedDefault>();
        foreach (var profile in new[] { FirewallProfiles.Domain, FirewallProfiles.Private, FirewallProfiles.Public })
        {
            if (plan.DefaultDenyOutbound.HasFlag(profile)) defaults.Add(new PlannedDefault(profile, RuleDirection.Outbound, DefaultAction.Block));
            if (plan.DefaultDenyInbound.HasFlag(profile)) defaults.Add(new PlannedDefault(profile, RuleDirection.Inbound, DefaultAction.Block));
        }
        return new RulesetPlan
        {
            NewRules = [.. plan.Rules.Where(r => r.Enabled).SelectMany(ToDrafts)],
            Defaults = defaults,
            DisableRuleIds = [.. plan.TurnOffRuleIds],
        };
    }

    /// <summary>Problems with one rule, errors first. A rule with an error cannot be simulated or exported.</summary>
    public static IReadOnlyList<DraftProblem> Validate(BuilderRule rule)
    {
        ArgumentNullException.ThrowIfNull(rule);
        var problems = new List<DraftProblem>();
        bool anyApp = string.IsNullOrEmpty(rule.Program) && string.IsNullOrEmpty(rule.Service) && string.IsNullOrEmpty(rule.PackageSid);
        if (anyApp && rule.Action == RuleAction.Allow)
            problems.Add(new(DraftProblemLevel.Error, "App", "An allow rule must name an app: allowing every app would undo default deny. Block rules may apply to every app."));
        // As in RulesetGenerator: an unverified path is not a trustworthy identity to allow. Blocking it is harmless.
        if (rule.PathUnverified)
            problems.Add(rule.Action == RuleAction.Block
                ? new(DraftProblemLevel.Warning, "App", "The program path is known only from an event and was not verified. The rule binds to that path, whatever program is there.")
                : new(DraftProblemLevel.Error, "App", "The program path is known only from an event and was not verified, so it cannot be allowed: whatever program is at that path would be allowed. Block it, or wait until the collector has verified the path."));
        if (rule.Scope == BuilderScope.Destinations)
        {
            if (rule.Destinations.IsDefaultOrEmpty)
                problems.Add(new(DraftProblemLevel.Error, "Destinations", "Choose at least one address or subnet, or another scope."));
            else
                foreach (var d in rule.Destinations)
                {
                    try
                    {
                        if (AddressSet.Parse([d]).IsAny) // blank text means any too
                            problems.Add(new(DraftProblemLevel.Error, "Destinations", string.IsNullOrWhiteSpace(d) ? "A destination is blank." : "Use the scope \"Everywhere\" instead of \"Any\"."));
                    }
                    catch (FormatException) { problems.Add(new(DraftProblemLevel.Error, "Destinations", $"\"{d}\" is not an address, range or subnet.")); }
                }
        }
        if (problems.Any(p => p.Level == DraftProblemLevel.Error)) return problems;
        foreach (var draft in ToDrafts(rule))
            foreach (var p in RuleDraftValidator.Validate(draft))
                if (!problems.Any(q => q.Text == p.Text)) problems.Add(p);
        return [.. problems.OrderBy(p => p.Level == DraftProblemLevel.Error ? 0 : 1)];
    }

    /// <summary>A readable name, e.g. "Allow chrome.exe to the internet (TCP 443)".</summary>
    public static string Describe(BuilderRule rule, string? protocol = null)
    {
        ArgumentNullException.ThrowIfNull(rule);
        string app = string.IsNullOrEmpty(rule.AppLabel) ? "every app" : rule.AppLabel;
        bool outbound = rule.Direction == RuleDirection.Outbound;
        string where = rule.Scope switch
        {
            BuilderScope.Internet => outbound ? "to the internet" : "from the internet",
            BuilderScope.LocalNetwork => outbound ? "to the local network" : "from the local network",
            BuilderScope.Destinations when rule.Destinations.Length == 1 => (outbound ? "to " : "from ") + rule.Destinations[0],
            BuilderScope.Destinations => (outbound ? "to " : "from ") + rule.Destinations.Length.ToString(CultureInfo.InvariantCulture) + " destinations",
            _ => outbound ? "to anywhere" : "from anywhere",
        };
        string proto = protocol ?? (rule.Protocol.Equals("Any", StringComparison.OrdinalIgnoreCase) ? "" : rule.Protocol.ToUpperInvariant());
        string ports = rule.Ports.IsDefaultOrEmpty ? "" : (outbound ? "" : "local port ") + string.Join(", ", rule.Ports);
        string detail = string.Join(' ', new[] { proto, ports }.Where(s => s.Length > 0));
        string text = $"{(rule.Action == RuleAction.Block ? "Block" : "Allow")} {app} {(outbound ? "" : "inbound ")}{where}{(detail.Length > 0 ? $" ({detail})" : "")}";
        return text.Length <= RuleDraftValidator.MaxNameLength ? text : text[..(RuleDraftValidator.MaxNameLength - 1)] + "…";
    }

    /// <summary>A stable second ID for the UDP half of a split rule, so the same plan always produces the same rule names.</summary>
    private static string DerivedId(string id, string protocol) =>
        Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(id + "|" + protocol)))[..32].ToLowerInvariant();
}
