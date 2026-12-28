using System.Collections.Immutable;
using System.Globalization;
using System.Net;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Text;
using NetAuditor.Core.Firewall;
using NetAuditor.Core.Planning;

namespace NetAuditor.Core.Ruleset;

/// <summary>How wide a generated rule is (prompt §8 step 3).</summary>
public enum ScopeLevel
{
    /// <summary>The observed addresses and ports.</summary>
    Strict,
    /// <summary>The observed ports, any address.</summary>
    Balanced,
    /// <summary>Any port and address for this program and protocol.</summary>
    Broad,
}

/// <summary>One width of a generated rule. Unavailable choices carry the reason and are never applied.</summary>
public sealed record RuleChoice(ScopeLevel Level, RuleDraft Draft, string Explanation, List<string> Problems)
{
    public bool Available => Problems.Count == 0;
}

/// <summary>A rule the generator proposes for one approved application, direction and protocol.</summary>
public sealed record GeneratedRule
{
    public required string AppKey { get; init; }
    public required string Title { get; init; }
    public RuleDirection Direction { get; init; }
    public required string Protocol { get; init; }
    public long Connections { get; init; }
    public List<RuleChoice> Choices { get; init; } = [];
    public ScopeLevel Recommended { get; init; }
    public required string Reason { get; init; }
    /// <summary>Inbound rules start excluded: inbound is reviewed on its own, from the Exposure page.</summary>
    public bool IncludedByDefault { get; init; } = true;

    public RuleChoice? Choice(ScopeLevel level) => Choices.FirstOrDefault(c => c.Level == level);
}

/// <summary>Why no rule could be generated for an approved application.</summary>
public sealed record GenerationProblem(string AppKey, string Label, string Text);

/// <summary>
/// Generates the fewest rules that cover an approved application's recorded traffic without becoming
/// broad: one rule per direction and protocol, at three widths, with a recommendation and its reason.
/// </summary>
public static class RulesetGenerator
{
    /// <summary>At most this many addresses go into a Strict rule; beyond it the address list is not stable.</summary>
    public const int MaxStrictAddresses = 32;

    /// <summary>At most this many ports go into a Balanced rule; beyond it only Broad is offered.</summary>
    public const int MaxBalancedPorts = 16;

    public static (List<GeneratedRule> Rules, List<GenerationProblem> Problems) Generate(ApplicationSummary app, IEnumerable<HistoryFlow> flows, MachineFolders? folders = null)
    {
        ArgumentNullException.ThrowIfNull(app);
        ArgumentNullException.ThrowIfNull(flows);
        var rules = new List<GeneratedRule>();
        var problems = new List<GenerationProblem>();
        if (app.PathUnverified || (app.Program is null && app.Service is null && app.PackageSid is null))
        {
            problems.Add(new(app.Key, app.Label, "The program's identity is not verified, so a rule could allow a different program. No rule was generated."));
            return (rules, problems);
        }

        var own = flows.Where(f => ApplicationReview.KeyOf(f) == app.Key).ToList();
        foreach (var group in own.GroupBy(f => (f.Direction, f.Protocol)).OrderBy(g => g.Key.Direction).ThenBy(g => g.Key.Protocol))
        {
            var (direction, protocol) = group.Key;
            string proto = ApplicationReview.ProtocolName(protocol);
            if (protocol is not (6 or 17 or 1 or 58))
            {
                problems.Add(new(app.Key, app.Label, $"Traffic with IP protocol {proto} is not turned into a rule; review it by hand."));
                continue;
            }
            rules.Add(direction == RuleDirection.Outbound ? Outbound(app, proto, group.ToList(), folders) : Inbound(app, proto, group.ToList(), folders));
        }
        return (rules, problems);
    }

    private static GeneratedRule Outbound(ApplicationSummary app, string proto, List<HistoryFlow> flows, MachineFolders? folders)
    {
        bool ports = proto is "TCP" or "UDP";
        var portList = ports ? flows.Where(f => f.RemotePort is > 0).Select(f => f.RemotePort!.Value).Distinct().Order().ToList() : [];
        var addresses = flows.Select(f => f.RemoteAddress).OfType<IPAddress>().Distinct().ToList();
        string who = Who(app);
        string portText = portList.Count == 0 ? "" : $" port {Ports(portList)}";
        var baseDraft = BaseDraft(app, RuleDirection.Outbound, proto, folders) with { Profiles = ProfilesSeen(flows) };

        var choices = new List<RuleChoice>
        {
            Choice(ScopeLevel.Strict, baseDraft with
            {
                DisplayName = Shorten($"{who} {proto}{portText} to {addresses.Count} address(es)"),
                RemotePorts = [.. portList.Select(Num)], RemoteAddresses = [.. addresses.Select(a => a.ToString())],
            }, $"Only the {addresses.Count} observed address(es){portText}.",
            // An empty list would mean any address, or any port.
            addresses.Count == 0 ? "No remote address was recorded." : ports && portList.Count == 0 ? "No remote port was recorded."
                : addresses.Count > MaxStrictAddresses ? $"More than {MaxStrictAddresses} addresses were seen; an address list would keep breaking." : null),
            Choice(ScopeLevel.Balanced, baseDraft with { DisplayName = Shorten($"{who} {proto}{portText} to any address"), RemotePorts = [.. portList.Select(Num)] },
                $"Any address{portText}.",
                portList.Count > MaxBalancedPorts ? $"More than {MaxBalancedPorts} ports were seen." : ports && portList.Count == 0 ? "No remote port was recorded." : null),
            Choice(ScopeLevel.Broad, baseDraft with { DisplayName = Shorten($"{who} {proto} to any address and port") },
                $"Any {proto} destination for this program.", null),
        };

        bool allPrivate = addresses.Count > 0 && addresses.All(IsPrivate);
        bool cdn = flows.Any(f => ScopeLadder.LooksLikeCdn(null, f.Hostname));
        (ScopeLevel level, string reason) = allPrivate && choices[0].Available
            ? (ScopeLevel.Strict, "Every destination is on the local network, where addresses are stable.")
            : addresses.Count <= 4 && !cdn && choices[0].Available
                ? (ScopeLevel.Strict, $"Only {addresses.Count} address(es) were seen and none look like a CDN. If the service moves, the Blocked list will show it.")
                : choices[1].Available
                    ? (ScopeLevel.Balanced, cdn
                        ? "The destinations look like a CDN or cloud service: their addresses are shared and change, so the observed ports narrow the rule instead."
                        : $"{addresses.Count} addresses were seen; the observed ports keep the rule narrow without an address list that keeps breaking.")
                    : (ScopeLevel.Broad, portList.Count > MaxBalancedPorts
                        ? $"The program used {portList.Count} different ports. Consider whether it needs to be allowed at all."
                        : "Neither narrower choice is possible for this traffic.");
        // Never recommend a choice that cannot be used. With none usable, the rule starts excluded.
        bool usable = choices.Any(c => c.Level == level && c.Available);
        if (!usable && choices.FirstOrDefault(c => c.Available) is { } fallback)
        {
            level = fallback.Level;
            usable = true;
            reason = $"{addresses.Count} address(es) were seen; only the {fallback.Level} choice can be used for this program, so it is recommended.";
        }
        // A script host is never recommended wider than its observed destinations.
        if (RuleDraftValidator.IsScriptHost(app.Program))
            reason = "A script host can run anything: only Strict is safe. " + reason;
        if (!usable) reason += " No choice can be used for this traffic, so the rule is left out: this program stays blocked under default-deny unless you write a rule for it yourself.";

        return new GeneratedRule
        {
            AppKey = app.Key, Title = $"{who}: {proto} out", Direction = RuleDirection.Outbound, Protocol = proto,
            Connections = flows.Sum(f => f.Count), Choices = choices, Recommended = level, IncludedByDefault = usable,
            Reason = reason + $" Only for the {ProfileText(baseDraft.Profiles)} profile(s), where it was seen.",
        };
    }

    private static GeneratedRule Inbound(ApplicationSummary app, string proto, List<HistoryFlow> flows, MachineFolders? folders)
    {
        bool ports = proto is "TCP" or "UDP";
        var portList = ports ? flows.Where(f => f.LocalPort is > 0).Select(f => f.LocalPort!.Value).Distinct().Order().ToList() : [];
        var senders = flows.Select(f => f.RemoteAddress).OfType<IPAddress>().Distinct().ToList();
        string who = Who(app);
        string portText = portList.Count == 0 ? "" : $" on local port {Ports(portList)}";
        var baseDraft = BaseDraft(app, RuleDirection.Inbound, proto, folders) with { LocalPorts = [.. portList.Select(Num)], Profiles = ProfilesSeen(flows) };
        bool allPrivate = senders.Count > 0 && senders.All(IsPrivate);
        var choices = new List<RuleChoice>
        {
            Choice(ScopeLevel.Strict, baseDraft with { DisplayName = Shorten($"{who} {proto} in{portText} from {senders.Count} sender(s)"), RemoteAddresses = [.. senders.Select(a => a.ToString())] },
                $"Only from the {senders.Count} observed sender(s){portText}.",
                senders.Count == 0 ? "No sender address was recorded." : ports && portList.Count == 0 ? "No local port was recorded."
                    : senders.Count > MaxStrictAddresses ? $"More than {MaxStrictAddresses} senders were seen." : null),
            Choice(ScopeLevel.Balanced, baseDraft with { DisplayName = Shorten($"{who} {proto} in{portText} from the local subnet"), RemoteAddresses = ["LocalSubnet"] },
                $"From the local subnet{portText}.",
                !allPrivate ? "Some senders were outside the local network." : ports && portList.Count == 0 ? "No local port was recorded." : null),
            Choice(ScopeLevel.Broad, baseDraft with { DisplayName = Shorten($"{who} {proto} in{portText} from anywhere") },
                $"From any address{portText}.", ports && portList.Count == 0 ? "No local port was recorded." : null),
        };
        var level = allPrivate && choices[1].Available ? ScopeLevel.Balanced : ScopeLevel.Strict;
        return new GeneratedRule
        {
            AppKey = app.Key, Title = $"{who}: {proto} in", Direction = RuleDirection.Inbound, Protocol = proto,
            Connections = flows.Sum(f => f.Count), Choices = choices, Recommended = level, IncludedByDefault = false,
            Reason = (level == ScopeLevel.Balanced ? "Every sender had a private address. The local subnet covers those on the same subnet; choose Strict for a sender behind a router or VPN." : "Senders came from outside the local network: allow only those seen.")
                     + $" Only for the {ProfileText(baseDraft.Profiles)} profile(s), where it was seen. Inbound is excluded until you have checked it on the Exposure page.",
        };
    }

    private static RuleDraft BaseDraft(ApplicationSummary app, RuleDirection direction, string proto, MachineFolders? folders) => new()
    {
        Id = StableId($"{app.Key}|{direction}|{proto}"),
        DisplayName = "",
        Description = $"Generated by the {ProductInfo.Name} ruleset builder from recorded traffic.",
        Direction = direction, Action = RuleAction.Allow, Program = PortableProgram(app.Program, folders), Service = app.Service,
        PackageSid = app.PackageSid, Protocol = proto,
    };

    private static RuleChoice Choice(ScopeLevel level, RuleDraft draft, string explanation, string? unavailable)
    {
        var problems = new List<string>();
        if (unavailable is not null) problems.Add(unavailable);
        problems.AddRange(RuleDraftValidator.Validate(draft).Where(p => p.IsError).Select(p => p.Text));
        return new RuleChoice(level, draft, explanation, problems);
    }

    /// <summary>Machine paths become variables the firewall service resolves, as in every export.</summary>
    private static string? PortableProgram(string? program, MachineFolders? folders) =>
        program is null ? null : Portability.Analyze(new RuleDraft { Id = new string('0', 32), DisplayName = "x", Program = program }, folders).Rule.Program;

    /// <summary>A rule ID derived from what the rule is for, so generating again does not create duplicates.</summary>
    public static string StableId(string seed) =>
        Convert.ToHexStringLower(SHA256.HashData(Encoding.UTF8.GetBytes(seed)))[..32];

    /// <summary>The profiles the traffic was seen on: a rule is not granted where the program never needed it.</summary>
    private static FirewallProfiles ProfilesSeen(IEnumerable<HistoryFlow> flows)
    {
        var seen = flows.Aggregate(FirewallProfiles.None, (acc, f) => acc | (f.Profile & FirewallProfiles.All));
        return seen == FirewallProfiles.None ? FirewallProfiles.All : seen;
    }

    private static string ProfileText(FirewallProfiles p) => p == FirewallProfiles.All ? "Domain, Private and Public" : p.ToString();

    private static string Who(ApplicationSummary app) =>
        app.Service is { Length: > 0 } s ? $"{Path.GetFileName(app.Program ?? "")} ({s})".Trim()
        : app.Program is not null ? Path.GetFileName(app.Program) : "App package";

    private static string Ports(List<int> ports) =>
        ports.Count <= 5 ? string.Join(", ", ports.Select(Num)) : $"{string.Join(", ", ports.Take(4).Select(Num))} and {ports.Count - 4} more";

    private static string Num(int n) => n.ToString(CultureInfo.InvariantCulture);

    private static string Shorten(string name) => name.Length <= 200 ? name : name[..200];

    internal static bool IsPrivate(IPAddress a)
    {
        if (IPAddress.IsLoopback(a)) return true;
        if (a.IsIPv4MappedToIPv6) a = a.MapToIPv4();
        if (a.AddressFamily == AddressFamily.InterNetwork)
        {
            var b = a.GetAddressBytes();
            return b[0] == 10 || (b[0] == 172 && b[1] is >= 16 and <= 31) || (b[0] == 192 && b[1] == 168) || (b[0] == 169 && b[1] == 254);
        }
        return a.IsIPv6LinkLocal || a.IsIPv6UniqueLocal;
    }
}
