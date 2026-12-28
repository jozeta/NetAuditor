using System.Collections.Immutable;
using System.Net;

namespace NetAuditor.Core.Firewall;

/// <summary>A connection to evaluate. Null fields are unknown, and conditions on them evaluate as Unknown.</summary>
public sealed record FlowQuery
{
    public required RuleDirection Direction { get; init; }
    /// <summary>The one profile of the interface the traffic uses.</summary>
    public required FirewallProfiles Profile { get; init; }
    /// <summary>IP protocol number (6 = TCP, 17 = UDP, 1 = ICMPv4, 58 = ICMPv6).</summary>
    public required int Protocol { get; init; }
    public int? LocalPort { get; init; }
    public int? RemotePort { get; init; }
    public IPAddress? LocalAddress { get; init; }
    public IPAddress? RemoteAddress { get; init; }
    /// <summary>Full program path, or null if unknown.</summary>
    public string? ProgramPath { get; init; }
    /// <summary>Service short name; empty string = not a service; null = unknown.</summary>
    public string? ServiceName { get; init; }
    /// <summary>Every service hosted in the same process, when known. Windows can tag a shared process's socket with
    /// either service (RpcSs and RpcEptMapper swap between boots), so a rule for one of the others is undecided.</summary>
    public IReadOnlyCollection<string> HostedServices { get; init; } = [];
    /// <summary>Package SID; empty string = not packaged; null = unknown.</summary>
    public string? PackageSid { get; init; }
    public InterfaceTypes? InterfaceType { get; init; }
    public string? InterfaceAlias { get; init; }
}

public enum Decision { Allow, Block, Unknown }

/// <summary>The rules that match a query (certain) and those that may match (a condition could not be decided), by action.</summary>
public sealed class RuleMatches
{
    private readonly List<FirewallRule> _yes = [];
    private readonly List<FirewallRule> _maybe = [];

    public void Add(FirewallRule rule, bool certain)
    {
        ArgumentNullException.ThrowIfNull(rule);
        (certain ? _yes : _maybe).Add(rule);
    }

    /// <summary>Every rule that matches or may match, whatever its action.</summary>
    public IEnumerable<FirewallRule> All => _yes.Concat(_maybe);

    public IEnumerable<FirewallRule> Yes(RuleAction action) => _yes.Where(r => r.Action == action);
    public IEnumerable<FirewallRule> Maybe(RuleAction action) => _maybe.Where(r => r.Action == action);

    /// <summary>This set without the rules <paramref name="drop"/> selects, plus every rule of <paramref name="more"/>.</summary>
    public RuleMatches With(RuleMatches more, Func<FirewallRule, bool> drop)
    {
        ArgumentNullException.ThrowIfNull(more);
        ArgumentNullException.ThrowIfNull(drop);
        var combined = new RuleMatches();
        foreach (var r in _yes.Where(r => !drop(r)).Concat(more._yes)) combined._yes.Add(r);
        foreach (var r in _maybe.Where(r => !drop(r)).Concat(more._maybe)) combined._maybe.Add(r);
        return combined;
    }
}

/// <summary>How a verdict was reached. Observed verdicts come from Windows events, not from here.</summary>
public enum EvaluationBasis { Evaluated, Unknown }

public sealed record Verdict(
    Decision Decision,
    EvaluationBasis Basis,
    ImmutableArray<FirewallRule> DecidingRules,
    ImmutableArray<FirewallRule> CandidateRules,
    ImmutableArray<string> Reasons);

/// <summary>
/// Evaluates a connection against the effective rules with Windows Firewall precedence:
/// authenticated bypass (AllowBypass, needs IPsec), then block rules, then allow rules, then the
/// profile default. A condition that cannot be decided is Unknown; the verdict is Unknown only
/// when the unknown could change the outcome.
/// </summary>
public sealed class RuleEvaluator
{
    private readonly ImmutableArray<(FirewallRule Rule, string? Program)> _rules;
    private readonly Dictionary<FirewallProfiles, FirewallProfileSettings> _profiles;
    private readonly Func<string, string?> _environment;

    public RuleEvaluator(IEnumerable<FirewallRule> rules, IEnumerable<FirewallProfileSettings> profiles, Func<string, string?> environment)
    {
        ArgumentNullException.ThrowIfNull(rules);
        ArgumentNullException.ThrowIfNull(profiles);
        _environment = environment ?? throw new ArgumentNullException(nameof(environment));
        _rules = [.. rules.Select(r => (r, ProgramPaths.Normalize(r.Program, environment)))];
        _profiles = profiles.ToDictionary(p => p.Profile);
    }

    public Verdict Evaluate(FlowQuery query)
    {
        ArgumentNullException.ThrowIfNull(query);
        return Decide(query, _profiles.GetValueOrDefault(query.Profile), Classify(query));
    }

    /// <summary>
    /// The first half of <see cref="Evaluate"/>: which rules match the query, which may match, and which do not.
    /// Kept apart so a replay can match a large rule set once and decide many times with a few added rules.
    /// </summary>
    public RuleMatches Classify(FlowQuery query)
    {
        ArgumentNullException.ThrowIfNull(query);
        var matches = new RuleMatches();
        if (!_profiles.TryGetValue(query.Profile, out var profile) || !profile.EffectiveEnabled) return matches;
        string? program = ProgramPaths.Normalize(query.ProgramPath, _environment);
        foreach (var (rule, ruleProgram) in _rules)
        {
            if (!Applies(rule, query, profile)) continue;
            switch (Matches(rule, ruleProgram, query, program))
            {
                case Match.Yes: matches.Add(rule, certain: true); break;
                case Match.Unknown: matches.Add(rule, certain: false); break;
            }
        }
        return matches;
    }

    /// <summary>
    /// The second half of <see cref="Evaluate"/>: Windows Firewall precedence over the matching rules, then the
    /// profile default. <paramref name="profile"/> null means the profile's settings are not known.
    /// </summary>
    public static Verdict Decide(FlowQuery query, FirewallProfileSettings? profile, RuleMatches matches)
    {
        ArgumentNullException.ThrowIfNull(query);
        ArgumentNullException.ThrowIfNull(matches);
        if (profile is null)
            return new Verdict(Decision.Unknown, EvaluationBasis.Unknown, [], [], [$"No settings for the {query.Profile} profile."]);

        if (!profile.EffectiveEnabled)
            return new Verdict(Decision.Allow, EvaluationBasis.Evaluated, [], [], [$"The firewall is off for the {query.Profile} profile: everything is allowed."]);

        // Interfaces can be excluded from a profile: their traffic is not filtered at all.
        if (!profile.DisabledInterfaceAliases.IsDefaultOrEmpty)
        {
            if (query.InterfaceAlias is { } alias && profile.DisabledInterfaceAliases.Contains(alias, StringComparer.OrdinalIgnoreCase))
                return new Verdict(Decision.Allow, EvaluationBasis.Evaluated, [], [], [$"The firewall is off for the network interface \"{alias}\" on the {query.Profile} profile: everything is allowed."]);
            var filtered = DecideFiltered(query, profile, matches);
            return query.InterfaceAlias is null && filtered.Decision == Decision.Block
                ? new Verdict(Decision.Unknown, EvaluationBasis.Unknown, filtered.DecidingRules, filtered.CandidateRules,
                    filtered.Reasons.Add($"The firewall is off for some network interfaces on the {query.Profile} profile, and the interface of this connection is not known."))
                : filtered;
        }
        return DecideFiltered(query, profile, matches);
    }

    private static Verdict DecideFiltered(FlowQuery query, FirewallProfileSettings profile, RuleMatches matches)
    {
        var reasons = ImmutableArray.CreateBuilder<string>();
        var yes = new Dictionary<RuleAction, List<FirewallRule>>
            { [RuleAction.AllowBypass] = [.. matches.Yes(RuleAction.AllowBypass)], [RuleAction.Block] = [.. matches.Yes(RuleAction.Block)], [RuleAction.Allow] = [.. matches.Yes(RuleAction.Allow)] };
        var maybe = new Dictionary<RuleAction, List<FirewallRule>>
            { [RuleAction.AllowBypass] = [.. matches.Maybe(RuleAction.AllowBypass)], [RuleAction.Block] = [.. matches.Maybe(RuleAction.Block)], [RuleAction.Allow] = [.. matches.Maybe(RuleAction.Allow)] };

        bool inboundAllowsIgnored = query.Direction == RuleDirection.Inbound && !profile.EffectiveAllowInboundRules;
        if (inboundAllowsIgnored)
        {
            reasons.Add("Inbound allow rules are ignored: the profile blocks all inbound connections.");
            yes[RuleAction.Allow].Clear(); maybe[RuleAction.Allow].Clear();
            yes[RuleAction.AllowBypass].Clear(); maybe[RuleAction.AllowBypass].Clear();
        }

        // "Block all incoming connections" blocks inbound whatever the default action says.
        DefaultAction fallback = inboundAllowsIgnored ? DefaultAction.Block
            : query.Direction == RuleDirection.Inbound ? profile.EffectiveInbound : profile.EffectiveOutbound;
        var defaultDecision = fallback == DefaultAction.Allow ? Decision.Allow : Decision.Block;
        var candidates = maybe.Values.SelectMany(r => r).ToImmutableArray();

        // 1. Authenticated bypass: whether it applies depends on IPsec authentication, which is not evaluated here.
        if (yes[RuleAction.AllowBypass].Count > 0)
            return new Verdict(Decision.Unknown, EvaluationBasis.Unknown, [.. yes[RuleAction.AllowBypass]], candidates,
                reasons.Append("An authenticated-bypass rule matches; it applies only to IPsec-authenticated traffic, which is not evaluated.").ToImmutableArray());

        bool bypassPossible = maybe[RuleAction.AllowBypass].Count > 0;

        // 2. Block rules. An undecided bypass rule could still override them.
        if (yes[RuleAction.Block].Count > 0)
        {
            if (!bypassPossible) return new Verdict(Decision.Block, EvaluationBasis.Evaluated, [.. yes[RuleAction.Block]], candidates, reasons.ToImmutable());
            reasons.Add("A block rule matches, but an authenticated-bypass rule may override it; its conditions could not be decided.");
            return new Verdict(Decision.Unknown, EvaluationBasis.Unknown, [.. yes[RuleAction.Block]], candidates, reasons.ToImmutable());
        }

        bool blockPossible = maybe[RuleAction.Block].Count > 0;

        // 3. Allow rules.
        if (yes[RuleAction.Allow].Count > 0)
        {
            if (!blockPossible) return new Verdict(Decision.Allow, EvaluationBasis.Evaluated, [.. yes[RuleAction.Allow]], candidates, reasons.ToImmutable());
            reasons.Add("An allow rule matches, but a block rule may also match; its conditions could not be decided.");
            return new Verdict(Decision.Unknown, EvaluationBasis.Unknown, [.. yes[RuleAction.Allow]], candidates, reasons.ToImmutable());
        }

        // 4. Profile default. Undecided rules matter only if they could lead somewhere else.
        reasons.Add($"No rule decides: the {query.Profile} profile default ({(fallback == DefaultAction.Allow ? "allow" : "block")}) applies.");
        bool allowPossible = maybe[RuleAction.Allow].Count > 0 || bypassPossible;
        bool couldDiffer = defaultDecision == Decision.Block ? allowPossible && !inboundAllowsIgnored : blockPossible;
        if (couldDiffer)
        {
            reasons.Add("Some rules may match; their conditions could not be decided.");
            return new Verdict(Decision.Unknown, EvaluationBasis.Unknown, [], candidates, reasons.ToImmutable());
        }
        return new Verdict(defaultDecision, EvaluationBasis.Evaluated, [], candidates, reasons.ToImmutable());
    }

    /// <summary>Whether the rule takes part at all for this profile and direction.</summary>
    private static bool Applies(FirewallRule rule, FlowQuery query, FirewallProfileSettings profile) =>
        rule.Enabled
        && rule.Direction == query.Direction
        && (rule.Profiles & query.Profile) != 0
        && !rule.IsReportedNotEnforced
        && !(rule.Origin.IsLocal() && !profile.EffectiveAllowLocalRules);

    /// <summary>All conditions of the rule against the query, three-valued.</summary>
    public static Match Matches(FirewallRule rule, string? ruleProgram, FlowQuery query, string? queryProgram)
    {
        ArgumentNullException.ThrowIfNull(rule);
        ArgumentNullException.ThrowIfNull(query);
        var m = Match.Yes;

        // Protocol and ports.
        if (rule.Unreadable.HasFlag(UnreadableParts.PortsAndProtocol)) m = Match.Unknown;
        else
        {
            if (!rule.Protocol.IsAny && rule.Protocol.Number != query.Protocol) return Match.No;
            if (rule.Protocol.HasPorts)
            {
                m = MatchLogic.And(m, Port(rule.LocalPorts, query.LocalPort));
                m = MatchLogic.And(m, Port(rule.RemotePorts, query.RemotePort));
            }
            if (!rule.IcmpTypes.IsDefaultOrEmpty && !rule.IcmpTypes.Contains("Any", StringComparer.OrdinalIgnoreCase)) m = MatchLogic.And(m, Match.Unknown);
        }
        if (m == Match.No) return m;

        // Addresses.
        if (rule.Unreadable.HasFlag(UnreadableParts.Addresses)) m = MatchLogic.And(m, Match.Unknown);
        else
        {
            m = MatchLogic.And(m, Address(rule.LocalAddresses, query.LocalAddress));
            m = MatchLogic.And(m, Address(rule.RemoteAddresses, query.RemoteAddress));
        }
        if (m == Match.No) return m;

        // Application, service, package.
        if (rule.Unreadable.HasFlag(UnreadableParts.Application)) m = MatchLogic.And(m, Match.Unknown);
        else
        {
            if (ruleProgram is not null)
                m = MatchLogic.And(m, ProgramPaths.Compare(ruleProgram, queryProgram));
            if (rule.Package is not null)
                m = MatchLogic.And(m, query.PackageSid is null ? Match.Unknown : MatchLogic.From(string.Equals(rule.Package, query.PackageSid, StringComparison.OrdinalIgnoreCase)));
        }
        if (rule.Unreadable.HasFlag(UnreadableParts.Service)) m = MatchLogic.And(m, Match.Unknown);
        else if (rule.Service is not null)
        {
            m = MatchLogic.And(m, query.ServiceName switch
            {
                null => Match.Unknown,
                "" => Match.No,
                var s when rule.Service == "*" || string.Equals(rule.Service, s, StringComparison.OrdinalIgnoreCase) => Match.Yes,
                _ => query.HostedServices.Contains(rule.Service, StringComparer.OrdinalIgnoreCase) ? Match.Unknown : Match.No,
            });
        }
        if (m == Match.No) return m;

        // Interfaces.
        if (rule.Unreadable.HasFlag(UnreadableParts.InterfaceTypes)) m = MatchLogic.And(m, Match.Unknown);
        else if (rule.InterfaceTypes != InterfaceTypes.Any)
            m = MatchLogic.And(m, query.InterfaceType is { } t ? MatchLogic.From((rule.InterfaceTypes & t) != 0) : Match.Unknown);
        if (rule.Unreadable.HasFlag(UnreadableParts.Interfaces)) m = MatchLogic.And(m, Match.Unknown);
        else if (!rule.Interfaces.IsDefaultOrEmpty)
            m = MatchLogic.And(m, query.InterfaceAlias is { } alias ? MatchLogic.From(rule.Interfaces.Contains(alias, StringComparer.OrdinalIgnoreCase)) : Match.Unknown);

        // Conditions this evaluator does not model: user owner, AppID tag, dynamic keywords, IPsec.
        if (rule.Owner is not null || rule.PolicyAppId is not null || !rule.RemoteDynamicKeywords.IsDefaultOrEmpty
            || !rule.SecurityConditions.IsDefaultOrEmpty || rule.Unreadable.HasFlag(UnreadableParts.Security))
            m = MatchLogic.And(m, Match.Unknown);
        return m;
    }

    private static Match Port(PortSet ports, int? port) =>
        ports.IsAny ? Match.Yes : port is { } p ? ports.Contains(p) : Match.Unknown;

    private static Match Address(AddressSet addresses, IPAddress? address) =>
        addresses.IsAny ? Match.Yes : address is null ? Match.Unknown : addresses.Contains(address);
}
