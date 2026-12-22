using NetAuditor.Core.Firewall;
using NetAuditor.Core.Planning;
using NetAuditor.Core.Ruleset;

namespace NetAuditor.Core.Builder;

/// <summary>
/// Replays the recorded connections against today's configuration and against the rules-builder plan, per app,
/// per rule and per scope (internet, local network). The verdicts are Evaluated: Windows has not decided these
/// connections under the plan, and traffic that did not happen during the observation period is not in the replay.
/// </summary>
public static class BuilderSimulator
{
    public const int MaxExamples = 5;

    /// <summary>One-off replay; to replay many plans against the same history, keep a <see cref="BuilderReplay"/>.</summary>
    public static BuilderEffect Simulate(
        IReadOnlyCollection<FirewallRule> rules,
        IReadOnlyCollection<FirewallProfileSettings> profiles,
        BuilderPlan plan,
        IEnumerable<HistoryFlow> flows,
        Func<string, string?> environment) =>
        new BuilderReplay(rules, profiles, flows, environment).Simulate(plan);
}

/// <summary>
/// The recorded history matched once against today's rules, so that each change in the rules builder only has to
/// match the plan's few rules and decide again. Distinct connections are grouped (same query, same app), which
/// keeps a replay over a large history fast enough to follow every click. Immutable once built: thread-safe.
/// </summary>
public sealed class BuilderReplay
{
    public const int MaxAppsPerRule = 20;

    private readonly IReadOnlyCollection<FirewallProfileSettings> _profiles;
    private readonly IReadOnlyCollection<FirewallRule> _rules;
    private readonly Func<string, string?> _environment;
    private readonly List<Case> _cases = [];

    /// <summary>Distinct (connection, app) pairs in the history.</summary>
    public int Cases => _cases.Count;

    public BuilderReplay(
        IReadOnlyCollection<FirewallRule> rules,
        IReadOnlyCollection<FirewallProfileSettings> profiles,
        IEnumerable<HistoryFlow> flows,
        Func<string, string?> environment)
    {
        ArgumentNullException.ThrowIfNull(rules);
        ArgumentNullException.ThrowIfNull(flows);
        _profiles = profiles ?? throw new ArgumentNullException(nameof(profiles));
        _rules = rules;
        _environment = environment ?? throw new ArgumentNullException(nameof(environment));
        var today = new RuleEvaluator(rules, profiles, environment);
        var byProfile = profiles.ToDictionary(p => p.Profile);
        var index = new Dictionary<(FlowQuery, string), Case>();
        foreach (var f in flows)
        {
            var q = new FlowQuery
            {
                Direction = f.Direction, Profile = f.Profile, Protocol = f.Protocol, LocalPort = f.LocalPort, RemotePort = f.RemotePort,
                RemoteAddress = f.RemoteAddress, ProgramPath = f.Program, ServiceName = ServiceOf(f), PackageSid = f.PackageSid,
            };
            string key = ApplicationReview.KeyOf(f);
            if (!index.TryGetValue((q, key), out var c))
            {
                var matches = today.Classify(q);
                c = new Case(q, key, Label(f), f.Program, f.RemoteAddress is null ? null : BuilderInventory.ScopeOf(f.RemoteAddress), Example(f),
                    matches, RuleEvaluator.Decide(q, byProfile.GetValueOrDefault(q.Profile), matches).Decision);
                index[(q, key)] = c;
                _cases.Add(c);
            }
            c.Count += f.Count;
        }
    }

    /// <summary>
    /// Today's enabled rules with what they decide and match in the history, busiest first. The basis is
    /// Evaluated, like the replay itself. <paramref name="createdByApp"/> tells the app's own rules apart.
    /// </summary>
    public List<BuilderExistingRule> ExistingRules(Func<FirewallRule, bool> createdByApp)
    {
        ArgumentNullException.ThrowIfNull(createdByApp);
        var byProfile = _profiles.ToDictionary(p => p.Profile);
        var decides = new Dictionary<string, long>(StringComparer.OrdinalIgnoreCase);
        var matches = new Dictionary<string, long>(StringComparer.OrdinalIgnoreCase);
        var apps = new Dictionary<string, HashSet<string>>(StringComparer.OrdinalIgnoreCase);
        foreach (var c in _cases)
        {
            var verdict = RuleEvaluator.Decide(c.Query, byProfile.GetValueOrDefault(c.Query.Profile), c.Today);
            foreach (var id in verdict.DecidingRules.Select(r => r.Id).Distinct(StringComparer.OrdinalIgnoreCase)) decides[id] = decides.GetValueOrDefault(id) + c.Count;
            foreach (var id in c.Today.All.Select(r => r.Id).Distinct(StringComparer.OrdinalIgnoreCase))
            {
                matches[id] = matches.GetValueOrDefault(id) + c.Count;
                if (!apps.TryGetValue(id, out var set)) apps[id] = set = new HashSet<string>(StringComparer.Ordinal);
                if (set.Count < MaxAppsPerRule) set.Add(c.AppKey);
            }
        }
        return
        [
            .. _rules.Where(r => r.Enabled)
                .Select(r => new BuilderExistingRule(r.Id, r.DisplayName, Assessment.RuleText.Describe(r), r.Action, r.Direction, r.Program, r.Service, r.Origin,
                    r.Origin.IsLocal(), createdByApp(r), decides.GetValueOrDefault(r.Id), matches.GetValueOrDefault(r.Id), [.. apps.GetValueOrDefault(r.Id) ?? []]))
                .OrderByDescending(r => r.DecidesToday).ThenByDescending(r => r.MatchesToday).ThenBy(r => r.DisplayName, StringComparer.CurrentCulture),
        ];
    }

    public BuilderEffect Simulate(BuilderPlan plan)
    {
        ArgumentNullException.ThrowIfNull(plan);
        var ruleset = BuilderPlanner.ToRulesetPlan(plan);
        // Firewall rule name → builder rule, so a split TCP/UDP pair is credited to the one rule the user made.
        var owner = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        foreach (var rule in plan.Rules.Where(r => r.Enabled))
            foreach (var draft in BuilderPlanner.ToDrafts(rule)) owner[draft.RuleName] = rule.Id;
        // A plan rule replaces an existing rule with the same name (a plan that was already applied once), and a
        // local rule the plan turns off no longer takes part. Central (GPO, MDM) rules stay, as in RulesetPlan.ApplyTo.
        var turnedOff = new HashSet<string>(plan.TurnOffRuleIds.IsDefault ? [] : plan.TurnOffRuleIds, StringComparer.OrdinalIgnoreCase);
        bool Replaced(FirewallRule r) => owner.ContainsKey(r.Id) || (turnedOff.Contains(r.Id) && r.Origin.IsLocal());

        var plannedProfiles = ruleset.ApplyTo(_profiles).ToDictionary(p => p.Profile);
        var added = new RuleEvaluator(ruleset.NewRules.Select(d => d.ToFirewallRule()), plannedProfiles.Values, _environment);
        var apps = new Dictionary<string, AppAcc>(StringComparer.Ordinal);
        var total = new AppAcc("", "", null);
        var decides = new Dictionary<string, long>(StringComparer.Ordinal);
        var matches = new Dictionary<string, long>(StringComparer.Ordinal);

        foreach (var c in _cases)
        {
            var ours = added.Classify(c.Query);
            var verdict = RuleEvaluator.Decide(c.Query, plannedProfiles.GetValueOrDefault(c.Query.Profile), c.Today.With(ours, Replaced));
            var before = c.Now;
            var after = verdict.Decision;
            if (!apps.TryGetValue(c.AppKey, out var acc)) apps[c.AppKey] = acc = new AppAcc(c.AppKey, c.Label, c.Program);
            acc.Add(c.Count, before, after, c.Scope);
            total.Add(c.Count, before, after, c.Scope);
            if (before == Decision.Allow && after == Decision.Block && acc.BlockedExamples.Count < BuilderSimulator.MaxExamples) acc.BlockedExamples.Add(c.Example);
            if (before == Decision.Block && after == Decision.Allow && acc.AllowedExamples.Count < BuilderSimulator.MaxExamples) acc.AllowedExamples.Add(c.Example);
            Credit(verdict.DecidingRules, decides, c.Count);
            // Matches counts every connection the rule applies to, also where another rule (a block) wins.
            Credit(ours.All, matches, c.Count);
        }

        void Credit(IEnumerable<FirewallRule> credited, Dictionary<string, long> into, long count)
        {
            foreach (var id in credited.Select(r => owner.GetValueOrDefault(r.Id)).OfType<string>().Distinct(StringComparer.Ordinal))
                into[id] = into.GetValueOrDefault(id) + count;
        }

        return new BuilderEffect
        {
            Connections = total.Connections, AllowedNow = total.AllowedNow, BlockedNow = total.BlockedNow, UnknownNow = total.UnknownNow,
            AllowedPlanned = total.AllowedPlanned, BlockedPlanned = total.BlockedPlanned, UnknownPlanned = total.UnknownPlanned,
            NewlyBlocked = total.NewlyBlocked, NewlyAllowed = total.NewlyAllowed,
            Internet = total.Internet.ToCounts(), Local = total.Local.ToCounts(),
            Apps = [.. apps.Values.Select(a => a.ToEffect()).OrderByDescending(a => a.NewlyBlocked).ThenByDescending(a => a.Connections).ThenBy(a => a.Key, StringComparer.Ordinal)],
            Rules = [.. plan.Rules.Where(r => r.Enabled).Select(r => new BuilderRuleEffect(r.Id, decides.GetValueOrDefault(r.Id), matches.GetValueOrDefault(r.Id)))],
            Notes =
            [
                "Verdicts are evaluated from the rules (Evaluated), not observed: Windows has not decided these connections under the plan.",
                "Traffic the computer did not produce during the observation period is not in the replay.",
                "Connections within this computer (loopback) are not filtered by Windows Firewall and are left out of the internet and local-network counts.",
            ],
        };
    }

    private sealed class Case(FlowQuery query, string appKey, string label, string? program, BuilderScope? scope, string example, RuleMatches today, Decision now)
    {
        public FlowQuery Query { get; } = query;
        public string AppKey { get; } = appKey;
        public string Label { get; } = label;
        public string? Program { get; } = program;
        public BuilderScope? Scope { get; } = scope;
        public string Example { get; } = example;
        public RuleMatches Today { get; } = today;
        public Decision Now { get; } = now;
        public long Count { get; set; }
    }

    private static string Label(HistoryFlow f) =>
        (f.Program is null ? "(unknown program)" : Path.GetFileName(f.Program))
        + (f.Service is { Length: > 0 } s ? $" ({s})" : "")
        + (f.PathUnverified ? " [unverified path]" : "");

    private static string Example(HistoryFlow f)
    {
        string protocol = ApplicationReview.ProtocolName(f.Protocol);
        string remote = f.Hostname ?? f.RemoteAddress?.ToString() ?? "?";
        return f.Direction == RuleDirection.Outbound
            ? $"{protocol} to {remote}{(f.RemotePort is { } p ? $":{p}" : "")}"
            : $"{protocol} from {remote}{(f.LocalPort is { } lp ? $" on local port {lp}" : "")}";
    }

    /// <summary>As in <see cref="RulesetSimulator"/>: no service on a svchost connection means the attribution failed.</summary>
    private static string? ServiceOf(HistoryFlow f) =>
        f.Service is { Length: > 0 } s ? s
        : f.Program is not null && Path.GetFileName(f.Program).Equals("svchost.exe", StringComparison.OrdinalIgnoreCase) ? null
        : f.Program is null ? null : "";

    private sealed class ScopeAcc
    {
        public long Allowed, Blocked, Unknown;
        public void Add(Decision d, long n) { if (d == Decision.Allow) Allowed += n; else if (d == Decision.Block) Blocked += n; else Unknown += n; }
        public VerdictCounts ToCounts() => new(Allowed, Blocked, Unknown);
    }

    private sealed class AppAcc(string key, string label, string? program)
    {
        public long Connections, AllowedNow, BlockedNow, UnknownNow, AllowedPlanned, BlockedPlanned, UnknownPlanned, NewlyBlocked, NewlyAllowed;
        public ScopeAcc Internet { get; } = new();
        public ScopeAcc Local { get; } = new();
        public List<string> BlockedExamples { get; } = [];
        public List<string> AllowedExamples { get; } = [];

        public void Add(long n, Decision before, Decision after, BuilderScope? scope)
        {
            Connections += n;
            if (before == Decision.Allow) AllowedNow += n; else if (before == Decision.Block) BlockedNow += n; else UnknownNow += n;
            if (after == Decision.Allow) AllowedPlanned += n; else if (after == Decision.Block) BlockedPlanned += n; else UnknownPlanned += n;
            if (before == Decision.Allow && after == Decision.Block) NewlyBlocked += n;
            if (before == Decision.Block && after == Decision.Allow) NewlyAllowed += n;
            if (scope == BuilderScope.Internet) Internet.Add(after, n);
            else if (scope == BuilderScope.LocalNetwork) Local.Add(after, n);
        }

        public BuilderAppEffect ToEffect() => new()
        {
            Key = key, Label = label, Program = program, Connections = Connections,
            AllowedNow = AllowedNow, BlockedNow = BlockedNow, UnknownNow = UnknownNow,
            AllowedPlanned = AllowedPlanned, BlockedPlanned = BlockedPlanned, UnknownPlanned = UnknownPlanned,
            NewlyBlocked = NewlyBlocked, NewlyAllowed = NewlyAllowed, NewlyBlockedExamples = BlockedExamples, NewlyAllowedExamples = AllowedExamples,
            Internet = Internet.ToCounts(), Local = Local.ToCounts(),
            Status = UnknownPlanned == Connections ? BuilderAppStatus.Unknown
                : BlockedPlanned == 0 && UnknownPlanned == 0 ? BuilderAppStatus.Allowed
                : AllowedPlanned == 0 && UnknownPlanned == 0 ? BuilderAppStatus.Blocked
                : BuilderAppStatus.Partly,
        };
    }
}
