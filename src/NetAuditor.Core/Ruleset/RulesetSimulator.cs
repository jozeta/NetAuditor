using System.Collections.Immutable;
using NetAuditor.Core.Firewall;
using NetAuditor.Core.Planning;

namespace NetAuditor.Core.Ruleset;

/// <summary>A planned default action for one profile and direction.</summary>
public sealed record PlannedDefault(FirewallProfiles Profile, RuleDirection Direction, DefaultAction Action);

/// <summary>The planned configuration: new rules, rules switched off or on, and default actions. Nothing is applied by building it.</summary>
public sealed record RulesetPlan
{
    public List<RuleDraft> NewRules { get; init; } = [];
    public List<string> DisableRuleIds { get; init; } = [];
    public List<string> EnableRuleIds { get; init; } = [];
    public List<PlannedDefault> Defaults { get; init; } = [];

    /// <summary>The effective rules once the plan is applied.</summary>
    public ImmutableArray<FirewallRule> ApplyTo(IEnumerable<FirewallRule> rules)
    {
        var disable = new HashSet<string>(DisableRuleIds, StringComparer.OrdinalIgnoreCase);
        var enable = new HashSet<string>(EnableRuleIds, StringComparer.OrdinalIgnoreCase);
        var newIds = new HashSet<string>(NewRules.Select(d => d.RuleName), StringComparer.OrdinalIgnoreCase);
        return
        [
            .. rules.Where(r => !newIds.Contains(r.Id)).Select(r =>
                // Only local rules can be switched here; central ones stay as they are.
                !r.Origin.IsLocal() ? r
                : disable.Contains(r.Id) ? r with { Enabled = false }
                : enable.Contains(r.Id) ? r with { Enabled = true }
                : r),
            .. NewRules.Select(d => d.ToFirewallRule()),
        ];
    }

    /// <summary>The profile settings once the plan is applied. An inbound Allow is never planned.</summary>
    public ImmutableArray<FirewallProfileSettings> ApplyTo(IEnumerable<FirewallProfileSettings> profiles) =>
    [
        .. profiles.Select(p =>
        {
            foreach (var d in Defaults.Where(d => d.Profile == p.Profile))
            {
                if (d.Direction == RuleDirection.Outbound) p = p with { DefaultOutboundAction = d.Action };
                else if (d.Action == DefaultAction.Block) p = p with { DefaultInboundAction = DefaultAction.Block };
            }
            return p;
        }),
    ];
}

/// <summary>One program's recorded connections, evaluated against today's and the planned configuration.</summary>
public sealed record SimulationRow(
    string Program,
    bool PathUnverified,
    string? Service,
    long Connections,
    long AllowedNow,
    long BlockedNow,
    long UnknownNow,
    long AllowedPlanned,
    long BlockedPlanned,
    long UnknownPlanned,
    /// <summary>Examples of what was allowed today and would be blocked, e.g. "TCP 203.0.113.5:443".</summary>
    List<string> NewlyBlocked);

public sealed record SimulationResult(
    long Connections,
    long AllowedNow,
    long BlockedNow,
    long UnknownNow,
    long AllowedPlanned,
    long BlockedPlanned,
    long UnknownPlanned,
    List<SimulationRow> Programs,
    List<string> Notes);

/// <summary>
/// Replays the recorded history against the planned configuration and compares it with today's (prompt §8 step 5).
/// The verdicts are Evaluated, not Observed: they come from the rule model, with Unknown where a condition cannot be decided.
/// </summary>
public static class RulesetSimulator
{
    public const int MaxExamples = 5;

    public static SimulationResult Simulate(
        IReadOnlyCollection<FirewallRule> rules,
        IReadOnlyCollection<FirewallProfileSettings> profiles,
        RulesetPlan plan,
        IEnumerable<HistoryFlow> flows,
        Func<string, string?> environment)
    {
        ArgumentNullException.ThrowIfNull(plan);
        ArgumentNullException.ThrowIfNull(flows);
        var now = new RuleEvaluator(rules, profiles, environment);
        var planned = new RuleEvaluator(plan.ApplyTo(rules), plan.ApplyTo(profiles), environment);
        var rows = new Dictionary<string, Acc>(StringComparer.Ordinal);
        var total = new Acc("", false, null);
        foreach (var f in flows)
        {
            var q = new FlowQuery
            {
                Direction = f.Direction, Profile = f.Profile, Protocol = f.Protocol, LocalPort = f.LocalPort, RemotePort = f.RemotePort,
                RemoteAddress = f.RemoteAddress, ProgramPath = f.Program, ServiceName = ServiceOf(f), PackageSid = f.PackageSid,
            };
            var before = now.Evaluate(q).Decision;
            var after = planned.Evaluate(q).Decision;
            string key = ApplicationReview.KeyOf(f);
            if (!rows.TryGetValue(key, out var acc))
                rows[key] = acc = new Acc(f.Program ?? "(unknown program)", f.PathUnverified || f.Program is null, f.Service);
            foreach (var a in new[] { acc, total })
            {
                a.Add(f.Count, before, after);
            }
            if (before == Decision.Allow && after == Decision.Block && acc.Examples.Count < MaxExamples)
                acc.Examples.Add($"{ApplicationReview.ProtocolName(f.Protocol)} {(f.Direction == RuleDirection.Outbound ? "to" : "from")} {f.Hostname ?? f.RemoteAddress?.ToString() ?? "?"}"
                    + (f.Direction == RuleDirection.Outbound ? f.RemotePort is { } rp ? $":{rp}" : "" : f.LocalPort is { } lp ? $" on local port {lp}" : ""));
        }
        var notes = new List<string>
        {
            "Verdicts are evaluated from the rules (Evaluated), not observed: Windows has not decided these connections under the plan.",
            "Traffic the computer did not produce during the observation period is not in the replay.",
        };
        return new SimulationResult(total.Connections, total.AllowedNow, total.BlockedNow, total.UnknownNow, total.AllowedPlanned, total.BlockedPlanned, total.UnknownPlanned,
            [.. rows.Values.Select(a => a.ToRow()).OrderByDescending(r => r.BlockedPlanned - r.BlockedNow).ThenByDescending(r => r.Connections)], notes);
    }

    /// <summary>
    /// The collector attributes services to every service process. No service on a svchost connection means the
    /// attribution failed (unknown); on any other program it means the program is not a service.
    /// </summary>
    private static string? ServiceOf(HistoryFlow f) =>
        f.Service is { Length: > 0 } s ? s
        : f.Program is not null && Path.GetFileName(f.Program).Equals("svchost.exe", StringComparison.OrdinalIgnoreCase) ? null
        : f.Program is null ? null : "";

    private sealed class Acc(string program, bool unverified, string? service)
    {
        public long Connections, AllowedNow, BlockedNow, UnknownNow, AllowedPlanned, BlockedPlanned, UnknownPlanned;
        public List<string> Examples { get; } = [];

        public void Add(long n, Decision before, Decision after)
        {
            Connections += n;
            switch (before) { case Decision.Allow: AllowedNow += n; break; case Decision.Block: BlockedNow += n; break; default: UnknownNow += n; break; }
            switch (after) { case Decision.Allow: AllowedPlanned += n; break; case Decision.Block: BlockedPlanned += n; break; default: UnknownPlanned += n; break; }
        }

        public SimulationRow ToRow() => new(program, unverified, service, Connections, AllowedNow, BlockedNow, UnknownNow, AllowedPlanned, BlockedPlanned, UnknownPlanned, Examples);
    }
}
