using System.Net;
using NetAuditor.Core.Firewall;

namespace NetAuditor.Core.Planning;

/// <summary>One observed connection, as the history preview needs it.</summary>
public sealed record HistoryFlow(
    string? Program, string? Service, RuleDirection Direction, int Protocol, IPAddress? RemoteAddress, int? RemotePort, int? LocalPort,
    FirewallProfiles Profile, string? PackageSid = null, long Count = 1, bool PathUnverified = false,
    string? Hostname = null, DateTime? FirstSeenUtc = null, DateTime? LastSeenUtc = null)
{
    /// <summary>
    /// Whether the collector could read which services the process hosted. Null for connections recorded before this was
    /// stored: then the program decides (a service host always hosts a service; another program was taken for none).
    /// </summary>
    public bool? ServiceKnown { get; init; }

    /// <summary>
    /// The service as the evaluator needs it: a name, "" for a program that is not a service, or null when not known.
    /// Several candidates are not a name either.
    /// </summary>
    public string? EvaluatedService =>
        Service is { Length: > 0 } s ? s.StartsWith(Processes.ServiceAttribution.AmbiguousPrefix, StringComparison.Ordinal) ? null : s
        : ServiceKnown == false || (Program is null && ServiceKnown is null) || Processes.ProcessServices.IsServiceHost(Program) ? null : "";
}

public enum DraftRelationKind
{
    /// <summary>An existing rule with the same action matches exactly the same traffic.</summary>
    Duplicate,
    /// <summary>An existing rule with the same action already matches all of this rule's traffic.</summary>
    AlreadyCovered,
    /// <summary>This rule would match all of an existing rule's traffic (same action): that rule becomes redundant.</summary>
    MakesRedundant,
    /// <summary>An existing block rule matches some of the same traffic: it wins, this allow rule does not apply there.</summary>
    BlockedBy,
    /// <summary>This block rule matches some traffic an existing allow rule allows: the block wins.</summary>
    Overrides,
}

public sealed record DraftRelation(string RuleId, string DisplayName, RuleOrigin Origin, DraftRelationKind Kind, bool Certain, string Text);

/// <summary>Connections per program. An event-only (unverified) path is counted apart from the same verified path.</summary>
public sealed record ProgramCount(string Program, long Connections, bool PathUnverified = false)
{
    public string Label => PathUnverified ? Program + " [unverified path]" : Program;
}

/// <summary>What the draft would have matched in the history: counts per program, and programs other than the intended one.</summary>
public sealed record DraftPreview(long Evaluated, long Matched, long Unknown, IReadOnlyList<ProgramCount> Programs, IReadOnlyList<ProgramCount> OtherPrograms);

/// <summary>Compares a draft with the existing rules and replays it over the recorded connections.</summary>
public static class DraftChecker
{
    public static IReadOnlyList<DraftRelation> Relations(RuleDraft draft, IEnumerable<FirewallRule> rules, Func<string, string?> environment)
    {
        ArgumentNullException.ThrowIfNull(draft);
        ArgumentNullException.ThrowIfNull(rules);
        var mine = RuleShape.Of(draft.ToFirewallRule(), environment);
        var list = new List<DraftRelation>();
        foreach (var rule in rules)
        {
            if (!rule.Enabled || rule.Direction != draft.Direction || rule.Id == draft.RuleName) continue;
            var other = RuleShape.Of(rule, environment);
            bool draftAllows = draft.Action == RuleAction.Allow;
            if (rule.IsAllow == draftAllows)
            {
                bool covers = RuleRelations.Covers(other, mine), covered = RuleRelations.Covers(mine, other);
                if (covers && covered) list.Add(new(rule.Id, rule.DisplayName, rule.Origin, DraftRelationKind.Duplicate, true, "matches exactly the same traffic."));
                else if (covers) list.Add(new(rule.Id, rule.DisplayName, rule.Origin, DraftRelationKind.AlreadyCovered, true, "already matches all traffic this rule would match."));
                else if (covered) list.Add(new(rule.Id, rule.DisplayName, rule.Origin, DraftRelationKind.MakesRedundant, true, "matches only traffic this rule would also match; it would become redundant."));
                continue;
            }
            var overlap = RuleRelations.Overlaps(other, mine);
            if (overlap == Match.No) continue;
            bool certain = overlap == Match.Yes;
            string maybe = certain ? "" : " (possibly: a condition could not be decided)";
            list.Add(draftAllows
                ? new(rule.Id, rule.DisplayName, rule.Origin, DraftRelationKind.BlockedBy, certain, $"is a block rule for some of the same traffic{maybe}. Block wins: this rule cannot allow that part.")
                : new(rule.Id, rule.DisplayName, rule.Origin, DraftRelationKind.Overrides, certain, $"allows some of the same traffic{maybe}. This block rule wins there."));
        }
        return list;
    }

    /// <param name="intendedProgram">The program the user started from; programs other than it are listed as affected.</param>
    public static DraftPreview Preview(RuleDraft draft, IEnumerable<HistoryFlow> flows, Func<string, string?> environment, string? intendedProgram = null)
    {
        ArgumentNullException.ThrowIfNull(draft);
        ArgumentNullException.ThrowIfNull(flows);
        var rule = draft.ToFirewallRule();
        string? ruleProgram = ProgramPaths.Normalize(rule.Program, environment);
        string? intended = ProgramPaths.Normalize(intendedProgram ?? draft.Program, environment);
        long evaluated = 0, matched = 0, unknown = 0;
        var perProgram = new Dictionary<(string Path, bool Unverified), (string Shown, long Count)>();
        foreach (var f in flows)
        {
            if (f.Direction != draft.Direction || (f.Profile & rule.Profiles) == 0) continue;
            evaluated += f.Count;
            var q = new FlowQuery
            {
                Direction = f.Direction, Profile = f.Profile, Protocol = f.Protocol, LocalPort = f.LocalPort, RemotePort = f.RemotePort,
                RemoteAddress = f.RemoteAddress, ProgramPath = f.Program, ServiceName = f.EvaluatedService, PackageSid = f.PackageSid,
            };
            string? program = ProgramPaths.Normalize(f.Program, environment);
            switch (RuleEvaluator.Matches(rule, ruleProgram, q, program))
            {
                case Match.Yes:
                    matched += f.Count;
                    var key = (program ?? "", f.PathUnverified || f.Program is null);
                    perProgram[key] = (f.Program ?? "(unknown program)", perProgram.GetValueOrDefault(key).Count + f.Count);
                    break;
                case Match.Unknown: unknown += f.Count; break;
            }
        }
        var programs = perProgram.OrderByDescending(kv => kv.Value.Count)
            .Select(kv => (kv.Key, Count: new ProgramCount(kv.Value.Shown, kv.Value.Count, kv.Key.Unverified))).ToList();
        // An event-only path is never "the intended program": its identity is not verified.
        return new DraftPreview(evaluated, matched, unknown, [.. programs.Select(p => p.Count)],
            [.. programs.Where(p => intended is null || p.Key.Path != intended || p.Key.Unverified).Select(p => p.Count)]);
    }
}
