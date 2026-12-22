using System.Collections.Immutable;

namespace NetAuditor.Core.Firewall;

public enum RelationKind
{
    /// <summary>Matches exactly the same connections as another rule with the same action.</summary>
    Duplicate,
    /// <summary>Every connection it matches is matched by a broader rule with the same action.</summary>
    CoveredBy,
    /// <summary>An allow rule whose every connection is blocked by a block rule: it has no effect.</summary>
    FullyOverriddenByBlock,
    /// <summary>An allow rule part of whose connections a block rule blocks.</summary>
    PartlyOverriddenByBlock,
    /// <summary>Rules identical except in one condition: one rule with the union would allow exactly the same.</summary>
    Mergeable,
}

/// <summary>A proven relation between rules. <see cref="Others"/> names the rules that cause it.</summary>
public sealed record RuleRelation(RelationKind Kind, FirewallRule Rule, ImmutableArray<FirewallRule> Others, string Explanation);

/// <summary>
/// Finds redundant rules (duplicates, covered rules, mergeable groups) and block/allow conflicts
/// among the rules that are enabled and enforced. Each relation is proven by <see cref="RuleRelations"/>.
/// </summary>
public static class RuleSetAnalyzer
{
    public static ImmutableArray<RuleRelation> Analyze(IEnumerable<FirewallRule> rules, Func<string, string?> environment)
    {
        ArgumentNullException.ThrowIfNull(rules);
        var active = rules.Where(r => r.Enabled && !r.IsReportedNotEnforced && r.Action != RuleAction.AllowBypass)
                          .Select(r => RuleShape.Of(r, environment)).ToList();
        var result = ImmutableArray.CreateBuilder<RuleRelation>();

        foreach (var direction in active.GroupBy(s => s.Rule.Direction))
        {
            var allows = direction.Where(s => s.Rule.Action == RuleAction.Allow).ToList();
            var blocks = direction.Where(s => s.Rule.Action == RuleAction.Block).ToList();
            Redundancy(allows, result);
            Redundancy(blocks, result);
            Conflicts(allows, blocks, result);
            Mergeable(allows, result);
            Mergeable(blocks, result);
        }
        return result.ToImmutable();
    }

    private static void Redundancy(List<RuleShape> sameAction, ImmutableArray<RuleRelation>.Builder result)
    {
        var reported = new HashSet<string>(StringComparer.Ordinal);
        foreach (var narrow in sameAction)
        {
            foreach (var broad in Candidates(sameAction, narrow))
            {
                if (!RuleRelations.Covers(broad, narrow)) continue;
                bool mutual = RuleRelations.Covers(narrow, broad);
                if (mutual)
                {
                    // Report a duplicate pair once: the rule that sorts later is the redundant one,
                    // preferring to keep policy rules (which cannot be changed locally anyway).
                    if (Keep(narrow, broad)) continue;
                    if (reported.Add($"D|{narrow.Rule.Id}"))
                        result.Add(new RuleRelation(RelationKind.Duplicate, narrow.Rule, [broad.Rule],
                            $"Matches exactly the same connections as '{broad.Rule.DisplayName}', with the same action."));
                }
                else if (reported.Add($"C|{narrow.Rule.Id}"))
                {
                    result.Add(new RuleRelation(RelationKind.CoveredBy, narrow.Rule, [broad.Rule],
                        $"Every connection it {Verb(narrow.Rule)}s is already {Verb(broad.Rule)}ed by the broader rule '{broad.Rule.DisplayName}'. " +
                        "If traffic shows the narrow rule is enough, keep the narrow rule and narrow or remove the broad one."));
                }
                break;
            }
        }
    }

    private static void Conflicts(List<RuleShape> allows, List<RuleShape> blocks, ImmutableArray<RuleRelation>.Builder result)
    {
        foreach (var allow in allows)
        {
            var full = blocks.FirstOrDefault(b => RuleRelations.Covers(b, allow));
            if (full is not null)
            {
                result.Add(new RuleRelation(RelationKind.FullyOverriddenByBlock, allow.Rule, [full.Rule],
                    $"Has no effect: block rules take precedence, and '{full.Rule.DisplayName}' blocks every connection this rule allows."));
                continue;
            }
            var partial = blocks.Where(b => RuleRelations.Overlaps(b, allow) == Match.Yes).Select(b => b.Rule).ToImmutableArray();
            if (!partial.IsEmpty)
                result.Add(new RuleRelation(RelationKind.PartlyOverriddenByBlock, allow.Rule, partial,
                    $"Part of what it allows is blocked by {string.Join(", ", partial.Select(p => $"'{p.DisplayName}'"))}: block rules take precedence."));
        }
    }

    /// <summary>
    /// Groups rules that are identical except in exactly one list-valued condition (ports or
    /// addresses). One rule with the union of that condition matches exactly the union of the group.
    /// </summary>
    private static void Mergeable(List<RuleShape> sameAction, ImmutableArray<RuleRelation>.Builder result)
    {
        foreach (var dimension in Enum.GetValues<MergeDimension>())
        {
            foreach (var group in sameAction.Where(s => s.Rule.Unreadable == UnreadableParts.None && !s.Rule.HasHiddenConditions)
                                            .GroupBy(s => Signature(s, dimension)).Where(g => g.Count() > 1))
            {
                var members = group.ToList();
                // Skip groups where one member already covers another: that is reported as redundancy.
                if (members.Any(a => members.Any(b => !ReferenceEquals(a, b) && RuleRelations.Covers(a, b)))) continue;
                var first = members[0].Rule;
                result.Add(new RuleRelation(RelationKind.Mergeable, first, [.. members.Skip(1).Select(m => m.Rule)],
                    $"{members.Count} rules differ only in {Describe(dimension)}; one rule with {Describe(dimension)} {Union(members, dimension)} would allow exactly the same."));
            }
        }
    }

    private enum MergeDimension { LocalPorts, RemotePorts, RemoteAddresses, LocalAddresses }

    private static string Describe(MergeDimension d) => d switch
    {
        MergeDimension.LocalPorts => "local ports",
        MergeDimension.RemotePorts => "remote ports",
        MergeDimension.RemoteAddresses => "remote addresses",
        _ => "local addresses",
    };

    private static string Union(List<RuleShape> members, MergeDimension d) => d switch
    {
        MergeDimension.LocalPorts => members.Select(m => m.Rule.LocalPorts).Aggregate((a, b) => a.Union(b)).ToString(),
        MergeDimension.RemotePorts => members.Select(m => m.Rule.RemotePorts).Aggregate((a, b) => a.Union(b)).ToString(),
        MergeDimension.RemoteAddresses => members.Select(m => m.Rule.RemoteAddresses).Aggregate((a, b) => a.Union(b)).ToString(),
        _ => members.Select(m => m.Rule.LocalAddresses).Aggregate((a, b) => a.Union(b)).ToString(),
    };

    /// <summary>Every condition except <paramref name="skip"/>, so equal signatures differ only there.</summary>
    private static string Signature(RuleShape s, MergeDimension skip)
    {
        var r = s.Rule;
        bool ports = r.Protocol.HasPorts;
        if (!ports && skip is MergeDimension.LocalPorts or MergeDimension.RemotePorts) return $"noports|{r.Id}"; // never groups
        return string.Join("|",
            r.Direction, r.Action, r.Profiles, r.Protocol, s.Program, r.Package?.ToUpperInvariant(), r.Service?.ToUpperInvariant(),
            skip == MergeDimension.LocalPorts ? "*" : r.LocalPorts.ToString(),
            skip == MergeDimension.RemotePorts ? "*" : r.RemotePorts.ToString(),
            skip == MergeDimension.RemoteAddresses ? "*" : r.RemoteAddresses.ToString(),
            skip == MergeDimension.LocalAddresses ? "*" : r.LocalAddresses.ToString(),
            r.InterfaceTypes, string.Join(",", r.Interfaces.Order()), r.EdgeTraversal, string.Join(",", r.IcmpTypes.Order()),
            r.Owner, r.PolicyAppId, string.Join(",", r.RemoteDynamicKeywords.Order()), string.Join(",", r.SecurityConditions.Order()));
    }

    /// <summary>Rules that could cover <paramref name="narrow"/>: a cheap pre-filter on the program condition.</summary>
    private static IEnumerable<RuleShape> Candidates(List<RuleShape> rules, RuleShape narrow) =>
        rules.Where(b => !ReferenceEquals(b, narrow) && (b.Program is null || b.Program == narrow.Program));

    /// <summary>For duplicates: true if <paramref name="a"/> is the one to keep rather than <paramref name="b"/>.</summary>
    private static bool Keep(RuleShape a, RuleShape b)
    {
        bool aPolicy = a.Rule.Origin.IsPolicy(), bPolicy = b.Rule.Origin.IsPolicy();
        if (aPolicy != bPolicy) return aPolicy;
        return string.CompareOrdinal(a.Rule.Id, b.Rule.Id) < 0;
    }

    private static string Verb(FirewallRule r) => r.Action == RuleAction.Block ? "block" : "allow";
}
