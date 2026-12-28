using NetAuditor.Core.Firewall;
using NetAuditor.Core.Ruleset;

namespace NetAuditor.Core.Review;

public enum CleanupGroup
{
    /// <summary>Another rule already does all of what this one does, or a block rule cancels it.</summary>
    Redundant,
    /// <summary>No matching traffic for long enough to suggest disabling it.</summary>
    Unused,
    /// <summary>Allows much more than was used. It usually needs a narrower rule first.</summary>
    Broad,
}

/// <param name="ReliesOnRuleId">The rule that makes this one redundant and has to stay on; turning off both changes what is allowed.</param>
/// <param name="Suggested">Selected from the start: disabling it should change nothing that was observed.</param>
public sealed record CleanupCandidate(
    string RuleId, string DisplayName, RuleDirection Direction, CleanupGroup Group, string Reason, bool Suggested, string? Warning = null, string? ReliesOnRuleId = null);

/// <param name="CentralCount">Rules from Group Policy or MDM that would qualify, but only the administrator can change.</param>
public sealed record CleanupPlan(DateTime RulesReadUtc, List<CleanupCandidate> Candidates, int CentralCount, bool Truncated);

/// <summary>
/// Lists local rules worth disabling, each once and with its reason. It only ever suggests disabling, never deleting:
/// a disabled rule can be switched on again in one step.
/// </summary>
public static class CleanupPlanner
{
    /// <summary>One change set holds at most this many operations.</summary>
    public const int MaxCandidates = Changes.ChangeSetValidator.MaxOperations;

    public static CleanupPlan Build(
        IReadOnlyCollection<FirewallRule> rules, IReadOnlyDictionary<string, RuleUseFacts> usage,
        IReadOnlySet<string> essentialRuleIds, IEnumerable<ExistingRuleRecommendation> advice, Func<string, string?> environment, DateTime rulesReadUtc)
    {
        ArgumentNullException.ThrowIfNull(rules);
        ArgumentNullException.ThrowIfNull(usage);
        ArgumentNullException.ThrowIfNull(essentialRuleIds);
        ArgumentNullException.ThrowIfNull(advice);
        // Temporary rules end by themselves: they are no candidates, and nothing permanent is redundant because of one.
        rules = [.. rules.Where(r => !Planning.RuleDraft.IsTemporary(r))];
        var found = new Dictionary<string, CleanupCandidate>(StringComparer.OrdinalIgnoreCase);
        var central = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        void Add(FirewallRule rule, CleanupGroup group, string reason, bool suggested, string? warning = null, string? reliesOn = null)
        {
            if (!rule.Enabled || rule.Origin.IsHyperV() || essentialRuleIds.Contains(rule.Id)) return;
            if (!rule.Origin.IsLocal()) { if (rule.Origin.IsPolicy()) central.Add(rule.Id); return; }
            found.TryAdd(rule.Id, new(rule.Id, rule.DisplayName, rule.Direction, group, reason, suggested, warning, reliesOn));
        }

        foreach (var relation in RuleSetAnalyzer.Analyze(rules, environment))
            if (relation.Kind is RelationKind.Duplicate or RelationKind.CoveredBy or RelationKind.FullyOverriddenByBlock)
            {
                var other = relation.Others[0];
                // A narrow rule under a broad one is the better rule of the two: say so instead of preselecting it.
                bool narrowUnderBroad = relation.Kind == RelationKind.CoveredBy && relation.Rule.IsAllow;
                Add(relation.Rule, CleanupGroup.Redundant, relation.Kind switch
                {
                    RelationKind.Duplicate => $"Does exactly the same as \"{other.DisplayName}\".",
                    RelationKind.CoveredBy => $"The broader rule \"{other.DisplayName}\" already covers everything it matches.",
                    _ => $"Has no effect: the block rule \"{other.DisplayName}\" blocks everything it allows.",
                }, !narrowUnderBroad, narrowUnderBroad ? "It is the narrower of the two. Keeping it and turning off the broad rule may be better." : null, other.Id);
            }

        var byId = rules.GroupBy(r => r.Id, StringComparer.OrdinalIgnoreCase).ToDictionary(g => g.Key, g => g.First(), StringComparer.OrdinalIgnoreCase);
        foreach (var facts in usage.Values)
            if (facts is { UsageClass: "NoMatchingTraffic", DisableSuggested: true } && byId.TryGetValue(facts.RuleId, out var unused) && unused.IsAllow)
                Add(unused, CleanupGroup.Unused, "No observed traffic matched it during the observation period.", facts.RareEventWarning is null, facts.RareEventWarning);

        foreach (var a in advice)
            if (a.Advice is ExistingAdvice.Replace or ExistingAdvice.Disable && byId.TryGetValue(a.RuleId, out var broad))
                Add(broad, CleanupGroup.Broad, a.Reason, false, "Something may use it: create a narrower rule first.");

        // "The same as B" helps nobody if B is suggested too: name the rule at the end of the chain, which stays on.
        foreach (var c in found.Values.Where(c => c.ReliesOnRuleId is not null).ToList())
        {
            var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase) { c.RuleId };
            string end = c.ReliesOnRuleId!;
            while (seen.Add(end) && found.TryGetValue(end, out var next) && next is { Suggested: true, ReliesOnRuleId: { } further }) end = further;
            if (c.RuleId.Equals(end, StringComparison.OrdinalIgnoreCase) || !byId.TryGetValue(end, out var stays))
            {
                found[c.RuleId] = c with { Suggested = false }; // the rules rely on each other: the user has to choose
                continue;
            }
            bool alsoSuggested = found.TryGetValue(end, out var last) && last.Suggested;
            string reason = end.Equals(c.ReliesOnRuleId, StringComparison.OrdinalIgnoreCase) ? c.Reason : $"The rule \"{stays.DisplayName}\" already does all of what this one does.";
            found[c.RuleId] = c with { ReliesOnRuleId = end, Reason = reason + (alsoSuggested ? " That rule is suggested too, because nothing used it." : " That rule stays on.") };
        }

        var all = found.Values.OrderBy(c => c.Group).ThenByDescending(c => c.Suggested).ThenBy(c => c.DisplayName, StringComparer.CurrentCultureIgnoreCase).ToList();
        return new(rulesReadUtc, [.. all.Take(MaxCandidates)], central.Count, all.Count > MaxCandidates);
    }
}
