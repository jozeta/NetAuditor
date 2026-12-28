using NetAuditor.Core.Planning;
using NetAuditor.Core.Changes;
using NetAuditor.Core.Firewall;

namespace NetAuditor.Core.Ruleset;

/// <summary>What to do with an existing allow rule before default-deny (prompt §8 step 4).</summary>
public enum ExistingAdvice { Keep, Replace, Disable }

/// <summary>Usage facts about one rule, as the Firewall rules page has them.</summary>
/// <param name="UsedPorts">Ports seen in the traffic the rule allowed (remote for outbound, local for inbound); null when not known.</param>
/// <param name="DetailTruncated">The used ports and addresses are a sample: comparisons with them are not conclusive.</param>
public sealed record RuleUseFacts(
    string RuleId, string UsageClass, long Flows, DateTime? LastUseUtc, bool DisableSuggested, string? RareEventWarning,
    IReadOnlyList<int>? UsedPorts = null, bool DetailTruncated = true);

public sealed record ExistingRuleRecommendation(
    string RuleId,
    string DisplayName,
    string Origin,
    RuleDirection Direction,
    ExistingAdvice Advice,
    string Reason,
    /// <summary>Group Policy or MDM: listed separately, as a change list for the administrator.</summary>
    bool Central,
    bool Essential,
    /// <summary>Under an outbound default of Allow the rule changes nothing today; under default-deny it starts allowing.</summary>
    bool BecomesActive);

/// <summary>
/// Recommends Keep, Replace or Disable for each enabled allow rule. Default-deny is worthless while old broad
/// allow rules stay active, so broad and unused rules are flagged; essentials and rules this app created are kept.
/// </summary>
public static class ExistingRuleAdvisor
{
    public static List<ExistingRuleRecommendation> Advise(
        IEnumerable<FirewallRule> rules,
        IReadOnlyDictionary<string, RuleUseFacts> usage,
        IReadOnlySet<string> essentialRuleIds,
        IEnumerable<FirewallProfileSettings> profiles,
        IReadOnlyDictionary<string, Planning.RuleDraft>? appliedDrafts = null,
        Func<string, string?>? environment = null)
    {
        appliedDrafts ??= new Dictionary<string, Planning.RuleDraft>();
        environment ??= _ => null;
        ArgumentNullException.ThrowIfNull(rules);
        ArgumentNullException.ThrowIfNull(usage);
        ArgumentNullException.ThrowIfNull(essentialRuleIds);
        bool outboundAllowedToday = profiles.Any(p => p.EffectiveOutbound == DefaultAction.Allow);
        var result = new List<ExistingRuleRecommendation>();
        foreach (var rule in rules)
        {
            if (!rule.Enabled || !rule.IsAllow || rule.Origin.IsHyperV()) continue;
            bool central = rule.Origin.IsPolicy();
            bool essential = essentialRuleIds.Contains(rule.Id);
            bool becomesActive = rule.Direction == RuleDirection.Outbound && outboundAllowedToday;
            var facts = usage.GetValueOrDefault(rule.Id);
            // The app's own rule only when it is exactly what a recorded RuleHelper change created: a marker can be copied.
            bool verifiedOurs = FirewallState.IsCreatedByThisApp(rule) && RuleDraft.FromCreatedRule(rule) is not null
                && appliedDrafts.TryGetValue(rule.Id, out var applied)
                && ChangeVerifier.Differences(applied with { Enabled = rule.Enabled }, rule, environment).Count == 0;
            var (advice, reason) = Decide(rule, facts, essential, verifiedOurs);
            if (becomesActive && advice != ExistingAdvice.Keep)
                reason += " Today the outbound default is Allow, so this rule changes nothing yet; under default-deny it would start allowing.";
            result.Add(new(rule.Id, rule.DisplayName, rule.Origin.ToString(), rule.Direction, advice, reason, central, essential, becomesActive));
        }
        return [.. result.OrderBy(r => r.Central).ThenBy(r => r.Advice switch { ExistingAdvice.Disable => 0, ExistingAdvice.Replace => 1, _ => 2 })
            .ThenBy(r => r.DisplayName, StringComparer.CurrentCultureIgnoreCase)];
    }

    private static (ExistingAdvice, string) Decide(FirewallRule rule, RuleUseFacts? facts, bool essential, bool verifiedOurs)
    {
        // Without all its conditions a rule looks broader than it is. Store-app rules hide which app they are for.
        if (!essential && !verifiedOurs && (rule.HasHiddenConditions || rule.Unreadable != UnreadableParts.None))
            return (ExistingAdvice.Keep, rule.HasHiddenConditions
                ? "Windows does not show all conditions of this rule (it belongs to one Store app), so its breadth is not known. Review it by hand."
                : "Not all conditions of this rule could be read, so its breadth is not known. Review it by hand.");

        bool anyProgram = rule.Program is null && rule.Service is null && rule.Package is null && rule.PolicyAppId is null;
        bool anyDestination = rule.RemoteAddresses.IsAny && (rule.Direction == RuleDirection.Outbound ? rule.RemotePorts.IsAny : rule.LocalPorts.IsAny);
        bool broad = anyProgram || (anyDestination && rule.Protocol.IsAny);
        string usageClass = facts?.UsageClass ?? "NotMeasurable";

        // Checked before any "keep" shortcut: a marker in a description is easy to copy.
        if (anyProgram && anyDestination && !essential)
            return (facts?.Flows > 0 ? ExistingAdvice.Replace : ExistingAdvice.Disable,
                "Allows every program to any destination: it would undo default-deny." + (facts?.Flows > 0 ? " It was used: replace it with rules for the programs that used it." : ""));
        if (essential) return (ExistingAdvice.Keep, "A Windows essential: core networking needs it.");
        if (verifiedOurs) return (ExistingAdvice.Keep, "Created through RuleHelper and unchanged since; the ruleset manages it.");
        string markerNote = FirewallState.IsCreatedByThisApp(rule) ? " It carries this app's marker, but no recorded change created it in this form." : "";

        if (usageClass == "NoMatchingTraffic" && facts?.DisableSuggested == true)
            return (ExistingAdvice.Disable, "No matching traffic in the observation period." + (facts.RareEventWarning is { } w ? " " + w : "") + markerNote);
        if (usageClass is "Used" or "Covered" && broad)
            return (ExistingAdvice.Replace, "Used, but much broader than its use: the generated rules for the programs that used it can replace it." + markerNote);
        if (usageClass is "Used" or "Covered") return (ExistingAdvice.Keep, "Used, and no broader than needed." + markerNote);
        if (usageClass == "NoMatchingTraffic")
            return (ExistingAdvice.Keep, "No matching traffic yet, but not observed long enough to suggest disabling it." + (facts?.RareEventWarning is { } r ? " " + r : "") + markerNote);
        return (ExistingAdvice.Keep, "Its use cannot be measured from the recorded traffic, so it is kept. Review it by hand if you do not know it." + markerNote);
    }

    /// <summary>
    /// The administrator's change list for central rules: plain text, one line per rule, for a ticket or e-mail.
    /// The app never changes central policy.
    /// </summary>
    public static string AdminChangeList(IEnumerable<ExistingRuleRecommendation> recommendations)
    {
        var lines = recommendations.Where(r => r.Central && r.Advice != ExistingAdvice.Keep)
            .Select(r => $"- {r.Advice}: \"{r.DisplayName}\" ({r.Origin}, {r.Direction}, ID {r.RuleId}). {r.Reason}").ToList();
        return lines.Count == 0 ? "No change to central rules is suggested."
            : "Suggested changes to centrally managed firewall rules (from the " + ProductInfo.Name + " ruleset review):\n" + string.Join('\n', lines);
    }
}
