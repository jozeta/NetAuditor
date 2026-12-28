using System.Collections.Immutable;
using System.Net;
using NetAuditor.Core.Firewall;

namespace NetAuditor.Core.Usage;

public enum BlockSource
{
    /// <summary>WFP classify-drop net event (collected by Windows by default; read-only enumeration).</summary>
    WfpNetEvent,
    /// <summary>Security event 5157 (connection blocked); needs "Filtering Platform Connection" failure auditing.</summary>
    Security5157,
    /// <summary>Security event 5152 (packet dropped); needs "Filtering Platform Packet Drop" auditing.</summary>
    Security5152,
}

/// <summary>A blocked connection or packet as Windows reported it. Text fields are attacker-controlled.</summary>
public sealed record BlockedEvent
{
    public required DateTime TimeUtc { get; init; }
    public required BlockSource Source { get; init; }
    public RuleDirection? Direction { get; init; }
    public int? Protocol { get; init; }
    public IPAddress? LocalAddress { get; init; }
    public int? LocalPort { get; init; }
    public IPAddress? RemoteAddress { get; init; }
    public int? RemotePort { get; init; }
    /// <summary>DOS path when it could be converted, otherwise as reported.</summary>
    public string? AppPath { get; init; }
    public string? UserSid { get; init; }
    /// <summary>WFP filter display name (net events). For firewall rules this is the rule's display name, which is not unique.</summary>
    public string? FilterName { get; init; }
    public string? FilterProvider { get; init; }
    /// <summary>Filter Origin (events 5157/5152 on Windows 11): a rule ID or the name of a default filter.</summary>
    public string? FilterOrigin { get; init; }
    public string? Layer { get; init; }
}

public enum BlockBasis
{
    /// <summary>Windows named the rule ID (Filter Origin).</summary>
    ObservedRule,
    /// <summary>Windows named a filter by display name; every rule with that name is a candidate.</summary>
    ObservedNameOnly,
    /// <summary>Windows named a default or non-rule filter (default action, boot-time, stealth, another provider).</summary>
    ObservedDefault,
    /// <summary>No filter information: the evaluation of the current rules is shown.</summary>
    Evaluated,
    Unknown,
}

public sealed record BlockAttribution(BlockBasis Basis, ImmutableArray<string> RuleIds, ImmutableArray<string> EvaluatedRuleIds, string Explanation);

public static class BlockAttributor
{
    /// <summary>How the evaluated explanations start; <see cref="BlockAdvisor"/> recognises them in stored records.</summary>
    public const string EvaluatedDefault = "Evaluated: blocked by the default ", EvaluatedAllow = "Evaluated: the current rules would allow this";

    public static BlockAttribution Attribute(BlockedEvent e, IReadOnlyCollection<FirewallRule> rules, RuleEvaluator evaluator, FirewallProfiles profile)
    {
        ArgumentNullException.ThrowIfNull(e);
        ArgumentNullException.ThrowIfNull(rules);
        ArgumentNullException.ThrowIfNull(evaluator);
        var (evaluated, evaluatedText) = Evaluate(e, evaluator, profile);

        if (e.FilterOrigin is { Length: > 0 } origin)
        {
            var rule = rules.FirstOrDefault(r => r.Id.Equals(origin, StringComparison.OrdinalIgnoreCase));
            return rule is not null
                ? new BlockAttribution(BlockBasis.ObservedRule, [rule.Id], evaluated, $"Observed: Windows reports rule \"{rule.DisplayName}\" ({rule.Id}).")
                : new BlockAttribution(BlockBasis.ObservedDefault, [], evaluated, $"Observed: Windows reports filter origin \"{origin}\" (not a current rule ID: a default filter, or a rule that no longer exists).");
        }

        if (e.FilterName is { Length: > 0 } name)
        {
            var candidates = rules.Where(r => r.Action == RuleAction.Block && r.DisplayName.Equals(name, StringComparison.Ordinal)
                                              && (e.Direction is null || r.Direction == e.Direction)).Select(r => r.Id).ToImmutableArray();
            if (candidates.Length > 0)
                return new BlockAttribution(BlockBasis.ObservedNameOnly, candidates, evaluated,
                    $"Observed (name only): WFP filter \"{name}\". Display names are not unique; {candidates.Length} block {(candidates.Length == 1 ? "rule has" : "rules have")} this name.");
            return new BlockAttribution(BlockBasis.ObservedDefault, [], evaluated,
                $"Observed: WFP filter \"{name}\"{(e.FilterProvider is { } p ? $" from \"{p}\"" : "")}, which is not a firewall rule (a default or system filter). {evaluatedText}");
        }

        return evaluated.IsDefaultOrEmpty && evaluatedText.StartsWith("Unknown", StringComparison.Ordinal)
            ? new BlockAttribution(BlockBasis.Unknown, [], [], evaluatedText)
            : new BlockAttribution(BlockBasis.Evaluated, evaluated, evaluated, evaluatedText);
    }

    private static (ImmutableArray<string> Rules, string Text) Evaluate(BlockedEvent e, RuleEvaluator evaluator, FirewallProfiles profile)
    {
        if (e.Direction is not { } direction || e.Protocol is not { } protocol)
            return ([], "Unknown: the direction or protocol was not reported, so the rules were not evaluated.");
        if (profile is not (FirewallProfiles.Domain or FirewallProfiles.Private or FirewallProfiles.Public))
            return ([], "Unknown: the network profile is not known, so the rules were not evaluated.");
        var verdict = evaluator.Evaluate(new FlowQuery
        {
            Direction = direction, Profile = profile, Protocol = protocol, LocalPort = e.LocalPort, RemotePort = e.RemotePort,
            LocalAddress = e.LocalAddress, RemoteAddress = e.RemoteAddress, ProgramPath = e.AppPath,
        });
        return verdict.Decision switch
        {
            Decision.Block when verdict.DecidingRules.Length > 0 =>
                ([.. verdict.DecidingRules.Select(r => r.Id)], $"Evaluated: blocked by rule \"{verdict.DecidingRules[0].DisplayName}\"{(verdict.DecidingRules.Length > 1 ? $" and {verdict.DecidingRules.Length - 1} more" : "")}."),
            Decision.Block => ([], $"{EvaluatedDefault}{(direction == RuleDirection.Inbound ? "inbound" : "outbound")} action."),
            Decision.Allow => ([], EvaluatedAllow + "; the rules may have changed, or another filter blocked it."),
            _ => ([], "Unknown: " + string.Join(" ", verdict.Reasons)),
        };
    }

    /// <summary>Direction from a WFP layer name, e.g. "ALE Connect v4 Layer" = outbound. Null if the name does not say.</summary>
    public static RuleDirection? DirectionFromLayer(string? layer)
    {
        if (string.IsNullOrEmpty(layer)) return null;
        if (layer.Contains("Connect", StringComparison.OrdinalIgnoreCase) || layer.Contains("Outbound", StringComparison.OrdinalIgnoreCase)) return RuleDirection.Outbound;
        if (layer.Contains("Accept", StringComparison.OrdinalIgnoreCase) || layer.Contains("Inbound", StringComparison.OrdinalIgnoreCase)
            || layer.Contains("Listen", StringComparison.OrdinalIgnoreCase)) return RuleDirection.Inbound;
        return null;
    }
}
