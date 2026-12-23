using System.Collections.Immutable;
using System.Net;
using NetAuditor.Core.Firewall;

namespace NetAuditor.Core.Usage;

/// <summary>
/// One observed connection, as the evaluator needs it. <see cref="Profile"/> is the network profile
/// of the interface the flow used; <see cref="FirewallProfiles.None"/> means it could not be told.
/// </summary>
public sealed record ObservedFlow
{
    public required DateTime StartUtc { get; init; }
    public required RuleDirection Direction { get; init; }
    public required FirewallProfiles Profile { get; init; }
    public required int Protocol { get; init; }
    public required IPAddress LocalAddress { get; init; }
    public required int LocalPort { get; init; }
    public required IPAddress RemoteAddress { get; init; }
    public required int RemotePort { get; init; }
    public string? ProgramPath { get; init; }
    public string? ServiceName { get; init; }
    /// <inheritdoc cref="FlowQuery.HostedServices"/>
    public IReadOnlyCollection<string> HostedServices { get; init; } = [];
    public string? PackageSid { get; init; }
    public InterfaceTypes? InterfaceType { get; init; }
    public string? InterfaceAlias { get; init; }
    /// <summary>How the program is shown in usage summaries.</summary>
    public required string AppLabel { get; init; }

    /// <summary>The port that identifies the service: the local port inbound, the remote port outbound.</summary>
    public int ServicePort => Direction == RuleDirection.Inbound ? LocalPort : RemotePort;

    public FlowQuery ToQuery() => new()
    {
        Direction = Direction, Profile = Profile, Protocol = Protocol, LocalPort = LocalPort, RemotePort = RemotePort,
        LocalAddress = LocalAddress, RemoteAddress = RemoteAddress, ProgramPath = ProgramPath, ServiceName = ServiceName,
        HostedServices = HostedServices,
        PackageSid = PackageSid, InterfaceType = InterfaceType, InterfaceAlias = InterfaceAlias,
    };
}

/// <summary>
/// How a rule took part in a flow. Windows credits exactly one rule, but does not say which:
/// <list type="bullet">
/// <item><see cref="Sole"/>: the only rule with the deciding action that matched, so it applied.</item>
/// <item><see cref="Shared"/>: one of several matching rules with the deciding action; any of them could be the one Windows used.</item>
/// <item><see cref="Possible"/>: a rule whose conditions could not be decided for this flow.</item>
/// </list>
/// </summary>
public enum RuleCredit { Sole, Shared, Possible }

public enum MatchOutcome
{
    /// <summary>Allowed, and the allowing rule(s) are known.</summary>
    AllowedByRule,
    /// <summary>No rule matched: the profile default (Allow) applied.</summary>
    AllowedByDefault,
    /// <summary>The traffic was observed, but the evaluation says it would be blocked. Shown, never hidden.</summary>
    Disagreement,
    /// <summary>The evaluation could not decide.</summary>
    Unknown,
    /// <summary>Not evaluated, e.g. the network profile of the flow is not known.</summary>
    NotEvaluated,
    /// <summary>Loopback traffic: Windows Firewall rules do not filter it for desktop programs.</summary>
    NotFiltered,
}

public sealed record RuleCreditEntry(string RuleId, RuleCredit Credit);

public sealed record FlowMatch(MatchOutcome Outcome, ImmutableArray<RuleCreditEntry> Credits, string Explanation, Verdict? Verdict)
{
    public IEnumerable<string> RuleIds(RuleCredit credit) => Credits.Where(c => c.Credit == credit).Select(c => c.RuleId);
}

/// <summary>From a connection to the rule that applied. Observed traffic was allowed, so it is credited to allow rules.</summary>
public static class FlowRuleMatcher
{
    public static FlowMatch Match(RuleEvaluator evaluator, ObservedFlow flow)
    {
        ArgumentNullException.ThrowIfNull(evaluator);
        ArgumentNullException.ThrowIfNull(flow);
        if (IPAddress.IsLoopback(flow.RemoteAddress) || IPAddress.IsLoopback(flow.LocalAddress))
            return new FlowMatch(MatchOutcome.NotFiltered, [],
                "Loopback traffic stays inside this computer; Windows Firewall rules do not filter it for desktop programs (Store apps need a loopback exemption).", null);
        if (flow.Profile is not (FirewallProfiles.Domain or FirewallProfiles.Private or FirewallProfiles.Public))
            return new FlowMatch(MatchOutcome.NotEvaluated, [], "The network profile of this connection is not known, so it was not evaluated.", null);

        var verdict = evaluator.Evaluate(flow.ToQuery());
        var possible = verdict.CandidateRules.Select(r => new RuleCreditEntry(r.Id, RuleCredit.Possible));
        string direction = flow.Direction == RuleDirection.Inbound ? "inbound" : "outbound";

        switch (verdict.Decision)
        {
            case Decision.Allow when verdict.DecidingRules.Length > 0:
            {
                var credit = verdict.DecidingRules.Length == 1 ? RuleCredit.Sole : RuleCredit.Shared;
                var credits = verdict.DecidingRules.Select(r => new RuleCreditEntry(r.Id, credit)).Concat(possible).ToImmutableArray();
                string text = credit == RuleCredit.Sole
                    ? $"Evaluated: allowed by rule \"{verdict.DecidingRules[0].DisplayName}\"."
                    : $"Evaluated: allowed by {verdict.DecidingRules.Length} rules; Windows used one of them but does not say which.";
                return new FlowMatch(MatchOutcome.AllowedByRule, credits, text, verdict);
            }
            case Decision.Allow when verdict.Reasons.Any(r => r.StartsWith("The firewall is off", StringComparison.Ordinal)):
                return new FlowMatch(MatchOutcome.AllowedByDefault, [], $"The firewall is off for the {flow.Profile} profile.", verdict);
            case Decision.Allow:
                return new FlowMatch(MatchOutcome.AllowedByDefault, [.. possible],
                    $"Default {direction} action: Allow ({flow.Profile} profile). No rule matched.", verdict);
            case Decision.Block:
            {
                string by = verdict.DecidingRules.Length > 0
                    ? $"rule \"{verdict.DecidingRules[0].DisplayName}\""
                    : $"the default {direction} action (Block)";
                return new FlowMatch(MatchOutcome.Disagreement, [.. possible],
                    $"Observed traffic that the evaluation says {by} blocks. The rule data or the connection details may be incomplete.", verdict);
            }
            default:
            {
                var deciding = verdict.DecidingRules.Select(r => new RuleCreditEntry(r.Id, RuleCredit.Possible));
                return new FlowMatch(MatchOutcome.Unknown, [.. deciding.Concat(possible).DistinctBy(c => c.RuleId)],
                    "Unknown: " + string.Join(" ", verdict.Reasons), verdict);
            }
        }
    }
}
