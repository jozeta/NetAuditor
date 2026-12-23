using System.Collections.Immutable;
using System.Globalization;
using System.Net;
using NetAuditor.Core.Firewall;

namespace NetAuditor.Core.Assessment;

/// <summary>A listening socket and what the firewall does with a new inbound connection to it, per profile.</summary>
public sealed record ExposureRow(ListeningEndpoint Endpoint, FirewallProfiles Profile, Decision Decision, EvaluationBasis Basis,
    ImmutableArray<string> DecidingRules, ImmutableArray<string> PossibleRules, ImmutableArray<string> Reasons);

/// <summary>The score with its calculation: never a number without the working.</summary>
public sealed record Score(int Value, ImmutableArray<string> Calculation);

public sealed record AssessmentResult(
    ImmutableArray<Finding> Findings,
    Score Score,
    ManagementState Management,
    ImmutableArray<ExposureRow> Exposure,
    ImmutableArray<string> CheckErrors,
    ImmutableArray<SourceProblem> SourceProblems)
{
    /// <summary>Some input could not be read or a check failed: the absence of a finding is not a pass.</summary>
    public bool Incomplete => !CheckErrors.IsEmpty || !SourceProblems.IsEmpty;
}

public static class Assessor
{
    /// <summary>Deduction per finding. Informational findings do not count; Unknown findings count half.</summary>
    public static readonly ImmutableDictionary<Severity, int> Weights = new Dictionary<Severity, int>
    {
        [Severity.Critical] = 25, [Severity.High] = 10, [Severity.Medium] = 4, [Severity.Low] = 1, [Severity.Informational] = 0,
    }.ToImmutableDictionary();

    public static ImmutableArray<ICheck> AllChecks { get; } =
    [
        new ProfilesReadableCheck(), new FirewallOffCheck(), new DefaultInboundAllowCheck(), new LoggingCheck(), new PrivateNetworkCheck(), new DefaultOutboundAllowCheck(),
        new LocalRulesIgnoredCheck(), new NotificationsCheck(), new FirewallServiceCheck(), new ThirdPartyFirewallCheck(), new ManagementConflictCheck(),
        new BroadInboundAllowCheck(), new RemoteAdminExposureCheck(), new ProgramPathChecks(), new ScriptHostCheck(), new EdgeTraversalCheck(), new RuleRelationChecks(), new RuleUsageCheck(),
    ];

    public static AssessmentResult Assess(AssessmentContext context, IEnumerable<ICheck>? checks = null)
    {
        ArgumentNullException.ThrowIfNull(context);
        var findings = ImmutableArray.CreateBuilder<Finding>();
        var errors = ImmutableArray.CreateBuilder<string>();
        foreach (var check in checks ?? AllChecks)
        {
            try { findings.AddRange(check.Run(context)); }
            catch (Exception e) when (e is not OutOfMemoryException)
            {
                // A failing check is reported, not hidden: its absence of findings would otherwise look like a pass.
                errors.Add($"{check.Id} ({check.Title}) failed: {e.GetType().Name}: {e.Message}");
            }
        }
        var ordered = findings.OrderByDescending(f => f.Severity).ThenBy(f => f.CheckId, StringComparer.Ordinal).ToImmutableArray();
        var problems = context.Snapshot.Problems;
        return new AssessmentResult(ordered, ComputeScore(ordered, errors.Count, problems.Length), context.Management, Exposure(context), errors.ToImmutable(), problems);
    }

    public static Score ComputeScore(IReadOnlyCollection<Finding> findings, int failedChecks = 0, int sourceProblems = 0)
    {
        ArgumentNullException.ThrowIfNull(findings);
        var lines = ImmutableArray.CreateBuilder<string>();
        lines.Add("Score = 100 − Σ deductions, not below 0. Deduction per finding: Critical 25, High 10, Medium 4, Low 1, Informational 0; findings whose confidence is Unknown count half.");
        double total = 0;
        foreach (var group in findings.GroupBy(f => (f.Severity, f.Confidence)).OrderByDescending(g => g.Key.Severity))
        {
            double each = Weights[group.Key.Severity] * (group.Key.Confidence == Confidence.Unknown ? 0.5 : 1);
            if (each == 0) continue;
            double sum = each * group.Count();
            total += sum;
            lines.Add(string.Create(CultureInfo.InvariantCulture, $"{group.Count()} × {group.Key.Severity}{(group.Key.Confidence == Confidence.Unknown ? " (unknown)" : "")} × {each:0.#} = {sum:0.#}"));
        }
        int value = (int)Math.Max(0, Math.Round(100 - total, MidpointRounding.AwayFromZero));
        lines.Add(string.Create(CultureInfo.InvariantCulture, $"100 − {total:0.#} = {value}"));
        if (failedChecks > 0) lines.Add($"{failedChecks} check(s) failed to run; the score does not include them.");
        if (sourceProblems > 0) lines.Add($"Incomplete: {sourceProblems} source(s) could not be read fully, so problems in them may be missing from this score.");
        return new Score(value, lines.ToImmutable());
    }

    /// <summary>
    /// Listening sockets combined with the inbound rules: for each profile in use, what happens to a new
    /// connection from an unspecified remote address. Loopback-only listeners are not reachable from the network.
    /// </summary>
    public static ImmutableArray<ExposureRow> Exposure(AssessmentContext context)
    {
        ArgumentNullException.ThrowIfNull(context);
        if (context.Listeners is null) return [];
        var evaluator = new RuleEvaluator(context.Snapshot.Rules, context.Snapshot.Profiles, context.Environment);
        var rows = ImmutableArray.CreateBuilder<ExposureRow>();
        var profiles = new[] { FirewallProfiles.Domain, FirewallProfiles.Private, FirewallProfiles.Public }.Where(p => (context.ActiveProfiles & p) != 0).ToList();
        foreach (var l in context.Listeners.Where(l => !IPAddress.IsLoopback(l.LocalAddress)))
        {
            foreach (var profile in profiles)
            {
                var verdict = evaluator.Evaluate(new FlowQuery
                {
                    Direction = RuleDirection.Inbound, Profile = profile, Protocol = l.Protocol, LocalPort = l.Port,
                    LocalAddress = l.LocalAddress.Equals(IPAddress.Any) || l.LocalAddress.Equals(IPAddress.IPv6Any) ? null : l.LocalAddress,
                    ProgramPath = l.ProgramPath, ServiceName = l.ServiceName, HostedServices = l.HostedServices,
                });
                rows.Add(new ExposureRow(l, profile, verdict.Decision, verdict.Basis,
                    [.. verdict.DecidingRules.Select(r => r.DisplayName)], [.. verdict.CandidateRules.Select(r => r.DisplayName)], verdict.Reasons));
            }
        }
        return rows.ToImmutable();
    }
}
