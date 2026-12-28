using System.Collections.Immutable;
using System.Globalization;
using NetAuditor.Core.Assessment;
using NetAuditor.Core.Firewall;
using NetAuditor.Core.Pipe;
using NetAuditor.Core.Usage;
using NetAuditor.Platform.Firewall;
using NetAuditor.Platform.Identity;

namespace NetAuditor.Collector.Pipe;

/// <summary>Verbs behind the app's views. All read-only: they combine stored history with the collector's last firewall read.</summary>
public sealed partial class PipeServer
{
    private static readonly TimeSpan AssessmentMaxAge = TimeSpan.FromMinutes(5);
    // Shared: its cache is keyed by path and content hash, so a replaced file is read again.
    private readonly FileIdentityReader _identities = new();
    private readonly Lock _assessmentLock = new();
    // File facts (write access, signature) are cached per provider; a new provider per assessment
    // keeps them no older than the assessment that shows them.
    private (long Version, DateTime Utc, AssessmentResult Result, AssessmentContext Context, IFileFacts Files)? _assessment;

    /// <summary>The assessment of the collector's own firewall read, recomputed when the rules change or after 5 minutes.</summary>
    private (AssessmentResult Result, AssessmentContext Context, DateTime Utc, IFileFacts Files) CurrentAssessment()
    {
        var fw = state.Firewall;
        var view = fw?.View ?? throw new ArgumentException("The collector has not read the firewall rules yet; try again in a minute.");
        lock (_assessmentLock)
        {
            if (_assessment is { } a && a.Version == view.Version && DateTime.UtcNow - a.Utc < AssessmentMaxAge) return (a.Result, a.Context, a.Utc, a.Files);
            var files = new FileFactsProvider(_identities);
            var classified = Classifications(view);
            var context = new AssessmentContext(view.Snapshot, view.Environment, files, fw.Listeners, classified);
            var result = Assessor.Assess(context);
            var now = DateTime.UtcNow;
            _assessment = (view.Version, now, result, context, files);
            return (result, context, now, files);
        }
    }

    private Dictionary<string, UsageClassification> Classifications(FirewallView view)
    {
        var open = _queries.OpenRuleVersions();
        var usage = _queries.UsageSummaries(view.HashByRule);
        var coverage = _queries.Coverage(DateTime.UtcNow, state.Firewall?.BlockedTrafficObserved ?? false);
        var result = new Dictionary<string, UsageClassification>(StringComparer.OrdinalIgnoreCase);
        foreach (var rule in view.Snapshot.Rules)
        {
            if (!view.HashByRule.TryGetValue(rule.Id, out var hash)) continue;
            var since = open.TryGetValue(rule.Id, out var v) && v.Hash == hash ? v.SinceUtc : DateTime.UtcNow;
            result[rule.Id] = RuleUsageClassifier.Classify(rule, usage.GetValueOrDefault(rule.Id), coverage, since);
        }
        return result;
    }

    private AssessmentInfo Assessment()
    {
        var (result, context, utc, _) = CurrentAssessment();
        var snapshot = context.Snapshot;
        var active = state.Firewall?.View?.Network.ActiveProfiles ?? FirewallProfiles.None;
        var profiles = snapshot.Profiles.Select(p => new ProfileStateRow(p.Profile.ToString(), p.EffectiveEnabled ? "True" : "False",
            // What applies: a setting left "not configured" has the Windows default (inbound blocks, outbound allows).
            p.EffectiveInbound.ToString(), p.EffectiveOutbound.ToString(), (active & p.Profile) != 0)).ToList();
        return new AssessmentInfo(utc, snapshot.ReadAt.UtcDateTime, result.Score.Value, result.Score.Calculation,
            result.Management.Kind.ToString() + (result.Management.Conflict ? " (conflict)" : ""), result.Management.Evidence, profiles,
            [.. result.Findings.Select(ToRow)], result.CheckErrors, [.. result.SourceProblems.Select(p => p.ToString())], result.Incomplete);
    }

    private static FindingRow ToRow(Finding f) => new(f.CheckId, f.Title, f.Severity.ToString(),
        [.. Enum.GetValues<FindingGroups>().Where(g => g != FindingGroups.None && f.Groups.HasFlag(g)).Select(g => g.ToString())],
        f.Confidence.ToString(), f.Evidence, f.Impact, f.RootCause, f.Remediation, f.RuleIds,
        [.. f.Frameworks.Select(x => $"{x.Framework} {x.Version} {x.Id}: {x.Title}")]);

    private List<RuleRow> Rules()
    {
        var view = state.Firewall?.View ?? throw new ArgumentException("The collector has not read the firewall rules yet; try again in a minute.");
        var (result, _, _, files) = CurrentAssessment();
        var usage = RuleUsage([]).DistinctBy(r => r.RuleId, StringComparer.OrdinalIgnoreCase).ToDictionary(r => r.RuleId, StringComparer.OrdinalIgnoreCase);
        var findingsByRule = new Dictionary<string, List<Finding>>(StringComparer.OrdinalIgnoreCase);
        foreach (var f in result.Findings)
            foreach (var id in f.RuleIds)
                (findingsByRule.TryGetValue(id, out var list) ? list : findingsByRule[id] = []).Add(f);

        var rows = new List<RuleRow>(view.Snapshot.Rules.Length);
        foreach (var rule in view.Snapshot.Rules)
        {
            var binding = RuleBindingRater.Rate(rule, view.Environment, files);
            var u = usage.GetValueOrDefault(rule.Id);
            var findings = findingsByRule.GetValueOrDefault(rule.Id) ?? [];
            var tags = Enum.GetValues<FindingGroups>().Where(g => g != FindingGroups.None && findings.Any(f => f.Groups.HasFlag(g))).Select(g => g.ToString()).ToList();
            rows.Add(new RuleRow(rule.Id, rule.DisplayName, rule.Group, rule.Direction.ToString(), rule.Action.ToString(), rule.Enabled, rule.Origin.ToString(),
                rule.Profiles.ToString(), rule.Program, rule.Service, rule.Package, rule.Protocol.ToString(),
                rule.LocalPorts.ToString(), rule.RemotePorts.ToString(), rule.RemoteAddresses.ToString(),
                binding.Strength.ToString(), binding.Summary, binding.Reasons,
                u?.Class ?? "NotMeasurable", u?.LastUseUtc, (u?.SoleFlows ?? 0) + (u?.SharedFlows ?? 0) + (u?.PossibleFlows ?? 0),
                u?.Applications ?? [], tags, [.. findings.Select(f => f.CheckId).Distinct()]));
        }
        return rows;
    }

    /// <summary>Connections with credited rule IDs replaced by "display name (credit)".</summary>
    private List<ConnectionRow> Connections(Dictionary<string, string> args)
    {
        var rows = _queries.Connections(Since(args, TimeSpan.FromHours(1)), Limit(args, 100), Filter(args), Offset(args));
        var names = state.Firewall?.View?.Snapshot.Rules.DistinctBy(r => r.Id, StringComparer.OrdinalIgnoreCase).ToDictionary(r => r.Id, r => r.DisplayName, StringComparer.OrdinalIgnoreCase);
        return [.. rows.Select(r => r.Rules is { Count: > 0 } credited
            ? r with { Rules = [.. credited.Select(c => c.Split('\u001f') is [var id, var credit] ? $"{names?.GetValueOrDefault(id) ?? id} ({credit})" : c)] }
            : r)];
    }

    private NewSinceInfo NewSince(Dictionary<string, string> args)
    {
        if (!args.TryGetValue("after", out var text) || !long.TryParse(text, NumberStyles.None, CultureInfo.InvariantCulture, out long ms)
            || ms < 0 || ms > DateTimeOffset.UtcNow.ToUnixTimeMilliseconds())
            throw new ArgumentException("after must be a time in Unix milliseconds, not in the future.");
        return _queries.NewSince(DateTimeOffset.FromUnixTimeMilliseconds(ms).UtcDateTime, Limit(args, 20));
    }

    private static int Offset(Dictionary<string, string> args) =>
        args.TryGetValue("offset", out var t) && int.TryParse(t, NumberStyles.None, CultureInfo.InvariantCulture, out int n) ? Math.Min(n, 1_000_000) : 0;
}
