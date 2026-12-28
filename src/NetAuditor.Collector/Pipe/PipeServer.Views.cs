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

    /// <param name="Files">Cached per assessment: file facts (write access, signature) are never older than the assessment that shows them.</param>
    private sealed record AssessmentRun(long Version, DateTime Utc, AssessmentResult Result, AssessmentContext Context, IFileFacts? Files);

    private AssessmentRun? _complete;
    /// <summary>The configuration checks of a ruleset whose files are still being read.</summary>
    private AssessmentRun? _configurationOnly;
    private Task<AssessmentRun>? _running;

    private static bool IsFresh(AssessmentRun? run, FirewallView view) =>
        run is not null && run.Version == view.Version && DateTime.UtcNow - run.Utc < AssessmentMaxAge;

    private FirewallView AssessedView() => state.Firewall?.View ?? throw new ArgumentException("The collector has not read the firewall rules yet; try again in a minute.");

    /// <summary>
    /// The complete assessment of the collector's own firewall read. It is recomputed when the rules change or after five
    /// minutes; opening every program the rules name can take tens of seconds the first time.
    /// </summary>
    private AssessmentRun CompleteAssessment()
    {
        var view = AssessedView();
        Task<AssessmentRun> run;
        lock (_assessmentLock)
        {
            if (IsFresh(_complete, view)) return _complete!;
            run = StartOrJoin(view);
        }
        // A run that began just before the rules changed is still correct for the time it states.
        return run.GetAwaiter().GetResult();
    }

    /// <summary>Call with the lock held. One run at a time: a second request joins it.</summary>
    private Task<AssessmentRun> StartOrJoin(FirewallView view)
    {
        if (_running is { IsCompleted: false }) return _running;
        var listeners = state.Firewall?.Listeners;
        return _running = Task.Run(() =>
        {
            var files = new FileFactsProvider(_identities);
            files.Prefetch(view.Snapshot.Rules.Where(r => r.Enabled).Select(r => r.Program).OfType<string>());
            var context = new AssessmentContext(view.Snapshot, view.Environment, files, listeners, Classifications(view));
            var done = new AssessmentRun(view.Version, DateTime.UtcNow, Assessor.Assess(context), context, files);
            lock (_assessmentLock) { _complete = done; _configurationOnly = null; }
            return done;
        });
    }

    /// <summary>
    /// What is known now: the complete assessment, the previous one while the same rules are checked again, or only the
    /// configuration checks while the program files are read for the first time (or after the rules changed).
    /// </summary>
    private (AssessmentRun Run, bool FilesPending) AssessmentSoFar()
    {
        var view = AssessedView();
        lock (_assessmentLock)
        {
            if (IsFresh(_complete, view)) return (_complete!, false);
            // A failed run is reported once, then tried again by the next request.
            if (_running is { IsFaulted: true } failed) { _running = null; failed.GetAwaiter().GetResult(); }
            StartOrJoin(view);
            if (_complete is { } previous && previous.Version == view.Version) return (previous, false);
            if (_configurationOnly is { } partial && partial.Version == view.Version) return (partial, true);
            var context = new AssessmentContext(view.Snapshot, view.Environment, null, state.Firewall?.Listeners, Classifications(view));
            _configurationOnly = new AssessmentRun(view.Version, DateTime.UtcNow, Assessor.Assess(context), context, null);
            return (_configurationOnly, true);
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

    private AssessmentInfo Assessment(Dictionary<string, string> args)
    {
        var (run, filesPending) = args.GetValueOrDefault("wait") == "1" ? (CompleteAssessment(), false) : AssessmentSoFar();
        var (result, context, utc) = (run.Result, run.Context, run.Utc);
        var snapshot = context.Snapshot;
        var active = state.Firewall?.View?.Network.ActiveProfiles ?? FirewallProfiles.None;
        var profiles = snapshot.Profiles.Select(p => new ProfileStateRow(p.Profile.ToString(), p.EffectiveEnabled ? "True" : "False",
            // What applies: a setting left "not configured" has the Windows default (inbound blocks, outbound allows).
            p.EffectiveInbound.ToString(), p.EffectiveOutbound.ToString(), (active & p.Profile) != 0)).ToList();
        return new AssessmentInfo(utc, snapshot.ReadAt.UtcDateTime, result.Score.Value, result.Score.Calculation,
            result.Management.Kind.ToString() + (result.Management.Conflict ? " (conflict)" : ""), result.Management.Evidence, profiles,
            [.. result.Findings.Select(ToRow)], result.CheckErrors, [.. result.SourceProblems.Select(p => p.ToString())], result.Incomplete, filesPending);
    }

    private static FindingRow ToRow(Finding f) => new(f.CheckId, f.Title, f.Severity.ToString(),
        [.. Enum.GetValues<FindingGroups>().Where(g => g != FindingGroups.None && f.Groups.HasFlag(g)).Select(g => g.ToString())],
        f.Confidence.ToString(), f.Evidence, f.Impact, f.RootCause, f.Remediation, f.RuleIds,
        [.. f.Frameworks.Select(x => $"{x.Framework} {x.Version} {x.Id}: {x.Title}")]);

    private List<RuleRow> Rules()
    {
        var view = state.Firewall?.View ?? throw new ArgumentException("The collector has not read the firewall rules yet; try again in a minute.");
        var run = CompleteAssessment();
        var (result, files) = (run.Result, run.Files);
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
