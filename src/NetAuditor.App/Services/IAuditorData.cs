using NetAuditor.Core.Pipe;

namespace NetAuditor.App.Services;

/// <summary>
/// Everything the views read. All of it is read-only: the app has no way to change the firewall
/// (changes go through RuleHelper, which starts elevated per change set).
/// </summary>
public interface IAuditorData
{
    /// <summary>Shown in the title bar and the status bar, e.g. "collector" or "synthetic data".</summary>
    string SourceName { get; }

    Task<StatusInfo> StatusAsync(CancellationToken ct);
    /// <summary>Connections seen since <paramref name="since"/>, newest first, up to <paramref name="max"/> rows.</summary>
    Task<IReadOnlyList<ConnectionRow>> ConnectionsAsync(TimeSpan since, int max, IProgress<int>? progress, CancellationToken ct);
    Task<IReadOnlyList<TrafficPoint>> TrafficAsync(TimeSpan since, CancellationToken ct);
    Task<IReadOnlyList<TopRow>> TopAsync(string by, TimeSpan since, int limit, CancellationToken ct);
    Task<NewSinceInfo> NewSinceAsync(DateTime afterUtc, CancellationToken ct);
    /// <param name="complete">Wait until every program file is checked. Otherwise the answer comes at once and may have FileChecksPending set.</param>
    Task<AssessmentInfo> AssessmentAsync(bool complete, CancellationToken ct);
    Task<IReadOnlyList<RuleRow>> RulesAsync(CancellationToken ct);
    /// <summary>Connections credited to a rule (newest first, last 30 days), optionally of one program only.</summary>
    Task<IReadOnlyList<RuleTrafficRow>> RuleTrafficAsync(string ruleId, RuleAppRow? program, CancellationToken ct);
    /// <summary>Per-program totals of the connections credited to a rule (last 30 days).</summary>
    Task<IReadOnlyList<RuleAppRow>> RuleAppsAsync(string ruleId, CancellationToken ct);
    Task<IReadOnlyList<RuleUsageRow>> RuleUsageAsync(string ruleId, CancellationToken ct);
    Task<ExposureInfo> ExposureAsync(CancellationToken ct);
    Task<IReadOnlyList<BlockedRow>> BlockedAsync(TimeSpan since, CancellationToken ct);
    Task<CoverageInfo> CoverageAsync(CancellationToken ct);
    /// <summary>Replays a rule draft over 30 days of history and compares it with the current rules. Changes nothing.</summary>
    Task<RulesetContextInfo> RulesetContextAsync(CancellationToken ct);
    Task<RulesetGenerateResult> RulesetGenerateAsync(IReadOnlyCollection<string> appKeys, CancellationToken ct);
    Task<RulesetSimulateResult> RulesetSimulateAsync(NetAuditor.Core.Ruleset.RulesetSelection selection, CancellationToken ct);
    /// <summary>Rule changes the collector noticed, newest first.</summary>
    Task<IReadOnlyList<RuleChangeRow>> RuleChangesAsync(TimeSpan since, CancellationToken ct);
    /// <summary>Allowed programs whose file changed in a way a signed update does not.</summary>
    Task<IReadOnlyList<NetAuditor.Core.Review.ProgramChange>> ProgramChangesAsync(TimeSpan since, CancellationToken ct);
    /// <summary>Local rules worth disabling. Changes nothing.</summary>
    Task<NetAuditor.Core.Review.CleanupPlan> CleanupAsync(CancellationToken ct);
    Task<DriftStateInfo> DriftStateAsync(CancellationToken ct);
    Task<NetAuditor.Core.Ruleset.PackageVerification> PackageVerifyAsync(PackageVerifyRequest request, CancellationToken ct);
    /// <summary>Rules builder: the apps with recorded connections, split into internet and local network. Changes nothing.</summary>
    Task<BuilderContextInfo> BuilderContextAsync(CancellationToken ct);
    /// <summary>Rules builder: replays the history against the plan. Changes nothing.</summary>
    Task<NetAuditor.Core.Builder.BuilderEffect> BuilderSimulateAsync(NetAuditor.Core.Builder.BuilderPlan plan, CancellationToken ct);
    Task<DraftCheckResult> DraftCheckAsync(NetAuditor.Core.Planning.RuleDraft draft, string? intendedProgram, CancellationToken ct);
}

/// <summary>The collector could not be reached or refused the request. The message is shown to the user as is.</summary>
public sealed class DataUnavailableException(string message, Exception? inner = null) : Exception(message, inner);
