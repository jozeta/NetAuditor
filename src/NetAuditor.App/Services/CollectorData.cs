using System.Globalization;
using System.Text.Json;
using NetAuditor.Core;
using NetAuditor.Core.Pipe;
using NetAuditor.Platform.Pipe;

namespace NetAuditor.App.Services;

/// <summary>
/// Reads the collector through its read-only named pipe. <see cref="CollectorClient"/> refuses a pipe
/// that is not owned by SYSTEM or Administrators, so a look-alike server cannot feed the app.
/// Every call runs off the UI thread and opens its own connection (the server limits instances).
/// </summary>
public sealed class CollectorData(string pipeName) : IAuditorData
{
    private const int PageSize = 2000;
    private static readonly TimeSpan ConnectTimeout = TimeSpan.FromSeconds(3);
    /// <summary>After a connect timeout, further requests fail at once for this long instead of each waiting 3 s.</summary>
    private static readonly TimeSpan UnreachableMemory = TimeSpan.FromSeconds(5);
    private long _unreachableUntilTicks;

    public string SourceName => "collector";

    public Task<StatusInfo> StatusAsync(CancellationToken ct) => Query<StatusInfo>(PipeVerbs.Status, [], ct);

    public async Task<IReadOnlyList<ConnectionRow>> ConnectionsAsync(TimeSpan since, int max, IProgress<int>? progress, CancellationToken ct)
    {
        // Paged: one response is limited to 4 MiB. Rows that move between pages while new flows
        // arrive are de-duplicated by flow ID.
        var rows = new List<ConnectionRow>();
        var seen = new HashSet<long>();
        for (int offset = 0; rows.Count < max; offset += PageSize)
        {
            var page = await Query<List<ConnectionRow>>(PipeVerbs.Connections, new()
            {
                ["since"] = Since(since),
                ["limit"] = Math.Min(PageSize, max - rows.Count).ToString(CultureInfo.InvariantCulture),
                ["offset"] = offset.ToString(CultureInfo.InvariantCulture),
            }, ct);
            rows.AddRange(page.Where(r => seen.Add(r.FlowId)));
            progress?.Report(rows.Count);
            if (page.Count < PageSize) break;
        }
        return rows;
    }

    public async Task<IReadOnlyList<TrafficPoint>> TrafficAsync(TimeSpan since, CancellationToken ct) =>
        await Query<List<TrafficPoint>>(PipeVerbs.Traffic, new() { ["since"] = Since(since) }, ct);

    public async Task<IReadOnlyList<TopRow>> TopAsync(string by, TimeSpan since, int limit, CancellationToken ct) =>
        await Query<List<TopRow>>(PipeVerbs.Top, new() { ["by"] = by, ["since"] = Since(since), ["limit"] = limit.ToString(CultureInfo.InvariantCulture) }, ct);

    public Task<NewSinceInfo> NewSinceAsync(DateTime afterUtc, CancellationToken ct) =>
        // The highest limit the server allows: the list is also the "first-time destination" set for highlights.
        Query<NewSinceInfo>(PipeVerbs.NewSince, new() { ["after"] = new DateTimeOffset(afterUtc).ToUnixTimeMilliseconds().ToString(CultureInfo.InvariantCulture), ["limit"] = "5000" }, ct);

    public Task<AssessmentInfo> AssessmentAsync(bool complete, CancellationToken ct) =>
        Query<AssessmentInfo>(PipeVerbs.Assessment, complete ? new() { ["wait"] = "1" } : [], ct);

    public async Task<IReadOnlyList<RuleRow>> RulesAsync(CancellationToken ct) => await Query<List<RuleRow>>(PipeVerbs.Rules, [], ct);

    public async Task<IReadOnlyList<RuleTrafficRow>> RuleTrafficAsync(string ruleId, RuleAppRow? program, CancellationToken ct)
    {
        var args = new Dictionary<string, string> { ["rule"] = ruleId, ["since"] = "30d", ["limit"] = "500" };
        if (program is not null)
        {
            args["app"] = program.ProcessPath ?? "";
            args["unverified"] = program.PathUnverified ? "1" : "0";
        }
        return await Query<List<RuleTrafficRow>>(PipeVerbs.RuleTraffic, args, ct);
    }

    public async Task<IReadOnlyList<RuleAppRow>> RuleAppsAsync(string ruleId, CancellationToken ct) =>
        await Query<List<RuleAppRow>>(PipeVerbs.RuleApps, new() { ["rule"] = ruleId, ["since"] = "30d", ["limit"] = "500" }, ct);

    public async Task<IReadOnlyList<RuleUsageRow>> RuleUsageAsync(string ruleId, CancellationToken ct) =>
        await Query<List<RuleUsageRow>>(PipeVerbs.RuleUsage, new() { ["rule"] = ruleId }, ct);

    public Task<ExposureInfo> ExposureAsync(CancellationToken ct) => Query<ExposureInfo>(PipeVerbs.Exposure, [], ct);

    public Task<DraftCheckResult> DraftCheckAsync(NetAuditor.Core.Planning.RuleDraft draft, string? intendedProgram, CancellationToken ct)
    {
        var args = new Dictionary<string, string> { ["draft"] = JsonSerializer.Serialize(draft, PipeJson.Options) };
        if (intendedProgram is not null) args["app"] = intendedProgram;
        return Query<DraftCheckResult>(PipeVerbs.DraftCheck, args, ct);
    }

    public Task<BuilderContextInfo> BuilderContextAsync(CancellationToken ct) => Query<BuilderContextInfo>(PipeVerbs.BuilderContext, [], ct);

    public Task<NetAuditor.Core.Builder.BuilderEffect> BuilderSimulateAsync(NetAuditor.Core.Builder.BuilderPlan plan, CancellationToken ct) =>
        Query<NetAuditor.Core.Builder.BuilderEffect>(PipeVerbs.BuilderSimulate, new() { ["plan"] = NetAuditor.Core.Builder.BuilderPlanner.PlanToJson(plan) }, ct);

    public Task<RulesetContextInfo> RulesetContextAsync(CancellationToken ct) => Query<RulesetContextInfo>(PipeVerbs.RulesetContext, [], ct);

    public Task<RulesetGenerateResult> RulesetGenerateAsync(IReadOnlyCollection<string> appKeys, CancellationToken ct) =>
        Query<RulesetGenerateResult>(PipeVerbs.RulesetGenerate, new() { ["apps"] = JsonSerializer.Serialize(appKeys) }, ct);

    public Task<RulesetSimulateResult> RulesetSimulateAsync(NetAuditor.Core.Ruleset.RulesetSelection selection, CancellationToken ct) =>
        Query<RulesetSimulateResult>(PipeVerbs.RulesetSimulate, new() { ["selection"] = NetAuditor.Core.Ruleset.RulesetProject.SelectionToJson(selection) }, ct);

    public async Task<IReadOnlyList<RuleChangeRow>> RuleChangesAsync(TimeSpan since, CancellationToken ct) =>
        await Query<List<RuleChangeRow>>(PipeVerbs.RuleChanges, new() { ["since"] = Since(since), ["limit"] = "500" }, ct);

    public async Task<IReadOnlyList<NetAuditor.Core.Review.ProgramChange>> ProgramChangesAsync(TimeSpan since, CancellationToken ct) =>
        await Query<List<NetAuditor.Core.Review.ProgramChange>>(PipeVerbs.ProgramChanges, new() { ["since"] = Since(since), ["limit"] = "200" }, ct);

    public Task<NetAuditor.Core.Review.CleanupPlan> CleanupAsync(CancellationToken ct) => Query<NetAuditor.Core.Review.CleanupPlan>(PipeVerbs.Cleanup, [], ct);

    public Task<DriftStateInfo> DriftStateAsync(CancellationToken ct) => Query<DriftStateInfo>(PipeVerbs.DriftState, [], ct);

    public Task<NetAuditor.Core.Ruleset.PackageVerification> PackageVerifyAsync(PackageVerifyRequest request, CancellationToken ct) =>
        Query<NetAuditor.Core.Ruleset.PackageVerification>(PipeVerbs.PackageVerify, new() { ["package"] = JsonSerializer.Serialize(request, PipeJson.Options) }, ct);

    public async Task<IReadOnlyList<BlockedRow>> BlockedAsync(TimeSpan since, CancellationToken ct) =>
        await Query<List<BlockedRow>>(PipeVerbs.Blocked, new() { ["since"] = Since(since), ["limit"] = "5000" }, ct);

    public Task<CoverageInfo> CoverageAsync(CancellationToken ct) => Query<CoverageInfo>(PipeVerbs.Coverage, [], ct);

    private DataUnavailableException Unreachable(Exception? inner) =>
        new($"The {ProductInfo.Name} collector is not running or not reachable (pipe {pipeName}).", inner);

    /// <summary>"90m", "24h", "30d": the form the server accepts.</summary>
    private static string Since(TimeSpan span) =>
        span.TotalDays >= 1 && span.TotalDays == Math.Floor(span.TotalDays) ? $"{(int)span.TotalDays}d"
        : span.TotalHours >= 1 && span.TotalHours == Math.Floor(span.TotalHours) ? $"{(int)span.TotalHours}h"
        : $"{Math.Max(1, (int)span.TotalMinutes)}m";

    private async Task<T> Query<T>(string verb, Dictionary<string, string> args, CancellationToken ct)
    {
        if (DateTime.UtcNow.Ticks < Interlocked.Read(ref _unreachableUntilTicks)) throw Unreachable(null);
        try
        {
            return await Task.Run(async () =>
            {
                using var client = CollectorClient.Connect(pipeName, ConnectTimeout);
                var data = await client.QueryAsync(verb, args, ct).ConfigureAwait(false);
                return data.Deserialize<T>(PipeJson.Options) ?? throw new DataUnavailableException($"The collector returned no data for {verb}.");
            }, ct).ConfigureAwait(false);
        }
        catch (TimeoutException ex)
        {
            Interlocked.Exchange(ref _unreachableUntilTicks, (DateTime.UtcNow + UnreachableMemory).Ticks);
            throw Unreachable(ex);
        }
        catch (IOException ex)
        {
            throw new DataUnavailableException($"Could not read from the collector: {ex.Message}", ex);
        }
        catch (UnauthorizedAccessException ex)
        {
            throw new DataUnavailableException("This account may not read the collector's pipe. The collector grants access to one configured user and to administrators.", ex);
        }
        catch (InvalidOperationException ex)
        {
            // The server answered with an error message (for example "try again in a minute").
            throw new DataUnavailableException(ex.Message, ex);
        }
        catch (JsonException ex)
        {
            throw new DataUnavailableException($"The collector's answer to {verb} could not be read; the app and collector versions may differ. {ex.Message}", ex);
        }
    }
}
