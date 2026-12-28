using NetAuditor.Core.Builder;
using System.Text.Json;
using NetAuditor.Core;
using NetAuditor.Core.Changes;
using NetAuditor.Core.Firewall;
using NetAuditor.Core.Pipe;
using NetAuditor.Core.Planning;
using NetAuditor.Core.Review;
using NetAuditor.Core.Ruleset;
using NetAuditor.Platform.Firewall;

namespace NetAuditor.Collector.Pipe;

/// <summary>
/// The ruleset builder's verbs (prompt §8). All read-only: they combine stored history, the collector's last
/// firewall read and the change records RuleHelper wrote. Nothing here can change the firewall.
/// </summary>
public sealed partial class PipeServer
{
    private const int RulesetDays = 30;
    private const int RulesetMaxShapes = 200_000;
    private const int MaxApplications = 400;
    private static readonly string[] UpdateServices = ["wuauserv", "UsoSvc", "BITS", "DoSvc"];

    private FirewallView RulesetView() =>
        state.Firewall?.View ?? throw new ArgumentException("The collector has not read the firewall rules yet; try again in a minute.");

    private List<HistoryFlow> RulesetFlows() => _queries.DraftFlows(DateTime.UtcNow.AddDays(-RulesetDays), RulesetMaxShapes);

    private Func<string, AppIdentity?> IdentityLookup()
    {
        var identities = _queries.FileIdentities();
        return path => identities.TryGetValue(path, out var i) ? new AppIdentity(i.Publisher, i.SignatureStatus) : null;
    }

    private RulesetContextInfo RulesetContext()
    {
        var view = RulesetView();
        var problems = new List<string>();
        var flows = RulesetFlows();
        var apps = ApplicationReview.Build(flows, IdentityLookup());
        bool domain = view.Snapshot.Evidence.DomainJoined == true;
        var essentials = WindowsEssentials.For(domain).Select(e => WindowsEssentials.Resolve(e, view.Snapshot.Rules)).ToList();
        var essentialIds = new HashSet<string>(essentials.SelectMany(e => e.Item.PredefinedRuleIds), StringComparer.OrdinalIgnoreCase);
        var applied = AppliedRules.From(ReadChangeRecords(problems));
        var existing = ExistingRuleAdvisor.Advise(view.Snapshot.Rules, UsageFacts(), essentialIds, view.Snapshot.Profiles, applied, view.Environment);
        var management = ManagementDetector.Detect(view.Snapshot);
        var (start, uptime) = _queries.Uptime();
        var coverage = new BaselineCoverage(
            start == default ? null : start, Math.Round(uptime.TotalDays, 1), _queries.CollectorStarts(),
            [.. flows.Select(f => f.Profile).Distinct().Order().Select(p => p.ToString())],
            flows.Where(f => f.Service is { } s && UpdateServices.Contains(s, StringComparer.OrdinalIgnoreCase)).Max(f => f.LastSeenUtc),
            flows.Sum(f => f.Count),
            [.. flows.Where(f => !f.PathUnverified && f.Program is not null).Select(f => f.Program!).Distinct(StringComparer.OrdinalIgnoreCase).Take(5000)]);
        var rulesetRules = view.Snapshot.Rules.Where(r => r.Origin.IsLocal() && LocalStepPlanner.IsRulesetRule(r))
            .Select(RuleDraft.FromCreatedRule).OfType<RuleDraft>().ToList();
        return new RulesetContextInfo(coverage, [.. apps.Take(MaxApplications)], apps.Count > MaxApplications, essentials, existing,
            ExistingRuleAdvisor.AdminChangeList(existing), RoutePlanner.Choose(management), management.Kind.ToString(),
            [.. view.Snapshot.Profiles], domain, rulesetRules, view.ReadUtc, problems);
    }

    private List<ProgramChange> ProgramChanges(Dictionary<string, string> args)
    {
        var view = RulesetView();
        var changes = ProgramChangeDetector.Detect(_queries.FileVersions(), view.Snapshot.Rules, view.Environment, Since(args, TimeSpan.FromDays(30)));
        return [.. changes.Take(Limit(args, 200))];
    }

    private CleanupPlan Cleanup()
    {
        var view = RulesetView();
        var usage = UsageFacts();
        var essentialIds = new HashSet<string>(WindowsEssentials.For(view.Snapshot.Evidence.DomainJoined == true)
            .Select(e => WindowsEssentials.Resolve(e, view.Snapshot.Rules)).SelectMany(e => e.Item.PredefinedRuleIds), StringComparer.OrdinalIgnoreCase);
        // A record that cannot be read only means that a rule of ours is treated like any other here.
        var advice = ExistingRuleAdvisor.Advise(view.Snapshot.Rules, usage, essentialIds, view.Snapshot.Profiles, AppliedRules.From(ReadChangeRecords([])), view.Environment);
        return CleanupPlanner.Build(view.Snapshot.Rules, usage, essentialIds, advice, view.Environment, view.ReadUtc);
    }

    private RulesetGenerateResult RulesetGenerate(Dictionary<string, string> args)
    {
        var keys = ParseList(args, "apps");
        var flows = RulesetFlows();
        var apps = ApplicationReview.Build(flows, IdentityLookup()).Where(a => keys.Contains(a.Key)).ToList();
        var rules = new List<GeneratedRule>();
        var problems = new List<GenerationProblem>();
        foreach (var app in apps)
        {
            var (r, p) = RulesetGenerator.Generate(app, flows, SystemFolders.Current);
            rules.AddRange(r);
            problems.AddRange(p);
        }
        return new RulesetGenerateResult(rules, problems);
    }

    private RulesetSimulateResult RulesetSimulate(Dictionary<string, string> args)
    {
        var view = RulesetView();
        if (!args.TryGetValue("selection", out var json) || json.Length > PipeFraming.MaxRequestBytes)
            throw new ArgumentException("selection must be a ruleset selection (JSON).");
        RulesetSelection selection;
        try { selection = RulesetProject.ParseSelection(json); }
        catch (InvalidDataException e) { throw new ArgumentException(e.Message); }

        var flows = RulesetFlows();
        var approved = new HashSet<string>(selection.ApprovedApps, StringComparer.Ordinal);
        var generated = ApplicationReview.Build(flows, IdentityLookup()).Where(a => approved.Contains(a.Key))
            .SelectMany(a => RulesetGenerator.Generate(a, flows, SystemFolders.Current).Rules).ToList();
        bool domain = view.Snapshot.Evidence.DomainJoined == true;
        var essentials = WindowsEssentials.For(domain).Select(e => WindowsEssentials.Resolve(e, view.Snapshot.Rules)).ToList();
        var essentialIds = new HashSet<string>(essentials.SelectMany(e => e.Item.PredefinedRuleIds), StringComparer.OrdinalIgnoreCase);
        var problems = new List<string>();
        var existing = ExistingRuleAdvisor.Advise(view.Snapshot.Rules, UsageFacts(), essentialIds, view.Snapshot.Profiles,
            AppliedRules.From(ReadChangeRecords(problems)), view.Environment);
        var composed = RulesetComposer.Compose(selection, generated, essentials, existing);
        var result = RulesetSimulator.Simulate(view.Snapshot.Rules, view.Snapshot.Profiles, composed.Plan, flows, view.Environment);
        return new RulesetSimulateResult(RulesetDays, result with { Programs = [.. result.Programs.Take(300)] }, [.. composed.Notes, .. problems]);
    }

    private BuilderContextInfo BuilderContext()
    {
        var view = RulesetView();
        var apps = BuilderInventory.Build(RulesetFlows(), IdentityLookup());
        var existing = BuilderReplayFor(fresh: true, out _).ExistingRules(r => string.Equals(r.Group, ProductInfo.FirewallRuleGroup, StringComparison.Ordinal));
        return new BuilderContextInfo(RulesetDays, [.. apps.Take(MaxApplications)], apps.Count > MaxApplications, [.. view.Snapshot.Profiles], view.ReadUtc,
            [.. existing.Take(BuilderContextInfo.MaxExistingRules)], existing.Count > BuilderContextInfo.MaxExistingRules);
    }

    private BuilderEffect BuilderSimulate(Dictionary<string, string> args)
    {
        if (!args.TryGetValue("plan", out var json) || json.Length > PipeFraming.MaxRequestBytes)
            throw new ArgumentException("plan must be a rules-builder plan (JSON).");
        BuilderPlan plan;
        try { plan = BuilderPlanner.ParsePlan(json); }
        catch (InvalidDataException e) { throw new ArgumentException(e.Message); }
        var replay = BuilderReplayFor(fresh: false, out var workLock);
        BuilderEffect effect;
        lock (workLock) effect = replay.Simulate(plan);   // one builder computation at a time: at most one core
        return effect with { Apps = [.. effect.Apps.Take(MaxApplications)] };
    }

    // The rules builder replays the history after every click. Matching the history against today's rules is the
    // expensive part, so it is kept for a short while and rebuilt when the rules were read again.
    // Any client allowed on the pipe can ask for this work, and it runs in the LocalSystem collector, so: one builder
    // computation runs at a time (one core at most); opening the page reuses a replay built in the last few seconds,
    // so a client asking in a loop cannot keep rebuilding; and an unused replay is released after its lifetime.
    private static readonly TimeSpan BuilderReplayLifetime = TimeSpan.FromMinutes(2);
    private static readonly TimeSpan BuilderMinRebuildInterval = TimeSpan.FromSeconds(10);
    private readonly Lock _builderReplayLock = new();
    private (BuilderReplay Replay, DateTime RulesReadUtc, DateTime BuiltUtc)? _builderReplay;
    private Timer? _builderReplayExpiry;

    /// <param name="fresh">Rebuild now (the page was opened or refreshed), so it starts from the current history.</param>
    /// <param name="workLock">Hold it while computing with the replay: builder work runs one request at a time.</param>
    private BuilderReplay BuilderReplayFor(bool fresh, out Lock workLock)
    {
        workLock = _builderReplayLock;
        var view = RulesetView();
        lock (_builderReplayLock)
        {
            _builderReplayExpiry ??= new Timer(_ => ReleaseBuilderReplay());
            _builderReplayExpiry.Change(BuilderReplayLifetime, Timeout.InfiniteTimeSpan);
            if (_builderReplay is { } cached && cached.RulesReadUtc == view.ReadUtc)
            {
                var age = DateTime.UtcNow - cached.BuiltUtc;
                if (age < (fresh ? BuilderMinRebuildInterval : BuilderReplayLifetime)) return cached.Replay;
            }
            var replay = new BuilderReplay(view.Snapshot.Rules, view.Snapshot.Profiles, RulesetFlows(), view.Environment);
            _builderReplay = (replay, view.ReadUtc, DateTime.UtcNow);
            return replay;
        }
    }

    private void ReleaseBuilderReplay()
    {
        lock (_builderReplayLock) _builderReplay = null;
    }

    public override void Dispose()
    {
        _builderReplayExpiry?.Dispose();
        base.Dispose();
    }

    private PackageVerification PackageVerify(Dictionary<string, string> args)
    {
        var view = RulesetView();
        if (!args.TryGetValue("package", out var json) || json.Length > PipeFraming.MaxRequestBytes) throw new ArgumentException("package must be a package-A description (JSON).");
        PackageVerifyRequest? request;
        try { request = JsonSerializer.Deserialize<PackageVerifyRequest>(json, PipeJson.Options); }
        catch (JsonException) { throw new ArgumentException("package is not valid JSON."); }
        if (request is null || request.Rules.Count == 0 || request.Rules.Count > 5000) throw new ArgumentException("package must contain 1 to 5000 rules.");
        return PackageVerifier.Verify(request.Rules, new HashSet<string>(request.ChannelRuleIds, StringComparer.Ordinal), view.Snapshot.Rules, view.Environment);
    }

    private DriftStateInfo DriftState()
    {
        var view = RulesetView();
        // Dated by when the rules were read, not by now: the app must be able to tell a view from before its change.
        var current = DriftBaseline.Take(view.Snapshot.Rules, view.Snapshot.Profiles, _queries.FileIdentities().Values, view.ReadUtc);
        return new DriftStateInfo(current, [.. UsageFacts().Values]);
    }

    /// <summary>Usage per rule, in the form the ruleset logic needs.</summary>
    private Dictionary<string, RuleUseFacts> UsageFacts() =>
        RuleUsage([]).DistinctBy(u => u.RuleId, StringComparer.OrdinalIgnoreCase).ToDictionary(u => u.RuleId, u => new RuleUseFacts(u.RuleId, u.Class, u.SoleFlows + u.SharedFlows + u.PossibleFlows, u.LastUseUtc,
            u.DisableSuggested, u.RareEventWarning, [.. u.Ports], u.DetailTruncated), StringComparer.OrdinalIgnoreCase);

    private const long MaxRecordBytes = 8 * 1024 * 1024;

    /// <summary>
    /// RuleHelper's records (administrators write, users read). They decide which rules count as the app's own,
    /// so they are read only from a folder that is not a link and that only SYSTEM or administrators can write to.
    /// Otherwise no record is trusted: every rule is then treated like any other rule.
    /// </summary>
    private List<ChangeRecord> ReadChangeRecords(List<string> problems)
    {
        var records = new List<ChangeRecord>();
        string dir = ProductInfo.ChangesDirectory;
        if (!Directory.Exists(dir)) return records;
        if (_o.DataDirectoryWarning is not null || !TrustedFolder.IsAdminOnly(dir) || !TrustedFolder.IsAdminOnly(Path.GetDirectoryName(dir)!))
        {
            problems.Add("The change records folder is not protected as expected, so no rule is recognised as created by this app.");
            return records;
        }
        foreach (var file in Directory.EnumerateFiles(dir, "*.json"))
        {
            try
            {
                var info = new FileInfo(file);
                if (info.Attributes.HasFlag(FileAttributes.ReparsePoint) || info.Length > MaxRecordBytes) throw new InvalidDataException("not a plain record file");
                using var stream = new FileStream(file, FileMode.Open, FileAccess.Read, FileShare.Read);
                if (stream.Length > MaxRecordBytes) throw new InvalidDataException("too large");
                using var reader = new StreamReader(stream);
                records.Add(ChangeRecord.Parse(reader.ReadToEnd()));
            }
            catch (Exception e) when (e is IOException or UnauthorizedAccessException or InvalidDataException)
            {
                problems.Add($"A change record ({Path.GetFileName(file)}) could not be read; rules it created are treated like any other rule.");
            }
        }
        return records;
    }

    private static HashSet<string> ParseList(Dictionary<string, string> args, string name)
    {
        if (!args.TryGetValue(name, out var json) || json.Length > PipeFraming.MaxRequestBytes) throw new ArgumentException($"{name} must be a JSON list.");
        try { return new HashSet<string>(JsonSerializer.Deserialize<List<string>>(json) ?? [], StringComparer.Ordinal); }
        catch (JsonException) { throw new ArgumentException($"{name} must be a JSON list of strings."); }
    }
}
