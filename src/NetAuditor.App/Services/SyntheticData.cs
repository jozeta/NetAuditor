using System.Globalization;
using NetAuditor.Core;
using NetAuditor.Core.Pipe;

namespace NetAuditor.App.Services;

/// <summary>
/// Made-up data for validating the interface with large lists (<c>--synthetic 50000</c>). Deterministic
/// (fixed seed), clearly labelled in the window, and never mixed with real data.
/// </summary>
public sealed class SyntheticData : IAuditorData
{
    private readonly int _count;
    private readonly DateTime _now = DateTime.UtcNow;
    private readonly Lazy<List<ConnectionRow>> _rows;
    private readonly Lazy<List<RuleRow>> _rules;

    private static readonly (string Path, string? Service, string? Sig, string? Publisher)[] Apps =
    [
        (@"C:\Program Files\Google\Chrome\Application\chrome.exe", null, "Valid", "Google LLC"),
        (@"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe", null, "Valid", "Microsoft Corporation"),
        (@"C:\Windows\System32\svchost.exe", "Dnscache", "Valid", "Microsoft Windows"),
        (@"C:\Windows\System32\svchost.exe", "wuauserv", "Valid", "Microsoft Windows"),
        (@"C:\Program Files\Microsoft OneDrive\OneDrive.exe", null, "Valid", "Microsoft Corporation"),
        (@"C:\Users\demo\AppData\Local\SyncTool\synctool.exe", null, "NotSigned", null),
        (@"C:\Program Files\Microsoft Office\root\Office16\WINWORD.EXE", null, "Valid", "Microsoft Corporation"),
        (@"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe", null, "Valid", "Microsoft Windows"),
        (@"C:\Program Files (x86)\Steam\steam.exe", null, "Valid", "Valve Corp."),
        (@"C:\Program Files\Mozilla Firefox\firefox.exe", null, "Valid", "Mozilla Corporation"),
    ];

    private static readonly (string Host, string Address)[] Hosts =
    [
        ("www.google.com", "142.250.74.36"), ("update.microsoft.com", "20.72.235.82"), ("download.windowsupdate.com", "23.47.190.81"),
        ("onedrive.live.com", "13.107.42.13"), ("store.steampowered.com", "23.33.140.233"), ("example.org", "93.184.216.34"),
        ("cdn.example.net", "198.51.100.20"), ("telemetry.example.com", "203.0.113.77"), ("fonts.gstatic.com", "142.250.74.67"),
    ];

    public SyntheticData(int count)
    {
        _count = Math.Clamp(count, 1, 1_000_000);
        _rows = new(Generate);
        _rules = new(GenerateRules);
    }

    public string SourceName => $"synthetic data ({_count.ToString("N0", CultureInfo.CurrentCulture)} rows)";

    private List<ConnectionRow> Generate()
    {
        var random = new Random(42);
        var rows = new List<ConnectionRow>(_count);
        for (int i = 0; i < _count; i++)
        {
            var app = Apps[random.Next(Apps.Length)];
            var host = Hosts[random.Next(Hosts.Length)];
            // One app beacons every 5 minutes to one host, so the highlight has something to find.
            bool beacon = app.Path.EndsWith("synctool.exe", StringComparison.Ordinal);
            var seen = beacon ? _now.AddMinutes(-5 * (i % 2000)) : _now.AddSeconds(-random.Next(0, 30 * 24 * 3600));
            if (beacon) host = Hosts[7];
            int port = beacon ? 8443 : random.Next(20) == 0 ? 4444 + random.Next(3) : 443;
            bool udp = app.Service == "Dnscache";
            if (udp) { port = 53; host = ("", "192.168.1.1"); }
            string ruleOutcome = random.Next(10) == 0 ? "AllowedByRule" : "AllowedByDefault";
            rows.Add(new ConnectionRow(i + 1, seen, seen.AddSeconds(random.Next(1, 600)), 1000 + random.Next(500), _now.AddDays(-1),
                app.Path, app.Service ?? "", udp ? "Udp" : "Tcp", random.Next(30) == 0 ? "Inbound" : "Outbound", "ObservedHandshake",
                $"192.168.1.20:{49152 + random.Next(16000)}", $"{host.Address}:{port}", host.Host.Length == 0 ? null : host.Host,
                host.Host.Length == 0 ? "Unknown" : "Dns", random.Next(100, 5_000_000), random.Next(100, 50_000_000), random.Next(3) == 0,
                false, "Private", ruleOutcome, ruleOutcome == "AllowedByRule" ? [$"{Path.GetFileNameWithoutExtension(app.Path)} (Sole)"] : [],
                app.Sig, app.Publisher, "S-1-5-21-1000-1000-1000-1001"));
        }
        rows.Sort((a, b) => b.LastSeenUtc.CompareTo(a.LastSeenUtc));
        return rows;
    }

    private List<RuleRow> GenerateRules()
    {
        var random = new Random(7);
        var rules = new List<RuleRow>();
        string[] classes = ["Used", "Covered", "NoMatchingTraffic", "NotMeasurable"];
        string[] bindings = ["None", "Weak", "Moderate", "Strong"];
        for (int i = 0; i < 800; i++)
        {
            var app = Apps[i % Apps.Length];
            bool inbound = i % 3 == 0;
            string binding = bindings[random.Next(bindings.Length)];
            var tags = new List<string>();
            if (binding == "None" && inbound) tags.Add("Dangerous");
            if (i % 17 == 0) tags.Add("Redundant");
            if (i % 23 == 0) tags.Add("Unused");
            if (i % 41 == 0) tags.Add("Broken");
            rules.Add(new RuleRow($"{{synthetic-{i:D4}}}", $"Synthetic rule {i} – {Path.GetFileNameWithoutExtension(app.Path)}", i % 5 == 0 ? "Core Networking" : null,
                inbound ? "Inbound" : "Outbound", i % 11 == 0 ? "Block" : "Allow", i % 4 != 0, i % 29 == 0 ? "GroupPolicy" : "Local", "Domain, Private",
                binding == "None" ? null : app.Path, app.Service, null, "Tcp", inbound ? "443" : "Any", inbound ? "Any" : "443", "Any",
                binding, binding == "None" ? "any program" : app.Path, ["Synthetic data."], classes[random.Next(classes.Length)],
                random.Next(3) == 0 ? null : _now.AddHours(-random.Next(1, 700)), random.Next(0, 5000), [app.Path], tags, tags.Count > 0 ? ["RUL-01"] : []));
        }
        return rules;
    }

    /// <summary>The same replay and comparison as the collector, over the synthetic connections and rules.</summary>
    /// <summary>The synthetic connections as history shapes, as the collector's draft-flows query returns them.</summary>
    private List<NetAuditor.Core.Planning.HistoryFlow> SyntheticFlows()
    {
        var cutoff = _now.AddDays(-30);
        return [.. _rows.Value.Where(r => r.LastSeenUtc >= cutoff && r.Direction is "Inbound" or "Outbound")
            .Select(r =>
            {
                var (address, port) = ViewModels.Format.Endpoint(r.RemoteEndpoint);
                var (_, local) = ViewModels.Format.Endpoint(r.LocalEndpoint);
                return new NetAuditor.Core.Planning.HistoryFlow(r.ProcessPath, string.IsNullOrEmpty(r.Service) ? null : r.Service,
                    r.Direction == "Inbound" ? NetAuditor.Core.Firewall.RuleDirection.Inbound : NetAuditor.Core.Firewall.RuleDirection.Outbound,
                    r.Protocol == "Udp" ? 17 : 6, address, port, local,
                    NetAuditor.Core.Firewall.FirewallProfiles.Private, null, 1, r.PathUnverified, r.Hostname, r.FirstSeenUtc, r.LastSeenUtc);
            })];
    }

    private static readonly List<NetAuditor.Core.Firewall.FirewallProfileSettings> SyntheticProfiles =
        [.. new[] { NetAuditor.Core.Firewall.FirewallProfiles.Domain, NetAuditor.Core.Firewall.FirewallProfiles.Private, NetAuditor.Core.Firewall.FirewallProfiles.Public }
            .Select(p => new NetAuditor.Core.Firewall.FirewallProfileSettings { Profile = p })];

    private List<NetAuditor.Core.Firewall.FirewallRule> SyntheticRules() => [.. _rules.Value.Select(SyntheticFirewallRule).OfType<NetAuditor.Core.Firewall.FirewallRule>()];

    private Func<string, NetAuditor.Core.Ruleset.AppIdentity?> SyntheticIdentity()
    {
        var byPath = _rows.Value.Where(r => r.ProcessPath is not null).GroupBy(r => r.ProcessPath!, StringComparer.OrdinalIgnoreCase)
            .ToDictionary(g => g.Key, g => new NetAuditor.Core.Ruleset.AppIdentity(g.First().Publisher, g.First().SignatureStatus), StringComparer.OrdinalIgnoreCase);
        return p => byPath.GetValueOrDefault(p);
    }

    private Dictionary<string, NetAuditor.Core.Ruleset.RuleUseFacts> SyntheticUsage() =>
        _rules.Value.ToDictionary(r => r.Id, r => new NetAuditor.Core.Ruleset.RuleUseFacts(r.Id, r.UsageClass, r.Flows, r.LastUseUtc, r.UsageClass == "NoMatchingTraffic", null),
            StringComparer.OrdinalIgnoreCase);

    public Task<RulesetContextInfo> RulesetContextAsync(CancellationToken ct) => Task.Run(() =>
    {
        var flows = SyntheticFlows();
        var rules = SyntheticRules();
        var apps = NetAuditor.Core.Ruleset.ApplicationReview.Build(flows, SyntheticIdentity());
        var essentials = NetAuditor.Core.Ruleset.WindowsEssentials.For(false).Select(e => NetAuditor.Core.Ruleset.WindowsEssentials.Resolve(e, rules)).ToList();
        var ids = new HashSet<string>(essentials.SelectMany(e => e.Item.PredefinedRuleIds), StringComparer.OrdinalIgnoreCase);
        var existing = NetAuditor.Core.Ruleset.ExistingRuleAdvisor.Advise(rules, SyntheticUsage(), ids, SyntheticProfiles);
        var management = new NetAuditor.Core.Firewall.ManagementState(NetAuditor.Core.Firewall.ManagementKind.Standalone, false, ["Synthetic data."], []);
        var coverage = new BaselineCoverage(_now.AddDays(-30), 30, 9, ["Private"], _now.AddDays(-2), flows.Sum(f => f.Count),
            [.. flows.Where(f => f.Program is not null).Select(f => f.Program!).Distinct(StringComparer.OrdinalIgnoreCase)]);
        return new RulesetContextInfo(coverage, [.. apps.Take(400)], apps.Count > 400, essentials, existing,
            NetAuditor.Core.Ruleset.ExistingRuleAdvisor.AdminChangeList(existing), NetAuditor.Core.Ruleset.RoutePlanner.Choose(management), "Standalone",
            SyntheticProfiles, false, [], _now, []);
    }, ct);

    public Task<RulesetGenerateResult> RulesetGenerateAsync(IReadOnlyCollection<string> appKeys, CancellationToken ct) => Task.Run(() =>
    {
        var flows = SyntheticFlows();
        var keys = new HashSet<string>(appKeys, StringComparer.Ordinal);
        var results = NetAuditor.Core.Ruleset.ApplicationReview.Build(flows, SyntheticIdentity()).Where(a => keys.Contains(a.Key))
            .Select(a => NetAuditor.Core.Ruleset.RulesetGenerator.Generate(a, flows)).ToList();
        return new RulesetGenerateResult([.. results.SelectMany(r => r.Rules)], [.. results.SelectMany(r => r.Problems)]);
    }, ct);

    public Task<RulesetSimulateResult> RulesetSimulateAsync(NetAuditor.Core.Ruleset.RulesetSelection selection, CancellationToken ct) => Task.Run(() =>
    {
        var flows = SyntheticFlows();
        var rules = SyntheticRules();
        var keys = new HashSet<string>(selection.ApprovedApps, StringComparer.Ordinal);
        var generated = NetAuditor.Core.Ruleset.ApplicationReview.Build(flows, SyntheticIdentity()).Where(a => keys.Contains(a.Key))
            .SelectMany(a => NetAuditor.Core.Ruleset.RulesetGenerator.Generate(a, flows).Rules).ToList();
        var essentials = NetAuditor.Core.Ruleset.WindowsEssentials.For(false).Select(e => NetAuditor.Core.Ruleset.WindowsEssentials.Resolve(e, rules)).ToList();
        var ids = new HashSet<string>(essentials.SelectMany(e => e.Item.PredefinedRuleIds), StringComparer.OrdinalIgnoreCase);
        var existing = NetAuditor.Core.Ruleset.ExistingRuleAdvisor.Advise(rules, SyntheticUsage(), ids, SyntheticProfiles);
        var composed = NetAuditor.Core.Ruleset.RulesetComposer.Compose(selection, generated, essentials, existing);
        var result = NetAuditor.Core.Ruleset.RulesetSimulator.Simulate(rules, SyntheticProfiles, composed.Plan, flows, Environment.GetEnvironmentVariable);
        return new RulesetSimulateResult(30, result with { Programs = [.. result.Programs.Take(300)] }, composed.Notes);
    }, ct);

    public Task<NetAuditor.Core.Ruleset.PackageVerification> PackageVerifyAsync(PackageVerifyRequest request, CancellationToken ct) => Task.Run(() =>
        NetAuditor.Core.Ruleset.PackageVerifier.Verify(request.Rules, new HashSet<string>(request.ChannelRuleIds, StringComparer.Ordinal), SyntheticRules(), Environment.GetEnvironmentVariable), ct);

    public Task<IReadOnlyList<RuleChangeRow>> RuleChangesAsync(TimeSpan since, CancellationToken ct) => Task.FromResult<IReadOnlyList<RuleChangeRow>>([
        new RuleChangeRow(_now.AddDays(-1), _now.AddDays(-1), "Added", "{synthetic-0012}", "Synthetic rule 12 – svchost", "New rule.", [], @"C:\Windows\System32\msiexec.exe", @"DEMO\demo", 2097, _now.AddDays(-1)),
        new RuleChangeRow(_now.AddDays(-4), _now.AddDays(-4), "Modified", "{synthetic-0021}", "Synthetic rule 21 – msedge", "Remote ports: 443 → Any", ["RemotePorts"], null, null, null, null),
    ]);

    public Task<IReadOnlyList<NetAuditor.Core.Review.ProgramChange>> ProgramChangesAsync(TimeSpan since, CancellationToken ct) => Task.FromResult<IReadOnlyList<NetAuditor.Core.Review.ProgramChange>>([
        new(NetAuditor.Core.Review.ProgramChangeKind.UnsignedReplaced, Apps[5].Path, _now.AddDays(-2),
            "The file changed, and neither the old nor the new one is validly signed, so nothing shows that they come from the same maker.",
            ["Synthetic rule 25 – synctool"], ["{synthetic-0025}"]),
    ]);

    public Task<NetAuditor.Core.Review.CleanupPlan> CleanupAsync(CancellationToken ct) => Task.Run(() =>
    {
        var rules = SyntheticRules();
        var usage = SyntheticUsage();
        return NetAuditor.Core.Review.CleanupPlanner.Build(rules, usage, new HashSet<string>(),
            NetAuditor.Core.Ruleset.ExistingRuleAdvisor.Advise(rules, usage, new HashSet<string>(), SyntheticProfiles), Environment.GetEnvironmentVariable, _now);
    }, ct);

    public Task<DriftStateInfo> DriftStateAsync(CancellationToken ct) => Task.Run(() =>
        new DriftStateInfo(NetAuditor.Core.Ruleset.DriftBaseline.Take(SyntheticRules(), SyntheticProfiles, [], _now), [.. SyntheticUsage().Values]), ct);

    public Task<BuilderContextInfo> BuilderContextAsync(CancellationToken ct) => Task.Run(() =>
    {
        var apps = NetAuditor.Core.Builder.BuilderInventory.Build(SyntheticFlows(), SyntheticIdentity());
        var existing = SyntheticReplay().ExistingRules(r => string.Equals(r.Group, ProductInfo.FirewallRuleGroup, StringComparison.Ordinal));
        return new BuilderContextInfo(30, [.. apps.Take(400)], apps.Count > 400, [.. SyntheticProfiles], _now,
            [.. existing.Take(BuilderContextInfo.MaxExistingRules)], existing.Count > BuilderContextInfo.MaxExistingRules);
    }, ct);

    private NetAuditor.Core.Builder.BuilderReplay? _builderReplay;

    public Task<NetAuditor.Core.Builder.BuilderEffect> BuilderSimulateAsync(NetAuditor.Core.Builder.BuilderPlan plan, CancellationToken ct) => Task.Run(() =>
    {
        // The same checks the collector applies to a plan from the pipe.
        var checkedPlan = NetAuditor.Core.Builder.BuilderPlanner.ParsePlan(NetAuditor.Core.Builder.BuilderPlanner.PlanToJson(plan));
        return SyntheticReplay().Simulate(checkedPlan);
    }, ct);

    private NetAuditor.Core.Builder.BuilderReplay SyntheticReplay() =>
        _builderReplay ??= new NetAuditor.Core.Builder.BuilderReplay(SyntheticRules(), SyntheticProfiles, SyntheticFlows(), Environment.GetEnvironmentVariable);

    public Task<DraftCheckResult> DraftCheckAsync(NetAuditor.Core.Planning.RuleDraft draft, string? intendedProgram, CancellationToken ct) => Task.Run(() =>
    {
        var flows = SyntheticFlows();
        var preview = NetAuditor.Core.Planning.DraftChecker.Preview(draft, flows, Environment.GetEnvironmentVariable, intendedProgram);
        var rules = _rules.Value.Select(SyntheticFirewallRule).OfType<NetAuditor.Core.Firewall.FirewallRule>();
        var relations = NetAuditor.Core.Planning.DraftChecker.Relations(draft, rules, Environment.GetEnvironmentVariable);
        var profiles = new[] { NetAuditor.Core.Firewall.FirewallProfiles.Domain, NetAuditor.Core.Firewall.FirewallProfiles.Private, NetAuditor.Core.Firewall.FirewallProfiles.Public }
            .Select(p => new NetAuditor.Core.Firewall.FirewallProfileSettings { Profile = p }).ToList();
        return new DraftCheckResult(30, preview with { Programs = [.. preview.Programs.Take(50)], OtherPrograms = [.. preview.OtherPrograms.Take(50)] },
            [.. relations.Take(100)], profiles, _now);
    }, ct);

    private static NetAuditor.Core.Firewall.FirewallRule? SyntheticFirewallRule(RuleRow r)
    {
        try
        {
            return new NetAuditor.Core.Firewall.FirewallRule
            {
                Id = r.Id, DisplayName = r.DisplayName, Enabled = r.Enabled, Origin = Enum.Parse<NetAuditor.Core.Firewall.RuleOrigin>(r.Origin),
                Direction = Enum.Parse<NetAuditor.Core.Firewall.RuleDirection>(r.Direction), Action = Enum.Parse<NetAuditor.Core.Firewall.RuleAction>(r.Action),
                Program = r.Program, Service = r.Service, Protocol = NetAuditor.Core.Firewall.IpProtocol.Parse(r.Protocol),
                LocalPorts = NetAuditor.Core.Firewall.PortSet.Parse(r.LocalPorts.Split(',')), RemotePorts = NetAuditor.Core.Firewall.PortSet.Parse(r.RemotePorts.Split(',')),
                RemoteAddresses = NetAuditor.Core.Firewall.AddressSet.Parse(r.RemoteAddresses.Split(',')),
                Profiles = NetAuditor.Core.Firewall.FirewallProfiles.Domain | NetAuditor.Core.Firewall.FirewallProfiles.Private,
            };
        }
        catch (Exception e) when (e is FormatException or ArgumentException) { return null; }
    }

    public Task<StatusInfo> StatusAsync(CancellationToken ct) => Task.FromResult(new StatusInfo(ProductInfo.Name, ProductInfo.PipeProtocolVersion,
        _now.AddDays(-30), _now.AddDays(-30), _count, 120, 300, "(synthetic)", "synthetic"));

    public Task<IReadOnlyList<ConnectionRow>> ConnectionsAsync(TimeSpan since, int max, IProgress<int>? progress, CancellationToken ct) => Task.Run(() =>
    {
        var cutoff = _now - since;
        IReadOnlyList<ConnectionRow> result = [.. _rows.Value.Where(r => r.LastSeenUtc >= cutoff).Take(max)];
        progress?.Report(result.Count);
        return result;
    }, ct);

    public Task<IReadOnlyList<TrafficPoint>> TrafficAsync(TimeSpan since, CancellationToken ct) => Task.Run(() =>
    {
        var cutoff = _now - since;
        IReadOnlyList<TrafficPoint> result = [.. _rows.Value.Where(r => r.FirstSeenUtc >= cutoff)
            .GroupBy(r => new DateTime(r.FirstSeenUtc.Ticks / TimeSpan.TicksPerHour * TimeSpan.TicksPerHour, DateTimeKind.Utc))
            .OrderBy(g => g.Key).Select(g => new TrafficPoint(g.Key, g.Count(), g.Sum(r => r.BytesSent), g.Sum(r => r.BytesReceived)))];
        return result;
    }, ct);

    public Task<IReadOnlyList<TopRow>> TopAsync(string by, TimeSpan since, int limit, CancellationToken ct) => Task.Run(() =>
    {
        IReadOnlyList<TopRow> result = [.. _rows.Value.Where(r => r.LastSeenUtc >= _now - since)
            .GroupBy(r => by == "host" ? r.Hostname ?? r.RemoteEndpoint : r.ProcessPath ?? "(unknown)")
            .Select(g => new TopRow(g.Key, g.Count(), g.Sum(r => r.BytesSent), g.Sum(r => r.BytesReceived)))
            .OrderByDescending(t => t.BytesSent + t.BytesReceived).Take(limit)];
        return result;
    }, ct);

    public Task<NewSinceInfo> NewSinceAsync(DateTime afterUtc, CancellationToken ct) => Task.FromResult(new NewSinceInfo(afterUtc,
        [new NewItem(Apps[5].Path, _now.AddHours(-3), 2000)], [new NewItem(Hosts[7].Host, _now.AddHours(-3), 2000)]));

    public Task<AssessmentInfo> AssessmentAsync(bool complete, CancellationToken ct) => Task.FromResult(new AssessmentInfo(_now, _now, 39,
        ["FW-03: 1 finding, worst Critical: −25", "RUL-01: 1 finding, worst High: −10", "RUL-11: 1 finding, worst Low: −1", "100 − 36 = 64", "A critical finding is open, so the score is at most 39."],
        "Standalone", ["No Group Policy or MDM rules or settings were found (synthetic)."],
        [new ProfileStateRow("Domain", "True", "Block", "Allow", false), new ProfileStateRow("Private", "True", "Block", "Allow", true), new ProfileStateRow("Public", "True", "Allow", "Allow", false)],
        [
            new FindingRow("FW-03", "Default inbound action is Allow on the Public profile", "Critical", ["Dangerous"], "Evaluated",
                ["Public profile: DefaultInboundAction = Allow (synthetic)."], "Any program listening on any port is reachable on public networks.",
                "The default was changed.", "Set the default inbound action to Block for the Public profile.", [], ["CIS Windows 11 9.3.1"]),
            new FindingRow("RUL-01", "Inbound allow rule for any program", "High", ["Dangerous"], "Evaluated", ["Synthetic rule 0 allows TCP 443 for any program."],
                "Any program can accept connections on this port.", "The rule has no program condition.", "Restrict the rule to the program that needs it.", ["{synthetic-0000}"], []),
            new FindingRow("RUL-11", "Rule had no matching traffic in 30 days", "Low", ["Unused"], "Evaluated", ["No connection matched in 30 days of observation."],
                "Unused rules widen what is allowed without need.", "The software was removed or never used this rule.", "Disable the rule first; remove it later.", ["{synthetic-0023}"], []),
        ], [], [], false));

    public Task<IReadOnlyList<RuleRow>> RulesAsync(CancellationToken ct) => Task.Run(() => (IReadOnlyList<RuleRow>)_rules.Value, ct);

    /// <summary>
    /// Made-up traffic for a synthetic rule: the synthetic connections of the rule's program (or of a few
    /// programs, for a rule that allows any program), in its direction, thinned so counts vary per rule.
    /// </summary>
    private List<RuleTrafficRow> SyntheticRuleTraffic(string ruleId)
    {
        var rule = _rules.Value.FirstOrDefault(r => r.Id == ruleId);
        if (rule is null || rule.UsageClass is "NoMatchingTraffic" or "NotMeasurable" || !rule.Enabled) return [];
        int seed = int.Parse(ruleId.AsSpan(11, 4), CultureInfo.InvariantCulture);
        var programs = rule.Program is { } p ? new HashSet<string>([p], StringComparer.OrdinalIgnoreCase)
            : [.. Apps.Where((_, i) => (i + seed) % 4 == 0).Select(a => a.Path)];
        int thin = 3 + (seed % 17);
        var cutoff = _now.AddDays(-30);
        return [.. _rows.Value
            .Where(r => r.LastSeenUtc >= cutoff && r.Direction == rule.Direction && programs.Contains(r.ProcessPath ?? "") && r.FlowId % thin == 0)
            .OrderByDescending(r => r.FirstSeenUtc)
            .Select(r => new RuleTrafficRow(r.FlowId, r.FirstSeenUtc, r.ProcessPath, r.Service, r.Protocol, r.Direction, r.LocalEndpoint, r.RemoteEndpoint,
                r.Hostname, rule.Program is null ? "Shared" : r.FlowId % 9 == 0 ? "Possible" : "Sole", r.Profile, r.BytesSent, r.BytesReceived))];
    }

    public Task<IReadOnlyList<RuleTrafficRow>> RuleTrafficAsync(string ruleId, RuleAppRow? program, CancellationToken ct) => Task.Run(() =>
    {
        IReadOnlyList<RuleTrafficRow> result = [.. SyntheticRuleTraffic(ruleId)
            .Where(t => program is null || string.Equals(t.ProcessPath, program.ProcessPath, StringComparison.OrdinalIgnoreCase)).Take(500)];
        return result;
    }, ct);

    public Task<IReadOnlyList<RuleAppRow>> RuleAppsAsync(string ruleId, CancellationToken ct) => Task.Run(() =>
    {
        IReadOnlyList<RuleAppRow> result = [.. SyntheticRuleTraffic(ruleId)
            .GroupBy(t => t.ProcessPath ?? "", StringComparer.OrdinalIgnoreCase)
            .Select(g => new RuleAppRow(g.First().ProcessPath, false, string.Join(",", g.Select(t => t.Service).Where(s => !string.IsNullOrEmpty(s)).Distinct()) is { Length: > 0 } s ? s : null,
                g.Count(), g.Count(t => t.Credit == "Sole"), g.Count(t => t.Credit == "Shared"), g.Count(t => t.Credit == "Possible"),
                g.Sum(t => t.BytesSent), g.Sum(t => t.BytesReceived), g.Min(t => t.FirstSeenUtc), g.Max(t => t.FirstSeenUtc),
                g.Select(t => t.RemoteEndpoint[..t.RemoteEndpoint.LastIndexOf(':')]).Distinct().Count(),
                [.. g.Select(t => int.Parse(t.RemoteEndpoint[(t.RemoteEndpoint.LastIndexOf(':') + 1)..], CultureInfo.InvariantCulture)).Distinct().Take(20)]))
            .OrderByDescending(a => a.Connections)];
        return result;
    }, ct);

    public Task<IReadOnlyList<RuleUsageRow>> RuleUsageAsync(string ruleId, CancellationToken ct) => Task.FromResult<IReadOnlyList<RuleUsageRow>>([]);

    public Task<ExposureInfo> ExposureAsync(CancellationToken ct) => Task.FromResult(new ExposureInfo(_now, _now, "Private", [
        new ExposureItem("TCP", 445, "0.0.0.0", 4, "System", null, "Private", "Allow", "Rule", ["File and Printer Sharing (SMB-In)"], ["Evaluated: allowed by rule."]),
        new ExposureItem("TCP", 135, "0.0.0.0", 1200, @"C:\Windows\System32\svchost.exe", "RpcSs", "Private", "Block", "Default", [], ["No allow rule matches; default inbound action Block."]),
        new ExposureItem("UDP", 5353, "0.0.0.0", 2400, Apps[0].Path, null, "Private", "Unknown", "Possible", ["Google Chrome (mDNS-In) (possible)"], ["Interface condition could not be decided."]),
    ]));

    public Task<IReadOnlyList<BlockedRow>> BlockedAsync(TimeSpan since, CancellationToken ct) => Task.FromResult<IReadOnlyList<BlockedRow>>([
        new BlockedRow(_now.AddMinutes(-3), "WfpNetEvent", "Inbound", 17, "192.168.1.20:5351", "192.168.1.1:50621", null, "Query User", null, "FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V4",
            "ObservedDefault", [], [], "Observed: blocked by the default inbound action (filter \"Query User\").", "Private"),
        new BlockedRow(_now.AddMinutes(-9), "Security5157", "Outbound", 6, "192.168.1.20:50911", "203.0.113.77:8443", Apps[5].Path, null, "Default Outbound", "Connect",
            "ObservedDefault", [], [], "Observed: Windows reports filter origin \"Default Outbound\" (not a current rule ID: a default filter, or a rule that no longer exists).", "Private"),
        new BlockedRow(_now.AddMinutes(-26), "Security5157", "Outbound", 6, "192.168.1.20:51302", "198.51.100.20:443", Apps[1].Path, null, "{synthetic-0011}", "Connect",
            "ObservedRule", ["{synthetic-0011}"], ["{synthetic-0011}"], "Observed: Windows reports rule \"Synthetic rule 11 – msedge\" ({synthetic-0011}).", "Private"),
        new BlockedRow(_now.AddHours(-2), "Security5152", "Inbound", 6, "192.168.1.20:3389", "198.51.100.44:40112", null, null, "Port Scanning Prevention Filter", "Transport",
            "ObservedDefault", [], [], "Observed: Windows reports filter origin \"Port Scanning Prevention Filter\" (not a current rule ID: a default filter, or a rule that no longer exists).", "Public"),
    ]);

    public Task<CoverageInfo> CoverageAsync(CancellationToken ct) => Task.FromResult(new CoverageInfo(_now.AddDays(-30), TimeSpan.FromDays(29),
        [
            new SourceHealthRow("ETW Kernel-Network", "Running", _now, 1_000_000, 0, 0, "Synthetic."),
            new SourceHealthRow("Blocked traffic (Security 5157/5152)", "Off", null, 0, 0, 0, "Auditing is off (synthetic)."),
        ], ["Synthetic data: nothing here describes this computer."]));
}
