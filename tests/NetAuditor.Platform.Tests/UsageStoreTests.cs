using System.Collections.Immutable;
using System.Net;
using NetAuditor.Collector.Storage;
using NetAuditor.Core.Firewall;
using NetAuditor.Core.Flows;
using NetAuditor.Core.Model;
using NetAuditor.Core.Processes;
using NetAuditor.Core.Usage;

namespace NetAuditor.Platform.Tests;

/// <summary>Schema v2: rule versions, change journal, usage, blocked traffic and observation coverage.</summary>
public sealed class UsageStoreTests : IDisposable
{
    private readonly string _dir = Path.Combine(Path.GetTempPath(), "na-usage-" + Guid.NewGuid().ToString("N"));
    private string Db => Path.Combine(_dir, "history.db");
    private static readonly DateTime T0 = new(2026, 12, 22, 10, 0, 0, DateTimeKind.Utc);

    private static FirewallRule Rule(string id, string ports = "443") => new()
    {
        Id = id, DisplayName = "Rule " + id, Protocol = IpProtocol.Tcp, LocalPorts = PortSet.Parse([ports]),
    };

    [Fact]
    public void Rule_changes_open_and_close_versions_and_are_journaled_with_the_responsible_process()
    {
        using (var store = HistoryStore.Open(Db, secureDirectory: false))
        {
            // First snapshot is the baseline: versions, no journal entries.
            var baseline = RuleChangeDetector.Diff(new Dictionary<string, StoredRuleVersion>(), [Rule("a"), Rule("b")]);
            store.ApplyRuleChanges([.. baseline.Select(c => new RuleChangeRecord(c, T0, null))], T0, baseline: true);
            var current = store.LoadCurrentRuleVersions();
            Assert.Equal(2, current.Count);

            var changes = RuleChangeDetector.Diff(current, [Rule("a", "8443"), Rule("c")]);
            var responsible = new ChangeResponsible(@"C:\Setup\setup.exe", "S-1-5-18", 2099, T0.AddMinutes(1));
            store.ApplyRuleChanges([.. changes.Select(c => new RuleChangeRecord(c, T0, c.RuleId == "a" ? responsible : null))], T0.AddMinutes(2), baseline: false);
            Assert.Equal(["a", "c"], store.LoadCurrentRuleVersions().Keys.Order());
        }
        var q = new HistoryQueries(Db);
        var rows = q.RuleChanges(T0.AddDays(-1), 10);
        Assert.Equal(3, rows.Count);
        var modified = rows.Single(r => r.Kind == "Modified");
        Assert.Equal((@"C:\Setup\setup.exe", 2099), (modified.ResponsibleApplication, modified.ResponsibleEventId));
        Assert.Contains("LocalPorts", modified.ChangedFields);
        Assert.Null(rows.Single(r => r.Kind == "Added").ResponsibleApplication); // not logged = not guessed
        Assert.Equal(T0.AddMinutes(2), q.OpenRuleVersions()["a"].SinceUtc);
    }

    [Fact]
    public void Usage_days_are_merged_across_flushes_and_only_the_current_version_counts()
    {
        using (var store = HistoryStore.Open(Db, secureDirectory: false))
        {
            var day = DateOnly.FromDateTime(T0);
            RuleUsageDay Day(string hash, long sole, string addr)
            {
                var d = new RuleUsageDay { RuleId = "a", RuleHash = hash, Day = day, SoleFlows = sole, Bytes = 10, FirstUtc = T0, LastUtc = T0, Profiles = FirewallProfiles.Private };
                d.RemoteAddresses.Add(addr); d.Ports.Add(443); d.Applications.Add("app.exe");
                return d;
            }
            store.WriteUsage([Day("h1", 2, "203.0.113.1")]);
            store.WriteUsage([Day("h1", 3, "203.0.113.2")]);
            store.WriteUsage([Day("old", 99, "198.51.100.1")]);
        }
        var s = new HistoryQueries(Db).UsageSummaries(new Dictionary<string, string> { ["a"] = "h1" })["a"];
        Assert.Equal((5L, 20L, 1), (s.SoleFlows, s.Bytes, s.ActiveDays));
        Assert.Equal(["203.0.113.1", "203.0.113.2"], s.RemoteAddresses);
        Assert.Equal([443], s.Ports);
    }

    [Fact]
    public void Observation_coverage_counts_uptime_profiles_and_lost_events()
    {
        using (var store = HistoryStore.Open(Db, secureDirectory: false))
        {
            long run = store.StartRun(T0);
            store.Heartbeat(run, T0.AddHours(2));
            store.AddObservation(DateOnly.FromDateTime(T0), 3600, FirewallProfiles.Private, 0);
            store.AddObservation(DateOnly.FromDateTime(T0), 3600, FirewallProfiles.Private | FirewallProfiles.Public, 7);
        }
        var cov = new HistoryQueries(Db).Coverage(T0.AddHours(2), blockedTrafficObserved: false);
        Assert.Equal(TimeSpan.FromHours(2), cov.UptimeSince(T0));
        Assert.Equal(FirewallProfiles.Private | FirewallProfiles.Public, cov.ProfilesSince(T0));
        Assert.Equal(7, cov.LostSince(T0));
    }

    [Fact]
    public void Blocked_events_and_rule_traffic_round_trip()
    {
        var p = new ProcessKey(77, T0.AddHours(-1));
        using (var store = HistoryStore.Open(Db, secureDirectory: false))
        {
            var e = new BlockedEvent
            {
                TimeUtc = T0, Source = BlockSource.WfpNetEvent, Direction = RuleDirection.Inbound, Protocol = 6,
                LocalAddress = IPAddress.Parse("192.168.1.10"), LocalPort = 445, RemoteAddress = IPAddress.Parse("203.0.113.9"), RemotePort = 50000,
                FilterName = "Block SMB",
            };
            store.WriteBlocked([new BlockedRecord(e, new BlockAttribution(BlockBasis.ObservedNameOnly, ["{x}"], ["{x}"], "Observed (name only)"), FirewallProfiles.Public)]);

            long pid = store.UpsertProcess(new ProcessRecord { Key = p, ImagePath = @"C:\app\x.exe" }, "", T0);
            var flow = new FlowSnapshot(1, p, new FlowEndpoints(TransportProtocol.Tcp, IPAddress.Parse("192.168.1.10"), 443, IPAddress.Parse("203.0.113.5"), 50001),
                FlowDirection.Inbound, DirectionBasis.ObservedHandshake, T0, T0, 10, 20, false, false);
            var match = new FlowMatch(MatchOutcome.AllowedByRule, [new RuleCreditEntry("{web}", RuleCredit.Sole)], "Evaluated: allowed by rule \"web\".", null);
            store.WriteBatch([new FlowRow(flow, pid, @"C:\app\x.exe", "", null, NetAuditor.Core.Dns.HostnameSource.Unknown)
                { Evaluation = new FlowEvaluation(FirewallProfiles.Private, match) }], [], []);
        }
        var q = new HistoryQueries(Db);
        var b = Assert.Single(q.Blocked(T0.AddMinutes(-1), 10, null));
        Assert.Equal(("ObservedNameOnly", "203.0.113.9:50000", "Public"), (b.Basis, b.RemoteEndpoint, b.Profile));
        Assert.Empty(q.Blocked(T0.AddMinutes(-1), 10, "no-such"));
        var t = Assert.Single(q.RuleTraffic("{web}", T0.AddDays(-1), 10));
        Assert.Equal(("Sole", "Private", "203.0.113.5:50001"), (t.Credit, t.Profile, t.RemoteEndpoint));
        Assert.Empty(q.RuleTraffic("{other}", T0.AddDays(-1), 10));
    }

    [Fact]
    public void A_connection_that_could_not_be_evaluated_is_evaluated_later_and_never_changed_back()
    {
        using var store = HistoryStore.Open(Db, secureDirectory: false);
        var p = new ProcessKey(5, T0);
        long pid = store.UpsertProcess(new ProcessRecord { Key = p, ImagePath = @"C:\app\x.exe" }, "", T0);
        void Write(MatchOutcome outcome, params RuleCreditEntry[] credits) => store.WriteBatch([new FlowRow(
            new FlowSnapshot(1, p, new FlowEndpoints(TransportProtocol.Tcp, IPAddress.Parse("192.168.1.10"), 50000, IPAddress.Parse("203.0.113.5"), 443),
                FlowDirection.Outbound, DirectionBasis.ObservedHandshake, T0, T0, 1, 1, false, false), pid, @"C:\app\x.exe", "", null, NetAuditor.Core.Dns.HostnameSource.Unknown)
            { Evaluation = new FlowEvaluation(FirewallProfiles.Private, new FlowMatch(outcome, [.. credits], "x", null)) }], [], []);
        var q = new HistoryQueries(Db);
        Write(MatchOutcome.NotEvaluated);
        Assert.Empty(q.RuleTraffic("{web}", T0.AddDays(-1), 10));
        Write(MatchOutcome.AllowedByRule, new RuleCreditEntry("{web}", RuleCredit.Sole));
        Assert.Single(q.RuleTraffic("{web}", T0.AddDays(-1), 10));
        Write(MatchOutcome.NotEvaluated);
        Write(MatchOutcome.AllowedByRule, new RuleCreditEntry("{other}", RuleCredit.Sole));
        Assert.Single(q.RuleTraffic("{web}", T0.AddDays(-1), 10));
        Assert.Empty(q.RuleTraffic("{other}", T0.AddDays(-1), 10));
    }

    [Fact]
    public void Retention_removes_old_processes_that_were_never_seen_to_end()
    {
        using var store = HistoryStore.Open(Db, secureDirectory: false);
        ProcessRecord Process(int pid, int daysAgo, ProcessKey? parent = null) => new() { Key = new ProcessKey(pid, T0.AddDays(-daysAgo)), ImagePath = "p" + pid, ParentKey = parent, ParentPid = parent?.Pid ?? 0 };
        store.UpsertProcess(Process(1, 50), "", T0.AddDays(-50));
        store.UpsertProcess(Process(2, 50), "", T0.AddDays(-50));
        long child = store.UpsertProcess(Process(3, 1, new ProcessKey(2, T0.AddDays(-50))), "", T0.AddDays(-1));
        store.WriteBatch([new FlowRow(new FlowSnapshot(1, new ProcessKey(3, T0.AddDays(-1)),
            new FlowEndpoints(TransportProtocol.Tcp, IPAddress.Parse("192.168.1.10"), 50000, IPAddress.Parse("203.0.113.5"), 443),
            FlowDirection.Outbound, DirectionBasis.ObservedHandshake, T0.AddDays(-1), T0, 1, 1, false, false), child, "p3", "", null, NetAuditor.Core.Dns.HostnameSource.Unknown)], [], []);
        Assert.Equal(1, store.ApplyRetention(T0, TimeSpan.FromDays(30), TimeSpan.FromDays(365)).Processes);
        Assert.Equal([2, 3], new HistoryQueries(Db).Processes(10).Select(r => r.Pid).Order());
    }

    [Fact]
    public void Rule_applications_are_totalled_over_all_matching_traffic_and_traffic_can_be_narrowed_to_one_program()
    {
        using (var store = HistoryStore.Open(Db, secureDirectory: false))
        {
            var rows = new List<FlowRow>();
            long id = 0;
            void Add(string path, bool unverified, int pid, string remote, int port, RuleCredit credit, long bytes)
            {
                var key = new ProcessKey(pid, T0.AddHours(-1));
                long p = store.UpsertProcess(new ProcessRecord { Key = key, ImagePath = path, PathFromEventOnly = unverified }, "", T0);
                var flow = new FlowSnapshot(++id, key, new FlowEndpoints(TransportProtocol.Tcp, IPAddress.Parse("192.168.1.10"), 50000 + (int)id, IPAddress.Parse(remote), port),
                    FlowDirection.Outbound, DirectionBasis.ObservedHandshake, T0.AddMinutes(id), T0.AddMinutes(id), bytes, bytes, true, false);
                var match = new FlowMatch(MatchOutcome.AllowedByRule, [new RuleCreditEntry("{web}", credit)], "x", null);
                rows.Add(new FlowRow(flow, p, path, "", null, NetAuditor.Core.Dns.HostnameSource.Unknown) { Evaluation = new FlowEvaluation(FirewallProfiles.Private, match) });
            }
            for (int i = 0; i < 600; i++) Add(@"C:\a\browser.exe", false, 10, $"203.0.113.{i % 3}", 443, RuleCredit.Sole, 10);
            Add(@"C:\a\browser.exe", false, 10, "203.0.113.9", 80, RuleCredit.Shared, 5);
            Add(@"C:\a\browser.exe", true, 11, "198.51.100.1", 443, RuleCredit.Possible, 7); // same path, but only from an event
            Add(@"C:\b\tool.exe", false, 12, "198.51.100.2", 8443, RuleCredit.Sole, 1);
            store.WriteBatch(rows, [], []);
        }
        var q = new HistoryQueries(Db);
        var apps = q.RuleApplications("{web}", T0.AddDays(-1), 50);
        Assert.Equal(3, apps.Count);
        var browser = apps.Single(a => a.ProcessPath == @"C:\a\browser.exe" && !a.PathUnverified);
        Assert.Equal(601, browser.Connections); // not capped by the traffic list's page size
        Assert.Equal((600L, 1L, 0L), (browser.Sole, browser.Shared, browser.Possible));
        Assert.Equal(4, browser.Destinations);
        Assert.Equal([443, 80], browser.RemotePorts);
        Assert.Equal(601 * 10 - 5, browser.BytesSent);
        Assert.Equal(apps[0], browser); // most connections first
        var forged = apps.Single(a => a.PathUnverified);
        Assert.Equal(1, forged.Connections);

        var only = q.RuleTraffic("{web}", T0.AddDays(-1), 5000, @"c:\b\TOOL.exe", unverified: false);
        Assert.Equal("198.51.100.2:8443", Assert.Single(only).RemoteEndpoint);
        Assert.Single(q.RuleTraffic("{web}", T0.AddDays(-1), 5000, @"C:\a\browser.exe", unverified: true));
        Assert.Equal(601, q.RuleTraffic("{web}", T0.AddDays(-1), 5000, @"C:\a\browser.exe", unverified: false).Count);
        Assert.Empty(q.RuleApplications("{other}", T0.AddDays(-1), 50));

        // The draft replay sees each connection shape once, with its count.
        var shapes = q.DraftFlows(T0.AddDays(-1), 1000);
        Assert.Equal(603, shapes.Sum(f => f.Count));
        Assert.Equal(200, shapes.Single(f => f.RemoteAddress!.ToString() == "203.0.113.0").Count);
        var draft = new NetAuditor.Core.Planning.RuleDraft
        {
            Id = "0123456789abcdef0123456789abcdef", DisplayName = "browser", Program = @"C:\a\browser.exe", Protocol = "TCP", RemotePorts = ["443"],
        };
        var preview = NetAuditor.Core.Planning.DraftChecker.Preview(draft, shapes, _ => null);
        Assert.Equal(601, preview.Matched); // 600 verified plus the event-only one at the same path
        // The event-only connection is listed apart, never merged into the verified program.
        Assert.Equal(600, preview.Programs.Single(p => !p.PathUnverified).Connections);
        Assert.Equal(1, preview.Programs.Single(p => p.PathUnverified).Connections);
        var withIntent = NetAuditor.Core.Planning.DraftChecker.Preview(draft, shapes, _ => null, @"C:\a\browser.exe");
        Assert.True(Assert.Single(withIntent.OtherPrograms).PathUnverified);
    }

    [Fact]
    public void Connections_page_with_offset_and_carry_evaluation_and_new_since_finds_first_appearances()
    {
        var old = new ProcessKey(10, T0.AddDays(-2));
        var fresh = new ProcessKey(11, T0.AddHours(-1));
        using (var store = HistoryStore.Open(Db, secureDirectory: false))
        {
            long oldId = store.UpsertProcess(new ProcessRecord { Key = old, ImagePath = @"C:\old\a.exe" }, "", T0.AddDays(-2));
            long newId = store.UpsertProcess(new ProcessRecord { Key = fresh, ImagePath = @"C:\new\b.exe" }, "", T0);
            FlowRow Row(long id, ProcessKey p, long rowId, string path, string remote, DateTime at) =>
                new(new FlowSnapshot(id, p, new FlowEndpoints(TransportProtocol.Tcp, IPAddress.Parse("192.168.1.10"), 50000 + (int)id, IPAddress.Parse(remote), 443),
                    FlowDirection.Outbound, DirectionBasis.ObservedHandshake, at, at, 1, 2, false, false), rowId, path, "", null, NetAuditor.Core.Dns.HostnameSource.Unknown)
                { Evaluation = new FlowEvaluation(FirewallProfiles.Private, new FlowMatch(MatchOutcome.AllowedByRule, [new RuleCreditEntry("{web}", RuleCredit.Shared)], "x", null)) };
            store.WriteBatch([
                Row(1, old, oldId, @"C:\old\a.exe", "198.51.100.1", T0.AddDays(-2)),
                Row(2, old, oldId, @"C:\old\a.exe", "198.51.100.1", T0.AddMinutes(-5)),
                Row(3, fresh, newId, @"C:\new\b.exe", "203.0.113.50", T0.AddMinutes(-1)),
            ], [], []);
        }
        var q = new HistoryQueries(Db);
        var first = q.Connections(T0.AddDays(-3), 2, null);
        var second = q.Connections(T0.AddDays(-3), 2, null, offset: 2);
        Assert.Equal([3L, 2L, 1L], [.. first.Concat(second).Select(r => r.FlowId)]);
        var c = first[0];
        Assert.Equal(("Private", "AllowedByRule"), (c.Profile, c.RuleOutcome));
        Assert.Equal("{web}\u001fShared", Assert.Single(c.Rules!));

        var news = q.NewSince(T0.AddDays(-1), 10);
        Assert.Equal(@"C:\new\b.exe", Assert.Single(news.Applications).Name);
        Assert.Equal("203.0.113.50", Assert.Single(news.Destinations).Name);
        Assert.False(news.Applications[0].PathUnverified);
        Assert.False(news.Truncated);
        var limited = q.NewSince(T0.AddDays(-3), 1); // two addresses are new since then; only one fits
        Assert.True(limited.Truncated);
        Assert.Single(limited.Destinations);
        Assert.True(HistoryQueries.NewSinceMaxCharacters * 3 < NetAuditor.Core.Pipe.PipeFraming.MaxResponseBytes); // worst case, 3 UTF-8 bytes per character, fits
    }

    [Fact]
    public void A_forged_long_hostname_never_hides_its_address()
    {
        var p = new ProcessKey(12, T0.AddHours(-1));
        using (var store = HistoryStore.Open(Db, secureDirectory: false))
        {
            long id = store.UpsertProcess(new ProcessRecord { Key = p, ImagePath = @"C:\x\y.exe" }, "", T0);
            var flow = new FlowSnapshot(1, p, new FlowEndpoints(TransportProtocol.Tcp, IPAddress.Parse("192.168.1.10"), 50000, IPAddress.Parse("203.0.113.99"), 443),
                FlowDirection.Outbound, DirectionBasis.ObservedHandshake, T0, T0, 1, 1, false, false);
            store.WriteBatch([new FlowRow(flow, id, @"C:\x\y.exe", "", new string('a', 10_000) + ".example", NetAuditor.Core.Dns.HostnameSource.ObservedDnsSameProcess)], [], []);
        }
        var d = Assert.Single(new HistoryQueries(Db).NewSince(T0.AddDays(-1), 10).Destinations);
        Assert.StartsWith("203.0.113.99 (", d.Name, StringComparison.Ordinal);
        Assert.True(d.Name.Length <= "203.0.113.99 ()".Length + HistoryQueries.MaxHostnameLabel);
    }

    [Fact]
    public void A_version_1_database_is_upgraded_in_place()
    {
        using (var store = HistoryStore.Open(Db, secureDirectory: false)) { }
        // Simulate a v1 database by dropping what v2 added (ALTER TABLE DROP COLUMN needs SQLite 3.35+).
        using (var c = new Microsoft.Data.Sqlite.SqliteConnection($"Data Source={Db};Pooling=False"))
        {
            c.Open();
            using var cmd = c.CreateCommand();
            cmd.CommandText = """
                DROP TABLE flow_rule; DROP TABLE rule_version; DROP TABLE rule_change; DROP TABLE rule_usage_daily; DROP TABLE blocked_event; DROP TABLE observation_day;
                ALTER TABLE flow DROP COLUMN profile; ALTER TABLE flow DROP COLUMN rule_outcome; ALTER TABLE flow DROP COLUMN rule_explanation;
                ALTER TABLE flow DROP COLUMN service_known; DROP TABLE file_seen;
                DELETE FROM schema_version; INSERT INTO schema_version VALUES (1);
                """;
            cmd.ExecuteNonQuery();
        }
        using (var store = HistoryStore.Open(Db, secureDirectory: false)) Assert.False(store.HasRuleVersions());
    }

    [Fact]
    public void Whether_the_service_was_known_is_stored_and_stays_not_recorded_for_older_connections()
    {
        FlowRow Row(HistoryStore store, long id, bool known, string service = "")
        {
            var key = new ProcessKey((int)id, T0.AddDays(-1));
            long process = store.UpsertProcess(new ProcessRecord { Key = key, ImagePath = $@"C:\app\{id}.exe" }, "", T0);
            var flow = new FlowSnapshot(id, key, new FlowEndpoints(TransportProtocol.Tcp, IPAddress.Parse("192.168.1.5"), 50000, IPAddress.Parse("203.0.113.5"), 443),
                FlowDirection.Outbound, DirectionBasis.ObservedHandshake, T0, T0, 1, 1, true, false);
            return new FlowRow(flow, process, "x", service, null, NetAuditor.Core.Dns.HostnameSource.Unknown)
            { ServiceKnown = known, Evaluation = new FlowEvaluation(FirewallProfiles.Private, new FlowMatch(MatchOutcome.AllowedByDefault, [], "", null)) };
        }
        using (var store = HistoryStore.Open(Db, secureDirectory: false))
            store.WriteBatch([Row(store, 1, known: true), Row(store, 2, known: false), Row(store, 3, known: false)], [], []);
        using (var c = new Microsoft.Data.Sqlite.SqliteConnection($"Data Source={Db};Pooling=False"))
        {
            c.Open();
            using var cmd = c.CreateCommand();
            cmd.CommandText = "UPDATE flow SET service_known = NULL WHERE id = 3;"; // as after upgrading an older database
            cmd.ExecuteNonQuery();
        }
        using (var store = HistoryStore.Open(Db, secureDirectory: false))
            store.WriteBatch([Row(store, 2, known: true, "Dnscache"), Row(store, 1, known: false)], [], []); // found later; and never forgotten
        var q = new HistoryQueries(Db);
        var flows = q.DraftFlows(T0.AddDays(-1), 10).ToDictionary(f => f.Program!);
        Assert.Equal((true, true, (bool?)null), (flows[@"C:\app\1.exe"].ServiceKnown, flows[@"C:\app\2.exe"].ServiceKnown, flows[@"C:\app\3.exe"].ServiceKnown));
        Assert.Equal("Dnscache", flows[@"C:\app\2.exe"].EvaluatedService);
        Assert.Equal([null, true, true], q.Connections(T0.AddDays(-1), 10, null).Select(r => r.ServiceKnown));
    }

    public void Dispose()
    {
        Microsoft.Data.Sqlite.SqliteConnection.ClearAllPools();
        try { Directory.Delete(_dir, recursive: true); } catch (IOException) { }
    }
}
