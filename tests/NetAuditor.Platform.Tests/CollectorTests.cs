using System.Buffers.Binary;
using System.IO.Pipes;
using System.Net;
using System.Security.AccessControl;
using System.Security.Principal;
using System.Text.Json;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;
using NetAuditor.Collector;
using NetAuditor.Collector.Pipe;
using NetAuditor.Collector.Storage;
using NetAuditor.Core.Dns;
using NetAuditor.Core.Flows;
using NetAuditor.Core.Model;
using NetAuditor.Core.Pipe;
using NetAuditor.Core.Processes;

namespace NetAuditor.Platform.Tests;

public sealed class HistoryStoreTests : IDisposable
{
    private readonly string _dir = Path.Combine(Path.GetTempPath(), "na-store-" + Guid.NewGuid().ToString("N"));
    private string Db => Path.Combine(_dir, "history.db");
    private static readonly DateTime T0 = new(2026, 12, 22, 10, 0, 0, DateTimeKind.Utc);

    private static FlowSnapshot Flow(long id, ProcessKey p, DateTime first, DateTime last, long sent, long recv) => new(id, p,
        new FlowEndpoints(TransportProtocol.Tcp, IPAddress.Parse("192.168.0.10"), 50000, IPAddress.Parse("104.20.23.154"), 443),
        FlowDirection.Outbound, DirectionBasis.ObservedHandshake, first, last, sent, recv, false, false);

    [Fact]
    public void Roundtrip_flow_hourly_and_dns_then_update_and_query()
    {
        var p = new ProcessKey(1234, T0.AddHours(-1));
        using (var store = HistoryStore.Open(Db, secureDirectory: false))
        {
            long pid = store.UpsertProcess(new ProcessRecord { Key = p, ImagePath = @"C:\app\x.exe" }, "", T0);
            Assert.Equal(pid, store.UpsertProcess(new ProcessRecord { Key = p, UserSid = "S-1-5-21-1" }, "", T0)); // same row, merged
            var row = new FlowRow(Flow(1, p, T0, T0.AddSeconds(5), 100, 1000), pid, @"C:\app\x.exe", "", "example.com", HostnameSource.ObservedDnsSameProcess);
            store.WriteBatch([row], [new FlowHourlyDelta(1, T0, 100, 1000, 1)],
                [new DnsObservation(T0, 1234, "example.com", [IPAddress.Parse("104.20.23.154")])]);
            // Second flush: more bytes for the same flow. Totals are replaced; hourly deltas add up.
            store.WriteBatch([row with { Flow = Flow(1, p, T0, T0.AddSeconds(9), 150, 5000) }], [new FlowHourlyDelta(1, T0, 50, 4000, 0)], []);
            Assert.Equal(2, store.NextFlowId());
        }

        var q = new HistoryQueries(Db);
        var c = Assert.Single(q.Connections(T0.AddMinutes(-1), 10, null));
        Assert.Equal((150L, 5000L, "example.com", "ObservedDnsSameProcess"), (c.BytesSent, c.BytesReceived, c.Hostname, c.HostnameSource));
        Assert.Equal("104.20.23.154:443", c.RemoteEndpoint);
        var top = Assert.Single(q.Top(T0, "app", 10));
        Assert.Equal((1L, 150L, 5000L), (top.Flows, top.BytesSent, top.BytesReceived));
        Assert.Empty(q.Connections(T0.AddMinutes(-1), 10, "no-such-app"));
        Assert.Single(q.Connections(T0.AddMinutes(-1), 10, "EXAMPLE"));
    }

    [Fact]
    public void Filter_is_bound_as_a_parameter_not_concatenated()
    {
        using (var store = HistoryStore.Open(Db, secureDirectory: false))
        {
            var p = new ProcessKey(1, T0);
            long pid = store.UpsertProcess(new ProcessRecord { Key = p, ImagePath = "a" }, "", T0);
            store.WriteBatch([new FlowRow(Flow(1, p, T0, T0, 1, 1), pid, "a", "", null, HostnameSource.Unknown)], [], []);
        }
        Assert.Empty(new HistoryQueries(Db).Connections(T0.AddMinutes(-1), 10, "x') OR 1=1 --"));
    }

    [Fact]
    public void Retention_removes_old_detail_but_keeps_recent_and_summary()
    {
        using var store = HistoryStore.Open(Db, secureDirectory: false);
        var p = new ProcessKey(1, T0.AddDays(-40));
        long pid = store.UpsertProcess(new ProcessRecord { Key = p, ImagePath = "a" }, "", T0);
        store.WriteBatch([
            new FlowRow(Flow(1, p, T0.AddDays(-40), T0.AddDays(-40), 1, 1), pid, "a", "", null, HostnameSource.Unknown),
            new FlowRow(Flow(2, p, T0.AddDays(-1), T0.AddDays(-1), 1, 1), pid, "a", "", null, HostnameSource.Unknown)],
            [new FlowHourlyDelta(1, T0.AddDays(-40), 1, 1, 1)], []);
        var removed = store.ApplyRetention(T0, TimeSpan.FromDays(30), TimeSpan.FromDays(365));
        Assert.Equal(1, removed.Flows);
        Assert.Equal(0, removed.Hourly);
    }

    [Fact]
    public void Unpinned_observation_is_never_upgraded_by_a_later_verified_result()
    {
        using (var store = HistoryStore.Open(Db, secureDirectory: false))
        {
            long early = store.UpsertProcess(new ProcessRecord { Key = new ProcessKey(10, T0), ImagePath = @"C:\app\x.exe" }, "", T0);
            long later = store.UpsertProcess(new ProcessRecord { Key = new ProcessKey(11, T0.AddMinutes(1)), ImagePath = @"C:\app\x.exe" }, "", T0);
            var unpinned = new Platform.Identity.FileIdentity(@"C:\app\x.exe", 1, T0, "AB12", null, null, Platform.Identity.SignatureStatus.Error,
                Platform.Identity.SignatureKind.None, null, "open for writing", PathMatchesRunningProcess: false, Pinned: false);
            store.UpsertFileIdentity(unpinned, early, T0);
            store.UpsertFileIdentity(unpinned with { Signature = Platform.Identity.SignatureStatus.Valid, Pinned = true, SignatureDetail = null }, later, T0);
        }
        var rows = new HistoryQueries(Db).Processes(10).ToDictionary(r => r.Pid);
        Assert.Equal("Error", rows[10].SignatureStatus);
        Assert.Equal("Valid", rows[11].SignatureStatus);
    }

    [Fact]
    public void A_file_that_was_replaced_and_put_back_leaves_all_three_versions()
    {
        using (var store = HistoryStore.Open(Db, secureDirectory: false))
        {
            long id = store.UpsertProcess(new ProcessRecord { Key = new ProcessKey(10, T0), ImagePath = @"C:\app\x.exe" }, "", T0);
            var good = new Platform.Identity.FileIdentity(@"C:\app\x.exe", 1, T0, "AA", null, null, Platform.Identity.SignatureStatus.Valid, Platform.Identity.SignatureKind.None, "Contoso", null);
            var bad = good with { Sha256 = "BB", Signature = Platform.Identity.SignatureStatus.NotSigned, Publisher = null };
            store.UpsertFileIdentity(good, id, T0);
            store.UpsertFileIdentity(good, id, T0.AddMinutes(1));                                             // nothing new
            store.UpsertFileIdentity(bad with { Signature = Platform.Identity.SignatureStatus.Error }, id, T0.AddMinutes(2)); // not conclusive
            store.UpsertFileIdentity(bad, id, T0.AddMinutes(3));
            store.UpsertFileIdentity(good, id, T0.AddMinutes(4));
        }
        var seen = new HistoryQueries(Db).FileVersions();
        Assert.Equal(["Valid", "NotSigned", "Valid"], seen.Select(v => v.SignatureStatus));
        var rule = new Core.Firewall.FirewallRule { Id = "r", DisplayName = "r", Direction = Core.Firewall.RuleDirection.Outbound, Program = @"C:\app\x.exe" };
        Assert.Equal(Core.Review.ProgramChangeKind.SignatureLost, Assert.Single(Core.Review.ProgramChangeDetector.Detect(seen, [rule], _ => null, T0)).Kind);
    }

    [Fact]
    public void Database_from_an_incompatible_build_is_refused_with_a_clear_message()
    {
        Directory.CreateDirectory(_dir);
        using (var old = new Microsoft.Data.Sqlite.SqliteConnection($"Data Source={Db};Pooling=False"))
        {
            old.Open();
            using var cmd = old.CreateCommand();
            cmd.CommandText = "CREATE TABLE schema_version(version INTEGER NOT NULL); INSERT INTO schema_version VALUES (1);" +
                              "CREATE TABLE process(id INTEGER PRIMARY KEY, pid INTEGER);";
            cmd.ExecuteNonQuery();
        }
        var ex = Assert.Throws<InvalidOperationException>(() => HistoryStore.Open(Db, secureDirectory: false));
        Assert.Contains("incompatible", ex.Message, StringComparison.Ordinal);
    }

    [Fact]
    public void Stored_event_path_is_marked_unverified_and_replaced_by_a_verified_one()
    {
        using (var store = HistoryStore.Open(Db, secureDirectory: false))
        {
            var key = new ProcessKey(20, T0);
            long rowId = store.UpsertProcess(new ProcessRecord { Key = key, ImagePath = @"C:\claimed.exe", PathFromEventOnly = true }, "", T0);
            store.WriteBatch([new FlowRow(Flow(1, key, T0, T0, 1, 1), rowId, "[unverified] C:\\claimed.exe", "", null, HostnameSource.Unknown)], [], []);
            Assert.True(new HistoryQueries(Db).Processes(10).Single().PathUnverified);
            Assert.True(new HistoryQueries(Db).Connections(T0.AddMinutes(-1), 10, null).Single().PathUnverified);
            store.UpsertProcess(new ProcessRecord { Key = key, ImagePath = @"C:\real.exe" }, "", T0);
            store.UpsertProcess(new ProcessRecord { Key = key, ImagePath = @"C:\forged.exe", PathFromEventOnly = true }, "", T0);
        }
        var row = new HistoryQueries(Db).Processes(10).Single();
        Assert.Equal((@"C:\real.exe", false), (row.Path, row.PathUnverified));
    }

    [Fact]
    public void Directory_created_by_a_standard_user_is_not_trusted()
    {
        // Under %ProgramData% a standard user can pre-create the folder; such a folder must be moved aside.
        Directory.CreateDirectory(_dir);
        Assert.False(HistoryStore.IsTrusted(new DirectoryInfo(_dir)));
    }

    [Fact]
    public void Sqlite_version_includes_the_pinned_cve_fixes()
    {
        using var store = HistoryStore.Open(Db, secureDirectory: false);
        Assert.True(Version.Parse(store.SqliteVersion()) >= new Version(3, 54, 0), $"SQLite {store.SqliteVersion()} lacks fixes from 3.54.0");
    }

    public void Dispose()
    {
        Microsoft.Data.Sqlite.SqliteConnection.ClearAllPools();
        try { Directory.Delete(_dir, true); } catch (IOException) { }
    }
}

public sealed class PipeServerTests : IAsyncDisposable
{
    private readonly string _pipe = "NetAuditor.test." + Guid.NewGuid().ToString("N");
    private readonly string _dir = Path.Combine(Path.GetTempPath(), "na-pipe-" + Guid.NewGuid().ToString("N"));
    private readonly PipeServer _server;

    public PipeServerTests()
    {
        var options = Options.Create(new CollectorOptions { PipeName = _pipe, DatabasePath = Path.Combine(_dir, "h.db"), SecureDataDirectory = false });
        HistoryStore.Open(options.Value.DatabasePath, secureDirectory: false).Dispose(); // create schema
        _server = new PipeServer(options, new CollectorState(), NullLogger<PipeServer>.Instance);
        _server.StartAsync(CancellationToken.None).GetAwaiter().GetResult();
    }

    // Same rights the CLI requests: read/write data only.
    private NamedPipeClientStream NarrowClient() => new(".", _pipe,
        PipeAccessRights.ReadData | PipeAccessRights.WriteData | PipeAccessRights.ReadAttributes | PipeAccessRights.Synchronize,
        PipeOptions.Asynchronous, TokenImpersonationLevel.Identification, HandleInheritability.None);

    [Fact]
    public void Allowed_user_of_another_account_gets_data_access_only()
    {
        // FILE_READ_DATA | FILE_WRITE_DATA | FILE_READ_ATTRIBUTES | READ_CONTROL | SYNCHRONIZE: no FILE_CREATE_PIPE_INSTANCE (0x4).
        string sddl = PipeServer.BuildSddl("S-1-5-18", "S-1-5-21-1-2-3-1001");
        var dacl = new RawSecurityDescriptor(sddl).DiscretionaryAcl!;
        var user = dacl.Cast<CommonAce>().Single(a => a.SecurityIdentifier.Value == "S-1-5-21-1-2-3-1001");
        Assert.Equal(0x120083, user.AccessMask);
        Assert.Equal(0, user.AccessMask & 0x4);
        Assert.Contains(dacl.Cast<CommonAce>(), a => a.AceType == AceType.AccessDenied && a.SecurityIdentifier.IsWellKnown(WellKnownSidType.NetworkSid));
    }

    [Fact]
    public void Server_account_keeps_full_control_so_it_can_add_instances()
    {
        string sddl = PipeServer.BuildSddl("S-1-5-21-1-2-3-1001", "S-1-5-21-1-2-3-1001");
        var aces = new RawSecurityDescriptor(sddl).DiscretionaryAcl!.Cast<CommonAce>().Where(a => a.SecurityIdentifier.Value == "S-1-5-21-1-2-3-1001").ToList();
        Assert.Equal(0x10000000, Assert.Single(aces).AccessMask); // GENERIC_ALL
    }

    [Fact]
    public async Task Many_sequential_clients_are_served()
    {
        for (int i = 0; i < 10; i++) Assert.True((await Send(new PipeRequest(1, PipeVerbs.Status, null))).Ok);
    }

    private async Task<PipeResponse> Send(object request)
    {
        using var client = NarrowClient();
        await client.ConnectAsync(20_000, TestContext.Current.CancellationToken);
        await PipeFraming.WriteAsync(client, JsonSerializer.SerializeToUtf8Bytes(request, PipeJson.Options), PipeFraming.MaxRequestBytes, TestContext.Current.CancellationToken);
        var raw = await PipeFraming.ReadAsync(client, PipeFraming.MaxResponseBytes, TestContext.Current.CancellationToken);
        return JsonSerializer.Deserialize<PipeResponse>(raw!, PipeJson.Options)!;
    }

    [Fact]
    public async Task Status_query_succeeds_for_the_allowed_user()
    {
        var r = await Send(new PipeRequest(1, PipeVerbs.Status, null));
        Assert.True(r.Ok, r.Error);
        Assert.Equal("NetAuditor", r.Data!.Value.GetProperty("product").GetString());
    }

    [Fact]
    public async Task Unknown_verb_and_wrong_version_are_rejected()
    {
        Assert.Equal("Unknown verb.", (await Send(new PipeRequest(1, "delete-everything", null))).Error);
        Assert.StartsWith("Unsupported protocol version", (await Send(new PipeRequest(99, PipeVerbs.Status, null))).Error, StringComparison.Ordinal);
    }

    [Fact]
    public async Task Null_argument_is_rejected_and_the_server_keeps_serving()
    {
        var r = await Send(new { version = 1, verb = PipeVerbs.Connections, args = new Dictionary<string, string?> { ["since"] = null } });
        Assert.False(r.Ok);
        Assert.True((await Send(new PipeRequest(1, PipeVerbs.Status, null))).Ok);
    }

    [Fact]
    public async Task Invalid_arguments_are_rejected_with_a_message()
    {
        var r = await Send(new PipeRequest(1, PipeVerbs.Connections, new() { ["since"] = "1y; DROP" }));
        Assert.False(r.Ok);
    }

    [Fact]
    public async Task Oversized_request_closes_the_connection()
    {
        using var client = NarrowClient();
        await client.ConnectAsync(20_000, TestContext.Current.CancellationToken);
        var header = new byte[4];
        BinaryPrimitives.WriteInt32LittleEndian(header, PipeFraming.MaxRequestBytes + 1);
        await client.WriteAsync(header, TestContext.Current.CancellationToken);
        await client.FlushAsync(TestContext.Current.CancellationToken);
        var buffer = new byte[1];
        Assert.Equal(0, await client.ReadAsync(buffer, TestContext.Current.CancellationToken)); // server dropped us
    }

    public async ValueTask DisposeAsync()
    {
        await _server.StopAsync(CancellationToken.None);
        _server.Dispose();
        Microsoft.Data.Sqlite.SqliteConnection.ClearAllPools();
        try { Directory.Delete(_dir, true); } catch (IOException) { }
    }
}

