using System.IO.Pipes;
using System.Runtime.InteropServices;
using System.Security.AccessControl;
using System.Security.Principal;
using System.Text.Json;
using Microsoft.Extensions.Options;
using Microsoft.Win32.SafeHandles;
using NetAuditor.Collector.Storage;
using NetAuditor.Core;
using NetAuditor.Core.Assessment;
using NetAuditor.Core.Pipe;
using NetAuditor.Core.Planning;
using NetAuditor.Core.Usage;

namespace NetAuditor.Collector.Pipe;

/// <summary>
/// Serves the read-only query protocol on a local named pipe.
/// Security:
/// <list type="bullet">
/// <item>Remote clients are rejected by the pipe itself (PIPE_REJECT_REMOTE_CLIENTS) and by a deny ACE for NETWORK.</item>
/// <item>Access is limited to SYSTEM, Administrators and one configured user. That user gets only
///   read/write-data rights, not FILE_CREATE_PIPE_INSTANCE, so it cannot squat additional instances.</item>
/// <item>The first instance is created with FILE_FLAG_FIRST_PIPE_INSTANCE: if anyone else already owns the name, the server refuses to start.</item>
/// <item>Requests are size-limited, versioned, and restricted to the fixed verb list. There are no write verbs.</item>
/// </list>
/// </summary>
public sealed partial class PipeServer(IOptions<CollectorOptions> options, CollectorState state, ILogger<PipeServer> log) : BackgroundService
{
    private const int MaxInstances = 4;
    private static readonly TimeSpan IdleTimeout = TimeSpan.FromSeconds(30);

    // FILE_READ_DATA | FILE_WRITE_DATA | FILE_READ_ATTRIBUTES | READ_CONTROL | SYNCHRONIZE
    private const string ClientAccessMask = "0x120083";

    private readonly CollectorOptions _o = options.Value;
    private readonly HistoryQueries _queries = new(options.Value.DatabasePath);
    protected override Task ExecuteAsync(CancellationToken stoppingToken)
    {
        string? userSid = ResolveAllowedUser();

        // Claim the name before any listener starts. FILE_FLAG_FIRST_PIPE_INSTANCE fails if another
        // process already owns the name (squatting); then the pipe stays off rather than joining it.
        NamedPipeServerStream first;
        try { first = CreatePipeServerInstance(userSid, firstInstance: true); }
        catch (IOException ex)
        {
            log.LogCritical(ex, "Could not claim pipe \\\\.\\pipe\\{Name}. Another process may own the name; the pipe is disabled.", _o.PipeName);
            return Task.CompletedTask;
        }
        log.LogInformation("Pipe \\\\.\\pipe\\{Name}: access for SYSTEM, Administrators{User}.", _o.PipeName,
            userSid is null ? "" : $" and {userSid}");

        var listeners = new List<Task> { ListenAsync(first, userSid, stoppingToken) };
        try
        {
            for (int i = 1; i < MaxInstances; i++)
                listeners.Add(ListenAsync(CreatePipeServerInstance(userSid, firstInstance: false), userSid, stoppingToken));
        }
        catch (IOException ex) { log.LogWarning(ex, "Fewer pipe listeners than planned ({Count}).", listeners.Count); }
        return Task.WhenAll(listeners);
    }

    private string? ResolveAllowedUser()
    {
        if (!string.IsNullOrWhiteSpace(_o.AllowedUserSid)) return new SecurityIdentifier(_o.AllowedUserSid).Value; // validates the SID syntax
        if (Microsoft.Extensions.Hosting.WindowsServices.WindowsServiceHelpers.IsWindowsService()) return null; // administrators only
        return WindowsIdentity.GetCurrent().User?.Value; // console/development mode
    }

    /// <summary>
    /// Serves one client at a time. The next instance is created before the current one is
    /// released, so this process always holds the pipe name and no other process can claim it
    /// between clients.
    /// </summary>
    private async Task ListenAsync(NamedPipeServerStream server, string? userSid, CancellationToken ct)
    {
        while (true)
        {
            try
            {
                await server.WaitForConnectionAsync(ct);
                await ServeAsync(server, ct);
            }
            catch (OperationCanceledException) when (ct.IsCancellationRequested) { await server.DisposeAsync(); return; }
            catch (Exception ex) when (ex is IOException or PipeProtocolException or JsonException or TimeoutException or OperationCanceledException)
            {
                log.LogWarning("Pipe client dropped: {Message}", ex.Message);
            }
            catch (Exception ex)
            {
                // A request must never stop a listener or the collector. Log, drop this client, go on.
                log.LogError(ex, "Unexpected error while serving a pipe client; the client was dropped.");
            }

            NamedPipeServerStream next;
            try { next = CreatePipeServerInstance(userSid, firstInstance: false); }
            catch (IOException ex)
            {
                log.LogError(ex, "Could not create the next pipe instance; this listener stops.");
                await server.DisposeAsync();
                return;
            }
            await server.DisposeAsync();
            server = next;
        }
    }

    private async Task ServeAsync(NamedPipeServerStream server, CancellationToken ct)
    {
        while (server.IsConnected)
        {
            using var idle = CancellationTokenSource.CreateLinkedTokenSource(ct);
            idle.CancelAfter(IdleTimeout);
            byte[]? request;
            try { request = await PipeFraming.ReadAsync(server, PipeFraming.MaxRequestBytes, idle.Token); }
            catch (OperationCanceledException) when (!ct.IsCancellationRequested) { return; } // idle client
            if (request is null) return;

            var response = Handle(request);
            var bytes = JsonSerializer.SerializeToUtf8Bytes(response, PipeJson.Options);
            if (bytes.Length > PipeFraming.MaxResponseBytes)
                bytes = JsonSerializer.SerializeToUtf8Bytes(Error("Response too large; request fewer rows."), PipeJson.Options);
            // A client that stops reading must not hold the listener: the write has the same deadline.
            using var write = CancellationTokenSource.CreateLinkedTokenSource(ct);
            write.CancelAfter(IdleTimeout);
            await PipeFraming.WriteAsync(server, bytes, PipeFraming.MaxResponseBytes, write.Token);
        }
    }

    private PipeResponse Handle(byte[] raw)
    {
        PipeRequest? request;
        try { request = JsonSerializer.Deserialize<PipeRequest>(raw, PipeJson.Options); }
        catch (JsonException) { return Error("Malformed request."); }
        if (request is null) return Error("Empty request.");
        if (request.Version != ProductInfo.PipeProtocolVersion) return Error($"Unsupported protocol version {request.Version}; server speaks {ProductInfo.PipeProtocolVersion}.");
        if (!PipeVerbs.All.Contains(request.Verb)) return Error("Unknown verb.");

        var args = request.Args ?? new Dictionary<string, string>();
        if (args.Count > 8 || args.Any(a => a.Key is null || a.Value is null || a.Key.Length > 32))
            return Error("Invalid arguments.");
        try
        {
            object data = request.Verb switch
            {
                PipeVerbs.Status => Status(),
                PipeVerbs.Connections => Connections(args),
                PipeVerbs.Top => _queries.Top(Since(args, TimeSpan.FromHours(24)), args.GetValueOrDefault("by", "app"), Limit(args, 20)),
                PipeVerbs.Processes => _queries.Processes(Limit(args, 100)),
                PipeVerbs.Coverage => Coverage(),
                PipeVerbs.RuleUsage => RuleUsage(args),
                PipeVerbs.RuleChanges => _queries.RuleChanges(Since(args, TimeSpan.FromDays(30)), Limit(args, 200)),
                PipeVerbs.RuleTraffic => _queries.RuleTraffic(RuleId(args), Since(args, TimeSpan.FromDays(30)), Limit(args, 200), Program(args), args.GetValueOrDefault("unverified") == "1"),
                PipeVerbs.RuleApps => _queries.RuleApplications(RuleId(args), Since(args, TimeSpan.FromDays(30)), Limit(args, 500)),
                PipeVerbs.Blocked => _queries.Blocked(Since(args, TimeSpan.FromHours(24)), Limit(args, 200), Filter(args)),
                PipeVerbs.Exposure => Exposure(),
                PipeVerbs.Assessment => Assessment(args),
                PipeVerbs.Rules => Rules(),
                PipeVerbs.NewSince => NewSince(args),
                PipeVerbs.Traffic => _queries.Traffic(Since(args, TimeSpan.FromHours(24))),
                PipeVerbs.DraftCheck => OneAtATime(() => DraftCheck(args)),
                PipeVerbs.RulesetContext => OneAtATime(RulesetContext),
                PipeVerbs.RulesetGenerate => OneAtATime(() => RulesetGenerate(args)),
                PipeVerbs.RulesetSimulate => OneAtATime(() => RulesetSimulate(args)),
                PipeVerbs.ProgramChanges => ProgramChanges(args),
                PipeVerbs.Cleanup => OneAtATime(Cleanup),
                PipeVerbs.DriftState => DriftState(),
                PipeVerbs.PackageVerify => PackageVerify(args),
                PipeVerbs.BuilderContext => BuilderContext(),
                PipeVerbs.BuilderSimulate => BuilderSimulate(args),
                _ => throw new InvalidOperationException("unreachable"),
            };
            return new PipeResponse(ProductInfo.PipeProtocolVersion, true, null, JsonSerializer.SerializeToElement(data, PipeJson.Options));
        }
        catch (ArgumentException ex) { return Error(ex.Message); }
        catch (Microsoft.Data.Sqlite.SqliteException ex)
        {
            log.LogWarning(ex, "Query {Verb} failed.", request.Verb);
            return Error("The history database is not available yet.");
        }
    }

    private readonly Lock _replayLock = new();

    /// <summary>Requests that replay the history run one at a time, so a client that repeats them uses one core at most.</summary>
    private T OneAtATime<T>(Func<T> work) { lock (_replayLock) return work(); }

    private StatusInfo Status()
    {
        var s = state.Current;
        var (first, flows) = _queries.Totals();
        return new StatusInfo(ProductInfo.Name, ProductInfo.PipeProtocolVersion, s.StartedUtc, first, flows, s.ActiveFlows, s.TrackedProcesses, _o.DatabasePath, s.SqliteVersion);
    }

    /// <summary>Classification of every current rule (or one), computed from stored usage and observation time.</summary>
    private List<RuleUsageRow> RuleUsage(Dictionary<string, string> args)
    {
        var view = state.Firewall?.View ?? throw new ArgumentException("The collector has not read the firewall rules yet; try again in a minute.");
        string? only = args.TryGetValue("rule", out var r) ? RuleId(args) : null;
        string? wanted = args.GetValueOrDefault("class");
        var open = _queries.OpenRuleVersions();
        var hashes = view.HashByRule.Where(kv => only is null || kv.Key.Equals(only, StringComparison.OrdinalIgnoreCase)).ToDictionary(kv => kv.Key, kv => kv.Value, StringComparer.OrdinalIgnoreCase);
        var usage = _queries.UsageSummaries(hashes);
        var coverage = _queries.Coverage(DateTime.UtcNow, state.Firewall?.BlockedTrafficObserved ?? false);
        var rows = new List<RuleUsageRow>();
        foreach (var rule in view.Snapshot.Rules)
        {
            if (!hashes.ContainsKey(rule.Id)) continue;
            // The period of this version starts when it was first stored; a version not stored yet starts now.
            var since = open.TryGetValue(rule.Id, out var v) && v.Hash == hashes[rule.Id] ? v.SinceUtc : DateTime.UtcNow;
            var c = RuleUsageClassifier.Classify(rule, usage.GetValueOrDefault(rule.Id), coverage, since);
            if (wanted is not null && !c.Class.ToString().Equals(wanted, StringComparison.OrdinalIgnoreCase)) continue;
            var u = c.Usage;
            rows.Add(new RuleUsageRow(rule.Id, rule.DisplayName, rule.Direction.ToString(), rule.Action.ToString(), rule.Enabled, rule.Origin.ToString(),
                c.Class.ToString(), c.Period, c.ScopeUse, c.Reasons, c.DisableSuggested, c.Advice, c.RareEventWarning, since,
                u?.FirstUseUtc, u?.LastUseUtc, u?.SoleFlows ?? 0, u?.SharedFlows ?? 0, u?.PossibleFlows ?? 0, u?.Bytes ?? 0, u?.ActiveDays ?? 0,
                u?.Applications ?? [], u?.RemoteAddresses ?? [], u?.Ports ?? [], u?.CoMatched ?? [], u?.DetailTruncated ?? false));
        }
        return rows;
    }

    /// <summary>Listening sockets combined with the inbound rules, per active profile.</summary>
    private ExposureInfo Exposure()
    {
        var fw = state.Firewall;
        if (fw?.View is not { } view || fw.Listeners is not { } listeners)
            throw new ArgumentException("The collector has not read the firewall rules and sockets yet; try again in a minute.");
        var rows = Assessor.Exposure(new AssessmentContext(view.Snapshot, view.Environment, null, listeners));
        return new ExposureInfo(view.ReadUtc, fw.ListenersReadUtc, view.Network.ActiveProfiles.ToString(), [.. rows.Select(x => new ExposureItem(
            x.Endpoint.Protocol == 6 ? "TCP" : "UDP", x.Endpoint.Port, x.Endpoint.LocalAddress.ToString(), x.Endpoint.Pid, x.Endpoint.ProgramPath,
            x.Endpoint.ServiceName, x.Profile.ToString(), x.Decision.ToString(), x.Basis.ToString(), [.. x.DecidingRules, .. x.PossibleRules.Select(p => p + " (possible)")], [.. x.Reasons]))]);
    }

    /// <summary>A rule draft replayed over 30 days of history and compared with the current rules. Read-only.</summary>
    private DraftCheckResult DraftCheck(Dictionary<string, string> args)
    {
        var view = state.Firewall?.View ?? throw new ArgumentException("The collector has not read the firewall rules yet; try again in a minute.");
        if (!args.TryGetValue("draft", out var json) || json.Length > 64 * 1024) throw new ArgumentException("draft must be a rule draft (at most 64 KiB of JSON).");
        RuleDraft draft;
        try { draft = JsonSerializer.Deserialize<RuleDraft>(json, PipeJson.Options) ?? throw new ArgumentException("draft is empty."); }
        catch (JsonException) { throw new ArgumentException("draft is not a valid rule draft."); }
        var errors = RuleDraftValidator.Validate(draft).Where(p => p.IsError).ToList();
        if (errors.Count > 0) throw new ArgumentException(errors[0].Text);
        string? intended = args.TryGetValue("app", out var app) ? Program(args) : null;

        const int days = 30;
        var flows = _queries.DraftFlows(DateTime.UtcNow.AddDays(-days), 200_000);
        var preview = DraftChecker.Preview(draft, flows, view.Environment, intended);
        var relations = DraftChecker.Relations(draft, view.Snapshot.Rules, view.Environment);
        return new DraftCheckResult(days, preview with
        {
            Programs = [.. preview.Programs.Take(50)], OtherPrograms = [.. preview.OtherPrograms.Take(50)],
        }, [.. relations.Take(100)], [.. view.Snapshot.Profiles], view.ReadUtc);
    }

    private static string? Program(Dictionary<string, string> args) =>
        args.TryGetValue("app", out var p) ? (p.Length <= 32_767 ? p : throw new ArgumentException("app is limited to 32,767 characters.")) : null;

    private static string RuleId(Dictionary<string, string> args) =>
        args.TryGetValue("rule", out var id) && id.Length is > 0 and <= 512 ? id : throw new ArgumentException("rule must be a rule ID (1–512 characters).");

    private CoverageInfo Coverage()
    {
        var (firstStart, uptime) = _queries.Uptime();
        return new CoverageInfo(firstStart, uptime, _queries.Health(), KnownBlindSpots);
    }

    private static readonly IReadOnlyList<string> KnownBlindSpots =
    [
        "Activity before the collector started is only partly visible: TCP connections still open at start are included from the socket table, with bytes counted from that moment.",
        "WSL, Hyper-V and container traffic is attributed to the virtual-machine host process (or not seen) and is governed by the separate Hyper-V firewall.",
        "VPN tunnels: traffic inside the tunnel is attributed to the application; the encrypted outer traffic is attributed to the VPN client.",
        "Raw sockets and traffic from kernel-mode drivers are not attributed to a user-mode process.",
        "Applications that resolve names with their own DNS-over-HTTPS bypass the Windows resolver: their hostnames show as unknown.",
        "Full URLs are not visible: HTTPS encrypts the path.",
        "UDP is connectionless: datagrams are grouped into flows that end after the UDP idle timeout (default 120 s).",
        "Loopback (127.0.0.1, ::1) TCP connections are local IPC and are not recorded from socket snapshots.",
        "A program already running on this computer can write fake events under the network and process providers that are read here. DNS answers it reports never label other programs; network events and process-start paths cannot yet be told apart from real ones.",
        "A program's signature is that of the file at its path when it was checked. It is not proven to be the file that ran: a program can be renamed away and replaced while it runs.",
    ];

    private static DateTime Since(Dictionary<string, string> args, TimeSpan fallback)
    {
        if (!args.TryGetValue("since", out var text)) return DateTime.UtcNow - fallback;
        if (text.Length is < 2 or > 6 || !int.TryParse(text[..^1], System.Globalization.NumberStyles.None, System.Globalization.CultureInfo.InvariantCulture, out int n))
            throw new ArgumentException("since must look like 30m, 12h or 7d.");
        return DateTime.UtcNow - (text[^1] switch
        {
            'm' => TimeSpan.FromMinutes(n),
            'h' => TimeSpan.FromHours(n),
            'd' => TimeSpan.FromDays(n),
            _ => throw new ArgumentException("since must end in m, h or d."),
        });
    }

    private static int Limit(Dictionary<string, string> args, int fallback) =>
        args.TryGetValue("limit", out var t) && int.TryParse(t, System.Globalization.CultureInfo.InvariantCulture, out int n) ? Math.Clamp(n, 1, 5000) : fallback; // a page: callers page with "offset"

    private static string? Filter(Dictionary<string, string> args) =>
        args.TryGetValue("filter", out var f) && !string.IsNullOrWhiteSpace(f) ? (f.Length <= 200 ? f : throw new ArgumentException("filter is limited to 200 characters.")) : null;

    private static PipeResponse Error(string message) => new(ProductInfo.PipeProtocolVersion, false, message, null);

    private static readonly string ServerSid = WindowsIdentity.GetCurrent().User!.Value;

    /// <summary>
    /// Pipe DACL: network logons denied; SYSTEM, Administrators and the server's own account get
    /// full control (creating further instances needs FILE_CREATE_PIPE_INSTANCE). The allowed user
    /// gets read/write data only, so, when it is a different account from the server's (as for the
    /// installed service), it cannot create an instance and pose as the collector.
    /// </summary>
    internal static string BuildSddl(string serverSid, string? allowedUserSid)
    {
        var sddl = new System.Text.StringBuilder("D:P(D;;GA;;;NU)(A;;GA;;;SY)(A;;GA;;;BA)");
        sddl.Append(System.Globalization.CultureInfo.InvariantCulture, $"(A;;GA;;;{new SecurityIdentifier(serverSid).Value})");
        if (allowedUserSid is not null && !string.Equals(allowedUserSid, serverSid, StringComparison.OrdinalIgnoreCase))
            sddl.Append(System.Globalization.CultureInfo.InvariantCulture, $"(A;;{ClientAccessMask};;;{new SecurityIdentifier(allowedUserSid).Value})");
        return sddl.ToString();
    }

    private unsafe NamedPipeServerStream CreatePipeServerInstance(string? userSid, bool firstInstance)
    {
        var descriptor = new RawSecurityDescriptor(BuildSddl(ServerSid, userSid));
        var binary = new byte[descriptor.BinaryLength];
        descriptor.GetBinaryForm(binary, 0);

        uint openMode = Interop.PIPE_ACCESS_DUPLEX | Interop.FILE_FLAG_OVERLAPPED;
        if (firstInstance) openMode |= Interop.FILE_FLAG_FIRST_PIPE_INSTANCE;

        fixed (byte* sd = binary)
        {
            var attributes = new Interop.SECURITY_ATTRIBUTES { nLength = sizeof(Interop.SECURITY_ATTRIBUTES), lpSecurityDescriptor = sd };
            nint handle = Interop.CreateNamedPipe(@"\\.\pipe\" + _o.PipeName, openMode,
                Interop.PIPE_TYPE_BYTE | Interop.PIPE_READMODE_BYTE | Interop.PIPE_WAIT | Interop.PIPE_REJECT_REMOTE_CLIENTS,
                // Each listener briefly holds two instances while it hands over to the next one.
                MaxInstances * 2, 64 * 1024, 64 * 1024, 0, &attributes);
            if (handle == -1)
                throw new IOException($"CreateNamedPipe failed with error {Marshal.GetLastPInvokeError()}.");
            return new NamedPipeServerStream(PipeDirection.InOut, isAsync: true, isConnected: false, new SafePipeHandle(handle, ownsHandle: true));
        }
    }

    /// <summary>Minimal interop kept local: the collector must not depend on firewall-capable code.</summary>
    private static unsafe partial class Interop
    {
        public const uint PIPE_ACCESS_DUPLEX = 0x3, FILE_FLAG_OVERLAPPED = 0x40000000, FILE_FLAG_FIRST_PIPE_INSTANCE = 0x00080000;
        public const uint PIPE_TYPE_BYTE = 0, PIPE_READMODE_BYTE = 0, PIPE_WAIT = 0, PIPE_REJECT_REMOTE_CLIENTS = 0x8;

        [StructLayout(LayoutKind.Sequential)]
        public struct SECURITY_ATTRIBUTES { public int nLength; public void* lpSecurityDescriptor; public int bInheritHandle; }

        [LibraryImport("kernel32.dll", EntryPoint = "CreateNamedPipeW", SetLastError = true, StringMarshalling = StringMarshalling.Utf16)]
        public static partial nint CreateNamedPipe(string name, uint openMode, uint pipeMode, uint maxInstances, uint outBuffer, uint inBuffer, uint defaultTimeout, SECURITY_ATTRIBUTES* security);
    }
}


