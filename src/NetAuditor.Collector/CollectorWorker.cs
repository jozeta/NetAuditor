using System.Collections.Concurrent;
using System.Net;
using System.Threading.Channels;
using Microsoft.Extensions.Options;
using NetAuditor.Collector.Storage;
using NetAuditor.Core.Dns;
using NetAuditor.Core.Flows;
using NetAuditor.Core.Model;
using NetAuditor.Core.Network;
using NetAuditor.Core.Processes;
using NetAuditor.Platform.Etw;
using NetAuditor.Platform.Identity;
using NetAuditor.Platform.Processes;
using NetAuditor.Platform.Sockets;

namespace NetAuditor.Collector;

/// <summary>
/// The collection loop. One consumer thread owns the aggregator, registry and database writer,
/// so none of them need locking. The ETW thread only enqueues events.
/// This class observes and records; it contains no code that can change the firewall.
/// </summary>
public sealed class CollectorWorker(
    IOptions<CollectorOptions> options,
    CollectorState state,
    ILogger<CollectorWorker> log) : BackgroundService
{
    private readonly CollectorOptions _o = options.Value;
    private readonly ProcessRegistry _registry = new();
    private readonly DnsCorrelator _dns = new();
    private readonly Dictionary<ProcessKey, long> _processRowIds = new();
    private readonly List<DnsObservation> _pendingDns = new();
    // Identity is checked per process instance (by process row id), not per path: a binary
    // replaced at the same path must be hashed again.
    private readonly ConcurrentQueue<(long ProcessRowId, FileIdentity Identity)> _identities = new();
    private readonly Channel<(long ProcessRowId, ProcessKey Process, string Path)> _identityRequests = Channel.CreateBounded<(long, ProcessKey, string)>(
        new BoundedChannelOptions(10_000) { SingleReader = true, SingleWriter = true, FullMode = BoundedChannelFullMode.Wait });
    private readonly HashSet<long> _identityRequested = [];
    private long _identityDrops, _impossibleStarts;

    /// <summary>Marks a program path known only from an ETW event. Placed first, so truncation never hides it.</summary>
    public const string UnverifiedPrefix = "[unverified] ";
    private readonly FileIdentityReader _identityReader = new();

    private volatile IReadOnlyDictionary<int, IReadOnlyList<string>> _services = new Dictionary<int, IReadOnlyList<string>>();
    private Dictionary<(int Pid, TransportProtocol, int LocalPort), string> _ownerModules = new();

    private long _queueDrops, _storeErrors, _socketErrors, _socketReads, _identityErrors, _unattributed;
    private string? _lastStoreError, _lastSocketError;
    private DateTime? _lastSocketReadUtc;

    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        var started = DateTime.UtcNow;
        using var store = HistoryStore.Open(_o.DatabasePath, _o.SecureDataDirectory);
        if (_o.DataDirectoryWarning is { } warning) log.LogCritical("{Warning}", warning);
        long runId = store.StartRun(started);
        log.LogInformation("Collector started. Database {Path}, SQLite {Version}.", store.Path, store.SqliteVersion());

        var aggregator = new FlowAggregator(new FlowAggregatorOptions { UdpIdleTimeout = TimeSpan.FromSeconds(_o.UdpIdleTimeoutSeconds) }, store.NextFlowId());
        var queue = Channel.CreateBounded<object>(new BoundedChannelOptions(_o.EventQueueCapacity)
        {
            SingleReader = true, SingleWriter = true, FullMode = BoundedChannelFullMode.Wait, // TryWrite then fails when full, so drops are counted
        });

        SnapshotRunningProcesses();
        RefreshServices();

        using var etw = new NetworkEtwSource();
        etw.NetworkEvent += e => Enqueue(queue, e);
        etw.DnsAnswer += e => Enqueue(queue, e);
        etw.ProcessStarted += e => Enqueue(queue, e);
        etw.IsSystemResolverPid = pid => _services.TryGetValue(pid, out var hosted) && hosted.Contains("Dnscache", StringComparer.OrdinalIgnoreCase);
        etw.ProcessStopped += e => Enqueue(queue, e);
        etw.Faulted += reason => log.LogError("ETW source failed: {Reason}", reason);
        try { etw.Start(); }
        catch (Exception ex) when (ex is UnauthorizedAccessException or System.Runtime.InteropServices.COMException)
        {
            // Degraded mode: socket tables still work. Shown on the Coverage page.
            log.LogError(ex, "ETW session could not be started; continuing with socket snapshots only.");
        }

        var identityTask = Task.Run(() => IdentityWorkerAsync(stoppingToken), stoppingToken);
        ReconcileSockets(aggregator);
        PublishHealth(store, etw, aggregator, started, DateTime.UtcNow); // status is meaningful from the first second

        var flushEvery = TimeSpan.FromSeconds(_o.FlushIntervalSeconds);
        var reconcileEvery = TimeSpan.FromSeconds(_o.ReconcileIntervalSeconds);
        DateTime nextFlush = DateTime.UtcNow + flushEvery, nextReconcile = DateTime.UtcNow + reconcileEvery, nextRetention = DateTime.UtcNow;

        try
        {
            while (!stoppingToken.IsCancellationRequested)
            {
                // Drain events until the next periodic task is due.
                var wait = nextFlush - DateTime.UtcNow;
                if (wait > TimeSpan.Zero)
                {
                    using var timeout = CancellationTokenSource.CreateLinkedTokenSource(stoppingToken);
                    timeout.CancelAfter(wait);
                    try
                    {
                        while (await queue.Reader.WaitToReadAsync(timeout.Token))
                            while (queue.Reader.TryRead(out var item)) Handle(item, aggregator);
                    }
                    catch (OperationCanceledException) when (!stoppingToken.IsCancellationRequested) { }
                }

                var now = DateTime.UtcNow;
                Flush(store, aggregator, now);
                nextFlush = now + flushEvery;

                if (now >= nextReconcile)
                {
                    RefreshServices();
                    ReconcileSockets(aggregator);
                    _registry.PruneExited(now - TimeSpan.FromMinutes(10));
                    etw.RefreshCounters();
                    PublishHealth(store, etw, aggregator, started, now);
                    store.Heartbeat(runId, now);
                    nextReconcile = now + reconcileEvery;
                }

                if (now >= nextRetention)
                {
                    var removed = store.ApplyRetention(now, TimeSpan.FromDays(_o.DetailRetentionDays), TimeSpan.FromDays(30.44 * _o.SummaryRetentionMonths));
                    if (removed.Flows + removed.Hourly + removed.Dns + removed.Processes > 0)
                        log.LogInformation("Retention removed {Flows} flows, {Hourly} hourly rows, {Dns} DNS answers, {Processes} processes.", removed.Flows, removed.Hourly, removed.Dns, removed.Processes);
                    nextRetention = now + TimeSpan.FromHours(1);
                }
            }
        }
        finally
        {
            // Persist what is in memory before stopping, so a clean stop loses nothing.
            try { Flush(store, aggregator, DateTime.UtcNow); store.Heartbeat(runId, DateTime.UtcNow, stopped: true); }
            catch (Exception ex) { log.LogError(ex, "Final flush failed."); }
            _identityRequests.Writer.TryComplete();
            log.LogInformation("Collector stopped.");
        }
        await identityTask.ContinueWith(_ => { }, TaskScheduler.Default);
    }

    private void Enqueue(Channel<object> queue, object item)
    {
        if (!queue.Writer.TryWrite(item)) Interlocked.Increment(ref _queueDrops);
    }

    // ---- event handling (collector thread) -------------------------------------------------

    private void Handle(object item, FlowAggregator aggregator)
    {
        switch (item)
        {
            case NetworkEvent e:
                aggregator.Add(ResolveProcess(e.Pid, e.TimestampUtc), e);
                break;
            case DnsObservation d:
                _dns.Record(d);
                _pendingDns.Add(d);
                break;
            case ProcessStartEvent s:
                // A real start event is written as the process is created: a claimed creation time
                // that does not fit the event's own timestamp is not believed.
                if (s.CreateTimeUtc > s.TimestampUtc + TimeSpan.FromSeconds(1) || s.CreateTimeUtc < s.TimestampUtc - TimeSpan.FromSeconds(10))
                {
                    if (Interlocked.Increment(ref _impossibleStarts) == 1)
                        log.LogWarning("Ignored a process-start event for PID {Pid}: its creation time does not fit the event time. Events may be forged.", s.Pid);
                    break;
                }
                // Capture details now: short-lived processes may be gone by the time traffic is flushed.
                // The event is a claim (any running program can write events under this provider):
                // check it against the live process with that PID.
                var details = ProcessInspector.Inspect(s.Pid, s.ParentPid, startedBeforeCollector: false);
                if (details is not null && details.Key.CreateTimeUtc < s.CreateTimeUtc - ProcessRegistry.StartTimeTolerance)
                {
                    // An older process still holds this PID, so a later start with it is impossible.
                    if (Interlocked.Increment(ref _impossibleStarts) == 1)
                        log.LogWarning("Ignored a process-start event for PID {Pid}: an older process still holds that PID. Events may be forged.", s.Pid);
                    break;
                }
                // A newer process with this PID means the event's process already exited (PID reused).
                if (details is not null && (details.Key.CreateTimeUtc - s.CreateTimeUtc).Duration() > ProcessRegistry.StartTimeTolerance) details = null;
                _registry.Register(new ProcessRecord
                {
                    Key = new ProcessKey(s.Pid, s.CreateTimeUtc),
                    ImagePath = details?.ImagePath ?? s.ImagePath,
                    PathFromEventOnly = details?.ImagePath is null && s.ImagePath is not null,
                    ParentPid = s.ParentPid,
                    ParentKey = Known(_registry.Resolve(s.ParentPid, s.CreateTimeUtc)),
                    UserSid = details?.UserSid,
                    PackageFamilyName = details?.PackageFamilyName,
                });
                break;
            case ProcessStopEvent p:
                _registry.MarkExited(p.Pid, p.CreateTimeUtc, p.ExitTimeUtc);
                break;
        }
    }

    /// <summary>
    /// Resolves (PID, time) to a process instance. If the PID is unknown (an event raced the
    /// process-start event, or the process predates the session), inspect the live process once.
    /// </summary>
    private ProcessKey ResolveProcess(int pid, DateTime timeUtc)
    {
        var key = _registry.Resolve(pid, timeUtc);
        if (!key.IsUnknown) return key;
        var live = ProcessInspector.Inspect(pid, 0, startedBeforeCollector: false);
        if (live is not null && live.Key.CreateTimeUtc <= timeUtc + TimeSpan.FromSeconds(1))
        {
            _registry.Register(live);
            return live.Key;
        }
        Interlocked.Increment(ref _unattributed);
        return key; // stays "unknown": never attributed to a guess
    }

    private static ProcessKey? Known(ProcessKey key) => key.IsUnknown ? null : key;

    private void SnapshotRunningProcesses()
    {
        foreach (var (pid, parentPid, exe) in ProcessInspector.Snapshot())
        {
            var record = ProcessInspector.Inspect(pid, parentPid, startedBeforeCollector: true, fallbackImageName: exe);
            if (record is not null) _registry.Register(record);
        }
        // Second pass: parent keys, now that every process is registered.
        foreach (var r in _registry.Live())
            if (r.ParentPid != 0 && Known(_registry.Resolve(r.ParentPid, r.Key.CreateTimeUtc)) is { } parent)
                _registry.Register(r with { ParentKey = parent });
    }

    private void RefreshServices()
    {
        try { _services = ServiceMap.Read(); }
        catch (System.ComponentModel.Win32Exception ex) { log.LogWarning(ex, "Service map refresh failed; keeping the previous map."); }
    }

    /// <summary>
    /// Socket-table snapshot: includes connections that existed before the ETW session, keeps
    /// long idle TCP connections alive, sets direction for pre-existing ones, and records the
    /// owner module (service tag) of sockets in processes that host several services.
    /// </summary>
    private void ReconcileSockets(FlowAggregator aggregator)
    {
        IReadOnlyList<SocketEntry> sockets;
        try { sockets = SocketTableReader.Read(pid => _services.TryGetValue(pid, out var s) && s.Count > 1); }
        catch (Exception ex) when (ex is System.ComponentModel.Win32Exception or InvalidOperationException)
        {
            _socketErrors++;
            _lastSocketError = ex.Message;
            log.LogWarning(ex, "Socket table read failed.");
            return;
        }

        var now = DateTime.UtcNow;
        _socketReads++;
        _lastSocketReadUtc = now;
        var listening = sockets.Where(s => s.TcpState == TcpSocketState.Listen).Select(s => (s.Pid, s.LocalPort)).ToHashSet();
        var owners = new Dictionary<(int, TransportProtocol, int), string>();

        foreach (var s in sockets)
        {
            if (s.OwnerModule is not null) owners[(s.Pid, s.Protocol, s.LocalPort)] = s.OwnerModule;
            if (s.Protocol != TransportProtocol.Tcp || s.RemoteAddress is null || s.TcpState is not (TcpSocketState.Established or TcpSocketState.SynSent or TcpSocketState.SynReceived or TcpSocketState.CloseWait))
                continue;
            if (IPAddress.IsLoopback(s.RemoteAddress)) continue; // loopback is local IPC, not network traffic
            var key = ResolveProcess(s.Pid, s.CreatedUtc ?? now);
            var endpoints = new FlowEndpoints(TransportProtocol.Tcp, AddressDecoding.Normalize(s.LocalAddress), s.LocalPort,
                AddressDecoding.Normalize(s.RemoteAddress), s.RemotePort);
            aggregator.ObserveSocket(key, endpoints, now, listening.Contains((s.Pid, s.LocalPort)));
        }
        _ownerModules = owners;
    }

    // ---- persistence ------------------------------------------------------------------------

    private void Flush(HistoryStore store, FlowAggregator aggregator, DateTime now)
    {
        var result = aggregator.Flush(now);
        try
        {
            var rows = new List<FlowRow>(result.Changed.Count);
            foreach (var flow in result.Changed)
            {
                long processRowId = EnsureProcessStored(store, flow.Process, now);
                var record = _registry.Get(flow.Process);
                var service = ServiceAttribution.Resolve(
                    _services.TryGetValue(flow.Process.Pid, out var hosted) ? hosted : [],
                    _ownerModules.GetValueOrDefault((flow.Process.Pid, flow.Endpoints.Protocol, flow.Endpoints.LocalPort)));
                var host = AddressDecoding.IsLocalOnly(flow.Endpoints.RemoteAddress)
                    ? HostnameResult.None
                    : _dns.Lookup(flow.Endpoints.RemoteAddress, flow.Process.Pid, flow.FirstSeenUtc);
                // The hourly summaries group by this label: an event-only path is labelled so that it
                // never merges with traffic of the verified program at the same path.
                string appLabel = record?.ImagePath is { } image
                    ? (record.PathFromEventOnly ? UnverifiedPrefix + image : image)
                    : (flow.Process.IsUnknown ? $"unknown (pid {flow.Process.Pid})" : "");
                rows.Add(new FlowRow(flow, processRowId, appLabel,
                    service.Display, host.Candidates.Count > 0 ? host.Display : null, host.Source));
            }
            store.WriteBatch(rows, result.HourlyDeltas, _pendingDns);
            _pendingDns.Clear();
            // Dequeue only after a successful write: a failed write is retried at the next flush.
            while (_identities.TryPeek(out var item))
            {
                store.UpsertFileIdentity(item.Identity, item.ProcessRowId, now);
                _identities.TryDequeue(out _);
            }
        }
        catch (Microsoft.Data.Sqlite.SqliteException ex)
        {
            // Never swallowed silently: counted, logged and shown on the Coverage page.
            _storeErrors++;
            _lastStoreError = ex.Message;
            log.LogError(ex, "Writing {Count} flows failed.", result.Changed.Count);
        }
    }

    private long EnsureProcessStored(HistoryStore store, ProcessKey key, DateTime now)
    {
        if (_processRowIds.TryGetValue(key, out long id)) return id;
        var record = _registry.Get(key) ?? new ProcessRecord { Key = key };

        // Store the parent chain too (up to 5 levels), so the UI can show who started what.
        var parent = record.ParentKey;
        for (int depth = 0; depth < 5 && parent is { } pk && !_processRowIds.ContainsKey(pk); depth++)
        {
            var p = _registry.Get(pk);
            if (p is null) break;
            _processRowIds[pk] = store.UpsertProcess(p, ServicesOf(pk.Pid), now);
            RequestIdentity(_processRowIds[pk], pk, p.ImagePath);
            parent = p.ParentKey;
        }

        id = store.UpsertProcess(record, ServicesOf(key.Pid), now);
        _processRowIds[key] = id;
        RequestIdentity(id, key, record.ImagePath);
        return id;
    }

    private string ServicesOf(int pid) => _services.TryGetValue(pid, out var s) ? string.Join(',', s) : "";

    private void RequestIdentity(long processRowId, ProcessKey process, string? path)
    {
        if (string.IsNullOrEmpty(path) || !Path.IsPathFullyQualified(path)) return;
        if (!_identityRequested.Add(processRowId)) return;
        // Wait mode: TryWrite returns false when full, so a dropped request is counted, not lost silently.
        if (!_identityRequests.Writer.TryWrite((processRowId, process, path))) Interlocked.Increment(ref _identityDrops);
    }

    /// <summary>Hashing and signature checks run off the collector thread; results are written at the next flush.</summary>
    private async Task IdentityWorkerAsync(CancellationToken ct)
    {
        try
        {
            await foreach (var (rowId, process, path) in _identityRequests.Reader.ReadAllAsync(ct))
            {
                try
                {
                    // While the file is pinned, check that this process instance still reports this
                    // path as its image. Recorded as a path match only: it does not prove the content.
                    var identity = _identityReader.Read(path, pinnedPath =>
                        ProcessInspector.ImagePathIfSameInstance(process.Pid, process.CreateTimeUtc, ProcessRegistry.StartTimeTolerance) is { } running
                        && string.Equals(running, pinnedPath, StringComparison.OrdinalIgnoreCase));
                    if (identity is null) continue;
                    if (identity.Signature == SignatureStatus.Error) Interlocked.Increment(ref _identityErrors);
                    _identities.Enqueue((rowId, identity));
                }
                catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or System.Security.Cryptography.CryptographicException)
                {
                    Interlocked.Increment(ref _identityErrors);
                    log.LogWarning(ex, "File identity failed for {Path}.", path);
                }
            }
        }
        catch (OperationCanceledException) { }
    }

    private void PublishHealth(HistoryStore store, NetworkEtwSource etw, FlowAggregator aggregator, DateTime started, DateTime now)
    {
        var h = etw.Health;
        var rows = new List<HealthRow>
        {
            new("ETW Kernel-Network", h.State, h.LastEventUtc, h.NetworkEvents, h.EventsLost, h.DecodeErrors, h.Detail),
            new("ETW DNS-Client", h.State, h.LastEventUtc, h.DnsEvents, 0, 0, "Hostnames from the Windows resolver only. Apps with their own DNS-over-HTTPS are not seen."),
            new("ETW Kernel-Process", h.State, h.LastEventUtc, h.ProcessEvents, 0, h.ProcessStartsWithoutImage,
                h.ProcessDetail ?? "Errors = process starts that carried no image name."),
            new("Event queue", Interlocked.Read(ref _queueDrops) == 0 ? "OK" : "Dropping", null, 0, Interlocked.Read(ref _queueDrops), 0,
                $"Capacity {_o.EventQueueCapacity}; dropped events are counted as lost."),
            new("Socket tables", _socketErrors == 0 ? "OK" : "Degraded", _lastSocketReadUtc, _socketReads, 0, _socketErrors, _lastSocketError),
            new("Process attribution", Interlocked.Read(ref _impossibleStarts) == 0 ? "OK" : "Suspicious", null, _registry.Count, 0, Interlocked.Read(ref _unattributed),
                Interlocked.Read(ref _impossibleStarts) == 0
                    ? "Errors = events whose process could not be identified (shown as unknown)."
                    : $"{Interlocked.Read(ref _impossibleStarts)} process-start events were impossible (PID still held by an older process, or a creation time that does not fit the event) and were ignored: events may be forged."),
            new("File identity", Interlocked.Read(ref _identityErrors) + Interlocked.Read(ref _identityDrops) == 0 ? "OK" : "Degraded", null,
                _identityRequested.Count, Interlocked.Read(ref _identityDrops), Interlocked.Read(ref _identityErrors),
                "Revocation is not checked online (no network access). Files on network paths or behind links are not opened."),
            new("History store", _storeErrors == 0 && _o.DataDirectoryWarning is null ? "OK" : "Degraded", now, 0, 0, _storeErrors,
                _lastStoreError ?? _o.DataDirectoryWarning),
        };
        try { store.WriteHealth(rows, now); }
        catch (Microsoft.Data.Sqlite.SqliteException ex) { log.LogError(ex, "Writing source health failed."); }
        state.Publish(new CollectorState.Snapshot(started, aggregator.ActiveCount, _registry.Count, rows, store.SqliteVersion()));
    }
}
