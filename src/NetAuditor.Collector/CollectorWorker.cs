using System.Collections.Concurrent;
using System.Net;
using System.Threading.Channels;
using Microsoft.Extensions.Options;
using NetAuditor.Collector.Storage;
using System.Collections.Immutable;
using NetAuditor.Core.Assessment;
using NetAuditor.Core.Dns;
using NetAuditor.Core.Firewall;
using NetAuditor.Core.Usage;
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

    // What is not written yet. Kept when a write fails (disk full, database locked) and written at the next flush. Each
    // buffer is bounded; what does not fit is counted as lost.
    private const int MaxPendingFlows = 200_000, MaxPendingDns = 100_000, MaxPendingBlocked = 50_000;
    private readonly Dictionary<long, FlowSnapshot> _pendingFlows = [];
    private readonly Dictionary<long, FlowEvaluation> _pendingEvaluations = [];
    private readonly List<FlowHourlyDelta> _pendingDeltas = [];
    private readonly List<FlowHourlyDelta> _uncredited = [];
    private readonly List<(ProcessKey Process, DateTime ExitUtc)> _pendingExits = [];
    private long _writeDrops, _flowsEvicted;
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

    // By PID, for the DNS resolver check on the ETW thread and the listener list. Flows use _processServices.
    private volatile IReadOnlyDictionary<int, IReadOnlyList<string>> _services = new Dictionary<int, IReadOnlyList<string>>();
    private readonly ProcessServices _processServices = new();
    private Dictionary<(int Pid, TransportProtocol, int LocalPort), string> _ownerModules = new();

    // ---- Phase 3: rule usage, changes, blocked traffic ----
    private FirewallMonitor? _monitor;
    private readonly Dictionary<long, (FlowMatch Match, ImmutableDictionary<string, string> Hashes, DateTime Seen)> _flowMatches = [];
    private readonly RuleUsageAccumulator _usage = new();
    private readonly List<RuleUsageDay> _pendingUsage = [];
    private readonly List<BlockedRecord> _pendingBlocked = [];
    private Dictionary<string, StoredRuleVersion>? _ruleVersions;
    private long _lastCheckedView = -1;
    private DateTime _changeWindowStart;
    private readonly List<FirewallLogEvent> _recentRuleEvents = [];
    private long _notEvaluated, _notFiltered, _disagreements, _lostAtLastObservation, _blockedLostAtLastObservation;
    private DateTime _lastObservation;
    private volatile IReadOnlyList<ListeningEndpoint>? _listeners;
    private DateTime? _listenersReadUtc;

    private long _queueDrops, _storeErrors, _socketErrors, _socketReads, _identityErrors, _unattributed;
    private string? _lastStoreError, _lastSocketError;
    private DateTime? _lastSocketReadUtc;

    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        try { await CollectAsync(stoppingToken); }
        catch (OperationCanceledException) when (stoppingToken.IsCancellationRequested) { }
        catch (Exception ex)
        {
            // Stopping the host here would look like a normal stop to the service control manager, which then does not
            // restart the service. Ending the process with an error does start its recovery action.
            log.LogCritical(ex, "The collector failed and ends; the service control manager restarts it.");
            Environment.Exit(1);
        }
    }

    private async Task CollectAsync(CancellationToken stoppingToken)
    {
        var started = DateTime.UtcNow;
        using var store = HistoryStore.Open(_o.DatabasePath, _o.SecureDataDirectory);
        if (_o.DataDirectoryWarning is { } warning) log.LogCritical("{Warning}", warning);
        _changeWindowStart = store.LastHeartbeat() ?? started;
        long runId = store.StartRun(started);
        _lastObservation = started;
        _monitor = new FirewallMonitor(log);
        var monitorTask = _monitor.RunAsync(stoppingToken);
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
        // Scheduled on a clock that never jumps: a corrected system clock must not stop flushing for hours.
        var clock = System.Diagnostics.Stopwatch.StartNew();
        TimeSpan nextFlush = flushEvery, nextReconcile = reconcileEvery, nextRetention = TimeSpan.Zero, nextRestart = TimeSpan.Zero, restartWait = TimeSpan.FromMinutes(1);

        try
        {
            while (!stoppingToken.IsCancellationRequested)
            {
                // Drain events until the next periodic task is due.
                var wait = nextFlush - clock.Elapsed;
                if (wait > TimeSpan.Zero)
                {
                    using var timeout = CancellationTokenSource.CreateLinkedTokenSource(stoppingToken);
                    timeout.CancelAfter(wait);
                    try
                    {
                        while (clock.Elapsed < nextFlush && await queue.Reader.WaitToReadAsync(timeout.Token))
                            // Checked per event: a flood of events must not keep this from flushing, reporting or stopping.
                            while (clock.Elapsed < nextFlush && !stoppingToken.IsCancellationRequested && queue.Reader.TryRead(out var item)) Handle(item, aggregator);
                    }
                    catch (OperationCanceledException) when (!stoppingToken.IsCancellationRequested) { }
                }

                var now = DateTime.UtcNow;
                Flush(store, aggregator, now);
                nextFlush = clock.Elapsed + flushEvery;

                if (clock.Elapsed >= nextReconcile)
                {
                    MarkMissingProcesses();
                    RefreshServices();
                    if (etw.Health.State is not ("Running" or "Unavailable") && clock.Elapsed >= nextRestart)
                    {
                        restartWait = RestartEtw(etw) ? TimeSpan.FromMinutes(1) : TimeSpan.FromMinutes(Math.Min(30, restartWait.TotalMinutes * 2));
                        nextRestart = clock.Elapsed + restartWait;
                    }
                    ReconcileSockets(aggregator);
                    _registry.PruneExited(now - TimeSpan.FromMinutes(10));
                    _processServices.Prune(key => _registry.Get(key) is not null);
                    etw.RefreshCounters();
                    PublishHealth(store, etw, aggregator, started, now);
                    TryStore("Writing the heartbeat", () => store.Heartbeat(runId, now));
                    RecordObservation(store, etw, now);
                    nextReconcile = clock.Elapsed + reconcileEvery;
                }

                if (clock.Elapsed >= nextRetention)
                {
                    TryStore("Applying the retention period", () => ApplyRetention(store, now));
                    nextRetention = clock.Elapsed + TimeSpan.FromHours(1);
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
        await monitorTask.ContinueWith(_ => { }, TaskScheduler.Default);
    }

    /// <summary>Runs one database write. A failure (disk full, database locked) is counted, logged and shown on the Coverage page; collecting goes on.</summary>
    private void TryStore(string what, Action write)
    {
        try { write(); }
        catch (Microsoft.Data.Sqlite.SqliteException ex)
        {
            _storeErrors++;
            _lastStoreError = ex.Message;
            log.LogError(ex, "{What} failed.", what);
        }
    }

    private void ApplyRetention(HistoryStore store, DateTime now)
    {
        var removed = store.ApplyRetention(now, TimeSpan.FromDays(_o.DetailRetentionDays), TimeSpan.FromDays(30.44 * _o.SummaryRetentionMonths));
        // Process rows may be gone: they are looked up, or stored again, when next needed.
        _processRowIds.Clear();
        if (removed.Flows + removed.Hourly + removed.Dns + removed.Processes > 0)
            log.LogInformation("Retention removed {Flows} flows, {Hourly} hourly rows, {Dns} DNS answers, {Processes} processes.", removed.Flows, removed.Hourly, removed.Dns, removed.Processes);
    }

    /// <summary>Tries a new ETW session after the last one ended (for example stopped by another tool).</summary>
    private bool RestartEtw(NetworkEtwSource etw)
    {
        try
        {
            etw.Restart();
            log.LogWarning("The ETW session was started again. Traffic in between was seen only in the socket tables.");
            return true;
        }
        catch (Exception ex) when (ex is UnauthorizedAccessException or System.Runtime.InteropServices.COMException)
        {
            log.LogError(ex, "The ETW session could not be started again.");
            return false;
        }
    }

    /// <summary>Ends the records of processes that no longer run although no stop event was seen for them.</summary>
    private void MarkMissingProcesses()
    {
        var before = DateTime.UtcNow;
        try { _registry.MarkMissingExited(ProcessInspector.Snapshot().Select(p => p.Pid).ToHashSet(), before); }
        catch (System.ComponentModel.Win32Exception ex) { log.LogWarning(ex, "The process list could not be read."); }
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
                var exited = new ProcessKey(p.Pid, p.CreateTimeUtc);
                // A process not stored yet is stored with its exit time.
                if (_processRowIds.ContainsKey(exited)) _pendingExits.Add((exited, p.ExitTimeUtc));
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
        var before = DateTime.UtcNow;
        try
        {
            _services = ServiceMap.Read();
            _processServices.Update(_services, before, pid => _registry.Resolve(pid, before));
        }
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
        try
        {
            _listeners = ListenerReader.FromSockets(sockets, _services);
            _listenersReadUtc = now;
            state.PublishFirewall(_monitor?.Current, _listeners, _listenersReadUtc, _monitor?.BlockedTrafficObserved ?? false);
        }
        catch (System.ComponentModel.Win32Exception ex) { log.LogWarning(ex, "Listener attribution failed."); }
    }

    // ---- persistence ------------------------------------------------------------------------

    private void Flush(HistoryStore store, FlowAggregator aggregator, DateTime now)
    {
        var result = aggregator.Flush(now);
        _flowsEvicted += result.Evicted;
        foreach (var flow in result.Changed) _pendingFlows[flow.FlowId] = flow;
        _pendingDeltas.AddRange(result.HourlyDeltas);
        _uncredited.AddRange(result.HourlyDeltas);
        var view = _monitor?.Current;
        TryStore("Writing rule changes", () => ProcessRuleChanges(store, view, now));
        // A service that has just started is not in the list yet. Its traffic is evaluated once, so read the list first.
        if (_pendingFlows.Values.Any(f => !_flowMatches.ContainsKey(f.FlowId) && _processServices.IsStaleFor(f.Process))) RefreshServices();
        try
        {
            var rows = new List<FlowRow>(_pendingFlows.Count);
            foreach (var flow in _pendingFlows.Values)
            {
                long processRowId = EnsureProcessStored(store, flow.Process, now);
                var record = _registry.Get(flow.Process);
                var known = _processServices.Of(flow.Process, record?.ExitTimeUtc, record?.ImagePath);
                var hosted = known ?? [];
                var service = ServiceAttribution.Resolve(
                    hosted,
                    _ownerModules.GetValueOrDefault((flow.Process.Pid, flow.Endpoints.Protocol, flow.Endpoints.LocalPort)));
                var host = AddressDecoding.IsLocalOnly(flow.Endpoints.RemoteAddress)
                    ? HostnameResult.None
                    : _dns.Lookup(flow.Endpoints.RemoteAddress, flow.Process.Pid, flow.Process.IsUnknown ? null : flow.Process.CreateTimeUtc, flow.FirstSeenUtc);
                // The hourly summaries group by this label: an event-only path is labelled so that it
                // never merges with traffic of the verified program at the same path.
                string appLabel = record?.ImagePath is { } image
                    ? (record.PathFromEventOnly ? UnverifiedPrefix + image : image)
                    : (flow.Process.IsUnknown ? $"unknown (pid {flow.Process.Pid})" : "");
                rows.Add(new FlowRow(flow, processRowId, appLabel,
                    service.Display, host.Candidates.Count > 0 ? host.Display : null, host.Source)
                {
                    Evaluation = Evaluate(flow, record, service, known, appLabel, view, now),
                    ServiceKnown = known is not null,
                });
            }
            CreditBytes(_uncredited);
            _uncredited.Clear();
            foreach (var stale in _flowMatches.Where(kv => now - kv.Value.Seen > TimeSpan.FromHours(6)).Select(kv => kv.Key).ToList()) _flowMatches.Remove(stale);
            DrainBlocked(view);
            store.WriteBatch(rows, _pendingDeltas, _pendingDns);
            foreach (var flow in _pendingFlows.Values.Where(f => f.Closed)) _flowMatches.Remove(flow.FlowId);
            _pendingFlows.Clear();
            _pendingEvaluations.Clear();
            _pendingDeltas.Clear();
            _pendingDns.Clear();
            foreach (var (process, exitUtc) in _pendingExits)
                if (_processRowIds.TryGetValue(process, out long exitedRow)) store.SetProcessExit(exitedRow, exitUtc);
            _pendingExits.Clear();
            // Drained only when the last one was written: until then the accumulator goes on merging.
            if (_pendingUsage.Count == 0) _pendingUsage.AddRange(_usage.Drain());
            store.WriteUsage(_pendingUsage);
            _pendingUsage.Clear();
            store.WriteBlocked(_pendingBlocked);
            _pendingBlocked.Clear();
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
            log.LogError(ex, "Writing {Count} flows failed; they are kept and written at the next flush.", _pendingFlows.Count);
            LimitPending();
        }
    }

    /// <summary>Bounds what is kept while the database cannot be written. What is dropped is counted as lost, never silent.</summary>
    private void LimitPending()
    {
        if (_pendingFlows.Count > MaxPendingFlows || _pendingDeltas.Count > 2 * MaxPendingFlows)
        {
            _writeDrops += _pendingFlows.Count;
            foreach (var flow in _pendingFlows.Values.Where(f => f.Closed)) _flowMatches.Remove(flow.FlowId);
            _pendingFlows.Clear();
            _pendingEvaluations.Clear();
            _pendingDeltas.Clear();
            _uncredited.Clear();
        }
        _writeDrops += DropOldest(_pendingDns, MaxPendingDns) + DropOldest(_pendingBlocked, MaxPendingBlocked) + DropOldest(_pendingExits, MaxPendingFlows);

        static int DropOldest<T>(List<T> list, int max)
        {
            int over = Math.Max(0, list.Count - max);
            list.RemoveRange(0, over);
            return over;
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
            _processRowIds[pk] = store.UpsertProcess(p, ServicesOf(pk), now);
            RequestIdentity(_processRowIds[pk], pk, p.ImagePath);
            parent = p.ParentKey;
        }

        id = store.UpsertProcess(record, ServicesOf(key), now);
        _processRowIds[key] = id;
        RequestIdentity(id, key, record.ImagePath);
        return id;
    }

    private string ServicesOf(ProcessKey process) =>
        _registry.Get(process) is { } record && _processServices.Of(process, record.ExitTimeUtc, record.ImagePath) is { } s ? string.Join(',', s) : "";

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
                        && string.Equals(running, pinnedPath, StringComparison.OrdinalIgnoreCase), ct);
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
        var view = _monitor?.Current;
        var rows = new List<HealthRow>
        {
            new("ETW Kernel-Network", h.State, h.LastEventUtc, h.NetworkEvents, h.EventsLost, h.DecodeErrors, h.Detail),
            new("ETW DNS-Client", h.State, h.LastEventUtc, h.DnsEvents, 0, 0, "Hostnames from the Windows resolver only. Apps with their own DNS-over-HTTPS are not seen."),
            new("ETW Kernel-Process", h.State, h.LastEventUtc, h.ProcessEvents, 0, h.ProcessStartsWithoutImage,
                h.ProcessDetail ?? "Errors = process starts that carried no image name."),
            new("Event queue", Interlocked.Read(ref _queueDrops) == 0 ? "OK" : "Dropping", null, 0, Interlocked.Read(ref _queueDrops), 0,
                $"Capacity {_o.EventQueueCapacity}; dropped events are counted as lost."),
            new("Flow table", _flowsEvicted == 0 ? "OK" : "Degraded", null, aggregator.ActiveCount, 0, _flowsEvicted, _flowsEvicted == 0
                ? "Connections being followed now."
                : "Errors = connections closed early because too many were open at once; one that went on is listed as a new connection."),
            new("Socket tables", _socketErrors == 0 ? "OK" : "Degraded", _lastSocketReadUtc, _socketReads, 0, _socketErrors, _lastSocketError),
            new("Process attribution", Interlocked.Read(ref _impossibleStarts) == 0 ? "OK" : "Suspicious", null, _registry.Count, 0, Interlocked.Read(ref _unattributed),
                Interlocked.Read(ref _impossibleStarts) == 0
                    ? "Errors = events whose process could not be identified (shown as unknown)."
                    : $"{Interlocked.Read(ref _impossibleStarts)} process-start events were impossible (PID still held by an older process, or a creation time that does not fit the event) and were ignored: events may be forged."),
            new("File identity", Interlocked.Read(ref _identityErrors) + Interlocked.Read(ref _identityDrops) == 0 ? "OK" : "Degraded", null,
                _identityRequested.Count, Interlocked.Read(ref _identityDrops), Interlocked.Read(ref _identityErrors),
                "Revocation is not checked online (no network access). Files on network paths or behind links are not opened."),
            new("Rule evaluation", view is null ? "Waiting" : "OK", view?.ReadUtc, _flowMatches.Count, 0, Interlocked.Read(ref _notEvaluated),
                (view is null ? "Firewall rules not read yet. " : "")
                + $"Errors = connections not evaluated (unknown direction or network profile). {Interlocked.Read(ref _disagreements)} observed connections that the evaluation says would be blocked. "
                + $"{Interlocked.Read(ref _notFiltered)} loopback connections (not filtered by Windows Firewall rules)."),
            new("History store", _storeErrors == 0 && _o.DataDirectoryWarning is null ? "OK" : "Degraded", now, 0, _writeDrops, _storeErrors,
                _lastStoreError ?? _o.DataDirectoryWarning),
        };
        if (_monitor is not null) rows.AddRange(_monitor.Health);
        try { store.WriteHealth(rows, now); }
        catch (Microsoft.Data.Sqlite.SqliteException ex) { log.LogError(ex, "Writing source health failed."); }
        state.Publish(new CollectorState.Snapshot(started, aggregator.ActiveCount, _registry.Count, rows, store.SqliteVersion()));
    }

    // ---- Phase 3: rule usage ----------------------------------------------------------------

    /// <summary>Evaluates a flow once, the first time it is written, against the rules current at that moment.</summary>
    private FlowEvaluation? Evaluate(FlowSnapshot flow, ProcessRecord? record, ServiceAttribution service, IReadOnlyCollection<string>? hostedServices, string appLabel, FirewallView? view, DateTime now)
    {
        if (_flowMatches.TryGetValue(flow.FlowId, out var known))
        {
            _flowMatches[flow.FlowId] = known with { Seen = now };
            return _pendingEvaluations.GetValueOrDefault(flow.FlowId); // set only while its first write has not succeeded
        }
        if (view is null) return null; // evaluated at a later flush, once the rules are read
        var resolution = view.Network.Resolve(flow.Endpoints.LocalAddress);
        FlowMatch match;
        if (flow.Direction == FlowDirection.Unknown)
            match = new FlowMatch(MatchOutcome.NotEvaluated, [], "The direction of this connection is not known, so it was not evaluated.", null);
        else
        {
            var observed = new ObservedFlow
            {
                StartUtc = flow.FirstSeenUtc,
                Direction = flow.Direction == FlowDirection.Inbound ? RuleDirection.Inbound : RuleDirection.Outbound,
                Profile = resolution.Profile,
                Protocol = (int)flow.Endpoints.Protocol,
                LocalAddress = flow.Endpoints.LocalAddress, LocalPort = flow.Endpoints.LocalPort,
                RemoteAddress = flow.Endpoints.RemoteAddress, RemotePort = flow.Endpoints.RemotePort,
                // A path known only from an ETW event can be forged by any running program: unknown for evaluation.
                ProgramPath = record is { PathFromEventOnly: false } ? record.ImagePath : null,
                // Exact service name; "" = not a service; null = ambiguous or not known (the evaluator answers Unknown).
                ServiceName = service.Kind switch { ServiceAttributionKind.Exact => service.Services[0], ServiceAttributionKind.None when hostedServices is not null => "", _ => null },
                HostedServices = hostedServices ?? [],
                // "" = not packaged, known only for a process that was inspected while it ran.
                PackageSid = record?.PackageFamilyName is { } pfn ? NetAuditor.Platform.Firewall.NetworkContextReader.PackageSid(pfn)
                    : record is { PathFromEventOnly: false, ImagePath: not null } ? "" : null,
                InterfaceType = resolution.InterfaceType, InterfaceAlias = resolution.InterfaceAlias,
                AppLabel = appLabel,
            };
            match = FlowRuleMatcher.Match(view.Evaluator, observed);
            _usage.Add(observed, match, id => view.HashByRule.GetValueOrDefault(id));
        }
        if (match.Outcome == MatchOutcome.NotEvaluated)
        {
            // Its direction or network profile may be known at a later flush: try again then, and count it when it ends.
            if (flow.Closed && !_pendingEvaluations.ContainsKey(flow.FlowId)) Interlocked.Increment(ref _notEvaluated);
            return _pendingEvaluations[flow.FlowId] = new FlowEvaluation(resolution.Profile, match);
        }
        if (match.Outcome == MatchOutcome.NotFiltered) Interlocked.Increment(ref _notFiltered);
        if (match.Outcome == MatchOutcome.Disagreement) Interlocked.Increment(ref _disagreements);
        _flowMatches[flow.FlowId] = (match, view.HashByRule, now);
        return _pendingEvaluations[flow.FlowId] = new FlowEvaluation(resolution.Profile, match);
    }

    private void CreditBytes(IReadOnlyList<FlowHourlyDelta> deltas)
    {
        foreach (var d in deltas)
            if (_flowMatches.TryGetValue(d.FlowId, out var m))
                _usage.AddBytes(m.Match, d.HourStartUtc, d.BytesSent + d.BytesReceived, id => m.Hashes.GetValueOrDefault(id));
    }

    /// <summary>Attributes blocked events to rules and credits block-rule usage.</summary>
    private void DrainBlocked(FirewallView? view)
    {
        var rules = view?.Snapshot.Rules ?? [];
        var evaluator = view?.Evaluator ?? new RuleEvaluator([], [], FirewallMonitor.ServiceEnvironment);
        for (int i = 0; i < 5000 && _monitor is not null && _monitor.TryDequeueBlocked(out var e); i++)
        {
            var profile = view?.Network.Resolve(e.LocalAddress).Profile ?? FirewallProfiles.None;
            var attribution = BlockAttributor.Attribute(e, rules, evaluator, profile);
            _pendingBlocked.Add(new BlockedRecord(e, attribution, profile));
            if (view is null || attribution.RuleIds.IsEmpty || e.Direction is not { } direction) continue;
            var credit = attribution.Basis == BlockBasis.ObservedRule || attribution.RuleIds.Length == 1 ? RuleCredit.Sole : RuleCredit.Shared;
            var observed = new ObservedFlow
            {
                StartUtc = e.TimeUtc, Direction = direction, Profile = profile, Protocol = e.Protocol ?? 0,
                LocalAddress = e.LocalAddress ?? System.Net.IPAddress.Any, LocalPort = e.LocalPort ?? 0,
                RemoteAddress = e.RemoteAddress ?? System.Net.IPAddress.Any, RemotePort = e.RemotePort ?? 0,
                ProgramPath = e.AppPath, AppLabel = e.AppPath ?? "unknown",
            };
            var match = new FlowMatch(MatchOutcome.AllowedByRule, [.. attribution.RuleIds.Select(id => new RuleCreditEntry(id, credit))], attribution.Explanation, null);
            _usage.Add(observed, match, id => view.HashByRule.GetValueOrDefault(id));
        }
    }

    /// <summary>
    /// Compares the newest rule snapshot with the stored versions. Changes are journaled with the
    /// Firewall-log entry that names who made them, if Windows logged one in the window.
    /// </summary>
    private void ProcessRuleChanges(HistoryStore store, FirewallView? view, DateTime now)
    {
        while (_monitor is not null && _monitor.TryDequeueRuleEvent(out var e)) _recentRuleEvents.Add(e);
        if (view is null || view.Version == _lastCheckedView) return;
        _ruleVersions ??= store.LoadCurrentRuleVersions();
        bool baseline = _ruleVersions.Count == 0 && !store.HasRuleVersions();
        var changes = RuleChangeDetector.Diff(_ruleVersions, view.Snapshot.Rules);
        var windowStart = _changeWindowStart;
        var records = changes.Select(c => new RuleChangeRecord(c, windowStart,
            ChangeAttribution.Attribute(c, _recentRuleEvents, windowStart - TimeSpan.FromMinutes(1), view.ReadUtc + TimeSpan.FromMinutes(1)))).ToList();
        store.ApplyRuleChanges(records, now, baseline);
        foreach (var c in changes)
        {
            if (c.After is { } after) _ruleVersions[c.RuleId] = after;
            else _ruleVersions.Remove(c.RuleId);
        }
        if (changes.Length > 0 && !baseline) log.LogInformation("{Count} firewall rule changes recorded.", changes.Length);
        _lastCheckedView = view.Version;
        _changeWindowStart = view.ReadUtc;
        _recentRuleEvents.RemoveAll(e => e.TimeUtc < now - TimeSpan.FromHours(2));
    }

    /// <summary>Adds the time since the last call to today's observation: uptime, active profiles, lost events.</summary>
    private void RecordObservation(HistoryStore store, NetworkEtwSource etw, DateTime now)
    {
        int seconds = (int)Math.Clamp((now - _lastObservation).TotalSeconds, 0, 3600);
        long lost = etw.Health.EventsLost + Interlocked.Read(ref _queueDrops) + _writeDrops;
        // Without the ETW session only the socket tables are read: UDP and short connections are missed. How many is not
        // known, so the interval counts as at least one lost event. No rule is then called unused on the strength of it.
        long unobserved = etw.Health.State == "Running" ? 0 : 1;
        try
        {
            long blockedLost = _monitor?.BlockedDropped ?? 0;
            store.AddObservation(DateOnly.FromDateTime(now), seconds, _monitor?.Current?.Network.ActiveProfiles ?? FirewallProfiles.None,
                Math.Max(0, lost - _lostAtLastObservation) + unobserved,
                blockedSeconds: _monitor?.BlockedTrafficObserved == true ? seconds : 0,
                blockedLost: Math.Max(0, blockedLost - _blockedLostAtLastObservation));
            _blockedLostAtLastObservation = blockedLost;
            _lastObservation = now;
            _lostAtLastObservation = lost;
        }
        catch (Microsoft.Data.Sqlite.SqliteException ex) { _storeErrors++; _lastStoreError = ex.Message; log.LogError(ex, "Writing observation time failed."); }
    }
}
