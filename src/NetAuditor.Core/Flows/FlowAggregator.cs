using NetAuditor.Core.Model;

namespace NetAuditor.Core.Flows;

/// <summary>Current state of one TCP connection or UDP flow, as emitted for storage.</summary>
public sealed record FlowSnapshot(
    long FlowId,
    ProcessKey Process,
    FlowEndpoints Endpoints,
    FlowDirection Direction,
    DirectionBasis DirectionBasis,
    DateTime FirstSeenUtc,
    DateTime LastSeenUtc,
    long BytesSent,
    long BytesReceived,
    bool Closed,
    bool StartedBeforeObservation);

/// <summary>Bytes added to a flow within one clock hour, for the long-term hourly summary.</summary>
public sealed record FlowHourlyDelta(long FlowId, DateTime HourStartUtc, long BytesSent, long BytesReceived, int NewFlows);

public sealed record FlushResult(
    IReadOnlyList<FlowSnapshot> Changed,
    IReadOnlyList<FlowHourlyDelta> HourlyDeltas,
    int Evicted);

public sealed class FlowAggregatorOptions
{
    /// <summary>UDP is connectionless: a flow ends after this long without a datagram. Documented on the Coverage page.</summary>
    public TimeSpan UdpIdleTimeout { get; init; } = TimeSpan.FromSeconds(120);

    /// <summary>A TCP flow without a disconnect event is closed after this idle time, unless the socket table still lists it.</summary>
    public TimeSpan TcpIdleTimeout { get; init; } = TimeSpan.FromMinutes(30);

    /// <summary>Hard memory bound. When exceeded, the least recently active flows are closed and counted as evicted.</summary>
    public int MaxActiveFlows { get; init; } = 100_000;
}

/// <summary>
/// Aggregates per-packet Kernel-Network events into flows, keyed by (process instance, 5-tuple).
/// Not thread-safe: the collector feeds it from a single consumer loop.
/// </summary>
public sealed class FlowAggregator
{
    private readonly FlowAggregatorOptions _options;
    private readonly Dictionary<(ProcessKey, FlowEndpoints), FlowState> _active = new();
    private long _nextFlowId;

    public FlowAggregator(FlowAggregatorOptions? options = null, long firstFlowId = 1)
    {
        _options = options ?? new FlowAggregatorOptions();
        _nextFlowId = firstFlowId;
    }

    public int ActiveCount => _active.Count;

    public void Add(ProcessKey process, NetworkEvent e)
    {
        ArgumentNullException.ThrowIfNull(e);
        var state = GetOrCreate(process, e.Endpoints, e.TimestampUtc, startedBeforeObservation: false);
        state.LastSeenUtc = Max(state.LastSeenUtc, e.TimestampUtc);
        state.Dirty = true;

        switch (e.Kind)
        {
            case NetworkEventKind.TcpConnect:
                state.SetDirection(FlowDirection.Outbound, DirectionBasis.ObservedHandshake);
                break;
            case NetworkEventKind.TcpAccept:
                state.SetDirection(FlowDirection.Inbound, DirectionBasis.ObservedHandshake);
                break;
            case NetworkEventKind.TcpDisconnect:
                state.Closed = true;
                break;
            case NetworkEventKind.TcpSend:
                state.AddSent(e.TimestampUtc, e.Bytes);
                break;
            case NetworkEventKind.TcpReceive:
                state.AddReceived(e.TimestampUtc, e.Bytes);
                break;
            case NetworkEventKind.UdpSend:
                state.SetDirection(FlowDirection.Outbound, DirectionBasis.FirstDatagram);
                state.AddSent(e.TimestampUtc, e.Bytes);
                break;
            case NetworkEventKind.UdpReceive:
                state.SetDirection(FlowDirection.Inbound, DirectionBasis.FirstDatagram);
                state.AddReceived(e.TimestampUtc, e.Bytes);
                break;
        }
    }

    /// <summary>
    /// Registers a TCP connection seen in a socket-table snapshot (for example one that existed
    /// before the collector started). Keeps it alive and, if its direction is still unknown,
    /// sets it from whether the local port is a listening port of the same process.
    /// </summary>
    public void ObserveSocket(ProcessKey process, FlowEndpoints endpoints, DateTime snapshotUtc, bool localPortIsListening)
    {
        var state = GetOrCreate(process, endpoints, snapshotUtc, startedBeforeObservation: true);
        state.LastSocketSeenUtc = snapshotUtc;
        var before = (state.Direction, state.Basis);
        if (state.Direction == FlowDirection.Unknown || state.Basis == DirectionBasis.FirstDatagram)
            state.SetDirection(localPortIsListening ? FlowDirection.Inbound : FlowDirection.Outbound, DirectionBasis.ListeningSocket, overrideWeaker: true);
        if ((state.Direction, state.Basis) != before) state.Dirty = true; // store must learn the new direction
    }

    /// <summary>
    /// Emits every flow that changed since the last flush, closes idle flows, and returns the
    /// hourly byte deltas. Closed flows are emitted one final time and then forgotten.
    /// </summary>
    public FlushResult Flush(DateTime nowUtc)
    {
        var changed = new List<FlowSnapshot>();
        var deltas = new List<FlowHourlyDelta>();
        var finished = new List<(ProcessKey, FlowEndpoints)>();

        foreach (var s in _active.Values)
            if (!s.Closed && IsIdle(s, nowUtc)) { s.Closed = true; s.Dirty = true; }
        // Before anything is emitted, so each flow appears at most once in the result.
        int evicted = CloseOverLimit();

        foreach (var (key, s) in _active)
        {
            if (s.Dirty) changed.Add(s.ToSnapshot());
            foreach (var (hour, d) in s.PendingHourly)
                deltas.Add(new FlowHourlyDelta(s.FlowId, hour, d.Sent, d.Received, d.NewFlow ? 1 : 0));
            s.PendingHourly.Clear();
            s.Dirty = false;
            if (s.Closed) finished.Add(key);
        }
        foreach (var key in finished) _active.Remove(key);
        return new FlushResult(changed, deltas, evicted);
    }

    private bool IsIdle(FlowState s, DateTime nowUtc)
    {
        var lastActivity = Max(s.LastSeenUtc, s.LastSocketSeenUtc);
        var timeout = s.Endpoints.Protocol == TransportProtocol.Udp ? _options.UdpIdleTimeout : _options.TcpIdleTimeout;
        return nowUtc - lastActivity > timeout;
    }

    /// <summary>Closes the least recently active flows above the limit; they are then emitted like any closed flow.</summary>
    private int CloseOverLimit()
    {
        var open = _active.Values.Where(s => !s.Closed).ToList();
        int over = open.Count - _options.MaxActiveFlows;
        if (over <= 0) return 0;
        foreach (var s in open.OrderBy(s => Max(s.LastSeenUtc, s.LastSocketSeenUtc)).Take(over)) { s.Closed = true; s.Dirty = true; }
        return over;
    }

    private FlowState GetOrCreate(ProcessKey process, FlowEndpoints endpoints, DateTime timeUtc, bool startedBeforeObservation)
    {
        if (_active.TryGetValue((process, endpoints), out var state)) return state;
        state = new FlowState(_nextFlowId++, process, endpoints, timeUtc, startedBeforeObservation);
        _active[(process, endpoints)] = state;
        return state;
    }

    private static DateTime Max(DateTime a, DateTime b) => a > b ? a : b;

    private static DateTime HourOf(DateTime t) => new(t.Year, t.Month, t.Day, t.Hour, 0, 0, DateTimeKind.Utc);

    private sealed class FlowState(long flowId, ProcessKey process, FlowEndpoints endpoints, DateTime firstSeen, bool startedBeforeObservation)
    {
        public long FlowId { get; } = flowId;
        public ProcessKey Process { get; } = process;
        public FlowEndpoints Endpoints { get; } = endpoints;
        public DateTime FirstSeenUtc { get; } = firstSeen;
        public DateTime LastSeenUtc { get; set; } = firstSeen;
        public DateTime LastSocketSeenUtc { get; set; } = DateTime.MinValue;
        public FlowDirection Direction { get; private set; }
        public DirectionBasis Basis { get; private set; }
        public long Sent { get; private set; }
        public long Received { get; private set; }
        public bool Closed { get; set; }
        public bool Dirty { get; set; } = true;
        public bool StartedBeforeObservation { get; } = startedBeforeObservation;
        public Dictionary<DateTime, (long Sent, long Received, bool NewFlow)> PendingHourly { get; } =
            new() { [HourOf(firstSeen)] = (0, 0, true) };

        public void AddSent(DateTime t, long bytes)
        {
            Sent += bytes;
            var h = HourOf(t);
            PendingHourly[h] = PendingHourly.TryGetValue(h, out var d) ? (d.Sent + bytes, d.Received, d.NewFlow) : (bytes, 0, false);
        }

        public void AddReceived(DateTime t, long bytes)
        {
            Received += bytes;
            var h = HourOf(t);
            PendingHourly[h] = PendingHourly.TryGetValue(h, out var d) ? (d.Sent, d.Received + bytes, d.NewFlow) : (0, bytes, false);
        }

        /// <summary>The first observation wins, except that stronger evidence replaces a heuristic.</summary>
        public void SetDirection(FlowDirection direction, DirectionBasis basis, bool overrideWeaker = false)
        {
            bool unset = Direction == FlowDirection.Unknown;
            bool strongerOverWeaker = overrideWeaker && Basis != DirectionBasis.ObservedHandshake;
            bool handshakeOverHeuristic = basis == DirectionBasis.ObservedHandshake && Basis != DirectionBasis.ObservedHandshake;
            if (unset || strongerOverWeaker || handshakeOverHeuristic)
            {
                Direction = direction;
                Basis = basis;
            }
        }

        public FlowSnapshot ToSnapshot() => new(FlowId, Process, Endpoints, Direction, Basis, FirstSeenUtc,
            LastSeenUtc, Sent, Received, Closed, StartedBeforeObservation);
    }
}
