using System.Net;
using Microsoft.Diagnostics.Tracing;
using Microsoft.Diagnostics.Tracing.Session;
using NetAuditor.Core;
using NetAuditor.Core.Dns;
using NetAuditor.Core.Processes;
using NetAuditor.Core.Model;
using NetAuditor.Core.Network;
using NetAuditor.Platform.Processes;

namespace NetAuditor.Platform.Etw;

public sealed record ProcessStartEvent(DateTime TimestampUtc, int Pid, DateTime CreateTimeUtc, int ParentPid, string? ImagePath);

public sealed record ProcessStopEvent(DateTime TimestampUtc, int Pid, DateTime CreateTimeUtc, DateTime ExitTimeUtc);

/// <summary>Counters for the Coverage page. Updated from the ETW thread, read from others.</summary>
public sealed class EtwHealth
{
    private long _missingImage, _network, _dns, _process, _decodeErrors;
    public long NetworkEvents => Interlocked.Read(ref _network);
    public long DnsEvents => Interlocked.Read(ref _dns);
    public long ProcessEvents => Interlocked.Read(ref _process);
    public long DecodeErrors => Interlocked.Read(ref _decodeErrors);
    public long EventsLost { get; internal set; }
    public DateTime? LastEventUtc { get; internal set; }
    public string State { get; internal set; } = "NotStarted";
    public string? Detail { get; internal set; }

    /// <summary>Shape of the first process-start event that had no image name, for diagnosis.</summary>
    public string? ProcessDetail { get; internal set; }

    internal void Network() => Interlocked.Increment(ref _network);
    internal void Dns() => Interlocked.Increment(ref _dns);
    internal void Process() => Interlocked.Increment(ref _process);
    internal long MissingImageName() => Interlocked.Increment(ref _missingImage);

    /// <summary>Process-start events that carried no image name (the path then comes from the live process, if it still runs).</summary>
    public long ProcessStartsWithoutImage => Interlocked.Read(ref _missingImage);
    internal void DecodeError() => Interlocked.Increment(ref _decodeErrors);
}

/// <summary>
/// Real-time ETW session for Kernel-Network (traffic and bytes), DNS-Client (names) and
/// Kernel-Process (process start/stop, so short-lived processes are not lost).
/// Observes only: it creates one trace session and changes no system setting.
/// Requires administrator rights (or membership of Performance Log Users for user-mode providers).
/// </summary>
public sealed class NetworkEtwSource : IDisposable
{
    private const string KernelNetwork = "Microsoft-Windows-Kernel-Network";
    private const string DnsClient = "Microsoft-Windows-DNS-Client";
    private const string KernelProcess = "Microsoft-Windows-Kernel-Process";
    private const ulong KernelProcessKeywordProcess = 0x10;

    private readonly DevicePathConverter _paths = new();
    private TraceEventSession? _session;
    private Thread? _thread;
    private long _lostInEarlierSessions;
    private long _lastClockSync;
    private volatile bool _disposing;

    // Event times come from the performance counter and are tied to the system clock only when the session starts. They
    // drift by about 2 ms per minute (TraceEvent documentation), and the system clock itself can be corrected.
    private static readonly TimeSpan ClockSyncInterval = TimeSpan.FromMinutes(5);

    public EtwHealth Health { get; } = new();

    public event Action<NetworkEvent>? NetworkEvent;
    public event Action<DnsObservation>? DnsAnswer;
    public event Action<ProcessStartEvent>? ProcessStarted;
    public event Action<ProcessStopEvent>? ProcessStopped;

    /// <summary>Identifies the DNS Client service process (Dnscache). Set by the host from the service map.</summary>
    public Func<int, bool>? IsSystemResolverPid { get; set; }

    /// <summary>Raised when the session ends unexpectedly (for example stopped by another tool).</summary>
    public event Action<string>? Faulted;


    public void Start()
    {
        if (TraceEventSession.IsElevated() != true)
        {
            Health.State = "Unavailable";
            Health.Detail = "Starting an ETW session requires administrator rights.";
            throw new UnauthorizedAccessException(Health.Detail);
        }

        // Create replaces a stale session left behind by a crashed collector.
        _session = new TraceEventSession(ProductInfo.EtwSessionName, TraceEventSessionOptions.Create) { StopOnDispose = true };
        _session.EnableProvider(KernelNetwork, TraceEventLevel.Informational, ulong.MaxValue);
        _session.EnableProvider(DnsClient, TraceEventLevel.Informational, ulong.MaxValue);
        _session.EnableProvider(KernelProcess, TraceEventLevel.Informational, KernelProcessKeywordProcess);
        _session.Source.Dynamic.All += OnEvent;
        _lastClockSync = Environment.TickCount64;

        _thread = new Thread(Run) { IsBackground = true, Name = "ETW processing" };
        Health.State = "Running";
        Health.Detail = null;
        _thread.Start();
    }

    /// <summary>Starts a new session after the last one ended or could not be started. Same exceptions as <see cref="Start"/>.</summary>
    public void Restart()
    {
        if (_session is not null)
        {
            _lostInEarlierSessions = Health.EventsLost;
            _session.Dispose();
            _session = null;
            _thread?.Join(TimeSpan.FromSeconds(5));
        }
        Start();
    }

    /// <summary>Copies the session's lost-event count into <see cref="Health"/>. Call periodically.</summary>
    public void RefreshCounters()
    {
        try { if (_session is not null) Health.EventsLost = _lostInEarlierSessions + _session.EventsLost; }
        catch (System.Runtime.InteropServices.COMException) { /* session already gone; state reports it */ }
    }

    private void Run()
    {
        try
        {
            _session!.Source.Process(); // blocks until the session stops
            if (!_disposing && Health.State == "Running")
            {
                Health.State = "Stopped";
                Faulted?.Invoke("ETW session ended unexpectedly.");
            }
        }
        catch (Exception ex)
        {
            Health.State = "Failed";
            Health.Detail = ex.Message;
            Faulted?.Invoke(ex.Message);
        }
    }

    private void OnEvent(TraceEvent e)
    {
        try
        {
            // On this thread, so no event is read with a half-updated clock.
            if (Environment.TickCount64 - _lastClockSync >= (long)ClockSyncInterval.TotalMilliseconds && _session is { } session)
            {
                session.Source.SynchronizeClock();
                _lastClockSync = Environment.TickCount64;
            }
            Health.LastEventUtc = e.TimeStamp.ToUniversalTime();
            switch (e.ProviderName)
            {
                case KernelNetwork: HandleNetwork(e); break;
                case DnsClient: HandleDns(e); break;
                case KernelProcess: HandleProcess(e); break;
            }
        }
        catch (Exception ex) when (ex is InvalidCastException or FormatException or ArgumentException or OverflowException or IndexOutOfRangeException)
        {
            Health.DecodeError(); // malformed or unexpected payload: counted, never fatal
        }
    }

    // Event IDs from the Microsoft-Windows-Kernel-Network manifest (build 26300, Phase 0).
    // 18/34 ("copied data on behalf of user") are deliberately ignored: they would double-count received bytes.
    private static NetworkEventKind? KindOf(int id) => id switch
    {
        10 or 26 => NetworkEventKind.TcpSend,
        11 or 27 => NetworkEventKind.TcpReceive,
        12 or 28 => NetworkEventKind.TcpConnect,
        15 or 31 => NetworkEventKind.TcpAccept,
        13 or 29 => NetworkEventKind.TcpDisconnect,
        42 or 58 => NetworkEventKind.UdpSend,
        43 or 59 => NetworkEventKind.UdpReceive,
        _ => null,
    };

    private void HandleNetwork(TraceEvent e)
    {
        if (KindOf((int)e.ID) is not { } kind) return;
        // PID from the payload: the header PID is the thread context, wrong for ~89 % of these events.
        int pid = I32(e.PayloadByName("PID"));
        // Which end is remote depends on the event: see AddressDecoding.OrientKernelNetwork.
        var daddr = DecodeAddress(e.PayloadByName("daddr"));
        var saddr = DecodeAddress(e.PayloadByName("saddr"));
        int dport = DecodePort(e.PayloadByName("dport"));
        int sport = DecodePort(e.PayloadByName("sport"));
        long size = I64(e.PayloadByName("size"));
        var protocol = kind is NetworkEventKind.UdpSend or NetworkEventKind.UdpReceive ? TransportProtocol.Udp : TransportProtocol.Tcp;
        var endpoints = AddressDecoding.OrientKernelNetwork(kind, protocol, saddr, sport, daddr, dport);

        Health.Network();
        NetworkEvent?.Invoke(new NetworkEvent(e.TimeStamp.ToUniversalTime(), pid, kind,
            endpoints, size));
    }

    private void HandleDns(TraceEvent e)
    {
        // 3008: query completed (caller context); 3018/3020: cache/network result with ClientPID.
        if ((int)e.ID is not (3008 or 3018 or 3020)) return;
        int statusIndex = e.PayloadIndex("QueryStatus") is var si && si >= 0 ? si : e.PayloadIndex("Status");
        if (statusIndex >= 0 && I64(e.PayloadValue(statusIndex)) != 0) return; // failed query
        var addresses = DnsCorrelator.ParseQueryResults(e.PayloadByName("QueryResults") as string);
        if (addresses.Count == 0) return;
        // Any process can write events under this provider. A ClientPID naming another process is
        // believed only from the DNS Client service; otherwise the answer belongs to the writer
        // (the header PID, which the kernel stamps and the writer cannot choose).
        bool fromResolver = IsSystemResolverPid?.Invoke(e.ProcessID) == true;
        int clientIndex = e.PayloadIndex("ClientPID");
        int pid = fromResolver && clientIndex >= 0 ? I32(e.PayloadValue(clientIndex)) : e.ProcessID;
        if (e.PayloadByName("QueryName")?.ToString() is not { Length: > 0 } name) return;

        Health.Dns();
        DnsAnswer?.Invoke(new DnsObservation(e.TimeStamp.ToUniversalTime(), pid, name, addresses, fromResolver));
    }

    private void HandleProcess(TraceEvent e)
    {
        Health.Process();
        if ((int)e.ID == 1)
        {
            // Read type-agnostically: an empty or missing name is counted, never guessed.
            int startPid = I32(e.PayloadByName("ProcessID"));
            string? image = e.PayloadByName("ImageName")?.ToString();
            // TraceEvent stops decoding version 4 at the MandatoryLabel SID: read the name from the raw payload.
            if (string.IsNullOrWhiteSpace(image)) image = KernelProcessLayout.TryReadStartImageName(e.EventData(), e.Version, startPid);
            if (string.IsNullOrWhiteSpace(image))
            {
                image = null;
                // Record the event's shape once, so the decoding can be fixed from evidence.
                if (Health.MissingImageName() == 1)
                    Health.ProcessDetail = $"Process start without image name: v{e.Version}, fields " +
                        string.Join(", ", e.PayloadNames.Select((n, i) => $"{n}:{e.PayloadValue(i)?.GetType().Name ?? "null"}"));
            }
            ProcessStarted?.Invoke(new ProcessStartEvent(e.TimeStamp.ToUniversalTime(),
                startPid,
                ToUtc(e.PayloadByName("CreateTime")),
                I32(e.PayloadByName("ParentProcessID")),
                image is null ? null : _paths.Convert(image)));
        }
        else if ((int)e.ID == 2)
        {
            ProcessStopped?.Invoke(new ProcessStopEvent(e.TimeStamp.ToUniversalTime(),
                I32(e.PayloadByName("ProcessID")),
                ToUtc(e.PayloadByName("CreateTime")),
                ToUtc(e.PayloadByName("ExitTime"))));
        }
    }

    private static DateTime ToUtc(object value) => value switch
    {
        DateTime d => d.Kind == DateTimeKind.Utc ? d : d.ToUniversalTime(),
        long ft => DateTime.FromFileTimeUtc(ft),
        _ => throw new InvalidCastException($"Unexpected time value {value?.GetType().Name}"),
    };

    internal static IPAddress DecodeAddress(object value) => value switch
    {
        IPAddress ip => AddressDecoding.Normalize(ip),
        byte[] { Length: 16 } b => AddressDecoding.Normalize(new IPAddress(b)),
        byte[] { Length: 4 } b => new IPAddress(b),
        uint u => AddressDecoding.FromKernelNetworkIPv4(u),
        int i => AddressDecoding.FromKernelNetworkIPv4(unchecked((uint)i)),
        string s => AddressDecoding.Normalize(IPAddress.Parse(s)),
        _ => throw new InvalidCastException($"Unexpected address value {value?.GetType().Name}"),
    };

    /// <summary>
    /// Kernel-Network ports arrive in network byte order. Verified 2026-12-22 (Windows 11 26H2,
    /// TraceEvent 4.0.2): an HTTPS download that curl reported on remote port 443 (0x01BB)
    /// arrived as 47873 (0xBB01), and its local port likewise.
    /// </summary>
    internal static int DecodePort(object value) => AddressDecoding.PortFromNetworkOrder(unchecked((ushort)I32(value)));

    private static int I32(object value) => Convert.ToInt32(value, System.Globalization.CultureInfo.InvariantCulture);

    private static long I64(object value) => Convert.ToInt64(value, System.Globalization.CultureInfo.InvariantCulture);

    public void Dispose()
    {
        _disposing = true;
        Health.State = "Stopped";
        _session?.Dispose(); // StopOnDispose ends Source.Process()
        _thread?.Join(TimeSpan.FromSeconds(5));
    }
}

