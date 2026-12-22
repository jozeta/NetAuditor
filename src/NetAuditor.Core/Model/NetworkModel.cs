using System.Net;

namespace NetAuditor.Core.Model;

/// <summary>
/// Identity of a process instance. Process IDs are reused by Windows, so a PID alone is never
/// a key: the pair (PID, creation time) is unique for the lifetime of the machine.
/// </summary>
public readonly record struct ProcessKey(int Pid, DateTime CreateTimeUtc)
{
    public override string ToString() => $"{Pid}@{CreateTimeUtc:yyyy-MM-ddTHH:mm:ss.fffZ}";

    /// <summary>Placeholder for traffic whose process could not be identified (shown as "unknown").</summary>
    public static ProcessKey Unknown(int pid) => new(pid, DateTime.MinValue);

    public bool IsUnknown => CreateTimeUtc == DateTime.MinValue;
}

public enum TransportProtocol { Tcp = 6, Udp = 17 }

public enum FlowDirection { Unknown = 0, Outbound = 1, Inbound = 2 }

/// <summary>How the direction of a flow was established. Shown in the UI so a guess is never presented as fact.</summary>
public enum DirectionBasis
{
    Unknown = 0,
    /// <summary>A TCP connect (outbound) or accept (inbound) event was observed.</summary>
    ObservedHandshake = 1,
    /// <summary>The local port was a listening port of the owning process in a socket-table snapshot.</summary>
    ListeningSocket = 2,
    /// <summary>UDP: inferred from whether the first datagram was sent or received. Heuristic.</summary>
    FirstDatagram = 3,
}

/// <summary>Local and remote endpoints of a TCP connection or UDP flow (addresses are normalised).</summary>
public readonly record struct FlowEndpoints(
    TransportProtocol Protocol,
    IPAddress LocalAddress,
    int LocalPort,
    IPAddress RemoteAddress,
    int RemotePort)
{
    public override string ToString() =>
        $"{Protocol} {Format(LocalAddress, LocalPort)} -> {Format(RemoteAddress, RemotePort)}";

    private static string Format(IPAddress address, int port) =>
        address.AddressFamily == System.Net.Sockets.AddressFamily.InterNetworkV6 ? $"[{address}]:{port}" : $"{address}:{port}";
}

/// <summary>Kind of network activity reported by the Kernel-Network ETW provider.</summary>
public enum NetworkEventKind
{
    TcpSend,
    TcpReceive,
    TcpConnect,
    TcpAccept,
    TcpDisconnect,
    UdpSend,
    UdpReceive,
}

/// <summary>
/// One decoded network event. <see cref="Pid"/> comes from the event *payload*: the ETW header
/// PID is wrong for most Kernel-Network events (Phase 0: 89 %).
/// </summary>
public sealed record NetworkEvent(
    DateTime TimestampUtc,
    int Pid,
    NetworkEventKind Kind,
    FlowEndpoints Endpoints,
    long Bytes);
