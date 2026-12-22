using System.ComponentModel;
using System.Net;
using System.Runtime.InteropServices;
using NetAuditor.Core.Model;
using NetAuditor.Core.Network;
using static NetAuditor.Platform.Interop.NativeMethods;

namespace NetAuditor.Platform.Sockets;

/// <summary>TCP connection or listener, or UDP endpoint, from the IP Helper socket tables.</summary>
public sealed record SocketEntry(
    TransportProtocol Protocol,
    IPAddress LocalAddress,
    int LocalPort,
    IPAddress? RemoteAddress,
    int RemotePort,
    TcpSocketState? TcpState,
    int Pid,
    DateTime? CreatedUtc,
    string? OwnerModule)
{
    public bool IsListener => TcpState == TcpSocketState.Listen || Protocol == TransportProtocol.Udp;
}

/// <summary>MIB_TCP_STATE values.</summary>
public enum TcpSocketState
{
    Closed = 1, Listen = 2, SynSent = 3, SynReceived = 4, Established = 5, FinWait1 = 6,
    FinWait2 = 7, CloseWait = 8, Closing = 9, LastAck = 10, TimeWait = 11, DeleteTcb = 12,
}

/// <summary>
/// Reads GetExtendedTcpTable / GetExtendedUdpTable with owner PID and owner module. Used to
/// include connections and listeners that existed before the ETW session started, and to resolve
/// which service in a shared svchost owns a socket. Read-only; works unelevated for most rows.
/// </summary>
public static unsafe class SocketTableReader
{
    // Rows follow the DWORD entry count, aligned to 8 bytes because each row contains a LARGE_INTEGER.
    private const int RowsOffset = 8;

    /// <param name="resolveOwnerModuleFor">Return true for PIDs whose owner module should be looked up
    /// (one extra call per row; only needed for processes hosting several services).</param>
    public static IReadOnlyList<SocketEntry> Read(Func<int, bool>? resolveOwnerModuleFor = null)
    {
        resolveOwnerModuleFor ??= static _ => false;
        var result = new List<SocketEntry>(512);
        ReadTcp4(result, resolveOwnerModuleFor);
        ReadTcp6(result, resolveOwnerModuleFor);
        ReadUdp4(result, resolveOwnerModuleFor);
        ReadUdp6(result, resolveOwnerModuleFor);
        return result;
    }

    private static void ReadTcp4(List<SocketEntry> into, Func<int, bool> owner) =>
        WithTable(tcp: true, AF_INET, TCP_TABLE_OWNER_MODULE_ALL, (buf, count) =>
        {
            var rows = (MIB_TCPROW_OWNER_MODULE*)(buf + RowsOffset);
            for (int i = 0; i < count; i++)
            {
                var r = &rows[i];
                var state = (TcpSocketState)r->State;
                into.Add(new SocketEntry(TransportProtocol.Tcp,
                    new IPAddress(r->LocalAddr), PortFromNetworkOrder(r->LocalPort),
                    state == TcpSocketState.Listen ? null : new IPAddress(r->RemoteAddr),
                    state == TcpSocketState.Listen ? 0 : PortFromNetworkOrder(r->RemotePort),
                    state, (int)r->OwningPid, Time(r->CreateTimestamp),
                    owner((int)r->OwningPid) ? ModuleTcp4(r) : null));
            }
        });

    private static void ReadTcp6(List<SocketEntry> into, Func<int, bool> owner) =>
        WithTable(tcp: true, AF_INET6, TCP_TABLE_OWNER_MODULE_ALL, (buf, count) =>
        {
            var rows = (MIB_TCP6ROW_OWNER_MODULE*)(buf + RowsOffset);
            for (int i = 0; i < count; i++)
            {
                var r = &rows[i];
                var state = (TcpSocketState)r->State;
                into.Add(new SocketEntry(TransportProtocol.Tcp,
                    V6(r->LocalAddr), PortFromNetworkOrder(r->LocalPort),
                    state == TcpSocketState.Listen ? null : V6(r->RemoteAddr),
                    state == TcpSocketState.Listen ? 0 : PortFromNetworkOrder(r->RemotePort),
                    state, (int)r->OwningPid, Time(r->CreateTimestamp),
                    owner((int)r->OwningPid) ? ModuleTcp6(r) : null));
            }
        });

    private static void ReadUdp4(List<SocketEntry> into, Func<int, bool> owner) =>
        WithTable(tcp: false, AF_INET, UDP_TABLE_OWNER_MODULE, (buf, count) =>
        {
            var rows = (MIB_UDPROW_OWNER_MODULE*)(buf + RowsOffset);
            for (int i = 0; i < count; i++)
            {
                var r = &rows[i];
                into.Add(new SocketEntry(TransportProtocol.Udp, new IPAddress(r->LocalAddr), PortFromNetworkOrder(r->LocalPort),
                    null, 0, null, (int)r->OwningPid, Time(r->CreateTimestamp),
                    owner((int)r->OwningPid) ? ModuleUdp4(r) : null));
            }
        });

    private static void ReadUdp6(List<SocketEntry> into, Func<int, bool> owner) =>
        WithTable(tcp: false, AF_INET6, UDP_TABLE_OWNER_MODULE, (buf, count) =>
        {
            var rows = (MIB_UDP6ROW_OWNER_MODULE*)(buf + RowsOffset);
            for (int i = 0; i < count; i++)
            {
                var r = &rows[i];
                into.Add(new SocketEntry(TransportProtocol.Udp, V6(r->LocalAddr), PortFromNetworkOrder(r->LocalPort),
                    null, 0, null, (int)r->OwningPid, Time(r->CreateTimestamp),
                    owner((int)r->OwningPid) ? ModuleUdp6(r) : null));
            }
        });

    // Owner module name (for svchost: the service name), or null if unavailable, e.g. for a
    // protected or exited process; the caller then falls back to "ambiguous".
    // A fixed buffer is plenty: the structure holds two pointers followed by the two strings.
    private const int ModuleBufferSize = 2048;

    private static string? ModuleTcp4(MIB_TCPROW_OWNER_MODULE* r)
    {
        byte* b = stackalloc byte[ModuleBufferSize]; int s = ModuleBufferSize;
        return GetOwnerModuleFromTcpEntry(r, TCPIP_OWNER_MODULE_INFO_BASIC, b, ref s) == 0 ? ModuleName(b) : null;
    }

    private static string? ModuleTcp6(MIB_TCP6ROW_OWNER_MODULE* r)
    {
        byte* b = stackalloc byte[ModuleBufferSize]; int s = ModuleBufferSize;
        return GetOwnerModuleFromTcp6Entry(r, TCPIP_OWNER_MODULE_INFO_BASIC, b, ref s) == 0 ? ModuleName(b) : null;
    }

    private static string? ModuleUdp4(MIB_UDPROW_OWNER_MODULE* r)
    {
        byte* b = stackalloc byte[ModuleBufferSize]; int s = ModuleBufferSize;
        return GetOwnerModuleFromUdpEntry(r, TCPIP_OWNER_MODULE_INFO_BASIC, b, ref s) == 0 ? ModuleName(b) : null;
    }

    private static string? ModuleUdp6(MIB_UDP6ROW_OWNER_MODULE* r)
    {
        byte* b = stackalloc byte[ModuleBufferSize]; int s = ModuleBufferSize;
        return GetOwnerModuleFromUdp6Entry(r, TCPIP_OWNER_MODULE_INFO_BASIC, b, ref s) == 0 ? ModuleName(b) : null;
    }

    private static string? ModuleName(byte* buffer) => PtrToString(((TCPIP_OWNER_MODULE_BASIC_INFO*)buffer)->ModuleName);

    private static void WithTable(bool tcp, int af, int tableClass, Action<nint, int> read)
    {
        int size = 0;
        for (int attempt = 0; attempt < 5; attempt++)
        {
            uint rc = tcp ? GetExtendedTcpTable(null, ref size, false, af, tableClass, 0)
                          : GetExtendedUdpTable(null, ref size, false, af, tableClass, 0);
            if (rc != ERROR_INSUFFICIENT_BUFFER && rc != 0) throw new Win32Exception((int)rc, $"Sizing the {(tcp ? "TCP" : "UDP")} table failed.");
            size += 4096; // the table can grow between the sizing call and the read
            var buf = (nint)NativeMemory.Alloc((nuint)size);
            try
            {
                rc = tcp ? GetExtendedTcpTable((void*)buf, ref size, false, af, tableClass, 0)
                         : GetExtendedUdpTable((void*)buf, ref size, false, af, tableClass, 0);
                if (rc == ERROR_INSUFFICIENT_BUFFER) continue;
                if (rc != 0) throw new Win32Exception((int)rc, $"Reading the {(tcp ? "TCP" : "UDP")} table failed.");
                read(buf, *(int*)buf);
                return;
            }
            finally { NativeMemory.Free((void*)buf); }
        }
        throw new InvalidOperationException("Socket table kept growing while being read.");
    }

    private static int PortFromNetworkOrder(uint p) => AddressDecoding.PortFromNetworkOrder(p);

    private static IPAddress V6(byte* p) => new(new ReadOnlySpan<byte>(p, 16));

    private static DateTime? Time(long fileTime) => fileTime > 0 ? DateTime.FromFileTimeUtc(fileTime) : null;
}

