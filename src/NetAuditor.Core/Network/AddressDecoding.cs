using System.Net;
using System.Net.Sockets;

using NetAuditor.Core.Model;

namespace NetAuditor.Core.Network;

/// <summary>Address helpers shared by collectors and correlators.</summary>
public static class AddressDecoding
{
    /// <summary>
    /// Kernel-Network ETW reports IPv4 addresses as a 32-bit integer whose bytes are in network
    /// order when read little-endian, i.e. the first octet is the least significant byte.
    /// Verified in Phase 0: 3070273728 decodes to 192.168.0.183.
    /// </summary>
    public static IPAddress FromKernelNetworkIPv4(uint value)
    {
        Span<byte> bytes = stackalloc byte[4];
        bytes[0] = (byte)value;
        bytes[1] = (byte)(value >> 8);
        bytes[2] = (byte)(value >> 16);
        bytes[3] = (byte)(value >> 24);
        return new IPAddress(bytes);
    }

    /// <summary>
    /// Socket tables store ports in network byte order in the low 16 bits of a DWORD.
    /// </summary>
    public static int PortFromNetworkOrder(uint value) => (int)(((value & 0xFF) << 8) | ((value >> 8) & 0xFF));

    /// <summary>
    /// Returns a canonical form for comparisons: IPv4-mapped IPv6 (::ffff:a.b.c.d) becomes IPv4,
    /// and IPv6 scope IDs are dropped (they are interface-local and differ between sources).
    /// </summary>
    public static IPAddress Normalize(IPAddress address)
    {
        ArgumentNullException.ThrowIfNull(address);
        if (address.IsIPv4MappedToIPv6) return address.MapToIPv4();
        if (address.AddressFamily == AddressFamily.InterNetworkV6 && address.ScopeId != 0)
            return new IPAddress(address.GetAddressBytes());
        return address;
    }

    /// <summary>
    /// Orients a Kernel-Network event's addresses as (local, remote). For TCP events and UDP send,
    /// daddr/dport is the remote end (Phase 0). For UDP receive (events 43/59) the provider reports
    /// the datagram as sent: saddr/sport is the sender, i.e. the remote end, and daddr the local
    /// (or multicast/broadcast group) address (found in the Phase 3 elevated validation).
    /// </summary>
    public static FlowEndpoints OrientKernelNetwork(NetworkEventKind kind, TransportProtocol protocol,
        IPAddress saddr, int sport, IPAddress daddr, int dport) =>
        kind == NetworkEventKind.UdpReceive
            ? new FlowEndpoints(protocol, daddr, dport, saddr, sport)
            : new FlowEndpoints(protocol, saddr, sport, daddr, dport);

    /// <summary>Multicast, or IPv4 limited broadcast (255.255.255.255). Subnet broadcast cannot be told without the prefix.</summary>
    public static bool IsMulticastOrBroadcast(IPAddress address)
    {
        var a = Normalize(address);
        if (a.AddressFamily == AddressFamily.InterNetworkV6) return a.IsIPv6Multicast;
        var b = a.GetAddressBytes();
        return b[0] >= 224 && b[0] <= 239 || a.Equals(IPAddress.Broadcast);
    }

    /// <summary>
    /// True for addresses on the public internet: not local-only, not private (RFC 1918), not
    /// carrier-grade NAT (100.64.0.0/10), not IPv6 unique-local (fc00::/7) or documentation-free special ranges.
    /// </summary>
    public static bool IsPublic(IPAddress address)
    {
        var a = Normalize(address);
        if (IsLocalOnly(a)) return false;
        var b = a.GetAddressBytes();
        if (a.AddressFamily == AddressFamily.InterNetworkV6) return (b[0] & 0xFE) != 0xFC && !a.IsIPv6SiteLocal;
        return !(b[0] == 10 || (b[0] == 172 && (b[1] & 0xF0) == 16) || (b[0] == 192 && b[1] == 168)
                 || (b[0] == 100 && (b[1] & 0xC0) == 64) || b[0] == 0);
    }

    /// <summary>True for loopback, unspecified (0.0.0.0, ::), link-local and multicast addresses.</summary>
    public static bool IsLocalOnly(IPAddress address)
    {
        var a = Normalize(address);
        if (IPAddress.IsLoopback(a) || a.Equals(IPAddress.Any) || a.Equals(IPAddress.IPv6Any)) return true;
        if (a.AddressFamily == AddressFamily.InterNetworkV6)
            return a.IsIPv6LinkLocal || a.IsIPv6Multicast;
        var b = a.GetAddressBytes();
        return (b[0] == 169 && b[1] == 254) || b[0] >= 224;
    }
}
