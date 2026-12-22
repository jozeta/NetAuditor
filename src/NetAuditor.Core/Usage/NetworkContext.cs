using System.Collections.Immutable;
using System.Net;
using NetAuditor.Core.Firewall;

namespace NetAuditor.Core.Usage;

/// <param name="PrefixLengths">Prefix length of each address (same order), when known.</param>
public sealed record NetworkInterfaceInfo(int Index, string Alias, InterfaceTypes Type, ImmutableArray<IPAddress> Addresses, ImmutableArray<int> PrefixLengths = default);

public sealed record InterfaceResolution(FirewallProfiles Profile, int? InterfaceIndex, string? InterfaceAlias, InterfaceTypes? InterfaceType);

/// <summary>
/// Which interface and network profile a local address belongs to. Windows applies the profile of
/// the interface; a flow whose local address is unknown or unspecified gets no profile and is not
/// evaluated (never guessed).
/// </summary>
public sealed class NetworkContext
{
    private readonly Dictionary<IPAddress, NetworkInterfaceInfo> _byAddress = [];
    private readonly Dictionary<int, FirewallProfiles> _profileByIndex = [];

    public NetworkContext(IEnumerable<NetworkInterfaceInfo> interfaces, IEnumerable<ConnectionProfile> profiles)
    {
        ArgumentNullException.ThrowIfNull(interfaces);
        ArgumentNullException.ThrowIfNull(profiles);
        Interfaces = [.. interfaces];
        foreach (var i in Interfaces)
            foreach (var a in i.Addresses) _byAddress.TryAdd(Key(a), i);
        foreach (var p in profiles) _profileByIndex[p.InterfaceIndex] = _profileByIndex.GetValueOrDefault(p.InterfaceIndex) | p.Profile;
        ActiveProfiles = _profileByIndex.Values.Aggregate(FirewallProfiles.None, (a, p) => a | p);
    }

    public static NetworkContext Empty { get; } = new([], []);

    public ImmutableArray<NetworkInterfaceInfo> Interfaces { get; }

    public FirewallProfiles ActiveProfiles { get; }

    /// <param name="remoteAddress">
    /// Used only when the local address is a multicast or broadcast group (a received multicast
    /// datagram): the interface is then the one whose subnet contains the sender, if exactly one does.
    /// </param>
    public InterfaceResolution Resolve(IPAddress? localAddress, IPAddress? remoteAddress = null)
    {
        if (localAddress is null || localAddress.Equals(IPAddress.Any) || localAddress.Equals(IPAddress.IPv6Any))
            return new(FirewallProfiles.None, null, null, null);
        NetworkInterfaceInfo? iface;
        if (!_byAddress.TryGetValue(Key(localAddress), out iface))
        {
            if (remoteAddress is null || !NetAuditor.Core.Network.AddressDecoding.IsMulticastOrBroadcast(localAddress))
                return new(FirewallProfiles.None, null, null, null);
            var candidates = Interfaces.Where(i => OnLink(i, Key(remoteAddress))).ToList();
            if (candidates.Count != 1) return new(FirewallProfiles.None, null, null, null); // ambiguous (e.g. fe80::/64 on every interface)
            iface = candidates[0];
        }
        var profile = _profileByIndex.GetValueOrDefault(iface.Index);
        // Exactly one profile applies to an interface; anything else is not decidable.
        if (profile is not (FirewallProfiles.Domain or FirewallProfiles.Private or FirewallProfiles.Public)) profile = FirewallProfiles.None;
        return new(profile, iface.Index, iface.Alias, iface.Type);
    }

    private static bool OnLink(NetworkInterfaceInfo iface, IPAddress remote)
    {
        if (iface.PrefixLengths.IsDefault) return false;
        for (int i = 0; i < iface.Addresses.Length && i < iface.PrefixLengths.Length; i++)
        {
            var a = Key(iface.Addresses[i]);
            if (a.AddressFamily != remote.AddressFamily) continue;
            if (SamePrefix(a.GetAddressBytes(), remote.GetAddressBytes(), iface.PrefixLengths[i])) return true;
        }
        return false;
    }

    private static bool SamePrefix(byte[] a, byte[] b, int bits)
    {
        if (bits <= 0 || bits > a.Length * 8) return false;
        int full = bits / 8, rest = bits % 8;
        for (int i = 0; i < full; i++) if (a[i] != b[i]) return false;
        if (rest == 0) return true;
        int mask = 0xFF << (8 - rest) & 0xFF;
        return (a[full] & mask) == (b[full] & mask);
    }

    /// <summary>IPv4-mapped addresses become IPv4; IPv6 scope IDs are ignored.</summary>
    private static IPAddress Key(IPAddress a)
    {
        if (a.IsIPv4MappedToIPv6) return a.MapToIPv4();
        if (a.AddressFamily == System.Net.Sockets.AddressFamily.InterNetworkV6 && a.ScopeId != 0) return new IPAddress(a.GetAddressBytes());
        return a;
    }
}
