using System.Collections.Immutable;
using System.Net;
using NetAuditor.Core.Firewall;

namespace NetAuditor.Core.Usage;

public sealed record NetworkInterfaceInfo(int Index, string Alias, InterfaceTypes Type, ImmutableArray<IPAddress> Addresses);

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

    /// <summary>
    /// The profile for a flow's local address. A multicast or broadcast group address (a received
    /// multicast datagram) does not name the receiving interface, and the sender's address can be
    /// spoofed, so the profile is known then only when every active connection profile is the same.
    /// </summary>
    public InterfaceResolution Resolve(IPAddress? localAddress)
    {
        if (localAddress is null || localAddress.Equals(IPAddress.Any) || localAddress.Equals(IPAddress.IPv6Any))
            return new(FirewallProfiles.None, null, null, null);
        if (!_byAddress.TryGetValue(Key(localAddress), out var iface))
        {
            if (!NetAuditor.Core.Network.AddressDecoding.IsMulticastOrBroadcast(localAddress)) return new(FirewallProfiles.None, null, null, null);
            var active = ActiveProfiles;
            bool single = active is FirewallProfiles.Domain or FirewallProfiles.Private or FirewallProfiles.Public;
            return new(single ? active : FirewallProfiles.None, null, null, null);
        }
        var profile = _profileByIndex.GetValueOrDefault(iface.Index);
        // Exactly one profile applies to an interface; anything else is not decidable.
        if (profile is not (FirewallProfiles.Domain or FirewallProfiles.Private or FirewallProfiles.Public)) profile = FirewallProfiles.None;
        return new(profile, iface.Index, iface.Alias, iface.Type);
    }

    /// <summary>IPv4-mapped addresses become IPv4; IPv6 scope IDs are ignored.</summary>
    private static IPAddress Key(IPAddress a)
    {
        if (a.IsIPv4MappedToIPv6) return a.MapToIPv4();
        if (a.AddressFamily == System.Net.Sockets.AddressFamily.InterNetworkV6 && a.ScopeId != 0) return new IPAddress(a.GetAddressBytes());
        return a;
    }
}
