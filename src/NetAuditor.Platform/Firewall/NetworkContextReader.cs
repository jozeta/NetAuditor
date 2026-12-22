using System.Collections.Immutable;
using System.Net.NetworkInformation;
using System.Net.Sockets;
using System.Runtime.InteropServices;
using NetAuditor.Core.Firewall;
using NetAuditor.Core.Usage;

namespace NetAuditor.Platform.Firewall;

/// <summary>Interfaces with their addresses, plus the network profile of each connected network.</summary>
public static partial class NetworkContextReader
{
    /// <exception cref="NetworkInformationException">The interface list could not be read.</exception>
    public static NetworkContext Read(ImmutableArray<ConnectionProfile> profiles)
    {
        var interfaces = new List<NetworkInterfaceInfo>();
        foreach (var nic in NetworkInterface.GetAllNetworkInterfaces())
        {
            var props = nic.GetIPProperties();
            int? index = null;
            if (nic.Supports(NetworkInterfaceComponent.IPv4)) index = props.GetIPv4Properties()?.Index;
            if (index is null && nic.Supports(NetworkInterfaceComponent.IPv6)) index = props.GetIPv6Properties()?.Index;
            if (index is null) continue;
            var unicast = props.UnicastAddresses.Where(a => a.Address.AddressFamily is AddressFamily.InterNetwork or AddressFamily.InterNetworkV6).ToList();
            interfaces.Add(new NetworkInterfaceInfo(index.Value, nic.Name, TypeOf(nic.NetworkInterfaceType),
                [.. unicast.Select(a => a.Address)], [.. unicast.Select(a => a.PrefixLength)]));
        }
        return new NetworkContext(interfaces, profiles);
    }

    /// <summary>Firewall interface types: wireless, wired, or remote access (PPP / VPN). Others are "Any" only.</summary>
    private static InterfaceTypes TypeOf(NetworkInterfaceType t) => t switch
    {
        NetworkInterfaceType.Wireless80211 => InterfaceTypes.Wireless,
        NetworkInterfaceType.Ethernet or NetworkInterfaceType.GigabitEthernet or NetworkInterfaceType.FastEthernetT
            or NetworkInterfaceType.FastEthernetFx or NetworkInterfaceType.Ethernet3Megabit => InterfaceTypes.Wired,
        NetworkInterfaceType.Ppp => InterfaceTypes.RemoteAccess,
        _ => InterfaceTypes.Any,
    };

    /// <summary>
    /// AppContainer (package) SID for a package family name, as firewall rules store it.
    /// Null if it cannot be derived.
    /// </summary>
    public static unsafe string? PackageSid(string? packageFamilyName)
    {
        if (string.IsNullOrEmpty(packageFamilyName)) return null;
        nint sid;
        if (DeriveAppContainerSidFromAppContainerName(packageFamilyName, &sid) != 0) return null;
        try { return new System.Security.Principal.SecurityIdentifier(sid).Value; }
        catch (ArgumentException) { return null; }
        finally { FreeSid(sid); }
    }

    [LibraryImport("userenv.dll", StringMarshalling = StringMarshalling.Utf16)]
    private static unsafe partial int DeriveAppContainerSidFromAppContainerName(string name, nint* sid);

    [LibraryImport("advapi32.dll")]
    private static partial nint FreeSid(nint sid);
}
