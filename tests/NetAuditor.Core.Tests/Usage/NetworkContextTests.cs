using System.Net;
using NetAuditor.Core.Firewall;
using NetAuditor.Core.Usage;

namespace NetAuditor.Core.Tests.Usage;

public class NetworkContextTests
{
    private static readonly NetworkContext Context = new(
        [
            new NetworkInterfaceInfo(12, "Wi-Fi", InterfaceTypes.Wireless, [IPAddress.Parse("192.168.1.10"), IPAddress.Parse("fe80::1%12"), IPAddress.Parse("2001:db8::10")]),
            new NetworkInterfaceInfo(7, "Ethernet", InterfaceTypes.Wired, [IPAddress.Parse("10.0.0.5")]),
            new NetworkInterfaceInfo(30, "VPN", InterfaceTypes.RemoteAccess, [IPAddress.Parse("172.16.0.2")]),
        ],
        [new ConnectionProfile("Wi-Fi", 12, "Home", FirewallProfiles.Private), new ConnectionProfile("Ethernet", 7, "Office", FirewallProfiles.Domain)]);

    [Theory]
    [InlineData("192.168.1.10", FirewallProfiles.Private, "Wi-Fi")]
    [InlineData("::ffff:192.168.1.10", FirewallProfiles.Private, "Wi-Fi")]
    [InlineData("2001:db8::10", FirewallProfiles.Private, "Wi-Fi")]
    [InlineData("10.0.0.5", FirewallProfiles.Domain, "Ethernet")]
    public void Local_address_resolves_to_its_interface_and_profile(string address, FirewallProfiles profile, string alias)
    {
        var r = Context.Resolve(IPAddress.Parse(address));
        Assert.Equal((profile, alias), (r.Profile, r.InterfaceAlias));
    }

    [Theory]
    [InlineData("0.0.0.0")]       // unspecified: the interface is not known
    [InlineData("192.0.2.99")]    // not a local address
    [InlineData("172.16.0.2")]    // interface without a connection profile
    public void Unknown_cases_return_no_profile(string address) =>
        Assert.Equal(FirewallProfiles.None, Context.Resolve(IPAddress.Parse(address)).Profile);

    [Fact]
    public void Link_local_matches_ignoring_scope()
    {
        Assert.Equal(FirewallProfiles.Private, Context.Resolve(IPAddress.Parse("fe80::1")).Profile);
    }

    [Fact]
    public void Active_profiles_are_those_of_connected_networks()
    {
        Assert.Equal(FirewallProfiles.Private | FirewallProfiles.Domain, Context.ActiveProfiles);
    }

    [Fact]
    public void Multicast_receive_has_a_profile_only_when_all_active_profiles_agree()
    {
        static NetworkContext Ctx(FirewallProfiles wifi) => new(
            [
                new NetworkInterfaceInfo(21, "Ethernet", InterfaceTypes.Wired, [IPAddress.Parse("192.168.0.183")]),
                new NetworkInterfaceInfo(15, "WiFi", InterfaceTypes.Wireless, [IPAddress.Parse("10.1.1.5")]),
            ],
            [new ConnectionProfile("Ethernet", 21, "LAN", FirewallProfiles.Private), new ConnectionProfile("WiFi", 15, "Net", wifi)]);
        // Both networks Private: the receiving interface does not matter.
        Assert.Equal(FirewallProfiles.Private, Ctx(FirewallProfiles.Private).Resolve(IPAddress.Parse("224.0.0.251")).Profile);
        // Mixed: the group address does not say which interface received it (and the sender can be spoofed).
        Assert.Equal(FirewallProfiles.None, Ctx(FirewallProfiles.Public).Resolve(IPAddress.Parse("224.0.0.251")).Profile);
        Assert.Equal(FirewallProfiles.None, Ctx(FirewallProfiles.Public).Resolve(IPAddress.Parse("ff02::fb")).Profile);
        // A unicast address that is not ours: unknown.
        Assert.Equal(FirewallProfiles.None, Ctx(FirewallProfiles.Private).Resolve(IPAddress.Parse("192.0.2.1")).Profile);
    }
}
