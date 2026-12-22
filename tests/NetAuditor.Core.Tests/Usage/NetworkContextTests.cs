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
    public void Multicast_receive_resolves_by_the_senders_subnet_when_unambiguous()
    {
        var ctx = new NetworkContext(
            [
                new NetworkInterfaceInfo(21, "Ethernet", InterfaceTypes.Wired, [IPAddress.Parse("192.168.0.183"), IPAddress.Parse("fe80::1")], [24, 64]),
                new NetworkInterfaceInfo(15, "WiFi", InterfaceTypes.Wireless, [IPAddress.Parse("10.1.1.5"), IPAddress.Parse("fe80::2")], [16, 64]),
            ],
            [new ConnectionProfile("Ethernet", 21, "LAN", FirewallProfiles.Private), new ConnectionProfile("WiFi", 15, "Cafe", FirewallProfiles.Public)]);
        Assert.Equal(FirewallProfiles.Private, ctx.Resolve(IPAddress.Parse("224.0.0.251"), IPAddress.Parse("192.168.0.20")).Profile);
        Assert.Equal(FirewallProfiles.Public, ctx.Resolve(IPAddress.Parse("239.255.255.250"), IPAddress.Parse("10.1.200.9")).Profile);
        // fe80::/64 is on both interfaces: ambiguous, so unknown.
        Assert.Equal(FirewallProfiles.None, ctx.Resolve(IPAddress.Parse("ff02::fb"), IPAddress.Parse("fe80::99")).Profile);
        // A sender on no local subnet: unknown.
        Assert.Equal(FirewallProfiles.None, ctx.Resolve(IPAddress.Parse("224.0.0.251"), IPAddress.Parse("192.168.2.26")).Profile);
        // The sender's subnet is used only for multicast/broadcast local addresses.
        Assert.Equal(FirewallProfiles.None, ctx.Resolve(IPAddress.Parse("192.0.2.1"), IPAddress.Parse("192.168.0.20")).Profile);
    }
}
