using System.Net;
using NetAuditor.Core.Firewall;

namespace NetAuditor.Core.Tests.Firewall;

public class IntervalSetTests
{
    private static IntervalSet S(params (ulong Lo, ulong Hi)[] ranges) => IntervalSet.From(ranges.Select(r => ((UInt128)r.Lo, (UInt128)r.Hi)));

    [Fact]
    public void Normalises_overlapping_and_adjacent_ranges()
    {
        Assert.Equal(S((1, 10), (20, 30)), S((5, 10), (1, 4), (20, 25), (24, 30)));
        Assert.Equal("1-10,20-30", S((5, 10), (1, 4), (20, 25), (24, 30)).ToString());
    }

    [Fact]
    public void Set_operations()
    {
        var a = S((1, 10), (20, 30));
        var b = S((5, 25));
        Assert.Equal(S((5, 10), (20, 25)), a.Intersect(b));
        Assert.Equal(S((1, 30)), a.Union(b));
        Assert.Equal(S((1, 4), (26, 30)), a.Except(b));
        Assert.True(S((6, 8)).IsSubsetOf(a));
        Assert.False(S((9, 21)).IsSubsetOf(a));
        Assert.True(IntervalSet.Empty.IsSubsetOf(a));
        Assert.True(a.Contains(20));
        Assert.False(a.Contains(15));
    }
}

public class PortSetTests
{
    [Theory]
    [InlineData(new[] { "Any" }, "Any")]
    [InlineData(new[] { "80", "443", "8000-8010" }, "80,443,8000-8010")]
    [InlineData(new[] { "RPC", "135" }, "135,RPC")]
    public void Parses_firewall_values(string[] values, string expected) => Assert.Equal(expected, PortSet.Parse(values).ToString());

    [Fact]
    public void Membership_is_unknown_for_dynamic_keywords()
    {
        var rpc = PortSet.Parse(["RPC"]);
        Assert.Equal(Match.Unknown, rpc.Contains(49700));
        Assert.Equal(Match.Yes, PortSet.Parse(["80"]).Contains(80));
        Assert.Equal(Match.No, PortSet.Parse(["80"]).Contains(81));
        Assert.Equal(Match.Yes, PortSet.Any.Contains(1));
    }

    [Fact]
    public void Subset_respects_keywords_and_any()
    {
        Assert.True(PortSet.Parse(["80"]).IsSubsetOf(PortSet.Parse(["1-1024"])));
        Assert.True(PortSet.Parse(["RPC"]).IsSubsetOf(PortSet.Any));
        Assert.False(PortSet.Parse(["RPC"]).IsSubsetOf(PortSet.Parse(["1-65535"]))); // the keyword may resolve to anything
        Assert.False(PortSet.Any.IsSubsetOf(PortSet.Parse(["0-65535"])));            // "Any" also covers non-port traffic
    }

    [Theory]
    [InlineData("70000")]
    [InlineData("10-5")]
    [InlineData("-1")]
    public void Rejects_invalid_values(string value) => Assert.Throws<FormatException>(() => PortSet.Parse([value]));
}

public class AddressSetTests
{
    [Fact]
    public void Parses_cidr_mask_range_and_single_addresses()
    {
        var set = AddressSet.Parse(["10.0.0.0/255.0.0.0", "192.168.1.0/24", "172.16.0.5-172.16.0.9", "8.8.8.8", "fe80::/64", "LocalSubnet"]);
        Assert.Equal(Match.Yes, set.Contains(IPAddress.Parse("10.200.1.1")));
        Assert.Equal(Match.Yes, set.Contains(IPAddress.Parse("192.168.1.77")));
        Assert.Equal(Match.Yes, set.Contains(IPAddress.Parse("172.16.0.7")));
        Assert.Equal(Match.Yes, set.Contains(IPAddress.Parse("fe80::1")));
        // Not in a literal range, but "LocalSubnet" resolves at run time: unknown, never guessed.
        Assert.Equal(Match.Unknown, set.Contains(IPAddress.Parse("203.0.113.1")));
        Assert.Equal(Match.No, AddressSet.Parse(["8.8.8.8"]).Contains(IPAddress.Parse("8.8.4.4")));
    }

    [Fact]
    public void Ipv4_mapped_addresses_match_ipv4_ranges() =>
        Assert.Equal(Match.Yes, AddressSet.Parse(["10.0.0.0/8"]).Contains(IPAddress.Parse("::ffff:10.1.2.3")));

    [Fact]
    public void Subset_and_intersection()
    {
        var lan = AddressSet.Parse(["192.168.0.0/16"]);
        Assert.True(AddressSet.Parse(["192.168.1.0/24"]).IsSubsetOf(lan));
        Assert.False(lan.IsSubsetOf(AddressSet.Parse(["192.168.1.0/24"])));
        Assert.True(lan.IsSubsetOf(AddressSet.Any));
        Assert.False(AddressSet.Any.IsSubsetOf(lan));
        Assert.Equal(Match.No, AddressSet.Parse(["10.0.0.0/8"]).Overlaps(lan));
        Assert.Equal(Match.Yes, AddressSet.Parse(["192.168.5.5"]).Overlaps(lan));
        Assert.Equal(Match.Unknown, AddressSet.Parse(["DNS"]).Overlaps(lan));
    }

    [Theory]
    [InlineData("10.0.0.0/33")]
    [InlineData("10.0.0.0/255.0.255.0")] // non-contiguous mask
    [InlineData("10.0.0.9-10.0.0.1")]
    [InlineData("10.0.0.1-fe80::1")]
    [InlineData("not-an-address")]
    public void Rejects_invalid_values(string value) => Assert.Throws<FormatException>(() => AddressSet.Parse([value]));

    [Fact]
    public void Recognises_all_documented_keywords()
    {
        foreach (var keyword in new[] { "LocalSubnet", "DNS", "DHCP", "WINS", "DefaultGateway", "Internet", "Intranet", "IntranetRemoteAccess", "PlayToDevice", "Captive Portal Addresses", "LocalSubnet4", "LocalSubnet6", "DNS4", "DNS6" })
            Assert.False(AddressSet.Parse([keyword]).IsAny);
    }
}

public class EffectivelyAnyTests
{
    [Theory]
    [InlineData(true, "Any")]
    [InlineData(true, "Internet")]
    [InlineData(true, "0.0.0.0-255.255.255.255")]
    [InlineData(true, "2000::/3")]
    [InlineData(true, "2000::/4", "3000::/4")]
    [InlineData(true, "2000::/4", "3000::/5")]
    [InlineData(false, "2000::/5")]
    [InlineData(false, "10.0.0.0/8")]
    [InlineData(false, "fc00::/7")]
    public void Addresses(bool expected, params string[] values) => Assert.Equal(expected, AddressSet.Parse(values).IsEffectivelyAny);

    [Theory]
    [InlineData(true, "1-65535")]
    [InlineData(true, "1024-65535", "1-1000")]
    [InlineData(false, "1-1024")]
    public void Ports(bool expected, params string[] values) => Assert.Equal(expected, PortSet.Parse(values).IsEffectivelyAny);
}
