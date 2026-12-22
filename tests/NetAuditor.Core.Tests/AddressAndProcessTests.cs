using System.Net;
using NetAuditor.Core.Model;
using NetAuditor.Core.Network;
using NetAuditor.Core.Processes;

namespace NetAuditor.Core.Tests;

public class AddressDecodingTests
{
    [Fact]
    public void Udp_receive_reports_the_sender_as_saddr_so_it_is_the_remote_end()
    {
        var me = IPAddress.Parse("192.168.0.183");
        var dns = IPAddress.Parse("192.168.0.1");
        // DNS reply received: saddr = the server (remote), daddr = this computer.
        var reply = AddressDecoding.OrientKernelNetwork(NetworkEventKind.UdpReceive, TransportProtocol.Udp, dns, 53, me, 51220);
        var query = AddressDecoding.OrientKernelNetwork(NetworkEventKind.UdpSend, TransportProtocol.Udp, me, 51220, dns, 53);
        Assert.Equal(query, reply); // same flow, so received bytes join the query's flow
        Assert.Equal((me, 51220, dns, 53), (reply.LocalAddress, reply.LocalPort, reply.RemoteAddress, reply.RemotePort));

        // TCP: daddr is the remote end in both directions (Phase 0).
        var tcp = AddressDecoding.OrientKernelNetwork(NetworkEventKind.TcpReceive, TransportProtocol.Tcp, me, 50000, dns, 443);
        Assert.Equal((me, dns), (tcp.LocalAddress, tcp.RemoteAddress));

        // Multicast received: the group is the local destination, the sender is remote.
        var mdns = AddressDecoding.OrientKernelNetwork(NetworkEventKind.UdpReceive, TransportProtocol.Udp, IPAddress.Parse("192.168.0.20"), 5353, IPAddress.Parse("224.0.0.251"), 5353);
        Assert.True(AddressDecoding.IsMulticastOrBroadcast(mdns.LocalAddress));
    }

    [Theory]
    [InlineData(3070273728u, "192.168.0.183")]   // observed in Phase 0
    [InlineData(2585203816u, "104.20.23.154")]
    [InlineData(3700203426u, "162.159.140.220")]
    [InlineData(0x0100007Fu, "127.0.0.1")]
    public void KernelNetwork_IPv4_is_little_endian(uint raw, string expected) =>
        Assert.Equal(IPAddress.Parse(expected), AddressDecoding.FromKernelNetworkIPv4(raw));

    [Theory]
    [InlineData(0xBB01u, 443)]
    [InlineData(0x5000u, 80)]
    [InlineData(0x0000u, 0)]
    public void Socket_table_ports_are_network_order(uint raw, int expected) =>
        Assert.Equal(expected, AddressDecoding.PortFromNetworkOrder(raw));

    [Fact]
    public void Normalize_maps_IPv4_mapped_IPv6_to_IPv4() =>
        Assert.Equal(IPAddress.Parse("104.20.23.154"), AddressDecoding.Normalize(IPAddress.Parse("::ffff:104.20.23.154")));

    [Fact]
    public void Normalize_drops_IPv6_scope_id() =>
        Assert.Equal(IPAddress.Parse("fe80::1"), AddressDecoding.Normalize(IPAddress.Parse("fe80::1%12")));

    [Theory]
    [InlineData("127.0.0.1", true)]
    [InlineData("0.0.0.0", true)]
    [InlineData("::1", true)]
    [InlineData("169.254.1.1", true)]
    [InlineData("224.0.0.251", true)]
    [InlineData("ff02::fb", true)]
    [InlineData("fe80::1", true)]
    [InlineData("8.8.8.8", false)]
    [InlineData("192.168.0.10", false)]
    [InlineData("2606:4700::1", false)]
    public void IsLocalOnly(string address, bool expected) =>
        Assert.Equal(expected, AddressDecoding.IsLocalOnly(IPAddress.Parse(address)));
}

public class ProcessRegistryTests
{
    private static readonly DateTime T0 = new(2026, 12, 22, 10, 0, 0, DateTimeKind.Utc);

    [Fact]
    public void Reused_pid_resolves_to_the_instance_alive_at_event_time()
    {
        var registry = new ProcessRegistry();
        var first = new ProcessKey(4242, T0);
        var second = new ProcessKey(4242, T0.AddMinutes(10));
        registry.Register(new ProcessRecord { Key = first, ImagePath = @"C:\a.exe" });
        registry.MarkExited(4242, T0, T0.AddMinutes(5));
        registry.Register(new ProcessRecord { Key = second, ImagePath = @"C:\b.exe" });

        Assert.Equal(first, registry.Resolve(4242, T0.AddMinutes(1)));
        Assert.Equal(second, registry.Resolve(4242, T0.AddMinutes(11)));
        Assert.Equal(@"C:\b.exe", registry.Get(registry.Resolve(4242, T0.AddMinutes(11)))!.ImagePath);
    }

    [Fact]
    public void Event_in_the_gap_between_instances_is_unknown_not_misattributed()
    {
        var registry = new ProcessRegistry();
        registry.Register(new ProcessRecord { Key = new ProcessKey(7, T0) });
        registry.MarkExited(7, T0, T0.AddMinutes(1));
        registry.Register(new ProcessRecord { Key = new ProcessKey(7, T0.AddMinutes(10)) });

        Assert.True(registry.Resolve(7, T0.AddMinutes(5)).IsUnknown);
    }

    [Fact]
    public void Event_shortly_after_exit_is_still_attributed()
    {
        var registry = new ProcessRegistry();
        var key = new ProcessKey(9, T0);
        registry.Register(new ProcessRecord { Key = key });
        registry.MarkExited(9, T0, T0.AddSeconds(10));
        Assert.Equal(key, registry.Resolve(9, T0.AddSeconds(12)));
    }

    [Fact]
    public void Unknown_pid_and_event_before_start_are_unknown()
    {
        var registry = new ProcessRegistry();
        registry.Register(new ProcessRecord { Key = new ProcessKey(1, T0) });
        Assert.True(registry.Resolve(2, T0).IsUnknown);
        Assert.True(registry.Resolve(1, T0.AddSeconds(-5)).IsUnknown);
    }

    [Fact]
    public void Register_twice_merges_details()
    {
        var registry = new ProcessRegistry();
        var key = new ProcessKey(5, T0);
        registry.Register(new ProcessRecord { Key = key, ParentPid = 4 });
        registry.Register(new ProcessRecord { Key = key, ImagePath = @"C:\x.exe" });
        var r = registry.Get(key)!;
        Assert.Equal(4, r.ParentPid);
        Assert.Equal(@"C:\x.exe", r.ImagePath);
        Assert.Equal(1, registry.Count);
    }

    [Fact]
    public void PruneExited_forgets_old_instances_only()
    {
        var registry = new ProcessRegistry();
        registry.Register(new ProcessRecord { Key = new ProcessKey(1, T0) });
        registry.Register(new ProcessRecord { Key = new ProcessKey(2, T0) });
        registry.MarkExited(1, T0, T0.AddMinutes(1));
        Assert.Equal(1, registry.PruneExited(T0.AddMinutes(30)));
        Assert.Single(registry.Live());
    }

    [Fact]
    public void Path_from_the_live_process_replaces_an_event_path_but_never_the_reverse()
    {
        var registry = new ProcessRegistry();
        var key = new ProcessKey(42, T0);
        registry.Register(new ProcessRecord { Key = key, ImagePath = @"C:\claimed.exe", PathFromEventOnly = true });
        registry.Register(new ProcessRecord { Key = key, ImagePath = @"C:\real.exe" });
        Assert.Equal((@"C:\real.exe", false), (registry.Get(key)!.ImagePath, registry.Get(key)!.PathFromEventOnly));
        registry.Register(new ProcessRecord { Key = key, ImagePath = @"C:\forged.exe", PathFromEventOnly = true });
        Assert.Equal(@"C:\real.exe", registry.Get(key)!.ImagePath);
    }
}

public class ServiceAttributionTests
{
    [Fact]
    public void Owner_module_selects_exact_service_among_several() =>
        Assert.Equal(new[] { "DoSvc" }, ServiceAttribution.Resolve(["BITS", "DoSvc", "Schedule"], "dosvc").Services);

    [Fact]
    public void Single_hosted_service_is_exact()
    {
        var a = ServiceAttribution.Resolve(["EventLog"], null);
        Assert.Equal(ServiceAttributionKind.Exact, a.Kind);
        Assert.Equal("EventLog", a.Display);
    }

    [Fact]
    public void Several_services_without_owner_module_are_ambiguous_and_all_listed()
    {
        var a = ServiceAttribution.Resolve(["Schedule", "BITS"], "unrelated.dll");
        Assert.Equal(ServiceAttributionKind.Ambiguous, a.Kind);
        Assert.Equal(new[] { "BITS", "Schedule" }, a.Services);
        Assert.StartsWith("ambiguous:", a.Display, StringComparison.Ordinal);
    }

    [Fact]
    public void No_services_is_none() => Assert.Equal(ServiceAttributionKind.None, ServiceAttribution.Resolve([], null).Kind);
}
