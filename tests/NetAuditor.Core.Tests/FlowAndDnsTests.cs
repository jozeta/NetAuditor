using System.Net;
using System.Text;
using NetAuditor.Core.Dns;
using NetAuditor.Core.Flows;
using NetAuditor.Core.Model;
using NetAuditor.Core.Pipe;

namespace NetAuditor.Core.Tests;

public class FlowAggregatorTests
{
    private static readonly DateTime T0 = new(2026, 12, 22, 10, 59, 50, DateTimeKind.Utc);
    private static readonly ProcessKey P = new(100, T0.AddHours(-1));

    private static FlowEndpoints Tcp(int remotePort = 443) =>
        new(TransportProtocol.Tcp, IPAddress.Parse("192.168.0.10"), 50000, IPAddress.Parse("104.20.23.154"), remotePort);

    private static FlowEndpoints Udp() =>
        new(TransportProtocol.Udp, IPAddress.Parse("192.168.0.10"), 50001, IPAddress.Parse("9.9.9.9"), 53);

    private static NetworkEvent E(DateTime t, NetworkEventKind kind, FlowEndpoints ep, long bytes = 0) => new(t, P.Pid, kind, ep, bytes);

    [Fact]
    public void Tcp_connect_send_receive_are_summed_into_one_outbound_flow()
    {
        var agg = new FlowAggregator();
        agg.Add(P, E(T0, NetworkEventKind.TcpConnect, Tcp()));
        agg.Add(P, E(T0.AddSeconds(1), NetworkEventKind.TcpSend, Tcp(), 500));
        agg.Add(P, E(T0.AddSeconds(2), NetworkEventKind.TcpReceive, Tcp(), 10_000));
        agg.Add(P, E(T0.AddSeconds(3), NetworkEventKind.TcpReceive, Tcp(), 31_529));

        var flow = Assert.Single(agg.Flush(T0.AddSeconds(4)).Changed);
        Assert.Equal(FlowDirection.Outbound, flow.Direction);
        Assert.Equal(DirectionBasis.ObservedHandshake, flow.DirectionBasis);
        Assert.Equal(500, flow.BytesSent);
        Assert.Equal(41_529, flow.BytesReceived);
        Assert.False(flow.Closed);
    }

    [Fact]
    public void Disconnect_emits_final_state_then_forgets_flow()
    {
        var agg = new FlowAggregator();
        agg.Add(P, E(T0, NetworkEventKind.TcpAccept, Tcp()));
        agg.Add(P, E(T0.AddSeconds(1), NetworkEventKind.TcpDisconnect, Tcp()));
        var flow = Assert.Single(agg.Flush(T0.AddSeconds(2)).Changed);
        Assert.True(flow.Closed);
        Assert.Equal(FlowDirection.Inbound, flow.Direction);
        Assert.Equal(0, agg.ActiveCount);
    }

    [Fact]
    public void Unchanged_flows_are_not_emitted_again()
    {
        var agg = new FlowAggregator();
        agg.Add(P, E(T0, NetworkEventKind.TcpSend, Tcp(), 1));
        Assert.Single(agg.Flush(T0.AddSeconds(1)).Changed);
        Assert.Empty(agg.Flush(T0.AddSeconds(2)).Changed);
    }

    [Fact]
    public void Udp_flow_closes_after_idle_timeout_and_new_datagram_starts_new_flow()
    {
        var agg = new FlowAggregator(new FlowAggregatorOptions { UdpIdleTimeout = TimeSpan.FromSeconds(120) });
        agg.Add(P, E(T0, NetworkEventKind.UdpSend, Udp(), 40));
        var first = Assert.Single(agg.Flush(T0.AddSeconds(1)).Changed);
        Assert.Empty(agg.Flush(T0.AddSeconds(100)).Changed); // still within timeout
        var closed = Assert.Single(agg.Flush(T0.AddSeconds(122)).Changed);
        Assert.True(closed.Closed);
        Assert.Equal(first.FlowId, closed.FlowId);

        agg.Add(P, E(T0.AddSeconds(200), NetworkEventKind.UdpSend, Udp(), 40));
        var next = Assert.Single(agg.Flush(T0.AddSeconds(201)).Changed);
        Assert.NotEqual(first.FlowId, next.FlowId);
    }

    [Fact]
    public void Udp_direction_is_a_labelled_heuristic_from_first_datagram()
    {
        var agg = new FlowAggregator();
        agg.Add(P, E(T0, NetworkEventKind.UdpReceive, Udp(), 40));
        agg.Add(P, E(T0.AddSeconds(1), NetworkEventKind.UdpSend, Udp(), 40));
        var flow = Assert.Single(agg.Flush(T0.AddSeconds(2)).Changed);
        Assert.Equal(FlowDirection.Inbound, flow.Direction);
        Assert.Equal(DirectionBasis.FirstDatagram, flow.DirectionBasis);
    }

    [Fact]
    public void Socket_snapshot_sets_direction_of_preexisting_tcp_flow_but_not_over_handshake()
    {
        var agg = new FlowAggregator();
        agg.ObserveSocket(P, Tcp(), T0, localPortIsListening: true);
        agg.ObserveSocket(P, Tcp(8443), T0, localPortIsListening: false);
        agg.Add(P, E(T0, NetworkEventKind.TcpConnect, Tcp(9443)));
        agg.ObserveSocket(P, Tcp(9443), T0, localPortIsListening: true); // handshake evidence wins

        var flows = agg.Flush(T0.AddSeconds(1)).Changed.ToDictionary(f => f.Endpoints.RemotePort);
        Assert.Equal((FlowDirection.Inbound, DirectionBasis.ListeningSocket), (flows[443].Direction, flows[443].DirectionBasis));
        Assert.True(flows[443].StartedBeforeObservation);
        Assert.Equal(FlowDirection.Outbound, flows[8443].Direction);
        Assert.Equal((FlowDirection.Outbound, DirectionBasis.ObservedHandshake), (flows[9443].Direction, flows[9443].DirectionBasis));
    }

    [Fact]
    public void Socket_snapshot_keeps_idle_tcp_flow_alive()
    {
        var agg = new FlowAggregator(new FlowAggregatorOptions { TcpIdleTimeout = TimeSpan.FromMinutes(1) });
        agg.Add(P, E(T0, NetworkEventKind.TcpSend, Tcp(), 1));
        agg.Flush(T0);
        agg.ObserveSocket(P, Tcp(), T0.AddMinutes(2), false);
        var learned = agg.Flush(T0.AddMinutes(2.5)).Changed.Single(); // direction learned: re-emitted, still open
        Assert.False(learned.Closed);
        Assert.Equal((FlowDirection.Outbound, DirectionBasis.ListeningSocket), (learned.Direction, learned.DirectionBasis));

        agg.ObserveSocket(P, Tcp(), T0.AddMinutes(3), false);
        Assert.Empty(agg.Flush(T0.AddMinutes(3.5)).Changed); // alive, nothing new to store
        Assert.True(agg.Flush(T0.AddMinutes(5)).Changed.Single().Closed);
    }

    [Fact]
    public void Hourly_deltas_split_at_the_hour_boundary_and_count_new_flow_once()
    {
        var agg = new FlowAggregator();
        agg.Add(P, E(T0, NetworkEventKind.TcpSend, Tcp(), 100));                 // 10:59:50
        agg.Add(P, E(T0.AddSeconds(20), NetworkEventKind.TcpReceive, Tcp(), 7)); // 11:00:10
        var deltas = agg.Flush(T0.AddSeconds(30)).HourlyDeltas.OrderBy(d => d.HourStartUtc).ToList();
        Assert.Equal(2, deltas.Count);
        Assert.Equal((10, 100L, 0L, 1), (deltas[0].HourStartUtc.Hour, deltas[0].BytesSent, deltas[0].BytesReceived, deltas[0].NewFlows));
        Assert.Equal((11, 0L, 7L, 0), (deltas[1].HourStartUtc.Hour, deltas[1].BytesSent, deltas[1].BytesReceived, deltas[1].NewFlows));
        Assert.Empty(agg.Flush(T0.AddSeconds(40)).HourlyDeltas);
    }

    [Fact]
    public void Same_tuple_from_different_process_instances_are_separate_flows()
    {
        var agg = new FlowAggregator();
        var reused = new ProcessKey(P.Pid, T0);
        agg.Add(P, E(T0, NetworkEventKind.TcpSend, Tcp(), 1));
        agg.Add(reused, E(T0, NetworkEventKind.TcpSend, Tcp(), 1));
        Assert.Equal(2, agg.Flush(T0.AddSeconds(1)).Changed.Count);
    }

    [Fact]
    public void Exceeding_max_active_flows_evicts_least_recent()
    {
        var agg = new FlowAggregator(new FlowAggregatorOptions { MaxActiveFlows = 2 });
        for (int i = 0; i < 3; i++) agg.Add(P, E(T0.AddSeconds(i), NetworkEventKind.TcpSend, Tcp(1000 + i), 1));
        var result = agg.Flush(T0.AddSeconds(5));
        Assert.Equal(1, result.Evicted);
        Assert.Equal(2, agg.ActiveCount);
        Assert.Contains(result.Changed, f => f.Closed && f.Endpoints.RemotePort == 1000);
    }
}

public class DnsCorrelatorTests
{
    private static readonly DateTime T0 = new(2026, 12, 22, 10, 0, 0, DateTimeKind.Utc);
    private static readonly IPAddress Ip = IPAddress.Parse("104.20.23.154");

    [Fact]
    public void ParseQueryResults_skips_cname_and_normalizes_mapped()
    {
        var parsed = DnsCorrelator.ParseQueryResults("type:  5 edge.example.net;104.20.23.154;::ffff:172.66.147.243;2606:4700:10::6814:179a;");
        Assert.Equal(new[] { "104.20.23.154", "172.66.147.243", "2606:4700:10::6814:179a" }, parsed.Select(a => a.ToString()));
        Assert.Empty(DnsCorrelator.ParseQueryResults(""));
        Assert.Empty(DnsCorrelator.ParseQueryResults(null));
    }

    [Fact]
    public void Entry_cap_is_strict_even_when_all_answers_are_fresh()
    {
        var dns = new DnsCorrelator(maxEntries: 1000);
        for (int i = 0; i < 5000; i++)
            dns.Record(new DnsObservation(T0, 1, $"n{i}.example", [new IPAddress(BitConverter.GetBytes(i + 1))]));
        Assert.True(dns.EntryCount <= 1000, $"{dns.EntryCount} entries");
        // The newest answers survive.
        Assert.Equal("n4999.example", dns.Lookup(new IPAddress(BitConverter.GetBytes(5000)), 1, T0.AddHours(-1), T0).Display);
    }

    [Fact]
    public void Names_per_address_and_name_length_are_bounded()
    {
        var dns = new DnsCorrelator();
        for (int i = 0; i < 100; i++) dns.Record(new DnsObservation(T0.AddSeconds(i), 1, $"n{i}.example", [Ip]));
        dns.Record(new DnsObservation(T0, 1, new string('a', 300) + ".example", [IPAddress.Parse("10.9.9.9")]));
        var result = dns.Lookup(Ip, 1, T0.AddHours(-1), T0.AddMinutes(5));
        Assert.Equal(DnsCorrelator.MaxNamesPerAddress, result.Candidates.Count);
        Assert.Equal("n99.example", result.Candidates[0]);
        Assert.Equal(HostnameSource.Unknown, dns.Lookup(IPAddress.Parse("10.9.9.9"), 1, T0.AddHours(-1), T0).Source);
    }

    [Fact]
    public void Self_reported_answer_labels_only_the_writer_never_other_processes()
    {
        // A process can write DNS-Client events itself; such an answer must not name other processes' traffic.
        var dns = new DnsCorrelator();
        dns.Record(new DnsObservation(T0, 666, "bank.example", [Ip], FromSystemResolver: false));
        Assert.Equal(HostnameSource.ObservedDnsSameProcess, dns.Lookup(Ip, 666, T0.AddHours(-1), T0).Source);
        Assert.Equal(HostnameSource.Unknown, dns.Lookup(Ip, 100, T0.AddHours(-1), T0).Source);

        dns.Record(new DnsObservation(T0, 200, "real.example", [Ip]));
        var other = dns.Lookup(Ip, 100, T0.AddHours(-1), T0);
        Assert.Equal((HostnameSource.ObservedDnsOtherProcess, "real.example"), (other.Source, other.Display));
    }

    [Fact]
    public void Self_reported_flood_cannot_evict_resolver_answers()
    {
        var dns = new DnsCorrelator(maxEntries: 100);
        dns.Record(new DnsObservation(T0, 200, "real.example", [Ip]));
        for (int i = 0; i < 1000; i++)
            dns.Record(new DnsObservation(T0.AddSeconds(i), 666, $"fake{i}.example", [Ip, new IPAddress(BitConverter.GetBytes(i + 7))], FromSystemResolver: false));
        Assert.Equal("real.example", dns.Lookup(Ip, 100, T0.AddHours(-1), T0.AddMinutes(30)).Display);
        Assert.True(dns.EntryCount <= 100);
    }

    [Fact]
    public void Same_process_answer_is_preferred()
    {
        var dns = new DnsCorrelator();
        dns.Record(new DnsObservation(T0, 3740, "other.example", [Ip]));
        dns.Record(new DnsObservation(T0, 100, "Example.com.", [Ip]));
        var r = dns.Lookup(Ip, 100, T0.AddHours(-1), T0.AddSeconds(1));
        Assert.Equal(HostnameSource.ObservedDnsSameProcess, r.Source);
        Assert.Equal(new[] { "example.com" }, r.Candidates);
    }

    [Fact]
    public void Other_process_answers_are_returned_with_weaker_source_and_ambiguity()
    {
        var dns = new DnsCorrelator();
        dns.Record(new DnsObservation(T0, 3740, "a.example", [Ip]));
        dns.Record(new DnsObservation(T0.AddSeconds(1), 3740, "b.example", [Ip]));
        var r = dns.Lookup(Ip, 100, T0.AddHours(-1), T0.AddSeconds(5));
        Assert.Equal(HostnameSource.ObservedDnsOtherProcess, r.Source);
        Assert.True(r.IsAmbiguous);
        Assert.Equal(new[] { "b.example", "a.example" }, r.Candidates); // most recent first
    }

    [Fact]
    public void Answers_outside_window_or_after_connection_are_ignored()
    {
        var dns = new DnsCorrelator(TimeSpan.FromMinutes(10));
        dns.Record(new DnsObservation(T0, 100, "old.example", [Ip]));
        Assert.Equal(HostnameSource.Unknown, dns.Lookup(Ip, 100, T0.AddHours(-1), T0.AddMinutes(11)).Source);

        var later = new DnsCorrelator();
        later.Record(new DnsObservation(T0.AddMinutes(1), 100, "later.example", [Ip]));
        Assert.Equal("unknown", later.Lookup(Ip, 100, T0.AddHours(-1), T0).Display);
    }

    [Fact]
    public void Lookup_by_mapped_address_finds_ipv4_answer()
    {
        var dns = new DnsCorrelator();
        dns.Record(new DnsObservation(T0, 100, "example.com", [Ip]));
        Assert.Equal("example.com", dns.Lookup(IPAddress.Parse("::ffff:104.20.23.154"), 100, T0.AddHours(-1), T0).Display);
    }
}

public class PipeFramingTests
{
    [Fact]
    public async Task Roundtrip()
    {
        var ms = new MemoryStream();
        await PipeFraming.WriteAsync(ms, Encoding.UTF8.GetBytes("{\"a\":1}"), 100, TestContext.Current.CancellationToken);
        ms.Position = 0;
        Assert.Equal("{\"a\":1}", Encoding.UTF8.GetString((await PipeFraming.ReadAsync(ms, 100, TestContext.Current.CancellationToken))!));
        Assert.Null(await PipeFraming.ReadAsync(ms, 100, TestContext.Current.CancellationToken)); // clean EOF
    }

    [Theory]
    [InlineData(new byte[] { 0xFF, 0xFF, 0xFF, 0x7F })] // 2 GiB declared
    [InlineData(new byte[] { 0xFF, 0xFF, 0xFF, 0xFF })] // negative
    [InlineData(new byte[] { 0x10, 0x00 })]             // truncated header
    [InlineData(new byte[] { 0x05, 0x00, 0x00, 0x00, 0x41 })] // truncated body
    public async Task Malformed_or_oversized_frames_are_rejected(byte[] raw) =>
        await Assert.ThrowsAsync<PipeProtocolException>(() => PipeFraming.ReadAsync(new MemoryStream(raw), 1024, TestContext.Current.CancellationToken));

    [Fact]
    public async Task Writer_refuses_oversized_payload() =>
        await Assert.ThrowsAsync<PipeProtocolException>(() => PipeFraming.WriteAsync(new MemoryStream(), new byte[11], 10, TestContext.Current.CancellationToken));

    [Fact]
    public void Verb_set_contains_only_read_only_queries() =>
        Assert.Equal(new[] { "assessment", "blocked", "builder-context", "builder-simulate", "cleanup", "connections", "coverage", "draft-check", "drift-state", "exposure", "new-since", "package-verify", "processes", "program-changes", "rule-apps", "rule-changes", "rule-traffic", "rule-usage", "rules", "ruleset-context", "ruleset-generate", "ruleset-simulate", "status", "top", "traffic" }, PipeVerbs.All.Order(StringComparer.Ordinal));
}

