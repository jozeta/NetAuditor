using System.Net;
using NetAuditor.Core.Firewall;

namespace NetAuditor.Core.Tests.Firewall;

/// <summary>
/// Property tests: random rules over a small universe, checked against brute-force evaluation of
/// every connection in that universe. Seeds are fixed, so a failure is reproducible.
/// </summary>
public class RuleRelationPropertyTests
{
    private static readonly string[] Programs = [@"C:\A\a.exe", @"C:\B\b.exe", @"C:\C\c.exe"];
    private static readonly string?[] Services = ["", "S1", "S2"];
    private static readonly int[] Protocols = [6, 17, 1];

    private static FirewallRule RandomRule(Random rng, int i)
    {
        string Pick(params string[] options) => options[rng.Next(options.Length)];
        string ports = Pick("Any", "1", "2", "1-3", "2-5", "4", "1-8", "RPC");
        string remote = Pick("Any", "10.0.0.1", "10.0.0.0-10.0.0.3", "10.0.0.2-10.0.0.6", "10.0.0.0/29", "LocalSubnet");
        string protocol = Pick("Any", "TCP", "TCP", "UDP", "ICMPv4");
        if (protocol is "Any" or "ICMPv4") ports = "Any";
        return new FirewallRule
        {
            Id = $"r{i}", DisplayName = $"r{i}",
            Action = rng.Next(2) == 0 ? RuleAction.Allow : RuleAction.Block,
            Direction = RuleDirection.Inbound,
            Profiles = (FirewallProfiles)rng.Next(1, 8),
            Protocol = IpProtocol.Parse(protocol),
            LocalPorts = PortSet.Parse([ports]),
            RemotePorts = PortSet.Parse([Pick("Any", "Any", "5", "1-6")]) is var rp && IpProtocol.Parse(protocol).HasPorts ? rp : PortSet.Any,
            RemoteAddresses = AddressSet.Parse([remote]),
            Program = rng.Next(3) == 0 ? null : Programs[rng.Next(Programs.Length)],
            Service = Pick("none", "none", "*", "S1") switch { "none" => null, var s => s },
            EdgeTraversal = rng.Next(4) == 0 ? EdgeTraversal.Allow : EdgeTraversal.Block,
        };
    }

    private static IEnumerable<(FlowQuery Query, FirewallProfiles Profile)> Universe()
    {
        foreach (var profile in new[] { FirewallProfiles.Domain, FirewallProfiles.Private, FirewallProfiles.Public })
        foreach (int protocol in Protocols)
        foreach (int port in protocol == 1 ? [0] : Enumerable.Range(0, 9))
        foreach (int remotePort in protocol == 1 ? [0] : new[] { 5, 9 })
        foreach (int host in Enumerable.Range(0, 9))
        foreach (var program in Programs)
        foreach (var service in Services)
            yield return (new FlowQuery
            {
                Direction = RuleDirection.Inbound, Profile = profile, Protocol = protocol, LocalPort = port, RemotePort = remotePort,
                LocalAddress = IPAddress.Parse("192.168.0.1"), RemoteAddress = IPAddress.Parse($"10.0.0.{host}"),
                ProgramPath = program, ServiceName = service, PackageSid = "",
            }, profile);
    }

    private static Match Eval(RuleShape s, FlowQuery q) =>
        (s.Rule.Profiles & q.Profile) == 0 ? Match.No : RuleEvaluator.Matches(s.Rule, s.Program, q, q.ProgramPath?.ToUpperInvariant());

    [Theory]
    [InlineData(1)]
    [InlineData(2)]
    [InlineData(3)]
    public void Covers_is_never_claimed_falsely(int seed)
    {
        var rng = new Random(seed);
        var shapes = Enumerable.Range(0, 60).Select(i => RuleShape.Of(RandomRule(rng, i), _ => null)).ToList();
        var universe = Universe().Select(u => u.Query).ToList();
        int proven = 0;
        foreach (var broad in shapes)
        foreach (var narrow in shapes)
        {
            if (ReferenceEquals(broad, narrow) || !RuleRelations.Covers(broad, narrow)) continue;
            proven++;
            foreach (var q in universe)
            {
                var n = Eval(narrow, q);
                var b = Eval(broad, q);
                // Every connection the narrow rule may match, the broad rule matches at least as surely.
                Assert.False(n == Match.Yes && b != Match.Yes, $"{broad.Rule.Id} claimed to cover {narrow.Rule.Id}, but not for {q}");
                Assert.False(n == Match.Unknown && b == Match.No, $"{broad.Rule.Id} claimed to cover {narrow.Rule.Id}, but excludes {q}");
            }
        }
        Assert.True(proven > 20, $"only {proven} covering pairs were generated; the test would prove little");
    }

    [Theory]
    [InlineData(4)]
    [InlineData(5)]
    public void Overlaps_no_means_no_common_connection(int seed)
    {
        var rng = new Random(seed);
        var shapes = Enumerable.Range(0, 50).Select(i => RuleShape.Of(RandomRule(rng, i), _ => null)).ToList();
        var universe = Universe().Select(u => u.Query).ToList();
        for (int i = 0; i < shapes.Count; i++)
        for (int j = i + 1; j < shapes.Count; j++)
        {
            var overlap = RuleRelations.Overlaps(shapes[i], shapes[j]);
            if (overlap == Match.No)
                Assert.DoesNotContain(universe, q => Eval(shapes[i], q) == Match.Yes && Eval(shapes[j], q) == Match.Yes);
            if (overlap == Match.Yes && shapes[i].Rule.Unreadable == UnreadableParts.None)
            {
                // A "Yes" must be witnessed by a connection, unless keywords make it unprovable here.
                bool keywords = new[] { shapes[i], shapes[j] }.Any(s => !s.Rule.LocalPorts.Keywords.IsEmpty || !s.Rule.RemoteAddresses.Keywords.IsEmpty);
                if (!keywords)
                    Assert.Contains(universe, q => Eval(shapes[i], q) == Match.Yes && Eval(shapes[j], q) == Match.Yes);
            }
        }
    }

    [Fact]
    public void Covers_examples()
    {
        RuleShape S(FirewallRule r) => RuleShape.Of(r, RuleEvaluatorTests.Env);
        var broad = S(RuleEvaluatorTests.Rule("broad", ports: "1-1024"));
        var narrow = S(RuleEvaluatorTests.Rule("narrow", ports: "443", remote: "10.0.0.0/8", program: @"C:\x.exe"));
        Assert.True(RuleRelations.Covers(broad, narrow));
        Assert.False(RuleRelations.Covers(narrow, broad));
        // Expanded and literal program paths are the same program.
        Assert.True(RuleRelations.Covers(S(RuleEvaluatorTests.Rule("a", program: @"%SystemRoot%\x.exe")), S(RuleEvaluatorTests.Rule("b", program: @"C:\WINDOWS\X.EXE"))));
        // A rule with edge traversal matches more than one without.
        var edge = S(RuleEvaluatorTests.Rule("edge") with { EdgeTraversal = EdgeTraversal.Allow });
        Assert.False(RuleRelations.Covers(S(RuleEvaluatorTests.Rule("plain")), edge));
        Assert.True(RuleRelations.Covers(edge, S(RuleEvaluatorTests.Rule("plain"))));
    }
}
