using System.Net;
using NetAuditor.Core.Firewall;
using NetAuditor.Core.Usage;
using static NetAuditor.Core.Tests.Firewall.RuleEvaluatorTests;

namespace NetAuditor.Core.Tests.Usage;

public class BlockAttributionTests
{
    private static BlockedEvent Event(BlockSource source, string? filterName = null, string? filterOrigin = null, RuleDirection? direction = RuleDirection.Inbound) => new()
    {
        TimeUtc = DateTime.UnixEpoch, Source = source, Direction = direction, Protocol = 6,
        LocalAddress = IPAddress.Parse("192.168.1.10"), LocalPort = 445, RemoteAddress = IPAddress.Parse("203.0.113.9"), RemotePort = 50000,
        AppPath = null, FilterName = filterName, FilterOrigin = filterOrigin,
    };

    private static readonly FirewallRule[] Rules =
    [
        Rule("{block-smb}", RuleAction.Block, ports: "445") with { DisplayName = "Block SMB" },
        Rule("{a}", RuleAction.Block, ports: "1") with { DisplayName = "Same name" },
        Rule("{b}", RuleAction.Block, ports: "2") with { DisplayName = "Same name" },
    ];

    private static BlockAttribution Attribute(BlockedEvent e) =>
        BlockAttributor.Attribute(e, Rules, new RuleEvaluator(Rules, AllProfiles(), Env), FirewallProfiles.Private);

    [Fact]
    public void Filter_origin_with_a_rule_id_is_observed()
    {
        var a = Attribute(Event(BlockSource.Security5157, filterOrigin: "{block-smb}"));
        Assert.Equal((BlockBasis.ObservedRule, "{block-smb}"), (a.Basis, Assert.Single(a.RuleIds)));
    }

    [Fact]
    public void Filter_origin_with_a_default_filter_name_is_observed_default()
    {
        var a = Attribute(Event(BlockSource.Security5157, filterOrigin: "Query User Default"));
        Assert.Equal(BlockBasis.ObservedDefault, a.Basis);
        Assert.Empty(a.RuleIds);
        Assert.Contains("Query User Default", a.Explanation, StringComparison.Ordinal);
    }

    [Fact]
    public void Wfp_filter_name_is_name_only_with_every_candidate()
    {
        var a = Attribute(Event(BlockSource.WfpNetEvent, filterName: "Same name"));
        Assert.Equal(BlockBasis.ObservedNameOnly, a.Basis);
        Assert.Equal(["{a}", "{b}"], a.RuleIds.Order());
    }

    [Fact]
    public void Wfp_filter_name_that_is_no_rule_is_a_default_or_other_filter()
    {
        var a = Attribute(Event(BlockSource.WfpNetEvent, filterName: "Default Inbound"));
        Assert.Equal(BlockBasis.ObservedDefault, a.Basis);
        // The evaluated rule is still shown separately.
        Assert.Equal(["{block-smb}"], a.EvaluatedRuleIds);
    }

    [Fact]
    public void Without_a_filter_the_evaluation_is_used()
    {
        var a = Attribute(Event(BlockSource.WfpNetEvent));
        Assert.Equal(BlockBasis.Evaluated, a.Basis);
        Assert.Equal(["{block-smb}"], a.RuleIds);
    }

    [Fact]
    public void Without_direction_nothing_is_evaluated()
    {
        var a = Attribute(Event(BlockSource.WfpNetEvent, direction: null));
        Assert.Equal(BlockBasis.Unknown, a.Basis);
    }

    [Theory]
    [InlineData("ALE Connect v4 Layer", RuleDirection.Outbound)]
    [InlineData("ALE Receive/Accept v6 Layer", RuleDirection.Inbound)]
    [InlineData("Inbound Transport v4 Discard Layer", RuleDirection.Inbound)]
    [InlineData("Outbound Transport v4 Layer", RuleDirection.Outbound)]
    [InlineData("Some Other Layer", null)]
    public void Direction_from_layer_name(string layer, RuleDirection? expected) =>
        Assert.Equal(expected, BlockAttributor.DirectionFromLayer(layer));
}
