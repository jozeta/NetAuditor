using NetAuditor.Core.Firewall;
using static NetAuditor.Core.Tests.Firewall.RuleEvaluatorTests;

namespace NetAuditor.Core.Tests.Firewall;

public class RuleSetAnalyzerTests
{
    private static RuleRelation Single(IEnumerable<RuleRelation> relations, RelationKind kind) => Assert.Single(relations, r => r.Kind == kind);

    [Fact]
    public void Duplicate_is_reported_once_and_keeps_the_policy_rule()
    {
        var local = Rule("local-dup", ports: "443");
        var gpo = Rule("gpo-dup", ports: "443", origin: RuleOrigin.GroupPolicy);
        var d = Single(RuleSetAnalyzer.Analyze([local, gpo], Env), RelationKind.Duplicate);
        Assert.Equal("local-dup", d.Rule.Id);
        Assert.Equal("gpo-dup", d.Others.Single().Id);
    }

    [Fact]
    public void Covered_rule_names_the_broad_rule_and_recommends_keeping_the_narrow_one()
    {
        var c = Single(RuleSetAnalyzer.Analyze([Rule("narrow", ports: "443"), Rule("broad", ports: "1-1024")], Env), RelationKind.CoveredBy);
        Assert.Equal(("narrow", "broad"), (c.Rule.Id, c.Others.Single().Id));
        Assert.Contains("keep the narrow rule", c.Explanation, StringComparison.Ordinal);
        Assert.Contains("allows is already allowed", c.Explanation, StringComparison.Ordinal);
    }

    [Fact]
    public void Block_overriding_allow_fully_and_partly()
    {
        var relations = RuleSetAnalyzer.Analyze([
            Rule("allow-445", ports: "445"),
            Rule("allow-web", ports: "80-443"),
            Rule("block-smb", RuleAction.Block, ports: "139-445"),
        ], Env);
        Assert.Equal("allow-445", Single(relations, RelationKind.FullyOverriddenByBlock).Rule.Id);
        var partly = Single(relations, RelationKind.PartlyOverriddenByBlock);
        Assert.Equal(("allow-web", "block-smb"), (partly.Rule.Id, partly.Others.Single().Id));
    }

    [Fact]
    public void Rules_differing_only_in_ports_are_mergeable()
    {
        var m = Single(RuleSetAnalyzer.Analyze([Rule("a", ports: "80"), Rule("b", ports: "443"), Rule("c", ports: "8080")], Env), RelationKind.Mergeable);
        Assert.Contains("80,443,8080", m.Explanation, StringComparison.Ordinal);
        Assert.Equal(2, m.Others.Length);
    }

    [Fact]
    public void Disabled_and_unenforced_rules_are_not_analysed()
    {
        var relations = RuleSetAnalyzer.Analyze([
            Rule("a", ports: "443"), Rule("b", ports: "443", enabled: false),
            Rule("c", ports: "443") with { EnforcementStatus = ["LocalFirewallRulesDisallowed"] },
        ], Env);
        Assert.Empty(relations);
    }

    [Fact]
    public void Rules_with_unreadable_conditions_are_never_called_redundant()
    {
        var relations = RuleSetAnalyzer.Analyze([Rule("a", ports: "443") with { Unreadable = UnreadableParts.Addresses }, Rule("b")], Env);
        Assert.DoesNotContain(relations, r => r.Kind is RelationKind.CoveredBy or RelationKind.Duplicate);
    }

    [Fact]
    public void Store_app_rules_with_hidden_package_conditions_are_never_duplicates()
    {
        const string owner = "S-1-5-21-1-2-3-1001";
        var relations = RuleSetAnalyzer.Analyze([
            Rule("AppA-Out", direction: RuleDirection.Outbound, protocol: "Any") with { Owner = owner },
            Rule("AppB-Out", direction: RuleDirection.Outbound, protocol: "Any") with { Owner = owner },
            Rule("AppC-80", ports: "80") with { Owner = owner }, Rule("AppD-443", ports: "443") with { Owner = owner },
        ], Env);
        Assert.Empty(relations);
    }
}
