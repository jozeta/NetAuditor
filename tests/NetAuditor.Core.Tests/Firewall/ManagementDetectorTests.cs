using NetAuditor.Core.Firewall;

namespace NetAuditor.Core.Tests.Firewall;

public class ManagementDetectorTests
{
    private static FirewallProfileSettings P(FirewallProfiles p, DefaultAction inbound = DefaultAction.NotConfigured, GpoBool allowLocal = GpoBool.NotConfigured) =>
        new() { Profile = p, DefaultInboundAction = inbound, AllowLocalFirewallRules = allowLocal };

    private static FirewallProfileSettings[] Three(DefaultAction inbound = DefaultAction.NotConfigured, GpoBool allowLocal = GpoBool.NotConfigured) =>
        [P(FirewallProfiles.Domain, inbound, allowLocal), P(FirewallProfiles.Private, inbound, allowLocal), P(FirewallProfiles.Public, inbound, allowLocal)];

    private static FirewallSnapshot Snapshot(FirewallRule[]? rules = null, FirewallProfileSettings[]? active = null, FirewallProfileSettings[]? local = null,
        FirewallProfileSettings[]? gpo = null, PolicyEvidence? evidence = null) => new()
        {
            ReadAt = DateTimeOffset.UnixEpoch,
            Rules = [.. rules ?? []],
            Profiles = [.. active ?? Three(DefaultAction.Block)],
            LocalProfiles = [.. local ?? Three(DefaultAction.Block)],
            GroupPolicyProfiles = [.. gpo ?? Three()],
            Evidence = evidence ?? new PolicyEvidence { GroupPolicyFirewallKeyHasValues = false, DomainJoined = false },
        };

    [Fact]
    public void Standalone_computer()
    {
        var m = ManagementDetector.Detect(Snapshot([RuleEvaluatorTests.Rule("a")]));
        Assert.Equal(ManagementKind.Standalone, m.Kind);
        Assert.False(m.Conflict);
        Assert.All(m.Profiles, p => Assert.Equal(SettingSource.Local, p.InboundDefaultSource));
        Assert.NotEmpty(m.Evidence);
    }

    [Fact]
    public void Group_policy_rules_and_settings()
    {
        var m = ManagementDetector.Detect(Snapshot(
            [RuleEvaluatorTests.Rule("g", origin: RuleOrigin.GroupPolicy)],
            active: Three(DefaultAction.Block, GpoBool.False),
            gpo: Three(DefaultAction.Block, GpoBool.False),
            evidence: new PolicyEvidence { GroupPolicyFirewallKeyHasValues = true, DomainJoined = true }));
        Assert.Equal(ManagementKind.GroupPolicy, m.Kind);
        var pub = m.Profiles.Single(p => p.Profile == FirewallProfiles.Public);
        Assert.Equal(SettingSource.GroupPolicy, pub.InboundDefaultSource);
        Assert.False(pub.LocalRulesApply);
        Assert.Equal(SettingSource.GroupPolicy, pub.LocalRulesSource);
        Assert.Contains(m.Evidence, e => e.Contains("1 rule", StringComparison.Ordinal));
    }

    [Fact]
    public void Mdm_rules_with_group_policy_is_a_conflict()
    {
        var m = ManagementDetector.Detect(Snapshot(
            [RuleEvaluatorTests.Rule("g", origin: RuleOrigin.GroupPolicy), RuleEvaluatorTests.Rule("m", origin: RuleOrigin.Mdm)],
            evidence: new PolicyEvidence { GroupPolicyFirewallKeyHasValues = true, MdmEnrollmentProviders = ["MS DM Server"] }));
        Assert.Equal(ManagementKind.Mixed, m.Kind);
        Assert.True(m.Conflict);
    }

    [Fact]
    public void Setting_differing_from_local_and_group_policy_comes_from_another_policy_source()
    {
        var m = ManagementDetector.Detect(Snapshot(
            active: Three(DefaultAction.Block), local: Three(DefaultAction.Allow), gpo: Three(),
            evidence: new PolicyEvidence { MdmEnrollmentProviders = ["MS DM Server"] }));
        Assert.Equal(SettingSource.OtherPolicy, m.Profiles[0].InboundDefaultSource);
        Assert.Equal(ManagementKind.Mdm, m.Kind);
    }

    [Fact]
    public void Not_configured_everywhere_is_the_windows_default()
    {
        var m = ManagementDetector.Detect(Snapshot(active: Three(), local: Three(), gpo: Three()));
        Assert.Equal(SettingSource.WindowsDefault, m.Profiles[0].InboundDefaultSource);
    }

    [Fact]
    public void Missing_group_policy_store_makes_the_source_unknown()
    {
        var s = Snapshot(active: Three(DefaultAction.Block), local: Three(DefaultAction.Allow)) with { GroupPolicyProfiles = [] };
        Assert.Equal(SettingSource.Unknown, ManagementDetector.Detect(s).Profiles[0].InboundDefaultSource);
    }
}
