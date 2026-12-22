using NetAuditor.Core.Firewall;

namespace NetAuditor.Core.Tests.Firewall;

public class FirewallRuleMapperTests
{
    private static RawRule Raw() => new()
    {
        InstanceId = "{abc}", DisplayName = "Web", DisplayGroup = "", Enabled = 1, Direction = 1, Action = 2, Profiles = 6,
        EdgeTraversalPolicy = 0, PolicyStoreSourceType = 2, PolicyStoreSource = "contoso.local\\Firewall GPO",
        EnforcementStatus = [1], Protocol = "TCP", LocalPort = ["80", "443"], RemotePort = ["Any"],
        LocalAddress = ["Any"], RemoteAddress = ["LocalSubnet", "10.0.0.0/8"], AppPath = "%SystemRoot%\\x.exe", Package = "Any",
        ServiceName = "Any", InterfaceType = 0, InterfaceAlias = ["Any"],
    };

    [Fact]
    public void Maps_a_complete_rule()
    {
        var (rule, problems) = FirewallRuleMapper.Map(Raw());
        Assert.Empty(problems);
        Assert.Equal(("{abc}", "Web", null as string), (rule.Id, rule.DisplayName, rule.Group));
        Assert.Equal((RuleDirection.Inbound, RuleAction.Allow, FirewallProfiles.Private | FirewallProfiles.Public, RuleOrigin.GroupPolicy),
                     (rule.Direction, rule.Action, rule.Profiles, rule.Origin));
        Assert.Equal("80,443", rule.LocalPorts.ToString());
        Assert.True(rule.RemotePorts.IsAny);
        Assert.Equal("10.0.0.0-10.255.255.255,LocalSubnet", rule.RemoteAddresses.ToString());
        Assert.Equal(("%SystemRoot%\\x.exe", null as string, null as string), (rule.Program, rule.Package, rule.Service));
        Assert.Equal(["Full"], rule.EnforcementStatus);
        Assert.Empty(rule.Interfaces);
        Assert.Equal(UnreadableParts.None, rule.Unreadable);
    }

    [Fact]
    public void Profiles_zero_means_all_and_disabled_is_two()
    {
        var (rule, _) = FirewallRuleMapper.Map(Raw() with { Profiles = 0, Enabled = 2 });
        Assert.Equal(FirewallProfiles.All, rule.Profiles);
        Assert.False(rule.Enabled);
    }

    [Fact]
    public void Unparseable_values_become_unreadable_and_are_reported()
    {
        var (rule, problems) = FirewallRuleMapper.Map(Raw() with { RemoteAddress = ["bogus"], LocalPort = ["99999"], Direction = 7 });
        Assert.True(rule.Unreadable.HasFlag(UnreadableParts.Addresses));
        Assert.True(rule.Unreadable.HasFlag(UnreadableParts.PortsAndProtocol));
        Assert.Equal(3, problems.Length);
        Assert.Equal(RuleDirection.Inbound, rule.Direction); // the exposed reading, reported above
    }

    [Fact]
    public void Unreadable_classes_and_negated_filters_stay_unknown()
    {
        var (rule, problems) = FirewallRuleMapper.Map(Raw() with
        {
            Unreadable = UnreadableParts.PortsAndProtocol | UnreadableParts.Addresses, Negated = UnreadableParts.Application,
            LocalPort = [], RemoteAddress = [],
        });
        Assert.Equal(UnreadableParts.PortsAndProtocol | UnreadableParts.Addresses | UnreadableParts.Application, rule.Unreadable);
        Assert.Single(problems);
        Assert.Null(rule.Program); // not used: the part is unreadable
    }

    [Fact]
    public void Ipsec_conditions_are_kept()
    {
        var (rule, _) = FirewallRuleMapper.Map(Raw() with { Action = 3, Authentication = 1, OverrideBlockRules = true, RemoteUsers = "O:LSD:(A;;CC;;;S-1-5-21-1)" });
        Assert.Equal(RuleAction.AllowBypass, rule.Action);
        Assert.Equal(3, rule.SecurityConditions.Length);
    }

    [Fact]
    public void Maps_profile_settings()
    {
        var p = FirewallRuleMapper.MapProfile(FirewallProfiles.Public, new Dictionary<string, object?>
        {
            ["Enabled"] = (ushort)1, ["DefaultInboundAction"] = (ushort)0, ["DefaultOutboundAction"] = (ushort)4,
            ["AllowLocalFirewallRules"] = (ushort)0, ["LogBlocked"] = (ushort)2, ["LogMaxSizeKilobytes"] = 4096u,
            ["LogFileName"] = "%systemroot%\\system32\\LogFiles\\Firewall\\pfirewall.log", ["DisabledInterfaceAliases"] = new[] { "NotConfigured" },
        });
        Assert.Equal((GpoBool.True, DefaultAction.Block, DefaultAction.Block), (p.Enabled, p.EffectiveInbound, p.EffectiveOutbound));
        Assert.False(p.EffectiveAllowLocalRules);
        Assert.False(p.EffectiveLogBlocked);
        Assert.Equal(4096, p.LogMaxSizeKilobytes);
        Assert.Empty(p.DisabledInterfaceAliases);
    }
}
