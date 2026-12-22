using NetAuditor.Core;
using NetAuditor.Core.Firewall;
using NetAuditor.Core.Planning;
using NetAuditor.Core.Ruleset;

namespace NetAuditor.Core.Tests.Ruleset;

public class CentralPackageTests
{
    private static RuleDraft Out(string id, string program = @"%ProgramFiles%\App\app.exe") => new()
    {
        Id = RulesetGenerator.StableId(id), DisplayName = "App " + id, Program = program, Protocol = "TCP", RemotePorts = ["443"],
        Profiles = FirewallProfiles.Public,
    };

    private static CentralPackage Package(int rules, CentralTarget target = CentralTarget.Intune, bool inbound = false) =>
        CentralPackageBuilder.Build(new RulesetPlan { NewRules = [.. Enumerable.Range(0, rules).Select(i => Out("r" + i))], DisableRuleIds = ["x"] },
            target, target == CentralTarget.Intune ? ManagementChannel.ForIntune() : ManagementChannel.ForGroupPolicy(["10.0.0.10", "10.0.0.11"]),
            FirewallProfiles.Public | FirewallProfiles.Private, outbound: true, inbound: inbound, ignoreLocalRules: false, "Test", DateTime.UtcNow);

    [Fact]
    public void Package_A_always_starts_with_the_management_channel_and_B_only_blocks()
    {
        var p = Package(3, inbound: true);
        Assert.Equal(p.ChannelRuleIds, p.Rules.Take(p.ChannelRuleIds.Length).Select(r => r.Id));
        Assert.All(p.Defaults, d => Assert.Equal(DefaultAction.Block, d.Action));
        Assert.Equal(4, p.Defaults.Length); // two profiles, both directions
        Assert.Contains(p.Notes, n => n.Contains("cannot disable", StringComparison.Ordinal));
        Assert.Contains(p.Notes, n => n.Contains("UNVERIFIED", StringComparison.Ordinal));
        Assert.Throws<ArgumentException>(() => CentralPackageBuilder.Build(new RulesetPlan(), CentralTarget.Intune, [], FirewallProfiles.Public, true, false, false, "t", DateTime.UtcNow));
    }

    [Fact]
    public void Group_policy_channel_is_bound_to_the_domain_controllers()
    {
        var rules = ManagementChannel.ForGroupPolicy(["10.0.0.10"]);
        Assert.All(rules, r => Assert.Equal(["10.0.0.10"], r.Draft.RemoteAddresses));
        Assert.Contains(rules, r => r.Draft.RemotePorts.Contains("445") && r.Draft.RemotePorts.Contains("88"));
        Assert.Throws<ArgumentException>(() => ManagementChannel.ForGroupPolicy([]));
        Assert.Throws<ArgumentException>(() => ManagementChannel.ForGroupPolicy(["LocalSubnet"]));
        Assert.All(ManagementChannel.ForIntune(), r => Assert.DoesNotContain(RuleDraftValidator.Validate(r.Draft), p => p.IsError));
        Assert.All(rules, r => Assert.DoesNotContain(RuleDraftValidator.Validate(r.Draft), p => p.IsError));
    }

    [Fact]
    public void Intune_split_keeps_at_most_150_rules_per_policy_and_puts_settings_in_B()
    {
        var result = IntuneExport.Build(Package(320));
        var rules = result.Policies.Where(p => p.Kind == "rules").ToList();
        Assert.All(rules, p => Assert.True(p.Rules.Count <= IntuneExport.MaxRulesPerPolicy));
        Assert.Equal(320 + 6, rules.Sum(p => p.Rules.Count));
        Assert.Contains("management channel", rules[0].Name, StringComparison.Ordinal);
        Assert.Contains(rules, p => p.Name.Contains("(1 of 3)", StringComparison.Ordinal));
        var b = Assert.Single(result.Policies, p => p.Kind == "settings");
        Assert.All(b.Settings, s => { Assert.Equal(1, s.DefaultOutboundAction); Assert.NotEqual(0, s.DefaultInboundAction ?? 1); });
        Assert.Equal(2, b.Settings.Count);
    }

    [Fact]
    public void Csp_conversion_never_widens_and_lists_what_it_cannot_express()
    {
        var (rule, _) = IntuneExport.Convert(Out("a") with { RemoteAddresses = ["LocalSubnet", "203.0.113.0/24"] });
        Assert.NotNull(rule);
        Assert.Equal("OUT", rule.Direction);
        Assert.Equal(4, rule.Profiles);
        Assert.Equal(6, rule.Protocol);
        Assert.Equal("443", rule.RemotePortRanges);
        Assert.Equal("LocalSubnet,203.0.113.0/24", rule.RemoteAddressRanges);

        Assert.Null(IntuneExport.Convert(Out("b") with { PackageSid = "S-1-15-2-1" }).Rule);
        Assert.Null(IntuneExport.Convert(Out("c") with { Service = "BITS", PolicyAppId = "Tag" }).Rule);
        Assert.Null(IntuneExport.Convert(Out("d") with { RemotePorts = ["RPC"] }).Rule);
        Assert.Null(IntuneExport.Convert(Out("e") with { RemoteAddresses = ["DNS4"] }).Rule);
        var icmp = IntuneExport.Convert(Out("f") with { Protocol = "ICMPv4", RemotePorts = [], IcmpTypes = ["8"] }).Rule;
        Assert.Equal("8:*", icmp!.IcmpTypesAndCodes);
        Assert.NotNull(icmp.Requires);

        var result = IntuneExport.Build(Package(1) with { Rules = [.. Package(1).Rules, Out("g") with { PackageSid = "S-1-15-2-1" }] });
        Assert.Contains(result.Limitations, l => l.Contains("package SID", StringComparison.Ordinal));
    }

    [Fact]
    public void Device_is_ready_for_B_only_when_every_rule_is_present_and_enabled()
    {
        var p = Package(2, CentralTarget.GroupPolicy);
        var channel = new HashSet<string>(p.ChannelRuleIds);
        var live = p.Rules.Select(d => d.ToFirewallRule() with { Origin = RuleOrigin.GroupPolicy }).ToList();
        Assert.True(PackageVerifier.Verify(p.Rules, channel, live, _ => null).ReadyForB);

        var missing = PackageVerifier.Verify(p.Rules, channel, live.Skip(1).ToList(), _ => null);
        Assert.False(missing.ReadyForB);
        Assert.Contains(missing.Rules, r => r.State == PackageRuleState.Missing && r.Channel);

        var disabled = PackageVerifier.Verify(p.Rules, channel, [.. live.Select((r, i) => i == 0 ? r with { Enabled = false } : r)], _ => null);
        Assert.Contains(disabled.Rules, r => r.State == PackageRuleState.Disabled);

        // A local copy is not the package.
        var local = PackageVerifier.Verify(p.Rules, channel, [.. live.Select((r, i) => i == 0 ? r with { Origin = RuleOrigin.Local } : r)], _ => null);
        Assert.Contains(local.Rules, r => r.State == PackageRuleState.Missing && r.Detail.Contains("not delivered", StringComparison.Ordinal));

        // A block rule naming the expanded path still conflicts with a %SystemRoot% channel rule.
        var intune = Package(1);
        var lsass = intune.Rules.First(r => r.Program is { } x && x.EndsWith("lsass.exe", StringComparison.OrdinalIgnoreCase));
        var expandedBlock = new FirewallRule { Id = "b2", DisplayName = "Block lsass", Direction = RuleDirection.Outbound, Action = RuleAction.Block,
            Origin = RuleOrigin.Local, Program = @"C:\Windows\System32\lsass.exe" };
        var env = (string v) => v.Equals("SystemRoot", StringComparison.OrdinalIgnoreCase) ? @"C:\Windows" : null;
        var c2 = PackageVerifier.Verify(intune.Rules, new HashSet<string>(intune.ChannelRuleIds), [expandedBlock], env);
        Assert.Contains(c2.Conflicts, c => c.Contains("lsass", StringComparison.OrdinalIgnoreCase));

        // An 8.3 name cannot be compared exactly, so it counts as a possible conflict.
        var shortBlock = expandedBlock with { Id = "b3", Program = @"C:\PROGRA~1\x.exe" };
        Assert.NotEmpty(PackageVerifier.Verify(intune.Rules, new HashSet<string>(intune.ChannelRuleIds), [shortBlock], env).Conflicts);
        // A Dynamic-origin rule with the right name is not "delivered".
        var dyn = PackageVerifier.Verify(p.Rules, channel, [.. live.Select((r, i) => i == 0 ? r with { Origin = RuleOrigin.Dynamic } : r)], _ => null);
        Assert.Contains(dyn.Rules, r => r.State == PackageRuleState.Missing);

        var block = new FirewallRule { Id = "blk", DisplayName = "Block all out", Direction = RuleDirection.Outbound, Action = RuleAction.Block, Origin = RuleOrigin.GroupPolicy };
        var conflict = PackageVerifier.Verify(p.Rules, channel, [.. live, block], _ => null);
        Assert.False(conflict.ReadyForB);
        Assert.NotEmpty(conflict.Conflicts);
    }
}

public class CentralPackageWriterTests
{
    private static CentralPackage Package(CentralTarget target) => CentralPackageBuilder.Build(
        new RulesetPlan { NewRules = [new RuleDraft { Id = RulesetGenerator.StableId("w"), DisplayName = "App", Program = @"%ProgramFiles%\App\app.exe", Protocol = "TCP", RemotePorts = ["443"] }] },
        target, target == CentralTarget.Intune ? ManagementChannel.ForIntune() : ManagementChannel.ForGroupPolicy(["10.0.0.10"]),
        FirewallProfiles.Public, outbound: true, inbound: false, ignoreLocalRules: false, "Test", DateTime.UtcNow);

    [Fact]
    public void Group_policy_scripts_create_unlinked_gpos_and_B_needs_A_verified()
    {
        var files = NetAuditor.Scripting.CentralPackageWriter.Files(Package(CentralTarget.GroupPolicy));
        var a = files.Single(f => f.Name == "GPO-A-Rules.ps1").Text;
        var b = files.Single(f => f.Name == "GPO-B-DefaultDeny.ps1").Text;
        foreach (var s in new[] { a, b })
        {
            Assert.Contains("Open-NetGPO", s, StringComparison.Ordinal);
            Assert.Contains("Save-NetGPO", s, StringComparison.Ordinal);
            Assert.Contains("New-GPO", s, StringComparison.Ordinal);
            Assert.Contains("SupportsShouldProcess", s, StringComparison.Ordinal);
            Assert.Contains("Backup-GPO", s, StringComparison.Ordinal);
            Assert.DoesNotContain("New-GPLink", s, StringComparison.OrdinalIgnoreCase);
            Assert.DoesNotContain("Set-GPLink", s, StringComparison.OrdinalIgnoreCase);
            Assert.Contains("UNTESTED", s, StringComparison.Ordinal);
        }
        Assert.Contains("-GPOSession $GpoSession", a, StringComparison.Ordinal);
        Assert.Contains("PackageAVerified", b, StringComparison.Ordinal);
        Assert.Contains("-DefaultOutboundAction Block", b, StringComparison.Ordinal);
        Assert.DoesNotContain("DefaultInboundAction Allow", b, StringComparison.Ordinal);
        Assert.Contains(files, f => f.Name == "RolloutGuide.md" && f.Text.Contains("Offline recovery", StringComparison.Ordinal));
    }

    [Fact]
    public void Intune_import_never_assigns_and_confirms_the_tenant()
    {
        var files = NetAuditor.Scripting.CentralPackageWriter.Files(Package(CentralTarget.Intune));
        var import = files.Single(f => f.Name == "Import-IntunePolicies.ps1").Text;
        Assert.Contains("DeviceManagementConfiguration.ReadWrite.All", import, StringComparison.Ordinal);
        Assert.Contains("Read-Host", import, StringComparison.Ordinal);
        Assert.Contains("/beta/deviceManagement", import, StringComparison.Ordinal);
        Assert.DoesNotContain("/assign", import, StringComparison.OrdinalIgnoreCase);
        Assert.Contains("[switch]$Send", import, StringComparison.Ordinal);
        var policy = files.Single(f => f.Name == "A01-rules.json").Text;
        using var doc = System.Text.Json.JsonDocument.Parse(policy);
        Assert.Equal("A", doc.RootElement.GetProperty("part").GetString());
        Assert.True(doc.RootElement.GetProperty("rules").GetArrayLength() > 0);
        Assert.Contains(files, f => f.Name == "B-settings.json");
    }
}
