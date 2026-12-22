using System.Collections.Immutable;
using System.Net;
using NetAuditor.Core.Builder;
using NetAuditor.Core.Firewall;
using NetAuditor.Core.Planning;
using NetAuditor.Core.Ruleset;
using NetAuditor.Scripting;
using TestFlows = NetAuditor.Core.Tests.Ruleset.Flows;

namespace NetAuditor.Core.Tests.Builder;

internal static class B
{
    public static BuilderRule Rule(string? program, RuleAction action, BuilderScope scope, params string[] destinations) => new()
    {
        Id = RuleDraft.NewId(), Program = program, AppLabel = program is null ? "Every app" : Path.GetFileName(program),
        Action = action, Scope = scope, Destinations = [.. destinations],
    };

    public static readonly ImmutableArray<FirewallProfileSettings> DenyOut =
    [
        .. TestFlows.AllowOut.Select(p => p with { DefaultOutboundAction = DefaultAction.Block }),
    ];

    public static readonly List<HistoryFlow> Traffic =
    [
        TestFlows.Out(TestFlows.Browser, "203.0.113.10", 443, 100, host: "www.example.com"),
        TestFlows.Out(TestFlows.Browser, "203.0.113.20", 443, 50, host: "cdn.example.com"),
        TestFlows.Out(TestFlows.Browser, "192.168.1.5", 80, 10, host: "router.local"),
        TestFlows.Out(TestFlows.Tool, "198.51.100.7", 4444, 5),
        TestFlows.Out(TestFlows.Tool, "10.0.0.8", 445, 3),
    ];
}

public class BuilderPlannerTests
{
    [Theory]
    [InlineData("203.0.113.1", true)]
    [InlineData("8.8.8.8", true)]
    [InlineData("2001:db8::1", true)]
    [InlineData("192.168.1.5", false)]
    [InlineData("10.1.2.3", false)]
    [InlineData("172.20.0.1", false)]
    [InlineData("100.64.0.1", false)]
    [InlineData("169.254.10.1", false)]
    [InlineData("127.0.0.1", false)]
    [InlineData("224.0.0.251", false)]
    [InlineData("fe80::1", false)]
    [InlineData("fd00::1", false)]
    public void Internet_and_local_network_are_explicit_ranges_that_split_the_address_space(string address, bool internet)
    {
        var ip = IPAddress.Parse(address);
        Assert.Equal(internet ? Match.Yes : Match.No, AddressSet.Parse(BuilderPlanner.InternetRanges).Contains(ip));
        // Loopback is neither: Windows Firewall does not filter it.
        bool local = !internet && !IPAddress.IsLoopback(ip);
        Assert.Equal(local ? Match.Yes : Match.No, AddressSet.Parse(BuilderPlanner.LocalNetworkRanges).Contains(ip));
    }

    [Fact]
    public void A_rule_becomes_a_narrow_draft_for_its_app()
    {
        var rule = B.Rule(TestFlows.Browser, RuleAction.Allow, BuilderScope.Internet) with { Service = null, Protocol = "TCP", Ports = ["443"], Profiles = FirewallProfiles.Private };
        var draft = Assert.Single(BuilderPlanner.ToDrafts(rule));
        Assert.Equal(rule.Id, draft.Id);
        Assert.Equal(TestFlows.Browser, draft.Program);
        Assert.Equal(RuleAction.Allow, draft.Action);
        Assert.Equal(RuleDirection.Outbound, draft.Direction);
        Assert.Equal(["443"], draft.RemotePorts);
        Assert.Empty(draft.LocalPorts);
        Assert.Equal(BuilderPlanner.InternetRanges, draft.RemoteAddresses);
        Assert.Equal(FirewallProfiles.Private, draft.Profiles);
        Assert.Contains("browser.exe", draft.DisplayName, StringComparison.Ordinal);
        Assert.Contains("internet", draft.DisplayName, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain(RuleDraftValidator.Validate(draft), p => p.Level == DraftProblemLevel.Error);
    }

    [Fact]
    public void Ports_without_a_protocol_give_one_rule_for_TCP_and_one_for_UDP()
    {
        var rule = B.Rule(TestFlows.Browser, RuleAction.Allow, BuilderScope.Everywhere) with { Ports = ["53"] };
        var drafts = BuilderPlanner.ToDrafts(rule);
        Assert.Equal(["TCP", "UDP"], drafts.Select(d => d.Protocol));
        Assert.All(drafts, d => Assert.True(RuleDraft.IsValidId(d.Id)));
        Assert.NotEqual(drafts[0].Id, drafts[1].Id);
        // The second ID is derived, so the same plan always produces the same rules.
        Assert.Equal(drafts[1].Id, BuilderPlanner.ToDrafts(rule)[1].Id);
    }

    [Fact]
    public void Inbound_rules_use_local_ports()
    {
        var rule = B.Rule(TestFlows.Tool, RuleAction.Allow, BuilderScope.LocalNetwork) with { Direction = RuleDirection.Inbound, Protocol = "TCP", Ports = ["8080"] };
        var draft = Assert.Single(BuilderPlanner.ToDrafts(rule));
        Assert.Equal(["8080"], draft.LocalPorts);
        Assert.Empty(draft.RemotePorts);
        Assert.Equal(RuleDirection.Inbound, draft.Direction);
    }

    [Fact]
    public void Problems_are_reported_before_anything_is_built()
    {
        var unknown = B.Rule(null, RuleAction.Allow, BuilderScope.Internet);
        Assert.Contains(BuilderPlanner.Validate(unknown), p => p.Level == DraftProblemLevel.Error && p.Text.Contains("every app", StringComparison.OrdinalIgnoreCase));
        var emptyList = B.Rule(TestFlows.Browser, RuleAction.Allow, BuilderScope.Destinations);
        Assert.Contains(BuilderPlanner.Validate(emptyList), p => p.Level == DraftProblemLevel.Error);
        var badAddress = B.Rule(TestFlows.Browser, RuleAction.Block, BuilderScope.Destinations, "not-an-address");
        Assert.Contains(BuilderPlanner.Validate(badAddress), p => p.Level == DraftProblemLevel.Error);
        var unverified = B.Rule(TestFlows.Browser, RuleAction.Block, BuilderScope.Internet) with { PathUnverified = true };
        Assert.Contains(BuilderPlanner.Validate(unverified), p => p.Level == DraftProblemLevel.Warning);
        // Blocking a subnet for every app is fine.
        Assert.DoesNotContain(BuilderPlanner.Validate(B.Rule(null, RuleAction.Block, BuilderScope.Destinations, "198.51.100.0/24")), p => p.Level == DraftProblemLevel.Error);
    }

    [Fact]
    public void A_plan_never_sets_an_inbound_default_to_allow()
    {
        var plan = new BuilderPlan { Rules = [], DefaultDenyOutbound = FirewallProfiles.Public, DefaultDenyInbound = FirewallProfiles.All };
        var ruleset = BuilderPlanner.ToRulesetPlan(plan);
        Assert.All(ruleset.Defaults, d => Assert.Equal(DefaultAction.Block, d.Action));
        Assert.Single(ruleset.Defaults, d => d.Direction == RuleDirection.Outbound);
        Assert.Equal(3, ruleset.Defaults.Count(d => d.Direction == RuleDirection.Inbound));
    }

    [Fact]
    public void A_plan_read_from_the_pipe_is_validated()
    {
        var good = new BuilderPlan { Rules = [B.Rule(TestFlows.Browser, RuleAction.Allow, BuilderScope.Internet)], DefaultDenyOutbound = FirewallProfiles.All };
        var parsed = BuilderPlanner.ParsePlan(BuilderPlanner.PlanToJson(good));
        Assert.Equal((good.Rules[0].Id, good.Rules[0].Program, good.Rules[0].Scope, good.Rules[0].Action), (parsed.Rules[0].Id, parsed.Rules[0].Program, parsed.Rules[0].Scope, parsed.Rules[0].Action));
        Assert.Equal(FirewallProfiles.All, parsed.DefaultDenyOutbound);

        Assert.Throws<InvalidDataException>(() => BuilderPlanner.ParsePlan("{not json"));
        Assert.Throws<InvalidDataException>(() => BuilderPlanner.ParsePlan(BuilderPlanner.PlanToJson(new BuilderPlan { Rules = [B.Rule(null, RuleAction.Allow, BuilderScope.Everywhere)] })));
        Assert.Throws<InvalidDataException>(() => BuilderPlanner.ParsePlan(BuilderPlanner.PlanToJson(new BuilderPlan { Rules = [B.Rule(TestFlows.Browser, RuleAction.Allow, BuilderScope.Internet) with { Id = "bad" }] })));
        var tooMany = new BuilderPlan { Rules = [.. Enumerable.Range(0, BuilderPlanner.MaxRules + 1).Select(_ => B.Rule(TestFlows.Browser, RuleAction.Block, BuilderScope.Internet))] };
        Assert.Throws<InvalidDataException>(() => BuilderPlanner.ParsePlan(BuilderPlanner.PlanToJson(tooMany)));
        Assert.Throws<InvalidDataException>(() => BuilderPlanner.ParsePlan(BuilderPlanner.PlanToJson(good with { DefaultDenyOutbound = (FirewallProfiles)64 })));
    }

    /// <summary>
    /// A pipe client can send JSON the C# types never produce: nulls, and enum numbers that name no value (the
    /// string-enum converter accepts numbers). All are refused as invalid data, never passed on or thrown as a crash.
    /// </summary>
    [Theory]
    [InlineData("rules", null, "[null]")]
    [InlineData("rules/0", "scope", "99")]
    [InlineData("rules/0", "action", "7")]
    [InlineData("rules/0", "direction", "5")]
    [InlineData("rules/0", "profiles", "64")]
    [InlineData("rules/0", "destinations", "[null]")]
    [InlineData("rules/0", "ports", "[null]")]
    [InlineData("rules/0", "protocol", "null")]
    [InlineData("rules/0", "appLabel", "null")]
    public void A_plan_with_nulls_or_unknown_values_is_refused(string path, string? property, string json)
    {
        var good = new BuilderPlan { Rules = [B.Rule(TestFlows.Browser, RuleAction.Allow, BuilderScope.Internet)] };
        var root = System.Text.Json.Nodes.JsonNode.Parse(BuilderPlanner.PlanToJson(good))!.AsObject();
        var value = System.Text.Json.Nodes.JsonNode.Parse(json);
        if (property is null) root[path] = value;
        else
        {
            var rule = root["rules"]![0]!.AsObject();
            string key = rule.Select(p => p.Key).FirstOrDefault(k => k.Equals(property, StringComparison.OrdinalIgnoreCase)) ?? property;
            rule[key] = value;
        }
        Assert.Throws<InvalidDataException>(() => BuilderPlanner.ParsePlan(root.ToJsonString()));
    }

    [Theory]
    [InlineData("8.8.8.8")]
    [InlineData("1.1.1.1")]
    [InlineData("100.63.255.255")]
    [InlineData("100.128.0.1")]
    [InlineData("10.1.2.3")]
    [InlineData("172.31.0.1")]
    [InlineData("192.168.4.4")]
    [InlineData("169.254.1.1")]
    [InlineData("127.0.0.1")]
    [InlineData("224.0.0.251")]
    [InlineData("2606:4700::1111")]
    [InlineData("64:ff9b::808:808")]
    [InlineData("64:ff9b:1::1")]
    [InlineData("100::1")]
    [InlineData("3fff::1")]
    [InlineData("::2")]
    [InlineData("fe00::1")]
    [InlineData("fc00::1")]
    [InlineData("fd12:3456::1")]
    [InlineData("fe80::1")]
    [InlineData("fec0::1")]
    [InlineData("ff02::1")]
    [InlineData("::1")]
    [InlineData("::")]
    public void The_internet_range_is_exactly_the_public_addresses(string text)
    {
        var address = IPAddress.Parse(text);
        bool inInternet = AddressSet.Parse(BuilderPlanner.InternetRanges).Contains(address) == Match.Yes;
        Assert.Equal(NetAuditor.Core.Network.AddressDecoding.IsPublic(address), inInternet);
    }

    [Fact]
    public void An_unverified_path_cannot_be_allowed_but_can_be_blocked()
    {
        var allow = B.Rule(TestFlows.Browser, RuleAction.Allow, BuilderScope.Internet) with { PathUnverified = true };
        Assert.Contains(BuilderPlanner.Validate(allow), p => p.IsError);
        Assert.Throws<InvalidDataException>(() => BuilderPlanner.ParsePlan(BuilderPlanner.PlanToJson(new BuilderPlan { Rules = [allow] })));
        var block = allow with { Action = RuleAction.Block };
        Assert.DoesNotContain(BuilderPlanner.Validate(block), p => p.IsError);
        Assert.Contains(BuilderPlanner.Validate(block), p => p.Level == DraftProblemLevel.Warning);
    }

    [Fact]
    public void Remove_cancels_a_pending_rollback()
    {
        string script = PowerShellWriter.StandaloneExport(new ExportRequest
        {
            ExportId = RuleDraft.NewId(), Title = "t", DefaultDenyOutbound = FirewallProfiles.Public,
            Rules = [.. BuilderPlanner.ToDrafts(B.Rule(TestFlows.Browser, RuleAction.Allow, BuilderScope.Internet))],
        });
        int remove = script.IndexOf("if ($Remove) {", StringComparison.Ordinal);
        int cancel = script.IndexOf("Unregister-FirewallRollback $RollbackTask", remove, StringComparison.Ordinal);
        int end = script.IndexOf("return", remove, StringComparison.Ordinal);
        Assert.True(remove > 0 && cancel > remove && cancel < end);
    }

    [Fact]
    public void The_export_leaves_existing_rules_on_when_a_new_rule_failed()
    {
        string script = PowerShellWriter.StandaloneExport(new ExportRequest
        {
            ExportId = RuleDraft.NewId(), Title = "t",
            DisableRules = [new WeakeningRule("{a}", "a", "turned off in the rules builder")],
        });
        int section = script.IndexOf("# ---- Existing local rules this export turns off", StringComparison.Ordinal);
        int gate = script.IndexOf("if ($off.Count -gt 0 -and ($Failed.Count -gt 0 -or $missing.Count -gt 0))", StringComparison.Ordinal);
        int disable = script.IndexOf("$rule | Disable-NetFirewallRule", section, StringComparison.Ordinal);
        Assert.True(section > 0 && section < gate && gate < disable);
    }

    /// <summary>
    /// A rule declined under -Confirm, or skipped because a switched-off rule of that name exists, is not a failure, yet
    /// the plan is still incomplete: existing rules stay on and the defaults stay as they are (security review finding).
    /// </summary>
    [Fact]
    public void The_export_checks_its_rules_are_present_before_turning_off_or_blocking()
    {
        var draft = BuilderPlanner.ToDrafts(B.Rule(TestFlows.Browser, RuleAction.Allow, BuilderScope.Internet))[0];
        string script = PowerShellWriter.StandaloneExport(new ExportRequest
        {
            ExportId = RuleDraft.NewId(), Title = "t", Rules = [draft],
            DisableRules = [new WeakeningRule("{a}", "a", "turned off in the rules builder")],
            DefaultDenyOutbound = FirewallProfiles.Public,
        });
        Assert.Contains("$ExportRules = @('" + draft.RuleName + "')", script, StringComparison.Ordinal);
        int defaults = script.IndexOf("# ---- Profile defaults", StringComparison.Ordinal);
        int check = script.IndexOf("elseif (@(Get-MissingExportRules).Count -gt 0)", defaults, StringComparison.Ordinal);
        int block = script.IndexOf("Set the default action to Block", defaults, StringComparison.Ordinal);
        Assert.True(defaults > 0 && defaults < check && check < block);
    }

    [Fact]
    public void Disabled_rules_are_left_out_of_the_plan()
    {
        var on = B.Rule(TestFlows.Browser, RuleAction.Allow, BuilderScope.Internet);
        var off = B.Rule(TestFlows.Tool, RuleAction.Block, BuilderScope.Everywhere) with { Enabled = false };
        var ruleset = BuilderPlanner.ToRulesetPlan(new BuilderPlan { Rules = [on, off] });
        Assert.Equal(on.Id, Assert.Single(ruleset.NewRules).Id);
    }
}

public class BuilderInventoryTests
{
    [Fact]
    public void Apps_are_split_into_internet_and_local_network_traffic_grouped_by_subnet()
    {
        var apps = BuilderInventory.Build(B.Traffic, _ => null);
        var browser = Assert.Single(apps, a => a.Program == TestFlows.Browser);
        Assert.Equal(160, browser.Connections);
        Assert.Equal(150, browser.InternetConnections);
        Assert.Equal(10, browser.LocalConnections);
        var internet = Assert.Single(browser.Subnets, s => s.Network == "203.0.113.0/24");
        Assert.Equal(BuilderScope.Internet, internet.Scope);
        Assert.Equal(150, internet.Connections);
        Assert.Equal(["www.example.com", "cdn.example.com"], internet.Hostnames);
        Assert.Equal([443], internet.Ports);
        Assert.Equal(BuilderScope.LocalNetwork, Assert.Single(browser.Subnets, s => s.Network == "192.168.1.0/24").Scope);
        // Busiest app first.
        Assert.Equal(TestFlows.Browser, apps[0].Program);
    }

    [Fact]
    public void Ipv6_destinations_are_grouped_by_64_bit_prefix()
    {
        var apps = BuilderInventory.Build([TestFlows.Out(TestFlows.Browser, "2001:db8:1:2::10", 443), TestFlows.Out(TestFlows.Browser, "2001:db8:1:2::20", 443)], _ => null);
        Assert.Equal("2001:db8:1:2::/64", Assert.Single(Assert.Single(apps).Subnets).Network);
    }
}

public class BuilderSimulatorTests
{
    private static BuilderEffect Run(BuilderPlan plan, IReadOnlyCollection<FirewallProfileSettings>? profiles = null) =>
        BuilderSimulator.Simulate([], profiles ?? TestFlows.AllowOut, plan, B.Traffic, TestFlows.Env);

    private static List<FirewallRule> Existing() =>
    [
        .. BuilderPlanner.ToDrafts(B.Rule(TestFlows.Tool, RuleAction.Allow, BuilderScope.LocalNetwork)).Select(d => d.ToFirewallRule()),
        .. BuilderPlanner.ToDrafts(B.Rule(TestFlows.Browser, RuleAction.Block, BuilderScope.Destinations, "192.168.1.0/24")).Select(d => d.ToFirewallRule()),
    ];

    /// <summary>The replay matches today's rules once and adds the plan later; it must decide exactly as a full evaluation.</summary>
    [Fact]
    public void The_replay_decides_exactly_as_a_full_evaluation()
    {
        var rules = Existing();
        var plans = new[]
        {
            new BuilderPlan(),
            new BuilderPlan { Rules = [B.Rule(TestFlows.Browser, RuleAction.Allow, BuilderScope.Internet)], DefaultDenyOutbound = FirewallProfiles.All },
            new BuilderPlan { Rules = [B.Rule(TestFlows.Tool, RuleAction.Block, BuilderScope.Everywhere), B.Rule(null, RuleAction.Block, BuilderScope.Destinations, "203.0.113.20")] },
            new BuilderPlan { TurnOffRuleIds = [.. rules.Select(r => r.Id)], DefaultDenyOutbound = FirewallProfiles.All },
            new BuilderPlan { TurnOffRuleIds = [rules[^1].Id], Rules = [B.Rule(TestFlows.Browser, RuleAction.Allow, BuilderScope.Everywhere)], DefaultDenyOutbound = FirewallProfiles.Private },
        };
        var replay = new BuilderReplay(rules, TestFlows.AllowOut, B.Traffic, TestFlows.Env);
        Assert.Equal(B.Traffic.Count, replay.Cases);
        foreach (var plan in plans)
        {
            var ruleset = BuilderPlanner.ToRulesetPlan(plan);
            var now = new RuleEvaluator(rules, TestFlows.AllowOut, TestFlows.Env);
            var planned = new RuleEvaluator(ruleset.ApplyTo(rules), ruleset.ApplyTo(TestFlows.AllowOut), TestFlows.Env);
            long allowedNow = 0, allowedPlanned = 0, blockedPlanned = 0;
            foreach (var f in B.Traffic)
            {
                var q = new FlowQuery { Direction = f.Direction, Profile = f.Profile, Protocol = f.Protocol, RemotePort = f.RemotePort, RemoteAddress = f.RemoteAddress, ProgramPath = f.Program, ServiceName = "", PackageSid = f.PackageSid };
                if (now.Evaluate(q).Decision == Decision.Allow) allowedNow += f.Count;
                var after = planned.Evaluate(q).Decision;
                if (after == Decision.Allow) allowedPlanned += f.Count;
                if (after == Decision.Block) blockedPlanned += f.Count;
            }
            var e = replay.Simulate(plan);
            Assert.Equal((allowedNow, allowedPlanned, blockedPlanned), (e.AllowedNow, e.AllowedPlanned, e.BlockedPlanned));
        }
    }

    [Fact]
    public void A_plan_rule_replaces_an_applied_rule_with_the_same_name()
    {
        var block = B.Rule(TestFlows.Tool, RuleAction.Block, BuilderScope.Everywhere);
        var applied = BuilderPlanner.ToDrafts(block).Select(d => d.ToFirewallRule()).ToList();
        var e = BuilderSimulator.Simulate(applied, TestFlows.AllowOut, new BuilderPlan { Rules = [block] }, B.Traffic, TestFlows.Env);
        var credit = Assert.Single(e.Rules);
        Assert.Equal((8L, 8L), (credit.Decides, credit.Matches));
        // Switched off in the plan, the applied copy still decides today and in the plan: nothing changes.
        var off = BuilderSimulator.Simulate(applied, TestFlows.AllowOut, new BuilderPlan { Rules = [block with { Enabled = false }] }, B.Traffic, TestFlows.Env);
        Assert.Equal(off.BlockedNow, off.BlockedPlanned);
    }

    [Fact]
    public void Turning_off_an_existing_rule_shows_what_it_was_doing()
    {
        // Today the tool may reach the local network through an existing allow rule; outbound is blocked by default.
        var rules = Existing();
        var allowTool = rules.First(r => r.Action == RuleAction.Allow);
        var replay = new BuilderReplay(rules, B.DenyOut, B.Traffic, TestFlows.Env);
        var before = replay.Simulate(new BuilderPlan());
        var after = replay.Simulate(new BuilderPlan { TurnOffRuleIds = [allowTool.Id] });
        Assert.Equal(0, before.NewlyBlocked);
        Assert.Equal(3, after.NewlyBlocked);
        Assert.Contains(Assert.Single(after.Apps, a => a.Program == TestFlows.Tool).NewlyBlockedExamples, x => x.Contains("10.0.0.8", StringComparison.Ordinal));

        var existing = replay.ExistingRules(r => r.Group == "NetAuditor");
        var row = Assert.Single(existing, r => r.Id == allowTool.Id);
        Assert.Equal((3L, 3L, true), (row.DecidesToday, row.MatchesToday, row.CanTurnOff));
        Assert.Single(row.AppKeys);
    }

    [Fact]
    public void Rules_from_central_policy_cannot_be_turned_off()
    {
        var gpo = Existing().First(r => r.Action == RuleAction.Allow) with { Id = "{gpo-rule}", Origin = RuleOrigin.GroupPolicy };
        var replay = new BuilderReplay([gpo], B.DenyOut, B.Traffic, TestFlows.Env);
        var after = replay.Simulate(new BuilderPlan { TurnOffRuleIds = [gpo.Id] });
        Assert.Equal(0, after.NewlyBlocked);
        Assert.False(Assert.Single(replay.ExistingRules(_ => false)).CanTurnOff);
    }

    [Fact]
    public void Turned_off_rules_are_validated_and_exported_as_disable_only()
    {
        var plan = new BuilderPlan { TurnOffRuleIds = ["{a}", "Rule with 'quote'"] };
        Assert.Equal(plan.TurnOffRuleIds, BuilderPlanner.ParsePlan(BuilderPlanner.PlanToJson(plan)).TurnOffRuleIds);
        Assert.Equal(plan.TurnOffRuleIds, BuilderPlanner.ToRulesetPlan(plan).DisableRuleIds);
        Assert.Throws<InvalidDataException>(() => BuilderPlanner.ParsePlan(BuilderPlanner.PlanToJson(new BuilderPlan { TurnOffRuleIds = ["a\nb"] })));
        Assert.Throws<InvalidDataException>(() => BuilderPlanner.ParsePlan(BuilderPlanner.PlanToJson(new BuilderPlan { TurnOffRuleIds = ["{a}", "{A}"] })));
        Assert.Throws<InvalidDataException>(() => BuilderPlanner.ParsePlan(BuilderPlanner.PlanToJson(new BuilderPlan { TurnOffRuleIds = [new string('x', BuilderPlanner.MaxRuleIdLength + 1)] })));

        string script = PowerShellWriter.StandaloneExport(new ExportRequest
        {
            ExportId = RuleDraft.NewId(), Title = "t",
            DisableRules = [new WeakeningRule("Rule with 'quote'", "Shown name", "turned off in the rules builder")],
        });
        Assert.Contains("$DisableRules = @('Rule with ''quote''')", script, StringComparison.Ordinal);
        Assert.Contains("$local = @(Get-NetFirewallRule -PolicyStore PersistentStore", script, StringComparison.Ordinal);
        Assert.Contains("$rule | Disable-NetFirewallRule", script, StringComparison.Ordinal);
    }

    [Fact]
    public void Identical_connections_are_replayed_once()
    {
        var twice = B.Traffic.Concat(B.Traffic).ToList();
        var replay = new BuilderReplay([], TestFlows.AllowOut, twice, TestFlows.Env);
        Assert.Equal(B.Traffic.Count, replay.Cases);
        Assert.Equal(2 * 168, replay.Simulate(new BuilderPlan()).Connections);
    }

    [Fact]
    public void Without_rules_nothing_changes()
    {
        var e = Run(new BuilderPlan());
        Assert.Equal(168, e.Connections);
        Assert.Equal(168, e.AllowedNow);
        Assert.Equal(168, e.AllowedPlanned);
        Assert.Equal(0, e.NewlyBlocked);
        Assert.Equal(0, e.NewlyAllowed);
    }

    [Fact]
    public void Default_deny_with_one_allow_rule_shows_what_would_stop_working()
    {
        var allow = B.Rule(TestFlows.Browser, RuleAction.Allow, BuilderScope.Internet);
        var e = Run(new BuilderPlan { Rules = [allow], DefaultDenyOutbound = FirewallProfiles.All });
        Assert.Equal(150, e.AllowedPlanned);
        Assert.Equal(18, e.NewlyBlocked);
        var browser = Assert.Single(e.Apps, a => a.Program == TestFlows.Browser);
        Assert.Equal(150, browser.AllowedPlanned);
        Assert.Equal(10, browser.NewlyBlocked);
        Assert.Contains(browser.NewlyBlockedExamples, x => x.Contains("router.local", StringComparison.Ordinal));
        Assert.Equal(150, browser.Internet.Allowed);
        Assert.Equal(10, browser.Local.Blocked);
        Assert.Equal(BuilderAppStatus.Partly, browser.Status);
        Assert.Equal(BuilderAppStatus.Blocked, Assert.Single(e.Apps, a => a.Program == TestFlows.Tool).Status);
        // The rule is credited with the connections it decides.
        Assert.Equal(150, Assert.Single(e.Rules, r => r.RuleId == allow.Id).Decides);
        Assert.Equal(150, e.Internet.Allowed);
        Assert.Equal(13, e.Local.Blocked);
    }

    [Fact]
    public void A_block_rule_wins_over_the_default_allow()
    {
        var block = B.Rule(TestFlows.Tool, RuleAction.Block, BuilderScope.Internet);
        var e = Run(new BuilderPlan { Rules = [block] });
        Assert.Equal(5, e.NewlyBlocked);
        var tool = Assert.Single(e.Apps, a => a.Program == TestFlows.Tool);
        Assert.Equal(3, tool.AllowedPlanned);
        Assert.Equal(5, Assert.Single(e.Rules).Decides);
    }

    [Fact]
    public void A_block_rule_for_a_subnet_applies_to_every_app()
    {
        var block = B.Rule(null, RuleAction.Block, BuilderScope.Destinations, "203.0.113.0/24");
        var e = Run(new BuilderPlan { Rules = [block] });
        Assert.Equal(150, e.NewlyBlocked);
    }

    [Fact]
    public void Connections_blocked_today_and_allowed_by_the_plan_are_counted_as_newly_allowed()
    {
        var allow = B.Rule(TestFlows.Tool, RuleAction.Allow, BuilderScope.LocalNetwork);
        var e = BuilderSimulator.Simulate([], B.DenyOut, new BuilderPlan { Rules = [allow] }, B.Traffic, TestFlows.Env);
        Assert.Equal(0, e.AllowedNow);
        Assert.Equal(3, e.NewlyAllowed);
        Assert.Equal(3, e.AllowedPlanned);
    }
}
