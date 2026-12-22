using System.Collections.Immutable;
using System.Net;
using NetAuditor.Core.Changes;
using NetAuditor.Core.Firewall;
using NetAuditor.Core.Planning;
using NetAuditor.Core.Ruleset;

namespace NetAuditor.Core.Tests.Ruleset;

internal static class Flows
{
    public const string Browser = @"C:\Program Files\Browser\browser.exe";
    public const string Tool = @"C:\Users\me\AppData\Local\Tool\tool.exe";

    public static HistoryFlow Out(string? program, string address, int port, long count = 1, string? service = null, bool unverified = false, string? host = null, int protocol = 6) =>
        new(program, service, RuleDirection.Outbound, protocol, IPAddress.Parse(address), port, null, FirewallProfiles.Public, null, count, unverified, host);

    public static HistoryFlow In(string? program, string sender, int localPort, long count = 1) =>
        new(program, null, RuleDirection.Inbound, 6, IPAddress.Parse(sender), 50000, localPort, FirewallProfiles.Private, null, count);

    public static readonly ImmutableArray<FirewallProfileSettings> AllowOut =
    [
        new() { Profile = FirewallProfiles.Domain, DefaultInboundAction = DefaultAction.Block, DefaultOutboundAction = DefaultAction.Allow },
        new() { Profile = FirewallProfiles.Private, DefaultInboundAction = DefaultAction.Block, DefaultOutboundAction = DefaultAction.Allow },
        new() { Profile = FirewallProfiles.Public, DefaultInboundAction = DefaultAction.Block, DefaultOutboundAction = DefaultAction.Allow },
    ];

    public static string? Env(string name) => name.ToUpperInvariant() switch
    {
        "PROGRAMFILES" => @"C:\Program Files", "SYSTEMROOT" => @"C:\Windows", "PROGRAMDATA" => @"C:\ProgramData", _ => null,
    };
}

public class ApplicationReviewTests
{
    [Fact]
    public void Each_application_is_listed_once_with_worrying_ones_first()
    {
        var apps = ApplicationReview.Build(
        [
            Flows.Out(Flows.Browser, "203.0.113.1", 443, 500),
            Flows.Out(Flows.Browser, "203.0.113.2", 443, 300),
            Flows.Out(Flows.Tool, "198.51.100.7", 4444, 2),
        ], p => p == Flows.Browser ? new AppIdentity("Browser Corp", "Valid") : new AppIdentity(null, "NotSigned"));
        Assert.Equal(2, apps.Count);
        Assert.Equal(Flows.Tool, apps[0].Program); // unsigned, user-writable, uncommon port
        Assert.Contains(apps[0].Concerns, c => c.Contains("not validly signed", StringComparison.Ordinal));
        Assert.Contains(apps[0].Concerns, c => c.Contains("users can write", StringComparison.Ordinal));
        Assert.Contains(apps[0].Concerns, c => c.Contains("4444", StringComparison.Ordinal));
        Assert.Equal(800, apps[1].Connections);
        Assert.Equal("Browser Corp", apps[1].Publisher);
    }

    [Fact]
    public void An_unverified_path_is_a_separate_application_and_never_gets_an_identity()
    {
        var apps = ApplicationReview.Build([Flows.Out(Flows.Browser, "203.0.113.1", 443), Flows.Out(Flows.Browser, "203.0.113.1", 443, unverified: true)],
            _ => new AppIdentity("Browser Corp", "Valid"));
        Assert.Equal(2, apps.Count);
        var forged = Assert.Single(apps, a => a.PathUnverified);
        Assert.Null(forged.Publisher);
        Assert.Equal(apps[0], forged); // reviewed first
    }
}

public class RulesetGeneratorTests
{
    private static ApplicationSummary App(params HistoryFlow[] flows) => ApplicationReview.Build(flows, _ => null)[0];

    [Fact]
    public void Cdn_destinations_get_balanced_and_every_choice_validates()
    {
        HistoryFlow[] flows = [.. Enumerable.Range(1, 12).Select(i => Flows.Out(Flows.Browser, $"203.0.113.{i}", 443, host: "x.cloudfront.net"))];
        var (rules, problems) = RulesetGenerator.Generate(App(flows), flows);
        Assert.Empty(problems);
        var rule = Assert.Single(rules);
        Assert.Equal(ScopeLevel.Balanced, rule.Recommended);
        Assert.All(rule.Choices, c => Assert.True(c.Available, string.Join(" ", c.Problems)));
        Assert.Equal(["443"], rule.Choice(ScopeLevel.Balanced)!.Draft.RemotePorts);
        Assert.True(rule.Choice(ScopeLevel.Balanced)!.Draft.RemoteAddresses.IsDefaultOrEmpty);
        Assert.Equal(@"%ProgramFiles%\Browser\browser.exe", rule.Choice(ScopeLevel.Strict)!.Draft.Program);
        Assert.Equal(FirewallProfiles.Public, rule.Choice(ScopeLevel.Strict)!.Draft.Profiles); // only where it was seen
    }

    [Fact]
    public void Local_network_destinations_get_strict()
    {
        HistoryFlow[] flows = [Flows.Out(Flows.Browser, "192.168.1.20", 8080), Flows.Out(Flows.Browser, "192.168.1.21", 8080)];
        var rule = Assert.Single(RulesetGenerator.Generate(App(flows), flows).Rules);
        Assert.Equal(ScopeLevel.Strict, rule.Recommended);
        Assert.Equal(2, rule.Choice(ScopeLevel.Strict)!.Draft.RemoteAddresses.Length);
    }

    [Fact]
    public void Generation_is_deterministic_so_regenerating_never_duplicates()
    {
        HistoryFlow[] flows = [Flows.Out(Flows.Browser, "203.0.113.1", 443)];
        var a = RulesetGenerator.Generate(App(flows), flows).Rules[0];
        var b = RulesetGenerator.Generate(App(flows), flows).Rules[0];
        Assert.Equal(a.Choices[0].Draft.Id, b.Choices[0].Draft.Id);
        Assert.True(RuleDraft.IsValidId(a.Choices[0].Draft.Id));
    }

    [Fact]
    public void Unverified_programs_get_no_rule()
    {
        HistoryFlow[] flows = [Flows.Out(Flows.Browser, "203.0.113.1", 443, unverified: true)];
        var (rules, problems) = RulesetGenerator.Generate(App(flows), flows);
        Assert.Empty(rules);
        Assert.Single(problems);
    }

    [Fact]
    public void Script_hosts_cannot_get_a_broad_rule()
    {
        const string ps = @"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe";
        HistoryFlow[] flows = [Flows.Out(ps, "203.0.113.1", 443)];
        var rule = Assert.Single(RulesetGenerator.Generate(App(flows), flows).Rules);
        Assert.False(rule.Choice(ScopeLevel.Broad)!.Available);
        Assert.False(rule.Choice(ScopeLevel.Balanced)!.Available);
        Assert.True(rule.Choice(ScopeLevel.Strict)!.Available);
        Assert.Equal(ScopeLevel.Strict, rule.Recommended);
    }

    [Fact]
    public void Inbound_rules_start_excluded()
    {
        HistoryFlow[] flows = [Flows.In(Flows.Browser, "192.168.1.5", 8080)];
        var rule = Assert.Single(RulesetGenerator.Generate(App(flows), flows).Rules);
        Assert.Equal(RuleDirection.Inbound, rule.Direction);
        Assert.False(rule.IncludedByDefault);
        Assert.Equal(ScopeLevel.Balanced, rule.Recommended);
        Assert.Equal(["LocalSubnet"], rule.Choice(ScopeLevel.Balanced)!.Draft.RemoteAddresses);
    }
}

public class EssentialsTests
{
    [Fact]
    public void Every_essential_rule_validates_and_has_a_stable_unique_id()
    {
        var drafts = WindowsEssentials.Catalog.SelectMany(e => e.Drafts).ToList();
        Assert.All(drafts, d => Assert.DoesNotContain(RuleDraftValidator.Validate(d), p => p.IsError));
        Assert.Equal(drafts.Count, drafts.Select(d => d.Id).Distinct().Count());
        Assert.All(WindowsEssentials.Catalog, e => Assert.NotEmpty(e.Basis));
    }

    [Fact]
    public void Domain_essentials_apply_only_to_domain_computers()
    {
        Assert.DoesNotContain(WindowsEssentials.For(domainJoined: false), e => e.Id == "domain");
        Assert.Contains(WindowsEssentials.For(domainJoined: true), e => e.Id == "domain");
    }

    [Fact]
    public void Resolve_reports_present_disabled_and_missing_predefined_rules()
    {
        var item = WindowsEssentials.Catalog.Single(e => e.Id == "dhcp");
        var status = WindowsEssentials.Resolve(item,
        [
            new FirewallRule { Id = "CoreNet-DHCP-Out", DisplayName = "a" },
            new FirewallRule { Id = "CoreNet-DHCP-In", DisplayName = "b", Enabled = false },
        ]);
        Assert.Equal(["CoreNet-DHCP-Out"], status.PresentEnabled);
        Assert.Equal(["CoreNet-DHCP-In"], status.PresentDisabled);
        Assert.Equal(2, status.Missing.Count);
    }
}

public class ExistingRuleAdvisorTests
{
    private static RuleUseFacts Facts(string id, string cls, long flows = 0, bool disable = false) => new(id, cls, flows, null, disable, null);

    [Fact]
    public void Any_program_any_destination_is_disabled_and_unused_rules_too()
    {
        var anything = new FirewallRule { Id = "any", DisplayName = "Allow everything", Direction = RuleDirection.Outbound };
        var unused = new FirewallRule { Id = "old", DisplayName = "Old app", Direction = RuleDirection.Outbound, Program = @"C:\Old\old.exe" };
        var used = new FirewallRule { Id = "used", DisplayName = "Browser", Direction = RuleDirection.Outbound, Program = Flows.Browser, RemotePorts = PortSet.Parse(["443"]) };
        var core = new FirewallRule { Id = "CoreNet-DNS-Out-UDP", DisplayName = "DNS", Direction = RuleDirection.Outbound, Program = @"C:\Windows\system32\svchost.exe", Service = "dnscache" };
        var recs = ExistingRuleAdvisor.Advise([anything, unused, used, core],
            new Dictionary<string, RuleUseFacts> { ["old"] = Facts("old", "NoMatchingTraffic", disable: true), ["used"] = Facts("used", "Used", 50) },
            new HashSet<string> { "CoreNet-DNS-Out-UDP" }, Flows.AllowOut);
        Assert.Equal(ExistingAdvice.Disable, recs.Single(r => r.RuleId == "any").Advice);
        Assert.Equal(ExistingAdvice.Disable, recs.Single(r => r.RuleId == "old").Advice);
        Assert.Equal(ExistingAdvice.Keep, recs.Single(r => r.RuleId == "used").Advice);
        Assert.Equal(ExistingAdvice.Keep, recs.Single(r => r.RuleId == "CoreNet-DNS-Out-UDP").Advice);
        Assert.All(recs.Where(r => r.Direction == RuleDirection.Outbound), r => Assert.True(r.BecomesActive));
    }

    [Fact]
    public void Central_rules_go_on_the_administrators_list_only()
    {
        var gpo = new FirewallRule { Id = "gpo", DisplayName = "GPO allow all", Direction = RuleDirection.Outbound, Origin = RuleOrigin.GroupPolicy };
        var recs = ExistingRuleAdvisor.Advise([gpo], new Dictionary<string, RuleUseFacts>(), new HashSet<string>(), Flows.AllowOut);
        Assert.True(recs[0].Central);
        Assert.Contains("GPO allow all", ExistingRuleAdvisor.AdminChangeList(recs), StringComparison.Ordinal);
        var plan = RulesetComposer.Compose(new RulesetSelection(), [], [], recs);
        Assert.Empty(plan.Plan.DisableRuleIds); // never changed locally
    }
}

public class SimulationTests
{
    [Fact]
    public void Default_deny_blocks_what_no_rule_allows_and_the_new_rule_keeps_the_browser_working()
    {
        HistoryFlow[] flows =
        [
            Flows.Out(Flows.Browser, "203.0.113.1", 443, 100, host: "a.cloudfront.net"),
            Flows.Out(Flows.Tool, "198.51.100.7", 4444, 5),
        ];
        var apps = ApplicationReview.Build(flows, _ => null);
        var browser = apps.Single(a => a.Program == Flows.Browser);
        var generated = RulesetGenerator.Generate(browser, flows).Rules;
        var selection = new RulesetSelection
        {
            ApprovedApps = [browser.Key], Defaults = [new PlannedDefault(FirewallProfiles.Public, RuleDirection.Outbound, DefaultAction.Block)],
        };
        var plan = RulesetComposer.Compose(selection, generated, [], []).Plan;
        var result = RulesetSimulator.Simulate([], Flows.AllowOut, plan, flows, Flows.Env);

        Assert.Equal(105, result.AllowedNow);
        Assert.Equal(100, result.AllowedPlanned);
        Assert.Equal(5, result.BlockedPlanned);
        var tool = result.Programs[0]; // newly blocked first
        Assert.Equal(Flows.Tool, tool.Program);
        Assert.Equal(["TCP to 198.51.100.7:4444"], tool.NewlyBlocked);
    }

    [Fact]
    public void A_planned_inbound_allow_default_is_never_simulated()
    {
        var plan = new RulesetPlan { Defaults = [new PlannedDefault(FirewallProfiles.Public, RuleDirection.Inbound, DefaultAction.Allow)] };
        Assert.All(plan.ApplyTo(Flows.AllowOut), p => Assert.Equal(DefaultAction.Block, p.DefaultInboundAction));
    }

    [Fact]
    public void Disabling_applies_only_to_local_rules()
    {
        var gpo = new FirewallRule { Id = "gpo", DisplayName = "g", Origin = RuleOrigin.GroupPolicy };
        var local = new FirewallRule { Id = "loc", DisplayName = "l" };
        var after = new RulesetPlan { DisableRuleIds = ["gpo", "loc"] }.ApplyTo([gpo, local]);
        Assert.True(after.Single(r => r.Id == "gpo").Enabled);
        Assert.False(after.Single(r => r.Id == "loc").Enabled);
    }
}

public class RouteAndStepTests
{
    private static ManagementState State(ManagementKind kind, bool localRules = true, SettingSource outbound = SettingSource.Local) =>
        new(kind, false, [], [.. new[] { FirewallProfiles.Domain, FirewallProfiles.Private, FirewallProfiles.Public }
            .Select(p => new ProfileManagement(p, SettingSource.Local, outbound, localRules, SettingSource.Local))]);

    [Fact]
    public void The_route_follows_the_management_state()
    {
        Assert.Equal(RulesetRoute.Local, RoutePlanner.Choose(State(ManagementKind.Standalone)).Recommended);
        var pilot = RoutePlanner.Choose(State(ManagementKind.GroupPolicy));
        Assert.Equal(RulesetRoute.CentralPackage, pilot.Recommended);
        Assert.True(pilot.LocalAllowed && pilot.LocalIsPilot);
        var centralOnly = RoutePlanner.Choose(State(ManagementKind.Mdm, localRules: false));
        Assert.False(centralOnly.LocalAllowed);
        Assert.False(RoutePlanner.Choose(State(ManagementKind.GroupPolicy, outbound: SettingSource.GroupPolicy)).LocalAllowed);
    }

    [Fact]
    public void A_local_step_puts_defaults_last_carries_the_rollback_and_validates()
    {
        var draft = new RuleDraft { Id = RuleDraft.NewId(), DisplayName = "b", Program = Flows.Browser, Protocol = "TCP", RemotePorts = ["443"] };
        var plan = new RulesetPlan { NewRules = [draft] };
        var set = LocalStepPlanner.Build(plan, FirewallProfiles.Public, outbound: true, inbound: false, [], DateTime.UtcNow);
        Assert.Equal(ChangeKind.SetDefaultAction, set.Operations[^1].Kind);
        Assert.Equal(LocalStepPlanner.DefaultRollbackMinutes, set.RollbackMinutes);
        Assert.Empty(ChangeSetValidator.Validate(set, new FirewallState([], Flows.AllowOut)));
        // A rule that already exists unchanged is not created again.
        var again = LocalStepPlanner.Build(plan, FirewallProfiles.Private, true, false, [draft.ToFirewallRule()], DateTime.UtcNow);
        Assert.DoesNotContain(again.Operations, o => o.Kind is ChangeKind.CreateRule or ChangeKind.UpdateCreatedRule);
        // An older, broader version is updated, not left behind.
        var broader = (draft with { RemotePorts = [] }).ToFirewallRule();
        var update = LocalStepPlanner.Build(plan, FirewallProfiles.Private, true, false, [broader], DateTime.UtcNow);
        var op = Assert.Single(update.Operations, o => o.Kind == ChangeKind.UpdateCreatedRule);
        Assert.NotNull(op.Expected);
        // A ruleset rule no longer in the plan is removed.
        var stale = new RuleDraft { Id = RuleDraft.NewId(), DisplayName = "old", Description = $"Generated by the {ProductInfo.Name} ruleset builder from recorded traffic.", Program = Flows.Browser };
        var cleanup = LocalStepPlanner.Build(plan, FirewallProfiles.Private, true, false, [stale.ToFirewallRule()], DateTime.UtcNow);
        Assert.Contains(cleanup.Operations, o => o.Kind == ChangeKind.RemoveCreatedRule && o.RuleId == stale.RuleName);
    }

    [Fact]
    public void Only_one_profile_at_a_time() =>
        Assert.Throws<ArgumentException>(() => LocalStepPlanner.Build(new RulesetPlan(), FirewallProfiles.All, true, false, [], DateTime.UtcNow));
}

public class DriftTests
{
    [Fact]
    public void Drift_highlights_unreviewed_allow_rules_loosened_defaults_and_new_publishers()
    {
        var kept = new FirewallRule { Id = "kept", DisplayName = "Kept", Direction = RuleDirection.Outbound, Program = Flows.Browser };
        var baseline = DriftBaseline.Take([kept], Flows.AllowOut.Select(p => p with { DefaultOutboundAction = DefaultAction.Block }),
            [new BaselineApp(Flows.Browser, "Browser Corp", "Valid")], DateTime.UtcNow.AddDays(-7));
        var installerRule = new FirewallRule { Id = "{new}", DisplayName = "Installer added", Direction = RuleDirection.Outbound };
        var drift = DriftDetector.Compare(baseline, DriftBaseline.Take([kept, installerRule], Flows.AllowOut,
            [new BaselineApp(Flows.Browser, "Someone Else", "Valid")], DateTime.UtcNow), []);
        Assert.Contains(drift, d => d.Kind == DriftKind.RuleAdded && d.Highlight && d.RuleId == "{new}");
        Assert.Contains(drift, d => d.Kind == DriftKind.DefaultChanged && d.Highlight);
        Assert.Contains(drift, d => d.Kind == DriftKind.AppIdentityChanged && d.Highlight);
        Assert.True(drift[0].Highlight);
    }

    [Fact]
    public void Rules_broader_than_their_use_are_reported()
    {
        var rule = new FirewallRule { Id = "r", DisplayName = "Any port", Direction = RuleDirection.Outbound, Program = Flows.Browser, Protocol = IpProtocol.Tcp };
        var baseline = DriftBaseline.Take([rule], Flows.AllowOut, [], DateTime.UtcNow);
        var drift = DriftDetector.Compare(baseline, DriftBaseline.Take([rule], Flows.AllowOut, [], DateTime.UtcNow), [new RuleUseFacts("r", "Used", 10, null, false, null, [443], DetailTruncated: false)]);
        Assert.Contains(drift, d => d.Kind == DriftKind.RuleBroaderThanUse);
    }
}

public class ProjectPersistenceTests
{
    [Fact]
    public void The_project_round_trips_and_rejects_garbage()
    {
        var p = new RulesetProject
        {
            CreatedUtc = new DateTime(2026, 12, 22, 0, 0, 0, DateTimeKind.Utc),
            Decisions = new() { ["k"] = AppDecision.Allow },
            Selection = new RulesetSelection { Levels = new() { ["id"] = ScopeLevel.Strict }, Defaults = [new(FirewallProfiles.Public, RuleDirection.Outbound, DefaultAction.Block)] },
        };
        var back = RulesetProject.Parse(p.ToJson());
        Assert.Equal(AppDecision.Allow, back.Decisions["k"]);
        Assert.Equal(ScopeLevel.Strict, back.Selection.Levels["id"]);
        Assert.Throws<InvalidDataException>(() => RulesetProject.Parse("{not json"));
        var sel = RulesetProject.ParseSelection(RulesetProject.SelectionToJson(p.Selection));
        Assert.Single(sel.Defaults);
    }
}

public class DriftGapTests
{
    [Fact]
    public void Turning_the_firewall_off_removing_a_block_rule_and_a_copied_marker_are_highlighted()
    {
        var block = new FirewallRule { Id = "blk", DisplayName = "Block telemetry", Direction = RuleDirection.Outbound, Action = RuleAction.Block };
        var baseline = DriftBaseline.Take([block], Flows.AllowOut, [], DateTime.UtcNow);
        var fake = new RuleDraft { Id = RuleDraft.NewId(), DisplayName = "looks like ours", Program = Flows.Tool }.ToFirewallRule();
        var drift = DriftDetector.Compare(baseline, DriftBaseline.Take([fake], Flows.AllowOut.Select(p => p with { Enabled = GpoBool.False }), [], DateTime.UtcNow), []);
        Assert.Contains(drift, d => d.Kind == DriftKind.RuleRemoved && d.Highlight);
        Assert.Contains(drift, d => d.Kind == DriftKind.DefaultChanged && d.Highlight && d.Detail.Contains("turned off", StringComparison.Ordinal));
        Assert.Contains(drift, d => d.Kind == DriftKind.RuleAdded && d.Highlight && d.Detail.Contains("marker", StringComparison.Ordinal));
    }

    [Fact]
    public void An_unsigned_program_replaced_on_disk_is_highlighted()
    {
        var baseline = DriftBaseline.Take([], Flows.AllowOut, [new BaselineApp(Flows.Tool, null, "NotSigned", "aa")], DateTime.UtcNow);
        var drift = DriftDetector.Compare(baseline, DriftBaseline.Take([], Flows.AllowOut, [new BaselineApp(Flows.Tool, null, "NotSigned", "bb")], DateTime.UtcNow), []);
        Assert.Contains(drift, d => d.Kind == DriftKind.AppIdentityChanged && d.Highlight);
        // A hash that cannot be read now is not taken as "unchanged".
        var unreadable = DriftDetector.Compare(baseline, DriftBaseline.Take([], Flows.AllowOut, [new BaselineApp(Flows.Tool, null, "NotSigned", null)], DateTime.UtcNow), []);
        Assert.Contains(unreadable, d => d.Kind == DriftKind.AppIdentityChanged && d.Highlight);
    }
}

public class MarkerTrustTests
{
    [Fact]
    public void A_copied_marker_is_not_kept_as_ours()
    {
        var fake = new RuleDraft { Id = RuleDraft.NewId(), DisplayName = "fake", Program = Flows.Tool, Protocol = "TCP" }.ToFirewallRule() with { Direction = RuleDirection.Outbound };
        var recs = ExistingRuleAdvisor.Advise([fake], new Dictionary<string, RuleUseFacts> { [fake.Id] = new(fake.Id, "NoMatchingTraffic", 0, null, true, null) },
            new HashSet<string>(), Flows.AllowOut);
        Assert.Equal(ExistingAdvice.Disable, recs[0].Advice);
        Assert.Contains("marker", recs[0].Reason, StringComparison.Ordinal);
    }

    [Fact]
    public void A_set_cannot_touch_a_rule_it_removes()
    {
        var id = ProductInfo.Name + "-" + RuleDraft.NewId();
        var set = new ChangeSet { Id = RuleDraft.NewId(), Title = "t", CreatedUtc = DateTime.UtcNow, Operations = [ChangeOperation.Remove(id), ChangeOperation.Enable(id)] };
        Assert.Contains(ChangeSetValidator.Validate(set, new FirewallState([], Flows.AllowOut)), v => v.Contains("removed earlier", StringComparison.Ordinal));
    }
}

public class UnusableChoiceTests
{
    [Fact]
    public void A_script_host_with_many_destinations_is_never_recommended_an_unavailable_choice()
    {
        const string ps = @"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe";
        var flows = Enumerable.Range(1, 60).Select(i => new HistoryFlow(ps, null, RuleDirection.Outbound, 6,
            System.Net.IPAddress.Parse($"52.1.{i}.1"), 1000 + i, 50000, FirewallProfiles.Private)).ToList();
        var app = ApplicationReview.Build(flows, _ => null).Single();
        var rule = RulesetGenerator.Generate(app, flows).Rules.Single();
        var recommended = rule.Choice(rule.Recommended);
        Assert.True(recommended is { Available: true } || !rule.IncludedByDefault);
        var composed = RulesetComposer.Compose(new RulesetSelection { ApprovedApps = [app.Key] }, [rule], [], []);
        if (!rule.IncludedByDefault) Assert.Empty(composed.Plan.NewRules);
    }
}
