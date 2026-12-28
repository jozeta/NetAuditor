using System.Net;
using NetAuditor.Core.Builder;
using NetAuditor.Core.Changes;
using NetAuditor.Core.Dns;
using NetAuditor.Core.Firewall;
using NetAuditor.Core.Flows;
using NetAuditor.Core.Model;
using NetAuditor.Core.Planning;
using NetAuditor.Core.Processes;
using NetAuditor.Core.Reports;
using NetAuditor.Core.Ruleset;
using Hist = NetAuditor.Core.Tests.Ruleset.Flows;
using NetAuditor.Core.Usage;
using NetAuditor.Core.Views;

namespace NetAuditor.Core.Tests;

/// <summary>Defects found in the December 2026 review of the observation, evaluation and planning code.</summary>
public class CoreReviewTests
{
    private static readonly DateTime T0 = new(2026, 12, 22, 10, 0, 0, DateTimeKind.Utc);
    private static readonly IPAddress Ip = IPAddress.Parse("203.0.113.5");
    private const string Svchost = @"C:\Windows\System32\svchost.exe";

    private static FirewallProfileSettings[] Profiles(DefaultAction outbound) =>
        [.. Hist.AllowOut.Select(p => p with { DefaultOutboundAction = outbound })];

    private static FirewallRule AllowOut(string id) => new() { Id = id, DisplayName = id, Direction = RuleDirection.Outbound };

    // ---- flows, names, processes ----

    [Fact]
    public void A_flow_evicted_in_the_flush_that_reports_it_appears_once()
    {
        var aggregator = new FlowAggregator(new FlowAggregatorOptions { MaxActiveFlows = 5 });
        for (int i = 0; i < 20; i++)
            aggregator.Add(new ProcessKey(1, T0), new NetworkEvent(T0.AddSeconds(i), 1, NetworkEventKind.UdpSend,
                new FlowEndpoints(TransportProtocol.Udp, IPAddress.Parse("192.168.1.2"), 5000, Ip, 1000 + i), 1));
        var result = aggregator.Flush(T0.AddSeconds(21));
        Assert.Equal(15, result.Evicted);
        Assert.Equal(20, result.Changed.Select(f => f.FlowId).Distinct().Count());
        Assert.Equal(20, result.Changed.Count);
        Assert.Equal(15, result.Changed.Count(f => f.Closed));
    }

    [Fact]
    public void A_name_resolved_again_after_the_connection_is_still_known_for_it()
    {
        var dns = new DnsCorrelator();
        dns.Record(new DnsObservation(T0, 7, "a.example", [Ip]));
        dns.Record(new DnsObservation(T0.AddSeconds(30), 7, "a.example", [Ip]));
        Assert.Equal("a.example", dns.Lookup(Ip, 7, T0.AddMinutes(-1), T0.AddSeconds(1)).Display);
    }

    [Fact]
    public void An_answer_to_an_earlier_process_with_the_same_pid_is_not_this_process()
    {
        var dns = new DnsCorrelator();
        dns.Record(new DnsObservation(T0, 7, "old.example", [Ip]));
        Assert.Equal(HostnameSource.ObservedDnsOtherProcess, dns.Lookup(Ip, 7, T0.AddMinutes(1), T0.AddMinutes(2)).Source);
        // A self-reported answer must not label the later process at all.
        var forged = new DnsCorrelator();
        forged.Record(new DnsObservation(T0, 7, "forged.example", [Ip], FromSystemResolver: false));
        Assert.Equal(HostnameSource.Unknown, forged.Lookup(Ip, 7, T0.AddMinutes(1), T0.AddMinutes(2)).Source);
    }

    [Fact]
    public void An_exit_never_ends_a_process_that_started_later_and_missing_processes_are_ended()
    {
        var registry = new ProcessRegistry();
        registry.Register(new ProcessRecord { Key = new ProcessKey(9, T0.AddMinutes(5)) });
        registry.MarkExited(9, T0, T0.AddMinutes(1));
        Assert.Null(registry.Get(new ProcessKey(9, T0.AddMinutes(5)))!.ExitTimeUtc);

        registry.Register(new ProcessRecord { Key = new ProcessKey(10, T0) });
        Assert.Equal(1, registry.MarkMissingExited(new HashSet<int> { 9 }, T0.AddMinutes(10)));
        Assert.Equal(T0.AddMinutes(10), registry.Get(new ProcessKey(10, T0))!.ExitTimeUtc);
    }

    [Fact]
    public void Services_belong_to_a_process_instance_and_are_unknown_until_the_list_is_read()
    {
        var services = new ProcessServices();
        var first = new ProcessKey(20, T0);
        var reused = new ProcessKey(20, T0.AddMinutes(2));
        var list = new Dictionary<int, IReadOnlyList<string>> { [20] = ["BITS"] };
        services.Update(list, T0.AddMinutes(1), _ => first);

        Assert.Equal(["BITS"], services.Of(first, null, Svchost));
        Assert.Null(services.Of(reused, null, Svchost));                       // never the earlier process's service
        Assert.True(services.IsStaleFor(reused));
        Assert.Empty(services.Of(new ProcessKey(21, T0), null, @"C:\Apps\a.exe")!); // the list was read while it ran
        Assert.Null(services.Of(new ProcessKey(22, T0), null, Svchost));       // a service host always hosts something
        Assert.Null(services.Of(new ProcessKey(23, T0), T0.AddSeconds(5), @"C:\Apps\a.exe")); // ended before it was read
        Assert.Null(services.Of(ProcessKey.Unknown(20), null, null));
    }

    // ---- replaying the history ----

    [Fact]
    public void An_ambiguous_service_is_unknown_in_every_replay()
    {
        var flow = Hist.Out(Svchost, "203.0.113.5", 443, service: ServiceAttribution.AmbiguousPrefix + "RpcEptMapper, RpcSs");
        Assert.Null(flow.EvaluatedService);
        Assert.Null(Hist.Out(Svchost, "203.0.113.5", 443).EvaluatedService);
        Assert.Equal("", Hist.Out(Hist.Browser, "203.0.113.5", 443).EvaluatedService);

        // The collector says whether it knew: a program whose services could not be read is not "no service".
        Assert.Null((Hist.Out(Hist.Browser, "203.0.113.5", 443) with { ServiceKnown = false }).EvaluatedService);
        Assert.Equal("", (Hist.Out(Hist.Browser, "203.0.113.5", 443) with { ServiceKnown = true }).EvaluatedService);

        var rule = AllowOut("r") with { Service = "RpcSs" };
        var result = RulesetSimulator.Simulate([rule], Profiles(DefaultAction.Block), new RulesetPlan(), [flow], Hist.Env);
        Assert.Equal((0, 1), (result.BlockedNow, result.UnknownNow));
        var draft = new RuleDraft { Id = RuleDraft.NewId(), DisplayName = "d", Service = "RpcSs", Direction = RuleDirection.Outbound };
        var preview = DraftChecker.Preview(draft, [flow, Hist.Out(Hist.Browser, "203.0.113.5", 443)], Hist.Env);
        Assert.Equal((1, 0), (preview.Unknown, preview.Matched)); // the browser is not a service: a certain no
    }

    [Fact]
    public void The_simulation_leaves_out_ruleset_rules_that_applying_removes()
    {
        var draft = new RuleDraft { Id = RuleDraft.NewId(), DisplayName = "x", Program = Hist.Browser, Description = "Generated by the ruleset builder." };
        var live = draft.ToFirewallRule();
        Assert.True(LocalStepPlanner.IsRulesetRule(live));
        var step = LocalStepPlanner.Build(new RulesetPlan(), FirewallProfiles.Public, true, false, [live], T0);
        Assert.Contains(step.Operations, o => o.Kind == ChangeKind.RemoveCreatedRule);
        Assert.Empty(new RulesetPlan().ApplyTo([live]));
    }

    [Fact]
    public void A_planned_rule_that_was_disabled_is_enabled_again()
    {
        var draft = new RuleDraft { Id = RuleDraft.NewId(), DisplayName = "x", Program = Hist.Browser };
        var step = LocalStepPlanner.Build(new RulesetPlan { NewRules = [draft] }, FirewallProfiles.Public, true, false,
            [draft.ToFirewallRule() with { Enabled = false }], T0);
        Assert.Contains(step.Operations, o => o.Kind == ChangeKind.UpdateCreatedRule && o.Rule!.Enabled);
    }

    [Fact]
    public void A_rule_with_conditions_that_are_not_visible_is_never_advised_to_be_disabled()
    {
        FirewallRule[] rules =
        [
            AllowOut("store") with { Owner = "S-1-5-21-1-2-3-1001" },
            AllowOut("unread") with { Unreadable = UnreadableParts.Application },
            AllowOut("broad"),
        ];
        var advice = ExistingRuleAdvisor.Advise(rules, new Dictionary<string, RuleUseFacts>(), new HashSet<string>(), Hist.AllowOut).ToDictionary(a => a.RuleId);
        Assert.Equal(ExistingAdvice.Keep, advice["store"].Advice);
        Assert.Equal(ExistingAdvice.Keep, advice["unread"].Advice);
        Assert.Equal(ExistingAdvice.Disable, advice["broad"].Advice);
    }

    [Fact]
    public void A_strict_rule_without_an_observed_address_or_port_is_not_offered()
    {
        HistoryFlow[] flows = [Hist.Out(Hist.Browser, "203.0.113.5", 443) with { RemoteAddress = null }];
        var app = ApplicationReview.Build(flows, _ => null)[0];
        var rule = Assert.Single(RulesetGenerator.Generate(app, flows).Rules);
        Assert.False(rule.Choice(ScopeLevel.Strict)!.Available);
        Assert.Equal(ScopeLevel.Balanced, rule.Recommended);
    }

    [Fact]
    public void An_allowed_application_without_rules_is_mentioned()
    {
        var plan = RulesetComposer.Compose(new RulesetSelection { ApprovedApps = ["gone"] }, [], [], []);
        Assert.Contains(plan.Notes, n => n.StartsWith("1 allowed application", StringComparison.Ordinal));
    }

    // ---- evaluation ----

    [Fact]
    public void An_interface_excluded_from_the_firewall_is_not_filtered()
    {
        var evaluator = new RuleEvaluator([], Profiles(DefaultAction.Block).Select(p => p with { DisabledInterfaceAliases = ["Ethernet"] }), Hist.Env);
        var q = new FlowQuery { Direction = RuleDirection.Outbound, Profile = FirewallProfiles.Public, Protocol = 6, RemoteAddress = Ip, RemotePort = 443 };
        Assert.Equal(Decision.Allow, evaluator.Evaluate(q with { InterfaceAlias = "ethernet" }).Decision);
        Assert.Equal(Decision.Block, evaluator.Evaluate(q with { InterfaceAlias = "Wi-Fi" }).Decision);
        Assert.Equal(Decision.Unknown, evaluator.Evaluate(q).Decision);
    }

    [Fact]
    public void Rules_for_different_kinds_of_identity_overlap_only_possibly()
    {
        static RuleShape Shape(FirewallRule r) => RuleShape.Of(r, Hist.Env);
        var program = AllowOut("a") with { Program = Hist.Browser };
        var service = AllowOut("b") with { Service = "Spooler", Action = RuleAction.Block };
        Assert.Equal(Match.Unknown, RuleRelations.Overlaps(Shape(program), Shape(service)));
        Assert.Equal(Match.Yes, RuleRelations.Overlaps(Shape(program), Shape(AllowOut("c"))));
        Assert.Equal(Match.Yes, RuleRelations.Overlaps(Shape(program), Shape(program with { Service = "Spooler" })));
    }

    [Fact]
    public void A_policy_that_only_turns_the_firewall_on_is_management()
    {
        FirewallProfileSettings p = Hist.AllowOut[0];
        var snapshot = new FirewallSnapshot
        {
            ReadAt = T0, Profiles = [p with { AllowInboundRules = GpoBool.False }], LocalProfiles = [p], GroupPolicyProfiles = [new() { Profile = p.Profile }],
        };
        Assert.True(ManagementDetector.Detect(snapshot).IsManaged);
    }

    // ---- central package ----

    [Fact]
    public void A_package_that_ignores_local_rules_brings_its_own_dhcp_and_dns()
    {
        CentralPackage Build(bool ignore) => CentralPackageBuilder.Build(new RulesetPlan { EnableRuleIds = ["CoreNet-DHCP-Out"] }, CentralTarget.Intune,
            ManagementChannel.ForIntune(), FirewallProfiles.Public, true, false, ignore, "t", T0);
        var package = Build(true);
        Assert.Contains(package.Rules, r => r.Service == "Dhcp" && r.Direction == RuleDirection.Outbound && r.RemotePorts.Contains("67"));
        Assert.Contains(package.Rules, r => r.Service == "Dnscache" && r.Protocol == "UDP" && r.RemotePorts.Contains("53"));
        Assert.Equal(package.Rules.Length, package.Rules.Select(r => r.Id).Distinct().Count());
        Assert.All(package.Rules, r => Assert.DoesNotContain(RuleDraftValidator.Validate(r), x => x.IsError));
        Assert.DoesNotContain(Build(false).Rules, r => r.Service == "Dhcp");
        Assert.Contains(Build(false).Notes, n => n.Contains("CoreNet-DHCP-Out", StringComparison.Ordinal));
    }

    [Fact]
    public void A_block_rule_for_every_service_conflicts_with_the_management_channel()
    {
        var channel = ManagementChannel.ForIntune().Single(c => c.Draft.Service == "WpnService").Draft;
        var present = channel.ToFirewallRule() with { Origin = RuleOrigin.Mdm };
        var block = AllowOut("b") with { Action = RuleAction.Block, Service = "*" };
        Assert.False(PackageVerifier.Verify([channel], new HashSet<string> { channel.Id }, [present, block], Hist.Env).ReadyForB);
    }

    // ---- input ----

    [Theory]
    [InlineData("192.168.1")]
    [InlineData("192.168.1/24")]
    [InlineData("192.168.010.1")]
    [InlineData("0x0a.0.0.1")]
    public void Ipv4_text_that_windows_and_net_read_differently_is_refused(string text) =>
        Assert.Throws<FormatException>(() => AddressSet.Parse([text]));

    [Fact]
    public void Drafts_refuse_blank_entries_unknown_port_words_and_padded_paths()
    {
        var ok = new RuleDraft { Id = RuleDraft.NewId(), DisplayName = "d", Program = Svchost, Service = "BITS", Protocol = "TCP", LocalPorts = ["RPC"], RemoteAddresses = ["10.0.0.1"] };
        Assert.DoesNotContain(RuleDraftValidator.Validate(ok), p => p.IsError);
        Assert.Contains(RuleDraftValidator.Validate(ok with { RemoteAddresses = [" "] }), p => p.IsError);
        Assert.Contains(RuleDraftValidator.Validate(ok with { RemoteAddresses = ["10.0.0.1", "Any"] }), p => p.IsError);
        Assert.Contains(RuleDraftValidator.Validate(ok with { LocalPorts = ["banana"] }), p => p.IsError);
        Assert.Contains(RuleDraftValidator.Validate(ok with { Program = Svchost + " ", Service = null }), p => p.IsError);
        Assert.Contains(RuleDraftValidator.Validate(ok with { Program = Svchost + ".", Service = null }), p => p.IsError);
    }

    [Theory]
    [InlineData("")]
    [InlineData("ANY")]
    public void A_blank_builder_destination_is_not_everywhere(string destination)
    {
        var rule = new BuilderRule { Id = RuleDraft.NewId(), AppKey = "k", AppLabel = "x", Program = Hist.Browser, Scope = BuilderScope.Destinations, Destinations = [destination] };
        Assert.Contains(BuilderPlanner.Validate(rule), p => p.IsError);
    }

    [Fact]
    public void A_bare_ipv6_address_is_a_search_text()
    {
        var q = ConnectionQuery.Parse("2001:db8::1");
        Assert.Empty(q.Errors);
        Assert.False(q.IsEmpty);
    }

    [Fact]
    public void Inbound_connections_are_not_described_as_destinations()
    {
        var activity = new AppActivity
        {
            ProgramPath = @"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe",
            Connections = [new ActivityConnection(IPAddress.Parse("8.8.8.8"), 51514, T0, true, null, Inbound: true)],
        };
        Assert.Empty(ReviewHighlighter.Find(activity));
    }

    [Fact]
    public void Characters_drawn_as_nothing_are_written_out()
    {
        foreach (var (text, code) in new[] { ("\u3164", "3164"), ("\u2060", "2060"), ("\u00AD", "00AD"), ("\u2800", "2800"), ("\U000E0041", "E0041"), ("\u00A0", "00A0"), ("\uD800", "D800") })
            Assert.Equal($"a[U+{code}]b", ChangeDescriber.Visible("a" + text + "b"));
        Assert.Equal("Å 漢 😀", ChangeDescriber.Visible("Å 漢 😀"));
    }

    // ---- redaction ----

    [Fact]
    public void Redaction_covers_entra_sids_and_account_names_with_spaces()
    {
        var r = new Redactor(RedactionOptions.All, "PC-1", ["Anna Berg", "anna"], ["CONTOSO"]);
        Assert.Equal("[sid]", r.Text("S-1-12-1-1234567890-1234567890-1234567890-1234567890"));
        Assert.Equal(@"[domain]\[user] ran it", r.Text(@"CONTOSO\Anna Berg ran it"));
        Assert.Equal("Joanna and Hannaberg", r.Text("Joanna and Hannaberg")); // both ends of every name are checked
        Assert.Equal("by [user]", r.Text("by anna"));
    }
}
