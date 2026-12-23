using System.Net;
using NetAuditor.Core.Firewall;

namespace NetAuditor.Core.Tests.Firewall;

public class RuleEvaluatorTests
{
    internal static readonly Func<string, string?> Env = name => name.ToUpperInvariant() switch
    {
        "SYSTEMROOT" => @"C:\Windows",
        "PROGRAMFILES" => @"C:\Program Files",
        _ => null,
    };

    internal static FirewallProfileSettings Profile(FirewallProfiles p, DefaultAction inbound = DefaultAction.Block, DefaultAction outbound = DefaultAction.Allow,
        GpoBool enabled = GpoBool.True, GpoBool allowLocal = GpoBool.True, GpoBool allowInbound = GpoBool.True) =>
        new() { Profile = p, Enabled = enabled, DefaultInboundAction = inbound, DefaultOutboundAction = outbound, AllowLocalFirewallRules = allowLocal, AllowInboundRules = allowInbound };

    internal static FirewallProfileSettings[] AllProfiles(DefaultAction inbound = DefaultAction.Block, DefaultAction outbound = DefaultAction.Allow) =>
        [Profile(FirewallProfiles.Domain, inbound, outbound), Profile(FirewallProfiles.Private, inbound, outbound), Profile(FirewallProfiles.Public, inbound, outbound)];

    internal static FirewallRule Rule(string id, RuleAction action = RuleAction.Allow, RuleDirection direction = RuleDirection.Inbound,
        string? program = null, string ports = "Any", string remote = "Any", string protocol = "TCP", FirewallProfiles profiles = FirewallProfiles.All,
        RuleOrigin origin = RuleOrigin.Local, bool enabled = true, string? service = null) => new()
        {
            Id = id, DisplayName = id, Action = action, Direction = direction, Program = program, Protocol = IpProtocol.Parse(protocol),
            LocalPorts = PortSet.Parse([ports]), RemoteAddresses = AddressSet.Parse([remote]), Profiles = profiles, Origin = origin,
            Enabled = enabled, Service = service,
        };

    private static FlowQuery Inbound(int port, string remote = "203.0.113.5", string? program = @"C:\Program Files\App\app.exe", FirewallProfiles profile = FirewallProfiles.Public) => new()
    {
        Direction = RuleDirection.Inbound, Profile = profile, Protocol = 6, LocalPort = port, RemotePort = 50000,
        LocalAddress = IPAddress.Parse("192.168.1.10"), RemoteAddress = IPAddress.Parse(remote), ProgramPath = program,
    };

    private static RuleEvaluator Evaluator(IEnumerable<FirewallRule> rules, FirewallProfileSettings[]? profiles = null) =>
        new(rules, profiles ?? AllProfiles(), Env);

    [Fact]
    public void Block_rule_beats_allow_rule()
    {
        var v = Evaluator([Rule("allow"), Rule("block", RuleAction.Block, ports: "445")]).Evaluate(Inbound(445));
        Assert.Equal((Decision.Block, EvaluationBasis.Evaluated), (v.Decision, v.Basis));
        Assert.Equal(["block"], v.DecidingRules.Select(r => r.Id));
    }

    [Fact]
    public void Allow_rule_beats_default_block()
    {
        var v = Evaluator([Rule("web", ports: "443")]).Evaluate(Inbound(443));
        Assert.Equal((Decision.Allow, EvaluationBasis.Evaluated), (v.Decision, v.Basis));
    }

    [Fact]
    public void No_rule_falls_back_to_the_profile_default()
    {
        Assert.Equal(Decision.Block, Evaluator([]).Evaluate(Inbound(80)).Decision);
        var outbound = Inbound(80) with { Direction = RuleDirection.Outbound };
        Assert.Equal(Decision.Allow, Evaluator([]).Evaluate(outbound).Decision);
        Assert.Equal(Decision.Block, Evaluator([], AllProfiles(outbound: DefaultAction.Block)).Evaluate(outbound).Decision);
    }

    [Fact]
    public void Authenticated_bypass_is_unknown_without_ipsec_evidence()
    {
        var v = Evaluator([Rule("bypass", RuleAction.AllowBypass), Rule("block", RuleAction.Block)]).Evaluate(Inbound(80));
        Assert.Equal((Decision.Unknown, EvaluationBasis.Unknown), (v.Decision, v.Basis));
    }

    [Fact]
    public void Program_condition_compares_expanded_paths_case_insensitively()
    {
        var rule = Rule("svc", program: @"%SystemRoot%\system32\SVCHOST.exe");
        var e = Evaluator([rule]);
        Assert.Equal(Decision.Allow, e.Evaluate(Inbound(80, program: @"C:\Windows\System32\svchost.exe")).Decision);
        Assert.Equal(Decision.Block, e.Evaluate(Inbound(80, program: @"C:\evil\svchost.exe")).Decision);
    }

    [Fact]
    public void Unknown_program_makes_a_program_rule_unknown_not_a_guess()
    {
        var v = Evaluator([Rule("app", program: @"C:\Program Files\App\app.exe")]).Evaluate(Inbound(80, program: null));
        Assert.Equal(Decision.Unknown, v.Decision);
        Assert.Contains(v.CandidateRules, r => r.Id == "app");
    }

    [Fact]
    public void Unknown_block_with_default_block_is_still_block()
    {
        // Whether or not the keyword block matches, the result is Block: the default is Block too.
        var v = Evaluator([Rule("maybe", RuleAction.Block, remote: "LocalSubnet")]).Evaluate(Inbound(80));
        Assert.Equal((Decision.Block, EvaluationBasis.Evaluated), (v.Decision, v.Basis));
    }

    [Fact]
    public void Unknown_block_with_matching_allow_is_unknown()
    {
        var v = Evaluator([Rule("allow"), Rule("maybe", RuleAction.Block, remote: "LocalSubnet")]).Evaluate(Inbound(80));
        Assert.Equal(Decision.Unknown, v.Decision);
    }

    [Fact]
    public void Disabled_rules_and_other_profiles_do_not_match()
    {
        var e = Evaluator([Rule("off", enabled: false), Rule("private", profiles: FirewallProfiles.Private)]);
        Assert.Equal(Decision.Block, e.Evaluate(Inbound(80, profile: FirewallProfiles.Public)).Decision);
        Assert.Equal(Decision.Allow, e.Evaluate(Inbound(80, profile: FirewallProfiles.Private)).Decision);
    }

    [Fact]
    public void Local_rules_are_ignored_when_policy_disables_local_merging()
    {
        FirewallProfileSettings[] noMerge = [Profile(FirewallProfiles.Domain, allowLocal: GpoBool.False), Profile(FirewallProfiles.Private, allowLocal: GpoBool.False), Profile(FirewallProfiles.Public, allowLocal: GpoBool.False)];
        var e = Evaluator([Rule("local"), Rule("gpo", origin: RuleOrigin.GroupPolicy, ports: "22")], noMerge);
        Assert.Equal(Decision.Block, e.Evaluate(Inbound(80)).Decision);
        Assert.Equal(Decision.Allow, e.Evaluate(Inbound(22)).Decision);
    }

    [Fact]
    public void Firewall_off_allows_everything()
    {
        FirewallProfileSettings[] off = [Profile(FirewallProfiles.Domain), Profile(FirewallProfiles.Private), Profile(FirewallProfiles.Public, enabled: GpoBool.False)];
        var v = Evaluator([Rule("block", RuleAction.Block)], off).Evaluate(Inbound(80));
        Assert.Equal(Decision.Allow, v.Decision);
        Assert.Contains(v.Reasons, r => r.Contains("off", StringComparison.OrdinalIgnoreCase));
    }

    [Fact]
    public void Shields_up_ignores_inbound_allow_rules()
    {
        FirewallProfileSettings[] shields = [Profile(FirewallProfiles.Domain), Profile(FirewallProfiles.Private), Profile(FirewallProfiles.Public, allowInbound: GpoBool.False)];
        Assert.Equal(Decision.Block, Evaluator([Rule("allow")], shields).Evaluate(Inbound(80)).Decision);
    }

    [Fact]
    public void Ports_are_ignored_for_protocols_without_ports()
    {
        var icmp = Rule("ping", protocol: "ICMPv4");
        var q = Inbound(0) with { Protocol = 1 };
        Assert.Equal(Decision.Allow, Evaluator([icmp]).Evaluate(q).Decision);
        Assert.Equal(Decision.Block, Evaluator([icmp]).Evaluate(Inbound(80)).Decision); // TCP does not match ICMPv4
    }

    [Fact]
    public void Service_conditions()
    {
        var anyService = Rule("anysvc", service: "*");
        var dnscache = Rule("dns", service: "Dnscache", ports: "53");
        var e = Evaluator([anyService, dnscache]);
        Assert.Equal(Decision.Block, e.Evaluate(Inbound(80) with { ServiceName = "" }).Decision);        // not a service
        Assert.Equal(Decision.Allow, e.Evaluate(Inbound(80) with { ServiceName = "Spooler" }).Decision);  // any service
        Assert.Equal(Decision.Unknown, e.Evaluate(Inbound(80) with { ServiceName = null }).Decision);    // unknown
    }

    [Fact]
    public void A_rule_for_another_service_in_the_same_process_is_undecided()
    {
        var e = Evaluator([Rule("rpc", service: "RpcSs", ports: "135")]);
        var q = Inbound(135) with { ServiceName = "RpcEptMapper", HostedServices = ["RpcEptMapper", "RpcSs"] };
        Assert.Equal(Decision.Unknown, e.Evaluate(q).Decision);
        Assert.Equal(Decision.Allow, e.Evaluate(q with { ServiceName = "RpcSs" }).Decision);
        Assert.Equal(Decision.Block, e.Evaluate(q with { HostedServices = ["RpcEptMapper", "Other"] }).Decision); // RpcSs is elsewhere
    }

    [Fact]
    public void Unreadable_conditions_are_unknown()
    {
        var rule = Rule("hidden", ports: "80") with { Unreadable = UnreadableParts.PortsAndProtocol };
        Assert.Equal(Decision.Unknown, Evaluator([rule]).Evaluate(Inbound(81)).Decision);
    }

    [Fact]
    public void Undecided_bypass_rule_makes_a_block_unknown()
    {
        var bypass = Rule("bypass", RuleAction.AllowBypass) with { SecurityConditions = ["OverrideBlockRules"] };
        Assert.Equal(Decision.Unknown, Evaluator([bypass, Rule("block", RuleAction.Block)]).Evaluate(Inbound(80)).Decision);
        Assert.Equal(Decision.Unknown, Evaluator([bypass]).Evaluate(Inbound(80)).Decision); // default block, bypass may allow
    }

    [Fact]
    public void Block_all_inbound_wins_over_a_default_inbound_allow()
    {
        FirewallProfileSettings[] p = [Profile(FirewallProfiles.Domain), Profile(FirewallProfiles.Private),
            Profile(FirewallProfiles.Public, inbound: DefaultAction.Allow, allowInbound: GpoBool.False)];
        Assert.Equal((Decision.Block, EvaluationBasis.Evaluated), (Evaluator([], p).Evaluate(Inbound(80)).Decision, Evaluator([], p).Evaluate(Inbound(80)).Basis));
    }

    [Theory]
    [InlineData(@"%UnknownVar%\app.exe")]
    [InlineData(@"C:\PROGRA~1\App\app.exe")]
    [InlineData(@"..\..\app.exe")]
    public void Unresolved_rule_paths_are_unknown_never_no(string program)
    {
        var v = Evaluator([Rule("r", program: program)]).Evaluate(Inbound(80, program: @"C:\Program Files\App\app.exe"));
        Assert.Equal(Decision.Unknown, v.Decision);
    }

    [Fact]
    public void Dot_segments_are_resolved_lexically()
    {
        var v = Evaluator([Rule("r", program: @"C:\Program Files\Other\..\App\.\app.exe")]).Evaluate(Inbound(80, program: @"C:\Program Files\App\app.exe"));
        Assert.Equal(Decision.Allow, v.Decision);
    }

    [Fact]
    public void Service_environment_leaves_per_user_paths_unknown()
    {
        Func<string, string?> serviceEnv = n => n.ToUpperInvariant() switch
        {
            "LOCALAPPDATA" => @"C:\Windows\system32\config\systemprofile\AppData\Local",
            "SYSTEMROOT" => @"C:\Windows",
            _ => null,
        };
        var rule = Rule("user-app", program: @"%LOCALAPPDATA%\App\app.exe", ports: "443");
        var query = Inbound(443, program: @"C:\Users\a\AppData\Local\App\app.exe");
        Assert.Equal(Decision.Block, new RuleEvaluator([rule], AllProfiles(), serviceEnv).Evaluate(query).Decision); // the trap
        var safe = new RuleEvaluator([rule], AllProfiles(), ProgramPaths.WithoutPerUserVariables(serviceEnv)).Evaluate(query);
        Assert.Equal(Decision.Unknown, safe.Decision);
    }
}
