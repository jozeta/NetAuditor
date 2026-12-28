using System.Diagnostics;
using System.Net;
using NetAuditor.Core.Assessment;
using NetAuditor.Core.Firewall;
using static NetAuditor.Core.Tests.Firewall.RuleEvaluatorTests;

namespace NetAuditor.Core.Tests.Assessment;

public class CheckTests
{
    private static FirewallProfileSettings Good(FirewallProfiles p) => new()
    {
        Profile = p, Enabled = GpoBool.True, DefaultInboundAction = DefaultAction.Block, DefaultOutboundAction = DefaultAction.Block,
        AllowLocalFirewallRules = GpoBool.True, LogBlocked = GpoBool.True, LogMaxSizeKilobytes = 32_768, NotifyOnListen = GpoBool.False,
    };

    private static FirewallSnapshot Snapshot(IEnumerable<FirewallRule>? rules = null, Func<FirewallProfileSettings, FirewallProfileSettings>? change = null,
        ConnectionProfile[]? connections = null)
    {
        FirewallProfileSettings[] profiles = [.. new[] { FirewallProfiles.Domain, FirewallProfiles.Private, FirewallProfiles.Public }.Select(Good).Select(change ?? (p => p))];
        return new FirewallSnapshot
        {
            ReadAt = DateTimeOffset.UnixEpoch, Elevated = true, Rules = [.. rules ?? []], Profiles = [.. profiles], LocalProfiles = [.. profiles],
            GroupPolicyProfiles = [.. profiles.Select(p => new FirewallProfileSettings { Profile = p.Profile })],
            Connections = [.. connections ?? [new ConnectionProfile("Ethernet", 1, "Home", FirewallProfiles.Public)]],
            FirewallService = new ServiceState("mpssvc", "Running", "Auto"), FilteringEngineService = new ServiceState("BFE", "Running", "Auto"),
            ThirdPartyFirewalls = [],
            Evidence = new PolicyEvidence { GroupPolicyFirewallKeyHasValues = false, DomainJoined = false },
        };
    }

    private static List<Finding> Run(ICheck check, FirewallSnapshot snapshot, IFileFacts? files = null, IReadOnlyList<ListeningEndpoint>? listeners = null) =>
        [.. check.Run(new AssessmentContext(snapshot, Env, files, listeners))];

    private sealed class Facts(Dictionary<string, FileFacts> map) : IFileFacts
    {
        public FileFacts? Lookup(string path) => map.GetValueOrDefault(path);
    }

    [Fact]
    public void A_hardened_configuration_has_no_findings()
    {
        var result = Assessor.Assess(new AssessmentContext(Snapshot(), Env));
        Assert.Empty(result.CheckErrors);
        Assert.Empty(result.Findings);
        Assert.Equal(100, result.Score.Value);
    }

    [Fact]
    public void CFG01_firewall_off_is_critical_on_the_profile_in_use()
    {
        var f = Run(new FirewallOffCheck(), Snapshot(change: p => p.Profile == FirewallProfiles.Public ? p with { Enabled = GpoBool.False } : p));
        var finding = Assert.Single(f);
        Assert.Equal(Severity.Critical, finding.Severity);
        Assert.Contains(finding.Frameworks, r => r.Id == "9.3.1" && r.Version == "5.1.1");
        Assert.Contains(finding.Frameworks, r => r.Id == "T1686.003");
        Assert.Empty(Run(new FirewallOffCheck(), Snapshot()));
    }

    [Fact]
    public void CFG01_firewall_off_with_a_registered_third_party_firewall_is_medium()
    {
        var s = Snapshot(change: p => p with { Enabled = GpoBool.False }) with { ThirdPartyFirewalls = [new SecurityProduct("Other FW", 0x61100, true)] };
        Assert.All(Run(new FirewallOffCheck(), s), f => Assert.Equal(Severity.Medium, f.Severity));
    }

    [Fact]
    public void CFG02_default_inbound_allow_but_not_when_all_inbound_is_blocked()
    {
        Assert.Equal(3, Run(new DefaultInboundAllowCheck(), Snapshot(change: p => p with { DefaultInboundAction = DefaultAction.Allow })).Count);
        Assert.Empty(Run(new DefaultInboundAllowCheck(), Snapshot(change: p => p with { DefaultInboundAction = DefaultAction.Allow, AllowInboundRules = GpoBool.False })));
    }

    [Fact]
    public void CFG03_and_CFG04_logging()
    {
        var f = Run(new LoggingCheck(), Snapshot(change: p => p with { LogBlocked = GpoBool.NotConfigured, LogMaxSizeKilobytes = null }));
        Assert.Equal(["CFG-03", "CFG-04"], f.Select(x => x.CheckId));
        Assert.Contains(f[1].Evidence, e => e.Contains("Windows default 4,096", StringComparison.Ordinal));
        Assert.Empty(Run(new LoggingCheck(), Snapshot()));
    }

    [Fact]
    public void CFG05_private_network_is_a_question_not_a_verdict()
    {
        var f = Assert.Single(Run(new PrivateNetworkCheck(), Snapshot(connections: [new ConnectionProfile("Wi-Fi", 2, "Cafe", FirewallProfiles.Private)])));
        Assert.Equal(Confidence.Unknown, f.Confidence);
        Assert.Empty(Run(new PrivateNetworkCheck(), Snapshot()));
    }

    [Fact]
    public void CFG06_outbound_allow_is_informational_and_never_a_cis_failure()
    {
        var f = Assert.Single(Run(new DefaultOutboundAllowCheck(), Snapshot(change: p => p with { DefaultOutboundAction = DefaultAction.NotConfigured })));
        Assert.Equal(Severity.Informational, f.Severity);
        Assert.DoesNotContain(f.Frameworks, r => r.Framework == Frameworks.CisBenchmark);
    }

    [Fact]
    public void CFG07_local_rules_ignored_counts_affected_rules()
    {
        var s = Snapshot([Rule("local"), Rule("gpo", origin: RuleOrigin.GroupPolicy)], p => p.Profile == FirewallProfiles.Public ? p with { AllowLocalFirewallRules = GpoBool.False } : p);
        var f = Assert.Single(Run(new LocalRulesIgnoredCheck(), s));
        Assert.Equal((Severity.Medium, "local"), (f.Severity, Assert.Single(f.RuleIds)));
        Assert.Contains(f.Frameworks, r => r.Title.Contains("not a failure", StringComparison.Ordinal));
    }

    [Fact]
    public void CFG08_notifications_default_on()
    {
        Assert.Single(Run(new NotificationsCheck(), Snapshot(change: p => p with { NotifyOnListen = GpoBool.NotConfigured })));
        Assert.Empty(Run(new NotificationsCheck(), Snapshot()));
    }

    [Fact]
    public void CFG09_stopped_or_unreadable_service()
    {
        Assert.Equal(Severity.Critical, Assert.Single(Run(new FirewallServiceCheck(), Snapshot() with { FirewallService = new ServiceState("mpssvc", "Stopped", "Disabled") })).Severity);
        Assert.Equal(Confidence.Unknown, Assert.Single(Run(new FirewallServiceCheck(), Snapshot() with { FilteringEngineService = null })).Confidence);
    }

    [Fact]
    public void CFG10_and_CFG11_third_party_and_conflict()
    {
        Assert.Single(Run(new ThirdPartyFirewallCheck(), Snapshot() with { ThirdPartyFirewalls = [new SecurityProduct("X", 0, false)] }));
        var mixed = Snapshot([Rule("g", origin: RuleOrigin.GroupPolicy), Rule("m", origin: RuleOrigin.Mdm)]);
        Assert.Single(Run(new ManagementConflictCheck(), mixed));
        Assert.Empty(Run(new ManagementConflictCheck(), Snapshot()));
    }

    [Fact]
    public void RUL01_any_any_any_on_public_is_high_and_narrow_rules_pass()
    {
        var f = Assert.Single(Run(new BroadInboundAllowCheck(), Snapshot([Rule("open", protocol: "Any"), Rule("narrow", ports: "8080", remote: "LocalSubnet")])));
        Assert.Equal((Severity.High, "open"), (f.Severity, f.RuleIds.Single()));
    }

    [Fact]
    public void RUL01_program_rule_is_weighted_by_listening_state()
    {
        var rule = Rule("app", program: @"C:\Program Files\App\app.exe", profiles: FirewallProfiles.Public);
        Assert.Equal(Severity.Low, Assert.Single(Run(new BroadInboundAllowCheck(), Snapshot([rule]))).Severity);
        var listener = new ListeningEndpoint(6, 5000, IPAddress.Any, 42, @"C:\Program Files\App\app.exe", "");
        Assert.Equal(Severity.Medium, Assert.Single(Run(new BroadInboundAllowCheck(), Snapshot([rule]), listeners: [listener])).Severity);
    }

    [Fact]
    public void RUL01_unreadable_scope_is_reported_once_as_unknown()
    {
        var f = Assert.Single(Run(new BroadInboundAllowCheck(), Snapshot([Rule("a") with { Unreadable = UnreadableParts.Addresses }, Rule("b") with { Unreadable = UnreadableParts.PortsAndProtocol }])));
        Assert.Equal((Confidence.Unknown, 2), (f.Confidence, f.RuleIds.Length));
    }

    [Fact]
    public void RUL02_rdp_from_any_address_on_public()
    {
        var f = Assert.Single(Run(new RemoteAdminExposureCheck(), Snapshot([Rule("rdp", ports: "3389")])));
        Assert.Equal(Severity.High, f.Severity);
        Assert.Contains(f.Frameworks, r => r.Id == "T1021.001");
        // Limited to the local subnet on Private only: not reported.
        Assert.Empty(Run(new RemoteAdminExposureCheck(), Snapshot([Rule("rdp", ports: "3389", remote: "LocalSubnet", profiles: FirewallProfiles.Private)])));
        // Any port for one program is not "remote administration".
        Assert.Empty(Run(new RemoteAdminExposureCheck(), Snapshot([Rule("app", program: @"C:\x.exe")])));
    }

    [Fact]
    public void RUL03_to_RUL05_and_RUL10_use_file_facts()
    {
        var rules = new[]
        {
            Rule("profile", program: @"C:\Users\ann\AppData\Local\App\app.exe", remote: "10.0.0.1"),
            Rule("missing", program: @"C:\Program Files\Gone\gone.exe", remote: "10.0.0.1"),
            Rule("unsigned", program: @"C:\Program Files\U\u.exe", remote: "10.0.0.1"),
            Rule("versioned", program: @"C:\Program Files\Tool\1.2.3\tool.exe", remote: "10.0.0.1"),
        };
        var facts = new Facts(new()
        {
            [@"C:\Users\ann\AppData\Local\App\app.exe"] = new FileFacts(true, null, FileSignature.Valid, null),
            [@"C:\Program Files\Gone\gone.exe"] = new FileFacts(false, false, FileSignature.Unknown, null),
            [@"C:\Program Files\U\u.exe"] = new FileFacts(true, false, FileSignature.NotSigned, null),
            [@"C:\Program Files\Tool\1.2.3\tool.exe"] = new FileFacts(true, false, FileSignature.Valid, null),
        });
        var f = Run(new ProgramPathChecks(), Snapshot(rules), facts);
        Assert.Equal(["RUL-03", "RUL-04", "RUL-05", "RUL-10"], f.Select(x => x.CheckId).Order());
        Assert.Equal("profile", f.Single(x => x.CheckId == "RUL-03").RuleIds.Single());
    }

    [Fact]
    public void RUL06_script_host_inbound_is_high_outbound_depends_on_default()
    {
        var inbound = Assert.Single(Run(new ScriptHostCheck(), Snapshot([Rule("ps", program: @"%SystemRoot%\System32\WindowsPowerShell\v1.0\powershell.exe")])));
        Assert.Equal(Severity.High, inbound.Severity);
        Assert.Contains(inbound.Frameworks, r => r.Id == "T1059.001");
        var outRule = Rule("cu", program: @"C:\Windows\System32\certutil.exe", direction: RuleDirection.Outbound);
        Assert.Equal(Severity.Medium, Assert.Single(Run(new ScriptHostCheck(), Snapshot([outRule]))).Severity);
        Assert.Equal(Severity.Low, Assert.Single(Run(new ScriptHostCheck(), Snapshot([outRule], p => p with { DefaultOutboundAction = DefaultAction.Allow }))).Severity);
        Assert.Empty(Run(new ScriptHostCheck(), Snapshot([Rule("ps", program: @"C:\Windows\powershell.exe", remote: "10.0.0.5")])));
    }

    [Fact]
    public void RUL07_edge_traversal()
    {
        Assert.Equal(Severity.Medium, Assert.Single(Run(new EdgeTraversalCheck(), Snapshot([Rule("e") with { EdgeTraversal = EdgeTraversal.Allow }]))).Severity);
        Assert.Empty(Run(new EdgeTraversalCheck(), Snapshot([Rule("e")])));
    }

    [Fact]
    public void RUL08_and_RUL09_come_from_proven_relations()
    {
        var f = Run(new RuleRelationChecks(), Snapshot([Rule("narrow", ports: "443"), Rule("broad", ports: "1-1024"), Rule("blocked", ports: "445"), Rule("block", RuleAction.Block, ports: "445")]));
        Assert.Contains(f, x => x.CheckId == "RUL-08" && x.RuleIds[0] == "narrow");
        Assert.Contains(f, x => x.CheckId == "RUL-09" && x.RuleIds[0] == "blocked" && x.Groups.HasFlag(FindingGroups.Broken));
    }

    [Fact]
    public void Managed_computers_get_an_admin_package_remediation()
    {
        var s = Snapshot([Rule("g", origin: RuleOrigin.GroupPolicy)], p => p with { DefaultInboundAction = DefaultAction.Allow });
        Assert.All(Run(new DefaultInboundAllowCheck(), s), f => Assert.Contains("administrator", f.Remediation, StringComparison.Ordinal));
    }

    [Fact]
    public void Score_shows_its_calculation()
    {
        var score = Assessor.ComputeScore([
            new Finding { CheckId = "A", Title = "a", Severity = Severity.High, Impact = "", RootCause = "", Remediation = "" },
            new Finding { CheckId = "B", Title = "b", Severity = Severity.Medium, Confidence = Confidence.Unknown, Impact = "", RootCause = "", Remediation = "" },
            new Finding { CheckId = "C", Title = "c", Severity = Severity.Informational, Impact = "", RootCause = "", Remediation = "" },
        ]);
        Assert.Equal(88, score.Value);
        Assert.Contains("100 − 12 = 88", score.Calculation);
    }

    private static Finding Scored(string id, Severity severity) => new() { CheckId = id, Title = id, Severity = severity, Impact = "", RootCause = "", Remediation = "" };

    [Fact]
    public void Many_findings_of_one_kind_cost_at_most_twice_the_first()
    {
        int Value(int n) => Assessor.ComputeScore([.. Enumerable.Range(0, n).Select(_ => Scored("RUL-01", Severity.High))]).Value;
        Assert.Equal((90, 89, 80, 80), (Value(1), Value(2), Value(11), Value(500)));
        // A second kind of problem always counts on its own, so fixing one kind always shows.
        var both = Assessor.ComputeScore([.. Enumerable.Range(0, 500).Select(_ => Scored("RUL-01", Severity.High)), Scored("CFG-03", Severity.Medium)]);
        Assert.Equal(76, both.Value);
    }

    [Fact]
    public void The_worst_finding_of_a_kind_sets_its_cost()
    {
        var score = Assessor.ComputeScore([Scored("RUL-04", Severity.Low), Scored("RUL-04", Severity.Medium)]);
        Assert.Equal(96, score.Value); // 4 × 1.1 = 4.4
    }

    [Fact]
    public void A_critical_finding_keeps_the_score_poor()
    {
        var score = Assessor.ComputeScore([Scored("CFG-01", Severity.Critical)]);
        Assert.Equal(Assessor.CriticalCeiling, score.Value);
        Assert.Equal("Poor", NetAuditor.Core.Reports.ScoreRating.For(score.Value));
        Assert.Contains(score.Calculation, l => l.Contains("critical", StringComparison.OrdinalIgnoreCase) && l.Contains("39", StringComparison.Ordinal));
    }

    [Fact]
    public void A_failing_check_is_reported_not_hidden()
    {
        var result = Assessor.Assess(new AssessmentContext(Snapshot(), Env), [new ThrowingCheck()]);
        Assert.Single(result.CheckErrors);
        Assert.Contains("does not include", result.Score.Calculation[^1], StringComparison.Ordinal);
    }

    private sealed class ThrowingCheck : ICheck
    {
        public string Id => "X";
        public string Title => "throws";
        public IEnumerable<Finding> Run(AssessmentContext context) => throw new InvalidOperationException("boom");
    }

    [Fact]
    public void Exposure_view_skips_loopback_and_names_the_deciding_rule()
    {
        var rows = Assessor.Exposure(new AssessmentContext(Snapshot([Rule("web", ports: "443")]), Env, listeners:
        [
            new ListeningEndpoint(6, 443, IPAddress.Any, 1, @"C:\web.exe", ""),
            new ListeningEndpoint(6, 9000, IPAddress.Loopback, 2, @"C:\local.exe", ""),
        ]));
        var row = Assert.Single(rows);
        Assert.Equal((Decision.Allow, "web"), (row.Decision, row.DecidingRules.Single()));
    }

    [Fact]
    public void Exposure_does_not_call_a_port_blocked_when_the_rule_names_a_service_sharing_the_process()
    {
        var rows = Assessor.Exposure(new AssessmentContext(Snapshot([Rule("rpc", service: "RpcSs", ports: "135")]), Env, listeners:
        [
            new ListeningEndpoint(6, 135, IPAddress.Any, 1, @"C:\Windows\System32\svchost.exe", "RpcEptMapper") { HostedServices = ["RpcEptMapper", "RpcSs"] },
        ]));
        var row = Assert.Single(rows);
        Assert.Equal((Decision.Unknown, "rpc"), (row.Decision, row.PossibleRules.Single()));
    }

    [Fact]
    public void Two_thousand_synthetic_rules_are_assessed_in_under_five_seconds()
    {
        var rng = new Random(7);
        var rules = Enumerable.Range(0, 2000).Select(i => Rule($"r{i}",
            action: rng.Next(5) == 0 ? RuleAction.Block : RuleAction.Allow,
            direction: rng.Next(2) == 0 ? RuleDirection.Inbound : RuleDirection.Outbound,
            program: rng.Next(3) == 0 ? null : $@"C:\Program Files\App{rng.Next(300)}\app.exe",
            ports: rng.Next(4) == 0 ? "Any" : $"{rng.Next(1, 60000)}",
            remote: rng.Next(3) == 0 ? "Any" : $"10.{rng.Next(256)}.0.0/16",
            profiles: (FirewallProfiles)rng.Next(1, 8))).ToList();
        var listeners = Enumerable.Range(0, 100).Select(i => new ListeningEndpoint(6, 1000 + i, IPAddress.Any, i, $@"C:\Program Files\App{i}\app.exe", "")).ToList();
        var watch = Stopwatch.StartNew();
        var result = Assessor.Assess(new AssessmentContext(Snapshot(rules), Env, listeners: listeners));
        watch.Stop();
        Assert.Empty(result.CheckErrors);
        Assert.NotEmpty(result.Findings);
        Assert.True(watch.Elapsed < TimeSpan.FromSeconds(5), $"took {watch.Elapsed.TotalSeconds:0.00} s");
    }

    [Fact]
    public void Any_spelled_as_full_ranges_is_still_any()
    {
        Assert.Single(Run(new BroadInboundAllowCheck(), Snapshot([Rule("full", protocol: "TCP", ports: "1-65535", remote: "0.0.0.0-255.255.255.255")])));
        Assert.Single(Run(new RemoteAdminExposureCheck(), Snapshot([Rule("rdp", ports: "3389", remote: "1.0.0.0-223.255.255.255", profiles: FirewallProfiles.Private)])));
        Assert.Single(Run(new RemoteAdminExposureCheck(), Snapshot([Rule("rdp", ports: "3389", remote: "Internet", profiles: FirewallProfiles.Private)])));
    }

    [Fact]
    public void Script_host_name_is_taken_after_normalisation_and_short_names_are_possible_matches()
    {
        Assert.Single(Run(new ScriptHostCheck(), Snapshot([Rule("ps", program: @"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe\.")])));
        var shortName = Assert.Single(Run(new ScriptHostCheck(), Snapshot([Rule("ps", program: @"C:\Windows\System32\WINDOW~1\v1.0\POWERS~1.EXE")])));
        Assert.Equal(Confidence.Unknown, shortName.Confidence);
    }

    [Fact]
    public void Missing_profiles_and_source_problems_make_the_result_incomplete()
    {
        var s = Snapshot() with { Profiles = [], Problems = [new SourceProblem("MSFT_NetFirewallProfile (ActiveStore)", "Access denied")] };
        var result = Assessor.Assess(new AssessmentContext(s, Env));
        Assert.Equal(3, result.Findings.Count(f => f.CheckId == "CFG-00"));
        Assert.True(result.Incomplete);
        Assert.Contains(result.Score.Calculation, l => l.StartsWith("Incomplete", StringComparison.Ordinal));
    }

    [Fact]
    public void Program_findings_are_one_per_file_listing_all_its_rules()
    {
        string game = @"D:\Games\game.exe";
        var facts = new Facts(new() { [game] = new FileFacts(true, true, FileSignature.Valid, null) });
        var f = Assert.Single(Run(new ProgramPathChecks(), Snapshot([Rule("tcp", program: game), Rule("udp", program: game, protocol: "UDP")]), facts));
        Assert.Equal(["tcp", "udp"], f.RuleIds);
    }

    [Fact]
    public void Unverifiable_program_files_are_reported_as_unknown()
    {
        var facts = new Facts(new() { [@"\\server\share\app.exe"] = new FileFacts(null, null, FileSignature.Unknown, "Not checked: network or device path.") });
        var f = Assert.Single(Run(new ProgramPathChecks(), Snapshot([Rule("unc", program: @"\\server\share\app.exe")]), facts));
        Assert.Equal((Confidence.Unknown, Severity.Informational), (f.Confidence, f.Severity));
        Assert.Contains(f.Evidence, e => e.Contains("network", StringComparison.Ordinal));
    }

    [Fact]
    public void Unknown_write_access_is_reported_as_unverified()
    {
        var facts = new Facts(new() { [@"C:\Tools\t.exe"] = new FileFacts(true, null, FileSignature.Valid, null) });
        var f = Assert.Single(Run(new ProgramPathChecks(), Snapshot([Rule("t", program: @"C:\Tools\t.exe")]), facts));
        Assert.Contains(f.Evidence, e => e.Contains("write access could not be read", StringComparison.Ordinal));
    }

    [Fact]
    public void Owner_only_rules_are_still_reported_with_unknown_confidence()
    {
        const string owner = "S-1-5-21-1-2-3-1001";
        var store = Rule($"Microsoft.App_8wekyb3d8bbwe{owner}-In-Allow-ServerCapability", protocol: "Any") with { Owner = owner };
        var f = Assert.Single(Run(new BroadInboundAllowCheck(), Snapshot([store])));
        Assert.Equal((Severity.High, Confidence.Unknown), (f.Severity, f.Confidence));
        Assert.Contains(f.Evidence, e => e.Contains("Store-app", StringComparison.Ordinal));

        // A hand-made owner-only rule on one port: any program of that account.
        var port = Rule("custom", ports: "8080") with { Owner = owner };
        var p = Assert.Single(Run(new BroadInboundAllowCheck(), Snapshot([port])));
        Assert.Contains(p.Evidence, e => e.Contains("any program that account runs", StringComparison.Ordinal));

        // Owner-only TCP rule on any port counts as remote administration exposure.
        var tcp = Rule("tcp-any", protocol: "TCP") with { Owner = owner };
        Assert.Equal(Confidence.Unknown, Assert.Single(Run(new RemoteAdminExposureCheck(), Snapshot([tcp]))).Confidence);
    }

    [Fact]
    public void Unused_rule_finding_needs_usage_history_and_thirty_days()
    {
        var rule = Rule("old", ports: "8080");
        var snap = Snapshot([rule]);
        Assert.Empty(new RuleUsageCheck().Run(new AssessmentContext(snap, Env)));

        NetAuditor.Core.Usage.UsageClassification U(bool disable, NetAuditor.Core.Usage.UsageClass c) =>
            new("old", c, "Observed for 40 days", "allows any remote address", ["r"], disable, "Disable it first", null, null);
        var unused = new RuleUsageCheck().Run(new AssessmentContext(snap, Env, usage: new Dictionary<string, NetAuditor.Core.Usage.UsageClassification>
            { ["old"] = U(true, NetAuditor.Core.Usage.UsageClass.NoMatchingTraffic) })).Single();
        Assert.Equal(("RUL-11", FindingGroups.Unused), (unused.CheckId, unused.Groups));
        Assert.Contains("Observed for 40 days", unused.Evidence);

        Assert.Empty(new RuleUsageCheck().Run(new AssessmentContext(snap, Env, usage: new Dictionary<string, NetAuditor.Core.Usage.UsageClassification>
            { ["old"] = U(false, NetAuditor.Core.Usage.UsageClass.NoMatchingTraffic) })));
        Assert.Equal("RUL-12", new RuleUsageCheck().Run(new AssessmentContext(snap, Env, usage: new Dictionary<string, NetAuditor.Core.Usage.UsageClassification>
            { ["old"] = U(false, NetAuditor.Core.Usage.UsageClass.Covered) })).Single().CheckId);
    }
}
