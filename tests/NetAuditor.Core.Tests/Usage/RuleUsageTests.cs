using System.Net;
using NetAuditor.Core.Firewall;
using NetAuditor.Core.Usage;
using static NetAuditor.Core.Tests.Firewall.RuleEvaluatorTests;

namespace NetAuditor.Core.Tests.Usage;

public class RuleUsageTests
{
    private static readonly DateTime T0 = new(2026, 12, 1, 12, 0, 0, DateTimeKind.Utc);

    private static ObservedFlow Flow(int localPort = 443, RuleDirection direction = RuleDirection.Inbound, string remote = "203.0.113.5",
        string? program = @"C:\Program Files\App\app.exe", FirewallProfiles profile = FirewallProfiles.Private, DateTime? at = null, int remotePort = 50000) => new()
    {
        StartUtc = at ?? T0, Direction = direction, Profile = profile, Protocol = 6,
        LocalAddress = IPAddress.Parse("192.168.1.10"), LocalPort = localPort, RemoteAddress = IPAddress.Parse(remote), RemotePort = remotePort,
        ProgramPath = program, AppLabel = program ?? "unknown",
    };

    private static RuleEvaluator Evaluator(params FirewallRule[] rules) => new(rules, AllProfiles(), Env);

    private static ObservationCoverage Coverage(int days, FirewallProfiles profiles = FirewallProfiles.Private, long eventsLost = 0) => new()
    {
        Runs = [(T0, T0.AddDays(days))],
        ProfileDays = Enumerable.Range(0, days).SelectMany(d => Flags(profiles).Select(p => (p, DateOnly.FromDateTime(T0.AddDays(d))))).ToHashSet(),
        EventsLost = eventsLost, BlockedTrafficObserved = false, NowUtc = T0.AddDays(days),
    };

    private static IEnumerable<FirewallProfiles> Flags(FirewallProfiles p) =>
        new[] { FirewallProfiles.Domain, FirewallProfiles.Private, FirewallProfiles.Public }.Where(f => (p & f) != 0);

    // ---- flow -> rule ----------------------------------------------------------------------

    [Fact]
    public void Single_matching_allow_rule_gets_sole_credit()
    {
        var m = FlowRuleMatcher.Match(Evaluator(Rule("web", ports: "443"), Rule("other", ports: "80")), Flow());
        Assert.Equal([("web", RuleCredit.Sole)], m.Credits.Select(c => (c.RuleId, c.Credit)));
        Assert.Equal(MatchOutcome.AllowedByRule, m.Outcome);
    }

    [Fact]
    public void Several_matching_allow_rules_share_the_credit()
    {
        var m = FlowRuleMatcher.Match(Evaluator(Rule("narrow", ports: "443"), Rule("broad")), Flow());
        Assert.Equal([("broad", RuleCredit.Shared), ("narrow", RuleCredit.Shared)], m.Credits.Select(c => (c.RuleId, c.Credit)).Order());
    }

    [Fact]
    public void Outbound_with_no_rule_is_the_default_action_not_missing_data()
    {
        var m = FlowRuleMatcher.Match(Evaluator(), Flow(direction: RuleDirection.Outbound, localPort: 50000, remotePort: 443));
        Assert.Equal(MatchOutcome.AllowedByDefault, m.Outcome);
        Assert.Contains("Default outbound action: Allow", m.Explanation, StringComparison.Ordinal);
        Assert.Empty(m.Credits);
    }

    [Fact]
    public void Observed_traffic_that_evaluation_says_was_blocked_is_a_disagreement()
    {
        var m = FlowRuleMatcher.Match(Evaluator(Rule("deny", RuleAction.Block, ports: "443")), Flow());
        Assert.Equal(MatchOutcome.Disagreement, m.Outcome);
        Assert.Contains("observed", m.Explanation, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public void Undecided_rules_get_possible_credit_only()
    {
        var unknownPath = Rule("maybe", program: @"%UNKNOWNVAR%\app.exe");
        var m = FlowRuleMatcher.Match(Evaluator(unknownPath), Flow());
        Assert.Equal([("maybe", RuleCredit.Possible)], m.Credits.Select(c => (c.RuleId, c.Credit)));
        Assert.Equal(MatchOutcome.Unknown, m.Outcome);
    }

    [Fact]
    public void Unknown_profile_is_not_evaluated()
    {
        var m = FlowRuleMatcher.Match(Evaluator(Rule("web", ports: "443")), Flow(profile: FirewallProfiles.None));
        Assert.Equal(MatchOutcome.NotEvaluated, m.Outcome);
        Assert.Empty(m.Credits);
    }

    // ---- accumulation ----------------------------------------------------------------------

    [Fact]
    public void Accumulator_groups_per_rule_version_and_day_and_caps_detail()
    {
        var acc = new RuleUsageAccumulator(maxDetail: 3);
        var ev = Evaluator(Rule("web", ports: "443"));
        for (int i = 0; i < 5; i++)
        {
            var f = Flow(remote: $"203.0.113.{i + 1}", at: T0.AddHours(i * 10));
            acc.Add(f, FlowRuleMatcher.Match(ev, f), id => "h1");
        }
        var days = acc.Drain().OrderBy(d => d.Day).ToList();
        Assert.Equal(3, days.Count); // 12:00, 22:00 day 1; 08:00, 18:00 day 2; 04:00 day 3
        Assert.Equal(2, days[0].SoleFlows);
        Assert.All(days, d => Assert.Equal(("web", "h1"), (d.RuleId, d.RuleHash)));
        Assert.Empty(acc.Drain());

        var many = new RuleUsageAccumulator(maxDetail: 3);
        for (int i = 0; i < 5; i++) { var f = Flow(remote: $"198.51.100.{i + 1}"); many.Add(f, FlowRuleMatcher.Match(ev, f), _ => "h1"); }
        var day = Assert.Single(many.Drain());
        Assert.Equal(3, day.RemoteAddresses.Count);
        Assert.True(day.DetailTruncated);
        Assert.Equal(5, day.SoleFlows);
    }

    [Fact]
    public void Bytes_are_credited_to_the_rules_the_flow_matched()
    {
        var acc = new RuleUsageAccumulator();
        var f = Flow();
        var match = FlowRuleMatcher.Match(Evaluator(Rule("web", ports: "443")), f);
        acc.Add(f, match, _ => "h1");
        acc.AddBytes(match, T0.AddMinutes(1), 1000, _ => "h1");
        Assert.Equal(1000, Assert.Single(acc.Drain()).Bytes);
    }

    // ---- classification --------------------------------------------------------------------

    private static RuleUsageSummary Summary(string id, long sole = 0, long shared = 0, long possible = 0, int remotes = 0, int[]? ports = null) => new()
    {
        RuleId = id, SoleFlows = sole, SharedFlows = shared, PossibleFlows = possible,
        FirstUseUtc = sole + shared > 0 ? T0 : null, LastUseUtc = sole + shared > 0 ? T0.AddDays(1) : null, ActiveDays = sole + shared > 0 ? 1 : 0,
        RemoteAddresses = [.. Enumerable.Range(1, remotes).Select(i => $"203.0.113.{i}")], Ports = [.. ports ?? []],
        Applications = [@"C:\Program Files\App\app.exe"], Profiles = FirewallProfiles.Private,
    };

    [Fact]
    public void Used_when_the_rule_was_the_only_one_that_applied()
    {
        var c = RuleUsageClassifier.Classify(Rule("web", ports: "443"), Summary("web", sole: 4, remotes: 3, ports: [443]), Coverage(40), T0);
        Assert.Equal(UsageClass.Used, c.Class);
        Assert.False(c.DisableSuggested);
    }

    [Fact]
    public void Scope_use_compares_what_the_rule_allows_with_what_was_used()
    {
        var c = RuleUsageClassifier.Classify(Rule("wide"), Summary("wide", sole: 9, remotes: 3, ports: [443]), Coverage(40), T0);
        Assert.Contains("allows any remote address and any local port", c.ScopeUse, StringComparison.Ordinal);
        Assert.Contains("3 remote addresses", c.ScopeUse, StringComparison.Ordinal);
        Assert.Contains("port 443", c.ScopeUse, StringComparison.Ordinal);
    }

    [Fact]
    public void Covered_when_it_only_ever_matched_together_with_other_rules()
    {
        var c = RuleUsageClassifier.Classify(Rule("dup", ports: "443"), Summary("dup", shared: 7), Coverage(40), T0);
        Assert.Equal(UsageClass.Covered, c.Class);
    }

    [Fact]
    public void No_matching_traffic_needs_thirty_days_before_disabling_is_suggested()
    {
        var rule = Rule("old", ports: "8080");
        var early = RuleUsageClassifier.Classify(rule, null, Coverage(10), T0);
        Assert.Equal(UsageClass.NoMatchingTraffic, early.Class);
        Assert.False(early.DisableSuggested);
        Assert.Contains("10 days", early.Period, StringComparison.Ordinal);

        var later = RuleUsageClassifier.Classify(rule, null, Coverage(31), T0);
        Assert.True(later.DisableSuggested);
        Assert.Contains("Disable it first", later.Advice, StringComparison.Ordinal);
    }

    [Fact]
    public void The_period_starts_when_the_rule_version_started()
    {
        var c = RuleUsageClassifier.Classify(Rule("changed", ports: "8080"), null, Coverage(40), T0.AddDays(35));
        Assert.False(c.DisableSuggested);
        Assert.Contains("5 days", c.Period, StringComparison.Ordinal);
    }

    [Theory]
    [InlineData("Contoso VPN client")]
    [InlineData("Printer sharing")]
    [InlineData("Backup agent")]
    [InlineData("Windows Update helper")]
    public void Rules_for_rare_events_get_a_warning(string name)
    {
        var c = RuleUsageClassifier.Classify(Rule("r", ports: "8080") with { DisplayName = name }, null, Coverage(40), T0);
        Assert.NotNull(c.RareEventWarning);
    }

    [Fact]
    public void Not_measurable_cases()
    {
        Assert.Equal(UsageClass.NotMeasurable, RuleUsageClassifier.Classify(Rule("off", enabled: false), null, Coverage(40), T0).Class);
        // Rule only for the Public profile; only Private was ever active.
        Assert.Equal(UsageClass.NotMeasurable, RuleUsageClassifier.Classify(Rule("pub", profiles: FirewallProfiles.Public), null, Coverage(40), T0).Class);
        // ICMP is not observed.
        Assert.Equal(UsageClass.NotMeasurable, RuleUsageClassifier.Classify(Rule("ping", protocol: "ICMPv4"), null, Coverage(40), T0).Class);
        // Block rules without a blocked-traffic source.
        Assert.Equal(UsageClass.NotMeasurable, RuleUsageClassifier.Classify(Rule("deny", RuleAction.Block), null, Coverage(40), T0).Class);
        // Only undecided matches.
        var possible = RuleUsageClassifier.Classify(Rule("maybe"), Summary("maybe", possible: 3), Coverage(40), T0);
        Assert.Equal(UsageClass.NotMeasurable, possible.Class);
        // No observation at all.
        Assert.Equal(UsageClass.NotMeasurable, RuleUsageClassifier.Classify(Rule("x"), null, Coverage(0), T0).Class);
    }

    [Fact]
    public void Lost_events_are_reported_and_block_the_disable_suggestion()
    {
        var c = RuleUsageClassifier.Classify(Rule("old", ports: "8080"), null, Coverage(40, eventsLost: 12), T0);
        Assert.Equal(UsageClass.NoMatchingTraffic, c.Class);
        Assert.False(c.DisableSuggested);
        Assert.Contains(c.Reasons, r => r.Contains("12 events were lost", StringComparison.Ordinal));
    }

    [Fact]
    public void Coverage_lists_profiles_and_uptime()
    {
        var cov = Coverage(3, FirewallProfiles.Private | FirewallProfiles.Public);
        Assert.Equal(TimeSpan.FromDays(3), cov.UptimeSince(T0));
        Assert.Equal(FirewallProfiles.Private | FirewallProfiles.Public, cov.ProfilesSince(T0));
        Assert.Equal(TimeSpan.FromDays(1), cov.UptimeSince(T0.AddDays(2)));
    }

    [Fact]
    public void Block_rules_are_measured_only_over_the_time_blocked_traffic_was_observed()
    {
        var deny = Rule("deny", RuleAction.Block, ports: "8080");
        var noBlocked = Coverage(40) with { BlockedByDay = new Dictionary<DateOnly, (long, long)>(), BlockedTrafficObserved = true };
        Assert.Equal(UsageClass.NotMeasurable, RuleUsageClassifier.Classify(deny, null, noBlocked, T0).Class); // "working now" is not history

        var tenDays = Coverage(40) with
        {
            BlockedByDay = Enumerable.Range(30, 10).ToDictionary(d => DateOnly.FromDateTime(T0.AddDays(d)), _ => (86_400L, 0L)),
        };
        var c = RuleUsageClassifier.Classify(deny, null, tenDays, T0);
        Assert.Equal(UsageClass.NoMatchingTraffic, c.Class);
        Assert.False(c.DisableSuggested); // 10 days of blocked observation, not 40
        Assert.Contains(c.Reasons, r => r.Contains("Blocked traffic was observed for 10 days", StringComparison.Ordinal));

        var lossy = Coverage(40) with
        {
            BlockedByDay = Enumerable.Range(0, 40).ToDictionary(d => DateOnly.FromDateTime(T0.AddDays(d)), d => (86_400L, d == 5 ? 3L : 0L)),
        };
        Assert.False(RuleUsageClassifier.Classify(deny, null, lossy, T0).DisableSuggested);
    }

    [Fact]
    public void Loopback_is_not_filtered_and_not_an_error()
    {
        var m = FlowRuleMatcher.Match(Evaluator(Rule("web", ports: "443")), Flow(remote: "127.0.0.1") with { LocalAddress = IPAddress.Loopback });
        Assert.Equal(MatchOutcome.NotFiltered, m.Outcome);
        Assert.Empty(m.Credits);
    }
}
