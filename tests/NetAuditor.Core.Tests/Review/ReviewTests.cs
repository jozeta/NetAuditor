using NetAuditor.Core.Firewall;
using NetAuditor.Core.Pipe;
using NetAuditor.Core.Review;
using NetAuditor.Core.Ruleset;

namespace NetAuditor.Core.Tests.Review;

public class ProgramChangeTests
{
    private static readonly DateTime T0 = new(2026, 12, 1, 0, 0, 0, DateTimeKind.Utc);
    private static readonly FirewallRule Allow = new() { Id = "r1", DisplayName = "App", Direction = RuleDirection.Outbound, Program = @"%ProgramFiles%\a\app.exe" };
    private static string? Env(string name) => name == "ProgramFiles" ? @"C:\Program Files" : null;
    private static FileVersionSeen V(int day, string hash, string? status, string? publisher = null) =>
        new(@"C:\Program Files\a\app.exe", hash, publisher, status, null, T0.AddDays(day));
    private static List<ProgramChange> Detect(params FileVersionSeen[] versions) => ProgramChangeDetector.Detect(versions, [Allow], Env, T0);

    [Fact]
    public void A_signed_update_by_the_same_publisher_is_not_reported() =>
        Assert.Empty(Detect(V(1, "a", "Valid", "Contoso"), V(2, "b", "Valid", "Contoso")));

    [Fact]
    public void Losing_the_signature_changing_publisher_and_unsigned_replacement_are_reported()
    {
        Assert.Equal(ProgramChangeKind.SignatureLost, Assert.Single(Detect(V(1, "a", "Valid", "Contoso"), V(2, "b", "NotSigned"))).Kind);
        Assert.Equal(ProgramChangeKind.PublisherChanged, Assert.Single(Detect(V(1, "a", "Valid", "Contoso"), V(2, "b", "Valid", "Fabrikam"))).Kind);
        var c = Assert.Single(Detect(V(1, "a", "NotSigned"), V(2, "b", "NotSigned")));
        Assert.Equal(ProgramChangeKind.UnsignedReplaced, c.Kind);
        Assert.Equal(["r1"], c.RuleIds);
    }

    [Fact]
    public void Unchecked_signatures_the_same_file_and_becoming_signed_are_not_reported()
    {
        Assert.Empty(Detect(V(1, "a", "Valid", "Contoso"), V(2, "b", "Unknown")));
        Assert.Empty(Detect(V(1, "a", "NotSigned"), V(2, "a", "NotSigned")));
        Assert.Empty(Detect(V(1, "a", "NotSigned"), V(2, "b", "Valid", "Contoso")));
    }

    [Fact]
    public void A_failed_check_in_between_does_not_hide_a_lost_signature() =>
        Assert.Equal(ProgramChangeKind.SignatureLost, Assert.Single(Detect(V(1, "a", "Valid", "Contoso"), V(2, "b", "Error"), V(3, "b", "NotSigned"))).Kind);

    [Fact]
    public void Only_programs_an_enabled_allow_rule_names_matter()
    {
        FileVersionSeen[] v = [V(1, "a", "Valid", "Contoso"), V(2, "b", "NotSigned")];
        Assert.Empty(ProgramChangeDetector.Detect(v, [Allow with { Enabled = false }], Env, T0));
        Assert.Empty(ProgramChangeDetector.Detect(v, [Allow with { Action = RuleAction.Block }], Env, T0));
        Assert.Empty(ProgramChangeDetector.Detect(v, [Allow], Env, T0.AddDays(3)));
    }
}

public class WeeklySummaryTests
{
    private static readonly DateTime Now = new(2026, 12, 28, 12, 0, 0, DateTimeKind.Utc);
    private static RuleRow Rule(string id, double? daysAgo, bool enabled = true) => new(id, id, null, "Outbound", "Allow", enabled, "Local", "Any", null, null, null,
        "Any", "Any", "Any", "Any", "None", "", [], "Used", daysAgo is { } d ? Now.AddDays(-d) : null, 0, [], [], []);
    private static RuleChangeRow Change(double daysAgo) => new(Now.AddDays(-daysAgo), Now.AddDays(-daysAgo), "Added", "r", "R", "", [], null, null, null, null);
    private static NewSinceInfo News(int programs = 0, bool truncated = false) =>
        new(Now.AddDays(-7), [.. Enumerable.Range(0, programs).Select(i => new NewItem("p" + i, Now, 1))], [], truncated);

    [Fact]
    public void A_quiet_week_says_so()
    {
        var s = WeeklySummaryBuilder.Build(Now, News(), [], [], [], Now.AddDays(-60));
        Assert.Equal("Nothing new this week", s.Headline);
        Assert.Empty(s.Limitations);
    }

    [Fact]
    public void Only_this_weeks_changes_count_and_rules_that_went_quiet_this_week_are_listed()
    {
        var s = WeeklySummaryBuilder.Build(Now, News(1), [Change(1), Change(9)], [], [Rule("a", 5), Rule("b", 31), Rule("c", 45), Rule("d", null), Rule("e", 32, enabled: false)], Now.AddDays(-60));
        Assert.Equal("1 new program, 1 rule change", s.Headline);
        Assert.Equal("b", Assert.Single(s.QuietRules).RuleId);
        Assert.Equal(1, s.Attention);
    }

    [Fact]
    public void A_short_history_and_cut_lists_are_admitted()
    {
        var s = WeeklySummaryBuilder.Build(Now, News(20, truncated: true), [], [], [], Now.AddDays(-2));
        Assert.Equal(2, s.Limitations.Count);
        Assert.StartsWith("20+ new programs", s.Headline, StringComparison.Ordinal);
    }
}

public class CleanupTests
{
    private static FirewallRule Rule(string id, string? program = @"C:\a.exe", string ports = "443", RuleOrigin origin = RuleOrigin.Local, RuleAction action = RuleAction.Allow) => new()
    {
        Id = id, DisplayName = id, Direction = RuleDirection.Outbound, Program = program, Protocol = IpProtocol.Parse("TCP"), RemotePorts = PortSet.Parse([ports]), Origin = origin, Action = action,
    };
    private static CleanupPlan Build(FirewallRule[] rules, RuleUseFacts[]? usage = null, string[]? essentials = null, ExistingRuleRecommendation[]? advice = null) =>
        CleanupPlanner.Build(rules, (usage ?? []).ToDictionary(u => u.RuleId), (essentials ?? []).ToHashSet(), advice ?? [], _ => null, DateTime.UnixEpoch);
    private static RuleUseFacts Unused(string id, string? rare = null) => new(id, "NoMatchingTraffic", 0, null, true, rare);

    [Fact]
    public void Of_two_duplicates_exactly_one_is_suggested()
    {
        var c = Assert.Single(Build([Rule("a"), Rule("b")]).Candidates);
        Assert.Equal(CleanupGroup.Redundant, c.Group);
        Assert.True(c.Suggested);
    }

    [Fact]
    public void A_narrow_allow_rule_under_a_broad_one_is_shown_but_not_preselected()
    {
        var c = Assert.Single(Build([Rule("narrow"), Rule("broad", ports: "1-65535")]).Candidates);
        Assert.Equal("narrow", c.RuleId);
        Assert.False(c.Suggested);
        Assert.NotNull(c.Warning);
    }

    [Fact]
    public void A_redundant_rule_names_a_rule_that_stays()
    {
        // a = b, both inside the block rule "wide": the one that stays is "wide", not the other duplicate.
        var plan = Build([Rule("a", action: RuleAction.Block), Rule("b", action: RuleAction.Block), Rule("wide", ports: "1-65535", action: RuleAction.Block)]);
        Assert.Equal(["a", "b"], plan.Candidates.Select(c => c.RuleId).Order());
        Assert.All(plan.Candidates, c => { Assert.True(c.Suggested); Assert.Equal("wide", c.ReliesOnRuleId); Assert.Contains("\"wide\"", c.Reason); Assert.Contains("stays on", c.Reason); });
    }

    [Fact]
    public void A_temporary_rule_never_makes_a_permanent_one_redundant()
    {
        const string Id = "0123456789abcdef0123456789abcdef";
        var temporary = Rule("temporary", ports: "1-65535", action: RuleAction.Block) with { Description = $"[expires 2026-12-28T13:00Z] [NetAuditor id={Id}]" };
        Assert.Empty(Build([Rule("a", action: RuleAction.Block), temporary], [Unused("temporary")]).Candidates);
    }

    [Fact]
    public void When_the_other_duplicate_is_unused_too_the_reason_says_so()
    {
        var plan = Build([Rule("a"), Rule("b")], [Unused("a"), Unused("b")]);
        Assert.Contains("suggested too", plan.Candidates.Single(c => c.Group == CleanupGroup.Redundant).Reason);
    }

    [Fact]
    public void Unused_rules_are_suggested_unless_they_belong_to_a_rare_event()
    {
        var plan = Build([Rule("a", ports: "1"), Rule("b", ports: "2")], [Unused("a"), Unused("b", "backup")]);
        Assert.True(plan.Candidates.Single(c => c.RuleId == "a").Suggested);
        Assert.False(plan.Candidates.Single(c => c.RuleId == "b").Suggested);
    }

    [Fact]
    public void Central_and_essential_rules_are_never_candidates()
    {
        var plan = Build([Rule("gpo", ports: "1", origin: RuleOrigin.GroupPolicy), Rule("dhcp", ports: "2")], [Unused("gpo"), Unused("dhcp")], ["dhcp"]);
        Assert.Empty(plan.Candidates);
        Assert.Equal(1, plan.CentralCount);
    }

    [Fact]
    public void Broad_rules_come_with_a_warning_and_a_rule_is_listed_once()
    {
        ExistingRuleRecommendation advice(string id) => new(id, id, "Local", RuleDirection.Outbound, ExistingAdvice.Replace, "Broad.", false, false, false);
        var plan = Build([Rule("a", ports: "1"), Rule("b", ports: "2")], [Unused("a")], advice: [advice("a"), advice("b")]);
        Assert.Equal(2, plan.Candidates.Count);
        Assert.Equal(CleanupGroup.Unused, plan.Candidates.Single(c => c.RuleId == "a").Group);
        Assert.False(plan.Candidates.Single(c => c.RuleId == "b").Suggested);
    }
}
