using NetAuditor.Core.Firewall;
using static NetAuditor.Core.Tests.Firewall.RuleEvaluatorTests;

namespace NetAuditor.Core.Tests.Firewall;

public class RuleChangeTests
{
    [Fact]
    public void Fingerprint_is_stable_and_changes_with_every_effective_field()
    {
        var rule = Rule("a", ports: "443", remote: "10.0.0.0/8", program: @"C:\x.exe");
        Assert.Equal(RuleFingerprint.Compute(rule), RuleFingerprint.Compute(rule with { }));
        // Same sets written differently are the same definition.
        Assert.Equal(RuleFingerprint.Compute(rule), RuleFingerprint.Compute(rule with { RemoteAddresses = AddressSet.Parse(["10.0.0.0/255.0.0.0"]) }));
        string[] variants =
        [
            RuleFingerprint.Compute(rule with { Enabled = false }),
            RuleFingerprint.Compute(rule with { Action = RuleAction.Block }),
            RuleFingerprint.Compute(rule with { LocalPorts = PortSet.Parse(["444"]) }),
            RuleFingerprint.Compute(rule with { RemoteAddresses = AddressSet.Any }),
            RuleFingerprint.Compute(rule with { Program = @"C:\y.exe" }),
            RuleFingerprint.Compute(rule with { Profiles = FirewallProfiles.Public }),
            RuleFingerprint.Compute(rule with { EdgeTraversal = EdgeTraversal.Allow }),
            RuleFingerprint.Compute(rule with { Owner = "S-1-5-21-1" }),
        ];
        Assert.Equal(variants.Length + 1, variants.Append(RuleFingerprint.Compute(rule)).Distinct().Count());
        // The display name and description are labels, not part of what the rule does.
        Assert.Equal(RuleFingerprint.Compute(rule), RuleFingerprint.Compute(rule with { DisplayName = "renamed", Description = "x" }));
    }

    [Fact]
    public void Diff_reports_added_removed_and_modified_with_fields()
    {
        var a = Rule("a", ports: "80");
        var b = Rule("b", ports: "443");
        var before = new[] { a, b }.ToDictionary(r => r.Id, StoredRuleVersion.From);
        var after = new[] { a with { LocalPorts = PortSet.Parse(["8080"]), Enabled = false }, Rule("c") };
        var changes = RuleChangeDetector.Diff(before, after).OrderBy(c => c.RuleId).ToList();
        Assert.Equal([("a", RuleChangeKind.Modified), ("b", RuleChangeKind.Removed), ("c", RuleChangeKind.Added)], changes.Select(c => (c.RuleId, c.Kind)));
        Assert.Equal(["Enabled", "LocalPorts"], changes[0].ChangedFields.Order());
        Assert.Contains("80 -> 8080", changes[0].Describe(), StringComparison.Ordinal);
    }

    [Fact]
    public void Attribution_uses_the_firewall_log_event_for_the_same_rule_within_the_window()
    {
        var change = new RuleChange(RuleChangeKind.Added, "{id}", "Game", null, "h1", [], null, null);
        var t = new DateTime(2026, 12, 22, 10, 0, 0, DateTimeKind.Utc);
        FirewallLogEvent[] events =
        [
            new(t.AddMinutes(-30), 2097, RuleChangeKind.Added, "{id}", "Game", "S-1-5-18", @"C:\old\setup.exe"),   // before the window
            new(t.AddMinutes(2), 2097, RuleChangeKind.Added, "{other}", "Other", "S-1-5-18", @"C:\x.exe"),
            new(t.AddMinutes(3), 2097, RuleChangeKind.Added, "{id}", "Game", "S-1-5-21-1-2-3-1001", @"C:\Games\setup.exe"),
        ];
        var a = ChangeAttribution.Attribute(change, events, t, t.AddMinutes(5))!;
        Assert.Equal((@"C:\Games\setup.exe", "S-1-5-21-1-2-3-1001", 2097), (a.Application, a.User, a.EventId));
        Assert.Null(ChangeAttribution.Attribute(change, events[..2], t, t.AddMinutes(5)));
    }

    [Fact]
    public void Log_event_ids_map_to_change_kinds()
    {
        Assert.Equal(RuleChangeKind.Added, FirewallLogEvent.KindOf(2097));
        Assert.Equal(RuleChangeKind.Modified, FirewallLogEvent.KindOf(2099));
        Assert.Equal(RuleChangeKind.Removed, FirewallLogEvent.KindOf(2052));
        Assert.Null(FirewallLogEvent.KindOf(2010));
    }
}
