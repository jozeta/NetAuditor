using NetAuditor.Core.Pipe;
using NetAuditor.Core.Usage;

namespace NetAuditor.Core.Tests.Usage;

public class BlockAdvisorTests
{
    private static BlockedRow Row(string basis, string explanation = "", string? filterName = null, string? filterOrigin = null,
        string[]? rules = null, string[]? evaluated = null, string? app = @"C:\a\app.exe", string direction = "Outbound") =>
        new(DateTime.UnixEpoch, "Security5157", direction, 6, "192.168.1.2:50000", "203.0.113.5:443", app, filterName, filterOrigin, null,
            basis, rules ?? [], evaluated ?? [], explanation, "Private");

    private static RuleRow Rule(string id, string action = "Block", string origin = "Local", bool enabled = true) =>
        new(id, "Rule " + id, null, "Outbound", action, enabled, origin, "Any", null, null, null, "Any", "Any", "Any", "Any", "None", "", [], "Used", null, 0, [], [], []);

    [Fact]
    public void A_named_local_block_rule_must_itself_change()
    {
        var a = BlockAdvisor.Explain(Row("ObservedRule", rules: ["r1"], filterOrigin: "r1"), [Rule("r1")]);
        Assert.Equal(BlockRemedy.ChangeBlockRule, a.Remedy);
        Assert.Equal(["r1"], a.RuleIds);
        Assert.Contains("Windows named the rule", a.StoppedBy, StringComparison.Ordinal);
    }

    [Theory]
    [InlineData("GroupPolicy")]
    [InlineData("Mdm")]
    public void A_central_block_rule_is_for_the_administrator(string origin) =>
        Assert.Equal(BlockRemedy.AskAdministrator, BlockAdvisor.Explain(Row("ObservedRule", rules: ["r1"]), [Rule("r1", origin: origin)]).Remedy);

    [Fact]
    public void An_evaluated_rule_is_not_presented_as_reported_by_Windows()
    {
        var a = BlockAdvisor.Explain(Row("Evaluated", "Evaluated: blocked by rule", evaluated: ["r1"]), [Rule("r1")]);
        Assert.Equal(BlockRemedy.ChangeBlockRule, a.Remedy);
        Assert.Contains("evaluated from the current rules", a.StoppedBy, StringComparison.Ordinal);
        Assert.DoesNotContain("Windows named the rule", a.StoppedBy, StringComparison.Ordinal);
    }

    [Fact]
    public void A_rule_that_is_off_or_gone_leaves_the_answer_open()
    {
        Assert.Equal(BlockRemedy.Unknown, BlockAdvisor.Explain(Row("ObservedRule", rules: ["r1"]), [Rule("r1", enabled: false)]).Remedy);
        Assert.Equal(BlockRemedy.Unknown, BlockAdvisor.Explain(Row("ObservedRule", rules: ["r1"]), []).Remedy);
    }

    [Theory]
    [InlineData("Default Outbound", BlockRemedy.AllowRule)]
    [InlineData("Query User Default", BlockRemedy.AllowRule)]
    [InlineData("Stealth", BlockRemedy.NothingListening)]
    [InlineData("Port Scanning Prevention Filter", BlockRemedy.NothingListening)]
    [InlineData("Quarantine Default", BlockRemedy.NotARule)]
    [InlineData("WSH Default (Windows Service Hardening)", BlockRemedy.NotARule)]
    [InlineData("Something from another product", BlockRemedy.Unknown)]
    public void Windows_own_filters_are_told_apart(string filter, BlockRemedy expected) =>
        Assert.Equal(expected, BlockAdvisor.Explain(Row("ObservedDefault", "Observed", filterOrigin: filter), []).Remedy);

    [Fact]
    public void The_attributors_evaluated_texts_are_recognised()
    {
        Assert.Equal(BlockRemedy.AllowRule, BlockAdvisor.Explain(Row("Evaluated", BlockAttributor.EvaluatedDefault + "outbound action."), []).Remedy);
        var allowed = BlockAdvisor.Explain(Row("Evaluated", BlockAttributor.EvaluatedAllow + "; the rules may have changed."), []);
        Assert.Equal(BlockRemedy.Unknown, allowed.Remedy);
        Assert.Contains("would allow", allowed.StoppedBy, StringComparison.Ordinal);
    }

    [Fact]
    public void Without_a_program_no_rule_can_be_prepared() =>
        Assert.Contains("every program", BlockAdvisor.Explain(Row("Evaluated", BlockAttributor.EvaluatedDefault + "inbound action.", app: null), []).WhatWouldAllow, StringComparison.Ordinal);
}
