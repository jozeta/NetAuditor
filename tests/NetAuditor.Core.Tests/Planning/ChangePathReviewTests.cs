using NetAuditor.Core.Changes;
using NetAuditor.Core.Firewall;
using NetAuditor.Core.Planning;
using NetAuditor.Core.Ruleset;
using NetAuditor.Scripting;

namespace NetAuditor.Core.Tests.Planning;

/// <summary>Regression tests for defects found in the December 2026 review of the change path.</summary>
public class ChangePathReviewTests
{
    private const string Id = "0123456789abcdef0123456789abcdef";

    private static readonly RuleDraft Draft = new()
    {
        Id = Id, DisplayName = "app", Program = @"%ProgramFiles%\App\app.exe", Protocol = "TCP", RemotePorts = ["443"],
    };

    private static ChangeSet Set(params ChangeOperation[] ops) => new()
    {
        Id = "fedcba9876543210fedcba9876543210", Title = "t", CreatedUtc = DateTime.UtcNow, Operations = [.. ops],
    };

    private static FirewallState Empty => new([], []);

    private static bool HasError(RuleDraft d, string field) => RuleDraftValidator.Validate(d).Any(p => p.IsError && p.Field == field);

    [Fact]
    public void Identifiers_with_a_trailing_line_break_are_refused()
    {
        Assert.False(RuleDraft.IsValidId(Id + "\n"));
        Assert.DoesNotMatch(ChangeSetValidator.BackupIdPattern(), "20261222-120000-fedcba98\n");
        Assert.True(HasError(Draft with { Service = "BITS\n" }, "Service"));
        Assert.True(HasError(Draft with { PolicyAppId = "Tag\n" }, "PolicyAppId"));
        Assert.True(HasError(Draft with { PackageSid = "S-1-15-2-1\n" }, "PackageSid"));
    }

    [Theory]
    [InlineData("256")]
    [InlineData("999:0")]
    [InlineData("8:256")]
    public void Icmp_values_above_255_are_refused(string type)
    {
        Assert.True(HasError(Draft with { Protocol = "ICMPv4", RemotePorts = [], IcmpTypes = [type] }, "IcmpTypes"));
        Assert.False(HasError(Draft with { Protocol = "ICMPv4", RemotePorts = [], IcmpTypes = ["8:0", "255", "3:*"] }, "IcmpTypes"));
    }

    [Fact]
    public void Unknown_interface_types_are_refused() =>
        Assert.True(HasError(Draft with { InterfaceTypes = (InterfaceTypes)64 }, "InterfaceTypes"));

    [Theory]
    [InlineData("\"Operations\": [null]")]
    [InlineData("\"Operations\": null")]
    [InlineData("\"Operations\": [{\"Kind\":\"CreateRule\",\"Rule\":{\"Id\":\"0123456789abcdef0123456789abcdef\",\"DisplayName\":null}}]")]
    [InlineData("\"Operations\": [{\"Kind\":\"CreateRule\",\"Rule\":{\"Id\":\"0123456789abcdef0123456789abcdef\",\"DisplayName\":\"x\",\"RemotePorts\":[null]}}]")]
    [InlineData("\"Operations\": [{\"Kind\":\"CreateRule\",\"Rule\":{\"Id\":\"0123456789abcdef0123456789abcdef\",\"DisplayName\":\"x\",\"Protocol\":null}}]")]
    public void Nulls_in_a_change_set_are_refused_not_a_crash(string operations)
    {
        string json = "{\"Id\":\"fedcba9876543210fedcba9876543210\",\"Title\":\"t\",\"CreatedUtc\":\"2026-12-22T00:00:00Z\"," + operations + "}";
        ChangeSet set;
        try { set = ChangeSetJson.Parse(json); }
        catch (InvalidDataException) { return; }
        Assert.NotEmpty(ChangeSetValidator.Validate(set, Empty));
    }

    [Fact]
    public void A_change_with_the_longest_title_can_still_be_undone()
    {
        var applied = Set(ChangeOperation.Create(Draft)) with { Title = new string('x', 200) };
        Assert.Empty(ChangeSetValidator.Validate(applied, Empty));
        var undo = UndoPlanner.Plan(applied, Empty, "20261222-120000-fedcba98");
        var after = new FirewallState([Draft.ToFirewallRule()], []);
        Assert.Empty(ChangeSetValidator.Validate(undo, after));
    }

    [Fact]
    public void The_review_names_every_condition_of_a_rule()
    {
        string outbound = ChangeDescriber.Summary(Draft with
        {
            LocalPorts = ["5000"], LocalAddresses = ["192.168.1.20"], InterfaceTypes = InterfaceTypes.Wired,
        });
        foreach (var part in new[] { "5000", "192.168.1.20", "Wired" }) Assert.Contains(part, outbound, StringComparison.Ordinal);
        Assert.Contains("6000", ChangeDescriber.Summary(Draft with { Direction = RuleDirection.Inbound, RemotePorts = ["6000"] }), StringComparison.Ordinal);
        Assert.Contains("8:0", ChangeDescriber.Summary(Draft with { Protocol = "ICMPv4", RemotePorts = [], IcmpTypes = ["8:0"] }), StringComparison.Ordinal);
        string package = ChangeDescriber.Summary(Draft with { PackageSid = "S-1-15-2-1", Service = "BITS" });
        foreach (var part in new[] { "S-1-15-2-1", "BITS", "app.exe" }) Assert.Contains(part, package, StringComparison.Ordinal);
    }

    [Fact]
    public void Text_direction_characters_cannot_disguise_what_is_reviewed()
    {
        var op = ChangeOperation.Create(Draft with { DisplayName = "safe\u202Eexe", Program = "C:\\a\u2066b.exe" });
        string text = ChangeDescriber.Describe(op);
        Assert.DoesNotContain('\u202E', text);
        Assert.DoesNotContain('\u2066', text);
        Assert.Contains("[U+202E]", text, StringComparison.Ordinal);
    }

    private static string Export() => PowerShellWriter.StandaloneExport(new ExportRequest
    {
        ExportId = Id, Title = "t", Rules = [Draft], DefaultDenyOutbound = FirewallProfiles.Public,
        WeakeningRules = [new WeakeningRule("w", "w", "r")], DisableRules = [new WeakeningRule("d", "d", "r")],
    });

    [Fact]
    public void Export_records_what_it_changes_before_changing_it()
    {
        string script = Export();
        int lastSave = script.LastIndexOf("Save-ExportState $state", StringComparison.Ordinal);
        Assert.True(lastSave < script.LastIndexOf("-DefaultOutboundAction Block", StringComparison.Ordinal), "previous defaults saved first");
        // Rules are switched off only by the function that records them first.
        int function = script.IndexOf("function Disable-RecordedRule", StringComparison.Ordinal);
        int save = script.IndexOf("Save-ExportState", function, StringComparison.Ordinal);
        Assert.True(save > 0 && save < script.IndexOf("Disable-NetFirewallRule", function, StringComparison.Ordinal));
    }

    [Fact]
    public void Remove_keeps_its_record_when_something_was_not_undone_and_never_removes_by_wildcard()
    {
        string script = Export();
        Assert.DoesNotContain("Remove-NetFirewallRule -Name $rule.Name", script, StringComparison.Ordinal);
        Assert.Contains("$Incomplete", script, StringComparison.Ordinal);
    }

    private static CentralPackage Package => new()
    {
        PackageId = Id, Title = "t", Target = CentralTarget.GroupPolicy, Rules = [Draft], ChannelRuleIds = [Id],
        Defaults = [new(FirewallProfiles.Public, RuleDirection.Outbound, DefaultAction.Block)],
    };

    [Fact]
    public void Package_B_refuses_before_it_creates_a_GPO()
    {
        string b = CentralPackageWriter.GroupPolicyDefaultsScript(Package);
        Assert.True(b.IndexOf("if (-not $PackageAVerified)", StringComparison.Ordinal) < b.IndexOf("New-GPO", StringComparison.Ordinal));
    }

    [Fact]
    public void Package_A_removes_only_rules_with_this_apps_name_pattern() =>
        Assert.Contains("$_.Name -cmatch '^NetAuditor-[0-9a-f]{32}$'", CentralPackageWriter.GroupPolicyRulesScript(Package), StringComparison.Ordinal);

    [Fact]
    public void Intune_import_does_not_depend_on_the_language_of_Windows()
    {
        // Under Turkish rules "InterfaceTypes".ToLower() starts with a dotless i: the condition was silently dropped.
        string script = CentralPackageWriter.IntuneImportScript(Package);
        Assert.DoesNotContain(".ToLower()", script, StringComparison.Ordinal);
    }
}
