using System.Collections.Immutable;
using System.Net;
using NetAuditor.Core.Changes;
using NetAuditor.Core.Export;
using NetAuditor.Core.Firewall;
using NetAuditor.Core.Planning;
using NetAuditor.Scripting;

namespace NetAuditor.Core.Tests.Planning;

public class PsEscaperTests
{
    [Theory]
    [InlineData("plain", "'plain'")]
    [InlineData("it's", "'it''s'")]
    [InlineData("a\u2018b", "'a\u2018\u2018b'")]
    [InlineData("a\u2019b", "'a\u2019\u2019b'")]
    [InlineData("a\u201Ab", "'a\u201A\u201Ab'")]
    [InlineData("a\u201Bb", "'a\u201B\u201Bb'")]
    [InlineData("$(Remove-Item C:\\)", "'$(Remove-Item C:\\)'")]
    [InlineData("", "''")]
    public void Single_quoted_strings_double_every_quote_character(string value, string expected) =>
        Assert.Equal(expected, PsEscaper.SingleQuoted(value));

    [Fact]
    public void Comments_cannot_break_out_onto_a_new_line()
    {
        string text = PsEscaper.Comment("name\r\nRemove-Item C:\\ \u2028x\u0085y #> z");
        Assert.DoesNotContain('\n', text);
        Assert.DoesNotContain('\r', text);
        Assert.DoesNotContain('\u2028', text);
        Assert.DoesNotContain('\u0085', text);
        Assert.DoesNotContain("#>", text, StringComparison.Ordinal);
    }

    [Fact]
    public void Arrays_escape_each_element() =>
        Assert.Equal("@('a', 'b''c')", PsEscaper.Array(["a", "b'c"]));
}

public class RuleDraftTests
{
    private static RuleDraft Draft(Func<RuleDraft, RuleDraft>? change = null)
    {
        var d = new RuleDraft
        {
            Id = "0123456789abcdef0123456789abcdef", DisplayName = "Edge to example", Direction = RuleDirection.Outbound, Action = RuleAction.Allow,
            Program = @"%ProgramFiles(x86)%\Microsoft\Edge\Application\msedge.exe", Protocol = "TCP", RemotePorts = ["443"], RemoteAddresses = ["203.0.113.5"],
        };
        return change is null ? d : change(d);
    }

    [Fact]
    public void A_script_host_may_reach_a_narrow_destination()
    {
        var d = Draft(x => x with { Program = @"%SystemRoot%\System32\cmd.exe", RemoteAddresses = ["203.0.113.0/24", "2001:db8::/48"] });
        Assert.DoesNotContain(RuleDraftValidator.Validate(d), p => p.IsError);
    }

    [Fact]
    public void A_sound_draft_has_no_errors() => Assert.DoesNotContain(RuleDraftValidator.Validate(Draft()), p => p.IsError);

    [Theory]
    [InlineData("ports without TCP or UDP")]
    [InlineData("wildcard")]
    [InlineData("svchost without a service")]
    [InlineData("PolicyAppId with a service")]
    [InlineData("bad address")]
    [InlineData("bad port")]
    [InlineData("empty name")]
    [InlineData("relative path")]
    [InlineData("script host to any address")]
    [InlineData("bad service name")]
    [InlineData("no profiles")]
    [InlineData("bad id")]
    [InlineData("AllowBypass")]
    [InlineData("script host to all IPv4")]
    [InlineData("script host to Any")]
    [InlineData("script host to the internet")]
    [InlineData("script host to all IPv4 as a range")]
    [InlineData("script host to half the internet")]
    [InlineData("script host to a /8")]
    [InlineData("script host to all global IPv6")]
    [InlineData("svchost with Any service")]
    [InlineData("any service")]
    public void Invalid_drafts_are_refused(string what)
    {
        var d = what switch
        {
            "ports without TCP or UDP" => Draft(x => x with { Protocol = "ICMPv4" }),
            "wildcard" => Draft(x => x with { Program = @"C:\Program Files\*\app.exe" }),
            "svchost without a service" => Draft(x => x with { Program = @"%SystemRoot%\System32\svchost.exe" }),
            "PolicyAppId with a service" => Draft(x => x with { PolicyAppId = "Contoso", Service = "BITS", Program = @"%SystemRoot%\System32\svchost.exe" }),
            "bad address" => Draft(x => x with { RemoteAddresses = ["300.1.1.1"] }),
            "bad port" => Draft(x => x with { RemotePorts = ["70000"] }),
            "empty name" => Draft(x => x with { DisplayName = " " }),
            "relative path" => Draft(x => x with { Program = @"app.exe" }),
            "script host to any address" => Draft(x => x with { Program = @"%SystemRoot%\System32\WindowsPowerShell\v1.0\powershell.exe", RemoteAddresses = [] }),
            "bad service name" => Draft(x => x with { Service = "a b;c", Program = @"%SystemRoot%\System32\svchost.exe" }),
            "no profiles" => Draft(x => x with { Profiles = FirewallProfiles.None }),
            "bad id" => Draft(x => x with { Id = "../x" }),
            "AllowBypass" => Draft(x => x with { Action = RuleAction.AllowBypass }),
            "script host to all IPv4" => Draft(x => x with { Program = @"%SystemRoot%\System32\cmd.exe", RemoteAddresses = ["0.0.0.0/0"] }),
            "script host to Any" => Draft(x => x with { Program = @"%SystemRoot%\System32\cmd.exe", RemoteAddresses = ["Any"] }),
            "script host to the internet" => Draft(x => x with { Program = @"%SystemRoot%\System32\cmd.exe", RemoteAddresses = ["Internet"] }),
            "script host to all IPv4 as a range" => Draft(x => x with { Program = @"%SystemRoot%\System32\cmd.exe", RemoteAddresses = ["1.0.0.0-255.255.255.255"] }),
            "script host to half the internet" => Draft(x => x with { Program = @"%SystemRoot%\System32\cmd.exe", RemoteAddresses = ["0.0.0.0/1"] }),
            "script host to a /8" => Draft(x => x with { Program = @"%SystemRoot%\System32\cmd.exe", RemoteAddresses = ["10.0.0.0/8"] }),
            "script host to all global IPv6" => Draft(x => x with { Program = @"%SystemRoot%\System32\cmd.exe", RemoteAddresses = ["2000::/3"] }),
            "svchost with Any service" => Draft(x => x with { Program = @"%SystemRoot%\System32\svchost.exe", Service = " any " }),
            "any service" => Draft(x => x with { Service = "*" }),
            _ => throw new ArgumentException(what),
        };
        Assert.Contains(RuleDraftValidator.Validate(d), p => p.IsError);
    }

    [Fact]
    public void The_marker_round_trips_through_the_description()
    {
        var d = Draft(x => x with { Description = "Why: Edge updates" });
        Assert.Equal(d.Id, RuleDraft.IdFromDescription(d.FullDescription));
        Assert.Equal($"{ProductInfo.Name}-{d.Id}", d.RuleName);
        Assert.Null(RuleDraft.IdFromDescription("someone else's rule"));
        Assert.Null(RuleDraft.IdFromDescription($"[{ProductInfo.Name} id=../../evil]"));
    }

    [Fact]
    public void A_draft_becomes_an_evaluable_rule()
    {
        var rule = Draft().ToFirewallRule();
        Assert.Equal(IpProtocol.Tcp, rule.Protocol);
        Assert.Equal(Match.Yes, rule.RemoteAddresses.Contains(IPAddress.Parse("203.0.113.5")));
        Assert.Equal(Match.No, rule.RemotePorts.Contains(80));
        Assert.Equal(ProductInfo.FirewallRuleGroup, rule.Group);
    }
}

public class ScopeLadderTests
{
    private static readonly ScopeSubject Outbound = new()
    {
        Direction = RuleDirection.Outbound, Program = @"C:\Program Files\App\app.exe", Protocol = "TCP",
        RemoteAddress = IPAddress.Parse("203.0.113.5"), RemotePort = 443, LocalPort = 50123,
    };

    [Fact]
    public void Outbound_options_run_from_narrow_to_broad()
    {
        var options = ScopeLadder.Suggest(Outbound);
        Assert.Equal(["This address and port", "This network and port", "This port, any address", "Any destination"], options.Select(o => o.Name));
        Assert.Equal(["203.0.113.5"], options[0].Draft.RemoteAddresses);
        Assert.Equal(["203.0.113.0/24"], options[1].Draft.RemoteAddresses);
        Assert.Empty(options[2].Draft.RemoteAddresses);
        Assert.Equal(["443"], options[2].Draft.RemotePorts);
        Assert.Empty(options[3].Draft.RemotePorts);
        Assert.Single(options, o => o.Recommended);
        Assert.True(options[0].Recommended);
        Assert.All(options, o => Assert.Equal(Outbound.Program, o.Draft.Program));
    }

    [Fact]
    public void A_CDN_destination_recommends_the_port_without_addresses()
    {
        var options = ScopeLadder.Suggest(Outbound with { Organisation = "Akamai International B.V." });
        var recommended = Assert.Single(options, o => o.Recommended);
        Assert.Equal("This port, any address", recommended.Name);
        Assert.Contains("CDN", recommended.Reason, StringComparison.Ordinal);
    }

    [Fact]
    public void Inbound_options_fix_the_local_port_and_widen_the_sender()
    {
        var options = ScopeLadder.Suggest(Outbound with { Direction = RuleDirection.Inbound, LocalPort = 8080, RemotePort = 50000, RemoteAddress = IPAddress.Parse("192.168.1.50") });
        Assert.Equal(["This sender", "The local subnet", "Any sender"], options.Select(o => o.Name));
        Assert.All(options, o => Assert.Equal(["8080"], o.Draft.LocalPorts));
        Assert.Equal(["LocalSubnet"], options[1].Draft.RemoteAddresses);
        Assert.True(options[1].Recommended); // a sender on the local network: the local subnet covers it
        var fromInternet = ScopeLadder.Suggest(Outbound with { Direction = RuleDirection.Inbound, LocalPort = 8080 });
        Assert.True(fromInternet[0].Recommended); // a public sender: only that sender, never the whole internet by default
    }

    [Fact]
    public void An_svchost_connection_is_bound_to_its_service()
    {
        var options = ScopeLadder.Suggest(Outbound with { Program = @"C:\Windows\System32\svchost.exe", Service = "BITS" });
        Assert.All(options, o => Assert.Equal("BITS", o.Draft.Service));
        Assert.All(options, o => Assert.Equal(@"C:\Windows\System32\svchost.exe", o.Draft.Program)); // made portable only on export
    }

    [Fact]
    public void IPv6_networks_use_a_48_prefix()
    {
        var options = ScopeLadder.Suggest(Outbound with { RemoteAddress = IPAddress.Parse("2001:db8:1234:5678::9") });
        Assert.Equal(["2001:db8:1234::/48"], options[1].Draft.RemoteAddresses);
    }
}

public class AdviceTests
{
    private static readonly RuleDraft Allow = new()
    {
        Id = "0123456789abcdef0123456789abcdef", DisplayName = "x", Direction = RuleDirection.Outbound, Action = RuleAction.Allow,
        Program = @"C:\Program Files\App 2.3.1\app.exe", Protocol = "TCP", RemotePorts = ["443"],
    };

    private static AdviceContext Context(DefaultAction outbound = DefaultAction.Allow, GpoBool localRules = GpoBool.NotConfigured) => new()
    {
        Profiles = [.. new[] { FirewallProfiles.Domain, FirewallProfiles.Private, FirewallProfiles.Public }
            .Select(p => new FirewallProfileSettings { Profile = p, DefaultOutboundAction = outbound, AllowLocalFirewallRules = localRules })],
    };

    [Fact]
    public void Outbound_allow_under_default_allow_changes_nothing() =>
        Assert.Contains(BuilderAdvice.For(Allow, Context()), a => a.Kind == AdviceKind.OutboundAllowNoEffect);

    [Fact]
    public void Outbound_allow_under_default_block_is_effective() =>
        Assert.DoesNotContain(BuilderAdvice.For(Allow, Context(DefaultAction.Block)), a => a.Kind == AdviceKind.OutboundAllowNoEffect);

    [Fact]
    public void Ignored_local_rules_are_an_error() =>
        Assert.Contains(BuilderAdvice.For(Allow, Context(localRules: GpoBool.False)), a => a.Kind == AdviceKind.LocalRulesIgnored && a.Severity == AdviceSeverity.Error);

    [Fact]
    public void A_versioned_folder_is_warned_about() =>
        Assert.Contains(BuilderAdvice.For(Allow, Context()), a => a.Kind == AdviceKind.VersionedPath);

    [Fact]
    public void A_block_rule_explains_precedence_and_warns_about_dns()
    {
        var block = Allow with { Action = RuleAction.Block, Program = null, Protocol = "UDP", RemotePorts = ["53"] };
        var advice = BuilderAdvice.For(block, Context());
        Assert.Contains(advice, a => a.Kind == AdviceKind.BlockOverridesAllow);
        Assert.Contains(advice, a => a.Kind == AdviceKind.MayCutEssentials);
    }

    [Fact]
    public void Remote_session_is_warned_about_for_inbound_block_on_rdp()
    {
        var block = Allow with { Direction = RuleDirection.Inbound, Action = RuleAction.Block, Program = null, RemotePorts = [], LocalPorts = ["3389"] };
        Assert.Contains(BuilderAdvice.For(block, Context() with { RemoteSession = true }), a => a.Kind == AdviceKind.MayCutRemoteAccess && a.Severity == AdviceSeverity.Error);
    }

    [Fact]
    public void Fqdn_rules_name_every_missing_prerequisite()
    {
        var text = BuilderAdvice.FqdnPrerequisites(new FqdnPrerequisiteState(DefenderRunning: true, NetworkProtection: "Off", DohEnabled: null));
        Assert.False(text.Met);
        Assert.Contains(text.Missing, m => m.Contains("Network Protection", StringComparison.Ordinal));
        Assert.Contains(text.Missing, m => m.Contains("DNS over HTTPS", StringComparison.Ordinal));
        Assert.True(BuilderAdvice.FqdnPrerequisites(new FqdnPrerequisiteState(true, "Audit", false)).Met);
    }

    [Fact]
    public void Inverse_ranges_exclude_exactly_the_given_addresses()
    {
        var inverse = AddressRanges.Inverse(["10.0.0.0/8", "192.168.1.5"]);
        var set = AddressSet.Parse(inverse);
        Assert.Equal(Match.No, set.Contains(IPAddress.Parse("10.20.30.40")));
        Assert.Equal(Match.No, set.Contains(IPAddress.Parse("192.168.1.5")));
        Assert.Equal(Match.Yes, set.Contains(IPAddress.Parse("192.168.1.6")));
        Assert.Equal(Match.Yes, set.Contains(IPAddress.Parse("9.255.255.255")));
        Assert.Equal(Match.Yes, set.Contains(IPAddress.Parse("2001:db8::1"))); // IPv6 not excluded: all of it stays
    }
}

public class DraftCheckTests
{
    private static FirewallRule Existing(string id, RuleAction action, string? program, params string[] remotePorts) => new()
    {
        Id = id, DisplayName = id, Direction = RuleDirection.Outbound, Action = action, Program = program,
        Protocol = IpProtocol.Tcp, RemotePorts = remotePorts.Length == 0 ? PortSet.Any : PortSet.Parse(remotePorts),
    };

    private static readonly RuleDraft Draft = new()
    {
        Id = "0123456789abcdef0123456789abcdef", DisplayName = "app 443", Direction = RuleDirection.Outbound, Action = RuleAction.Allow,
        Program = @"C:\Apps\app.exe", Protocol = "TCP", RemotePorts = ["443"],
    };

    [Fact]
    public void Finds_duplicates_wider_rules_and_conflicts()
    {
        var rules = new[]
        {
            Existing("same", RuleAction.Allow, @"C:\Apps\app.exe", "443"),
            Existing("wider", RuleAction.Allow, null),
            Existing("narrower", RuleAction.Allow, @"C:\Apps\app.exe", "443") with { RemoteAddresses = AddressSet.Parse(["203.0.113.5"]) },
            Existing("blocker", RuleAction.Block, @"C:\Apps\app.exe"),
            Existing("unrelated", RuleAction.Allow, @"C:\Other\o.exe", "80"),
        };
        var relations = DraftChecker.Relations(Draft, rules, _ => null);
        Assert.Contains(relations, r => r.RuleId == "same" && r.Kind == DraftRelationKind.Duplicate);
        Assert.Contains(relations, r => r.RuleId == "wider" && r.Kind == DraftRelationKind.AlreadyCovered);
        Assert.Contains(relations, r => r.RuleId == "narrower" && r.Kind == DraftRelationKind.MakesRedundant);
        Assert.Contains(relations, r => r.RuleId == "blocker" && r.Kind == DraftRelationKind.BlockedBy);
        Assert.DoesNotContain(relations, r => r.RuleId == "unrelated");
    }

    [Fact]
    public void History_preview_counts_matches_per_program_and_names_other_programs()
    {
        var flows = new[]
        {
            new HistoryFlow(@"C:\Apps\app.exe", null, RuleDirection.Outbound, 6, IPAddress.Parse("203.0.113.5"), 443, 50000, FirewallProfiles.Private),
            new HistoryFlow(@"C:\Apps\app.exe", null, RuleDirection.Outbound, 6, IPAddress.Parse("203.0.113.5"), 80, 50001, FirewallProfiles.Private),
            new HistoryFlow(@"C:\Other\o.exe", null, RuleDirection.Outbound, 6, IPAddress.Parse("203.0.113.5"), 443, 50002, FirewallProfiles.Private),
        };
        var preview = DraftChecker.Preview(Draft, flows, _ => null);
        Assert.Equal(1, preview.Matched);
        Assert.Empty(preview.OtherPrograms);
        var any = DraftChecker.Preview(Draft with { Program = null }, flows, _ => null, intendedProgram: @"C:\Apps\app.exe");
        Assert.Equal(2, any.Matched);
        Assert.Equal([@"C:\Other\o.exe"], any.OtherPrograms.Select(p => p.Program));
    }
}

public class ChangeSetTests
{
    private static readonly RuleDraft Draft = new()
    {
        Id = "0123456789abcdef0123456789abcdef", DisplayName = "app", Direction = RuleDirection.Outbound, Action = RuleAction.Allow,
        Program = @"C:\Apps\app.exe", Protocol = "TCP", RemotePorts = ["443"],
    };

    private static FirewallRule Created(RuleDraft d) => d.ToFirewallRule() with { Id = d.RuleName, Origin = RuleOrigin.Local };

    private static FirewallState State(params FirewallRule[] rules) => new(
        [.. rules],
        [.. new[] { FirewallProfiles.Domain, FirewallProfiles.Private, FirewallProfiles.Public }.Select(p => new FirewallProfileSettings { Profile = p })]);

    private static ChangeSet Set(params ChangeOperation[] ops) => new()
    {
        Id = "fedcba9876543210fedcba9876543210", Title = "test", CreatedUtc = new DateTime(2026, 12, 22, 0, 0, 0, DateTimeKind.Utc), Operations = [.. ops],
    };

    [Fact]
    public void Creating_a_valid_rule_is_allowed() =>
        Assert.Empty(ChangeSetValidator.Validate(Set(ChangeOperation.Create(Draft)), State()));

    [Fact]
    public void Default_inbound_allow_is_refused()
    {
        var v = ChangeSetValidator.Validate(Set(ChangeOperation.SetDefault(FirewallProfiles.Public, RuleDirection.Inbound, DefaultAction.Allow)), State());
        Assert.Contains(v, x => x.Contains("inbound", StringComparison.OrdinalIgnoreCase));
    }

    [Fact]
    public void Default_outbound_block_is_allowed_with_the_automatic_rollback()
    {
        Assert.Empty(ChangeSetValidator.Validate(Set(ChangeOperation.SetDefault(FirewallProfiles.Public, RuleDirection.Outbound, DefaultAction.Block)) with { RollbackMinutes = 10 }, State()));
        // Without the automatic rollback, tightening a default is refused.
        Assert.Contains(ChangeSetValidator.Validate(Set(ChangeOperation.SetDefault(FirewallProfiles.Public, RuleDirection.Outbound, DefaultAction.Block)), State()),
            v => v.Contains("rollback", StringComparison.Ordinal));
    }

    [Fact]
    public void Only_rules_this_app_created_can_be_removed_or_updated()
    {
        var foreign = new FirewallRule { Id = "{foreign}", DisplayName = "foreign", Group = ProductInfo.FirewallRuleGroup };
        Assert.NotEmpty(ChangeSetValidator.Validate(Set(ChangeOperation.Remove("{foreign}")), State(foreign)));
        // Same group but no matching marker: still not ours.
        var lookalike = Created(Draft) with { Description = "no marker" };
        Assert.NotEmpty(ChangeSetValidator.Validate(Set(ChangeOperation.Remove(Draft.RuleName)), State(lookalike)));
        Assert.Empty(ChangeSetValidator.Validate(Set(ChangeOperation.Remove(Draft.RuleName)), State(Created(Draft))));
        Assert.Empty(ChangeSetValidator.Validate(Set(ChangeOperation.Update(Draft with { RemotePorts = ["8443"] }, Draft)), State(Created(Draft))));
        Assert.NotEmpty(ChangeSetValidator.Validate(Set(ChangeOperation.Update(Draft with { RemotePorts = ["8443"] })), State(Created(Draft))));
    }

    [Fact]
    public void Only_local_rules_can_be_disabled()
    {
        var gpo = new FirewallRule { Id = "{gpo}", DisplayName = "gpo", Origin = RuleOrigin.GroupPolicy };
        var local = new FirewallRule { Id = "{local}", DisplayName = "local", Origin = RuleOrigin.Local };
        Assert.NotEmpty(ChangeSetValidator.Validate(Set(ChangeOperation.Disable("{gpo}")), State(gpo)));
        Assert.Empty(ChangeSetValidator.Validate(Set(ChangeOperation.Disable("{local}")), State(local)));
        Assert.NotEmpty(ChangeSetValidator.Validate(Set(ChangeOperation.Disable("{missing}")), State(local)));
    }

    [Fact]
    public void Creating_a_rule_whose_name_already_exists_is_refused() =>
        Assert.NotEmpty(ChangeSetValidator.Validate(Set(ChangeOperation.Create(Draft)), State(Created(Draft))));

    [Fact]
    public void Default_action_set_by_policy_is_refused()
    {
        var state = State() with { Policy = [new FirewallProfileSettings { Profile = FirewallProfiles.Public, DefaultOutboundAction = DefaultAction.Allow }] };
        Assert.NotEmpty(ChangeSetValidator.Validate(Set(ChangeOperation.SetDefault(FirewallProfiles.Public, RuleDirection.Outbound, DefaultAction.Block)), state));
    }

    [Fact]
    public void Undo_inverts_every_operation()
    {
        var local = new FirewallRule { Id = "{local}", DisplayName = "local", Origin = RuleOrigin.Local, Enabled = true };
        var before = State(Created(Draft), local);
        var set = Set(
            ChangeOperation.Create(Draft with { Id = "11111111111111111111111111111111" }),
            ChangeOperation.Update(Draft with { RemotePorts = ["8443"] }),
            ChangeOperation.Disable("{local}"),
            ChangeOperation.SetDefault(FirewallProfiles.Public, RuleDirection.Outbound, DefaultAction.Block));
        var undo = UndoPlanner.Plan(set, before, backupId: "20261222-120000-fedcba98");
        Assert.Equal(set.Id, undo.UndoOf);
        Assert.Equal(
            [ChangeKind.SetDefaultAction, ChangeKind.EnableRule, ChangeKind.UpdateCreatedRule, ChangeKind.RemoveCreatedRule],
            undo.Operations.Select(o => o.Kind));
        // Undoing the update expects the rule exactly as the change left it.
        Assert.Equal(["8443"], undo.Operations.Single(o => o.Kind == ChangeKind.UpdateCreatedRule).Expected!.RemotePorts);
        Assert.Equal(DefaultAction.NotConfigured, undo.Operations[0].Action);
        Assert.Equal(["443"], undo.Operations[2].Rule!.RemotePorts);
    }

    [Fact]
    public void Undo_of_an_inbound_allow_default_goes_through_the_backup()
    {
        var before = State() with
        {
            Profiles = [new FirewallProfileSettings { Profile = FirewallProfiles.Public, DefaultInboundAction = DefaultAction.Allow }],
        };
        var undo = UndoPlanner.Plan(Set(ChangeOperation.SetDefault(FirewallProfiles.Public, RuleDirection.Inbound, DefaultAction.Block)), before, "20261222-120000-fedcba98");
        var op = Assert.Single(undo.Operations);
        Assert.Equal(ChangeKind.RestoreBackup, op.Kind);
    }

    [Fact]
    public void Change_sets_round_trip_through_json()
    {
        var set = Set(ChangeOperation.Create(Draft), ChangeOperation.SetDefault(FirewallProfiles.Public, RuleDirection.Outbound, DefaultAction.Block));
        var back = ChangeSetJson.Parse(ChangeSetJson.Write(set));
        Assert.Equal(set.Operations.Length, back.Operations.Length);
        Assert.Equal(Draft.RemotePorts, back.Operations[0].Rule!.RemotePorts);
        Assert.Equal(DefaultAction.Block, back.Operations[1].Action);
    }

    [Fact]
    public void Oversized_or_malformed_json_is_rejected()
    {
        Assert.Throws<InvalidDataException>(() => ChangeSetJson.Parse("{"));
        Assert.Throws<InvalidDataException>(() => ChangeSetJson.Parse(new string(' ', ChangeSetJson.MaxBytes + 1)));
    }
}

public class PowerShellTests
{
    private static readonly RuleDraft Draft = new()
    {
        Id = "0123456789abcdef0123456789abcdef", DisplayName = "O'Brien's app", Description = "Line one\nline two",
        Direction = RuleDirection.Outbound, Action = RuleAction.Allow, Program = @"%ProgramFiles%\O'Brien\app.exe",
        Protocol = "TCP", RemotePorts = ["443", "8443"], RemoteAddresses = ["203.0.113.0/24"], Profiles = FirewallProfiles.Private | FirewallProfiles.Public,
    };

    [Fact]
    public void Rule_command_escapes_and_names_every_condition()
    {
        string cmd = PowerShellWriter.NewRuleCommand(Draft);
        Assert.StartsWith("New-NetFirewallRule", cmd, StringComparison.Ordinal);
        Assert.Contains("-Name 'NetAuditor-0123456789abcdef0123456789abcdef'", cmd, StringComparison.Ordinal);
        Assert.Contains("-DisplayName 'O''Brien''s app'", cmd, StringComparison.Ordinal);
        Assert.Contains("-Program '%ProgramFiles%\\O''Brien\\app.exe'", cmd, StringComparison.Ordinal);
        Assert.Contains("-RemotePort @('443', '8443')", cmd, StringComparison.Ordinal);
        Assert.Contains("-Profile 'Private, Public'", cmd, StringComparison.Ordinal);
        Assert.Contains("-Group 'NetAuditor'", cmd, StringComparison.Ordinal);
        Assert.DoesNotContain("-Service", cmd, StringComparison.Ordinal);
    }

    [Fact]
    public void Export_script_has_the_required_switches_and_safety_steps()
    {
        string script = PowerShellWriter.StandaloneExport(new ExportRequest { Rules = [Draft], ExportId = "abcdef0123456789abcdef0123456789", Title = "Test" });
        foreach (var required in new[] { "[CmdletBinding(SupportsShouldProcess = $true", "[switch]$Remove", "#Requires -RunAsAdministrator",
                     "netsh.exe", "advfirewall export", "AllowLocalFirewallRules", "Get-NetFirewallRule", "Created", "Skipped", "Failed", "Test-Path" })
            Assert.Contains(required, script, StringComparison.Ordinal);
        Assert.DoesNotContain("Set-NetFirewallProfile", script, StringComparison.Ordinal); // defaults only when selected
        Assert.DoesNotContain("\nline two", script, StringComparison.Ordinal);           // a description cannot break into code
        // Modules load from System32 only, before any firewall cmdlet runs.
        int modules = script.IndexOf("$env:PSModulePath =", StringComparison.Ordinal);
        Assert.True(modules > 0 && modules < script.IndexOf("Get-NetFirewall", StringComparison.Ordinal));
        Assert.Contains("$PSModuleAutoLoadingPreference = 'None'", script, StringComparison.Ordinal);
    }

    [Fact]
    public void RuleHelper_scripts_also_pin_the_module_path()
    {
        var set = new ChangeSet { Id = "fedcba9876543210fedcba9876543210", Title = "t", CreatedUtc = DateTime.UtcNow, Operations = [ChangeOperation.Create(Draft)] };
        foreach (var script in new[] { PowerShellWriter.ChangeSetScript(set, new Dictionary<string, string>()), PowerShellWriter.RegisterRollbackScript("t", @"C:\b.wfw", 10), PowerShellWriter.UnregisterRollbackScript("t") })
            Assert.Contains("$env:PSModulePath =", script, StringComparison.Ordinal);
    }

    [Fact]
    public void A_pending_rollback_is_never_replaced()
    {
        string script = PowerShellWriter.StandaloneExport(new ExportRequest
        {
            Rules = [Draft], ExportId = "abcdef0123456789abcdef0123456789", Title = "Test", DefaultDenyOutbound = FirewallProfiles.Public,
        });
        int check = script.IndexOf("still pending", StringComparison.Ordinal);
        int register = script.IndexOf("Register-FirewallRollback $RollbackTask", StringComparison.Ordinal);
        Assert.True(check > 0 && check < register);
        Assert.Contains("if (-not $state.Backup) { $state.Backup = $Backup }", script, StringComparison.Ordinal);
        // A finished rollback is not mistaken for a pending one, and confirming checks the defaults really are Block.
        Assert.Contains("Get-ScheduledTaskInfo", script, StringComparison.Ordinal);
        Assert.Contains("Test-DefaultsApplied", script, StringComparison.Ordinal);
        Assert.Contains("if ($DefaultsSkipped) {", script, StringComparison.Ordinal);
    }

    [Fact]
    public void Default_deny_is_only_included_when_selected_and_comes_last_with_rollback()
    {
        string script = PowerShellWriter.StandaloneExport(new ExportRequest
        {
            Rules = [Draft], ExportId = "abcdef0123456789abcdef0123456789", Title = "Test", DefaultDenyOutbound = FirewallProfiles.Public,
        });
        int rules = script.IndexOf("New-NetFirewallRule", StringComparison.Ordinal);
        int deny = script.LastIndexOf("-DefaultOutboundAction Block", StringComparison.Ordinal);
        Assert.True(rules > 0 && deny > rules, "allow rules first, default-deny last");
        Assert.Contains("[switch]$ConfirmWorking", script, StringComparison.Ordinal);
        Assert.Contains("Register-ScheduledTask", script, StringComparison.Ordinal);
    }

    [Fact]
    public void Portability_replaces_machine_paths_and_flags_what_cannot_move()
    {
        var p = Portability.Analyze(Draft with { Program = @"C:\Program Files (x86)\App\app.exe" });
        Assert.Equal(@"%ProgramFiles(x86)%\App\app.exe", p.Rule.Program);
        var user = Portability.Analyze(Draft with { Program = @"C:\Users\demo\AppData\Local\App\app.exe", LocalAddresses = ["192.168.1.20"] });
        Assert.Contains(user.Flags, f => f.Contains("user profile", StringComparison.Ordinal));
        Assert.Contains(user.Flags, f => f.Contains("local address", StringComparison.Ordinal));
        Assert.Contains(Portability.Analyze(Draft with { Program = @"C:\Apps\App 2.1.3\app.exe" }).Flags, f => f.Contains("version", StringComparison.Ordinal));
    }

    [Fact]
    public void Portability_uses_the_folders_of_this_computer_not_drive_C()
    {
        var onD = new MachineFolders(@"D:\Windows", @"E:\Programs", @"E:\Programs (x86)", @"D:\ProgramData");
        string? Move(string program) => Portability.Analyze(Draft with { Program = program }, onD).Rule.Program;
        Assert.Equal(@"%SystemRoot%\System32\svchost.exe", Move(@"d:\windows\System32\svchost.exe"));
        Assert.Equal(@"%ProgramFiles%\App\app.exe", Move(@"E:\Programs\App\app.exe"));
        Assert.Equal(@"%ProgramFiles(x86)%\App\app.exe", Move(@"E:\Programs (x86)\App\app.exe"));
        // The standard location on another computer is not this computer's Program Files: left alone and flagged.
        var other = Portability.Analyze(Draft with { Program = @"C:\Program Files\App\app.exe" }, onD);
        Assert.Equal(@"C:\Program Files\App\app.exe", other.Rule.Program);
        Assert.Contains(other.Flags, f => f.Contains("drive C:", StringComparison.Ordinal));
        Assert.Contains(Portability.Analyze(Draft with { Program = @"E:\Users\demo\app.exe" }, onD).Flags, f => f.Contains("user profile", StringComparison.Ordinal));
    }

    [Fact]
    public void Machine_folders_ignore_missing_and_relative_values()
    {
        var f = MachineFolders.From(n => n switch { "SystemRoot" => @"D:\Windows\", "ProgramFiles" => "relative", _ => null });
        Assert.Equal(@"D:\Windows", f.Windows);
        Assert.Null(f.ProgramFiles);
        Assert.Equal(@"E:\x\a.exe", Portability.Analyze(Draft with { Program = @"E:\x\a.exe" }, f).Rule.Program);
    }
}

public class VerificationTests
{
    private static readonly RuleDraft Draft = new()
    {
        Id = "0123456789abcdef0123456789abcdef", DisplayName = "app", Direction = RuleDirection.Outbound, Action = RuleAction.Allow,
        Program = @"%ProgramFiles%\App\app.exe", Protocol = "TCP", RemotePorts = ["443", "80"],
    };

    private static Func<string, string?> Env => name => name == "ProgramFiles" ? @"C:\Program Files" : null;

    private static ChangeSet Set(params ChangeOperation[] ops) => new()
    {
        Id = "fedcba9876543210fedcba9876543210", Title = "t", CreatedUtc = DateTime.UtcNow, Operations = [.. ops],
    };

    [Fact]
    public void A_rule_read_back_with_equivalent_values_verifies()
    {
        // Windows may return the expanded path and the ports in another order.
        var actual = Draft.ToFirewallRule() with { Program = @"C:\Program Files\App\app.exe", RemotePorts = PortSet.Parse(["80", "443"]) };
        var state = new FirewallState([actual], []);
        Assert.Empty(ChangeVerifier.Verify(Set(ChangeOperation.Create(Draft)), state, Env));
    }

    [Fact]
    public void A_wider_rule_than_reviewed_fails_verification()
    {
        var actual = Draft.ToFirewallRule() with { RemotePorts = PortSet.Any };
        var problems = ChangeVerifier.Verify(Set(ChangeOperation.Create(Draft)), new FirewallState([actual], []), Env);
        Assert.Contains(problems, p => p.Contains("remote ports", StringComparison.Ordinal));
    }

    [Fact]
    public void Missing_rules_defaults_and_states_are_reported()
    {
        var local = new FirewallRule { Id = "{x}", DisplayName = "x", Enabled = true };
        var state = new FirewallState([local], [new FirewallProfileSettings { Profile = FirewallProfiles.Public }]);
        var problems = ChangeVerifier.Verify(Set(
            ChangeOperation.Create(Draft), ChangeOperation.Disable("{x}"),
            ChangeOperation.SetDefault(FirewallProfiles.Public, RuleDirection.Outbound, DefaultAction.Block)), state, Env);
        Assert.Equal(3, problems.Count);
    }

    [Fact]
    public void Default_set_only_by_MDM_counts_as_policy()
    {
        var local = new FirewallProfileSettings { Profile = FirewallProfiles.Public };                                     // not configured locally
        var effective = new FirewallProfileSettings { Profile = FirewallProfiles.Public, DefaultOutboundAction = DefaultAction.Block }; // yet Block
        var state = FirewallState.ForLocalChanges([], [local], [effective], []);
        var v = ChangeSetValidator.Validate(new ChangeSet
        {
            Id = "fedcba9876543210fedcba9876543210", Title = "t", CreatedUtc = DateTime.UtcNow,
            Operations = [ChangeOperation.SetDefault(FirewallProfiles.Public, RuleDirection.Outbound, DefaultAction.Allow)],
        }, state);
        Assert.Contains(v, x => x.Contains("central policy", StringComparison.Ordinal));
    }

    [Fact]
    public void Creating_a_rule_when_local_rules_are_ignored_everywhere_is_refused()
    {
        var effective = new[] { FirewallProfiles.Domain, FirewallProfiles.Private, FirewallProfiles.Public }
            .Select(p => new FirewallProfileSettings { Profile = p, AllowLocalFirewallRules = GpoBool.False }).ToImmutableArray();
        var state = FirewallState.ForLocalChanges([], [], effective, []);
        Assert.Contains(ChangeSetValidator.Validate(Set(ChangeOperation.Create(Draft)), state), x => x.Contains("ignore local rules", StringComparison.Ordinal));
    }

    [Fact]
    public void Change_records_round_trip()
    {
        var record = new ChangeRecord
        {
            Applied = Set(ChangeOperation.Create(Draft)), Undo = Set(ChangeOperation.Remove(Draft.RuleName)) with { Id = "11111111111111111111111111111111" },
            BackupId = "20261222-120000-fedcba98", AppliedUtc = DateTime.UtcNow, Status = ChangeStatus.Verified,
        };
        var back = ChangeRecord.Parse(record.ToJson());
        Assert.Equal(ChangeStatus.Verified, back.Status);
        Assert.Equal(Draft.RuleName, back.Undo!.Operations[0].RuleId);
    }

    [Fact]
    public void Rules_this_app_created_round_trip_to_drafts()
    {
        var rule = (Draft with { Description = "why" }).ToFirewallRule();
        var draft = RuleDraft.FromCreatedRule(rule)!;
        Assert.Equal("why", draft.Description);
        Assert.Empty(ChangeVerifier.Differences(draft, rule, Env));
        Assert.Null(RuleDraft.FromCreatedRule(rule with { Id = "{other}" }));
        // Conditions a draft cannot express must not be silently dropped (the undo would widen the rule).
        Assert.Null(RuleDraft.FromCreatedRule(rule with { Unreadable = UnreadableParts.Addresses }));
        Assert.Null(RuleDraft.FromCreatedRule(rule with { Owner = "S-1-5-21-1-2-3-1001" }));
        Assert.Null(RuleDraft.FromCreatedRule(rule with { Interfaces = ["Ethernet"] }));
        Assert.Null(RuleDraft.FromCreatedRule(rule with { SecurityConditions = ["Authentication=Required"] }));
    }
}

public class AppIdTaggingTests
{
    [Fact]
    public void Authoring_uses_microsofts_cmdlets_and_never_deploys()
    {
        string script = AppIdTaggingWriter.AuthoringScript("Browsers", [new AppIdTagTarget(@"C:\Program Files\App\app.exe", "NetAuditor", "Browser")]);
        Assert.Contains("New-CIPolicy -Rules $rules -FilePath $xml -AppIdTaggingPolicy", script, StringComparison.Ordinal);
        Assert.Contains("ConvertFrom-CIPolicy", script, StringComparison.Ordinal);
        Assert.DoesNotContain("--update-policy", script, StringComparison.Ordinal); // authoring never deploys
        Assert.Contains("Unverified", script, StringComparison.Ordinal);
    }

    [Theory]
    [InlineData("bad key")]
    [InlineData("a;b")]
    [InlineData("x'y")]
    public void Tags_outside_the_CSP_character_set_are_refused(string key) =>
        Assert.Throws<ArgumentException>(() => AppIdTaggingWriter.AuthoringScript("p", [new AppIdTagTarget(@"C:\a.exe", key, "v")]));

    [Fact]
    public void Deployment_runs_citool_by_absolute_path_and_then_the_rules_script()
    {
        string script = AppIdTaggingWriter.DeploymentScript("{BF61FE40-8929-4FDF-9EC2-F7A767717F0B}.cip");
        Assert.Contains("Join-Path ([Environment]::SystemDirectory) 'CiTool.exe'", script, StringComparison.Ordinal);
        Assert.Contains(AppIdTaggingWriter.RulesScriptName, script, StringComparison.Ordinal);
        Assert.Throws<ArgumentException>(() => AppIdTaggingWriter.DeploymentScript("..\\evil.cip"));
    }

    [Fact]
    public void A_tag_cannot_be_combined_with_a_service()
    {
        var d = new RuleDraft { Id = RuleDraft.NewId(), DisplayName = "x", Program = @"%SystemRoot%\System32\svchost.exe", Service = "BITS", PolicyAppId = "NetAuditor" };
        Assert.Contains(RuleDraftValidator.Validate(d), p => p.IsError && p.Field == "PolicyAppId");
    }
}


public class ReviewFixTests
{
    [Fact]
    public void A_subject_without_program_service_or_package_gets_no_scopes() =>
        Assert.Empty(ScopeLadder.Suggest(new ScopeSubject { Direction = RuleDirection.Outbound, Protocol = "TCP", RemoteAddress = System.Net.IPAddress.Parse("192.0.2.1"), RemotePort = 443 }));

    [Fact]
    public void AppId_scripts_pin_the_module_path()
    {
        string author = AppIdTaggingWriter.AuthoringScript("p", [new AppIdTagTarget(@"C:\a.exe", "k", "v")]);
        string deploy = AppIdTaggingWriter.DeploymentScript("{BF61FE40-8929-4FDF-9EC2-F7A767717F0B}.cip");
        foreach (var s in new[] { author, deploy })
            Assert.True(s.IndexOf("$env:PSModulePath =", StringComparison.Ordinal) is > 0 and var i && i < s.IndexOf("Join-Path", StringComparison.Ordinal) || !s.Contains("Join-Path", StringComparison.Ordinal));
        Assert.Contains("'ConfigCI'", author, StringComparison.Ordinal);
    }
}

public class LiveDifferenceTests
{
    private static readonly RuleDraft Draft = new()
    {
        Id = "0123456789abcdef0123456789abcdef", DisplayName = "x", Program = @"%ProgramFiles%\App\app.exe", Protocol = "TCP", RemotePorts = ["443"],
    };

    private static NetAuditor.Core.Pipe.RuleRow Row(RuleDraft d, string? remoteAddresses = null)
    {
        var r = d.ToFirewallRule();
        return new(r.Id, r.DisplayName, r.Group, r.Direction.ToString(), r.Action.ToString(), r.Enabled, "Local", r.Profiles.ToString(), r.Program, r.Service, r.Package,
            r.Protocol.ToString(), r.LocalPorts.ToString(), r.RemotePorts.ToString(), remoteAddresses ?? r.RemoteAddresses.ToString(), "Strong", "", [], "Used", null, 0, [], [], []);
    }

    [Fact]
    public void An_unchanged_rule_has_no_differences() => Assert.Empty(Draft.DifferencesFrom(Row(Draft)));

    [Fact]
    public void A_rule_narrowed_outside_the_app_is_reported() =>
        Assert.Contains(Draft.DifferencesFrom(Row(Draft, "192.0.2.1")), d => d.StartsWith("Remote addresses", StringComparison.Ordinal));
}

public class UpdateFreshnessTests
{
    private static readonly RuleDraft Draft = new()
    {
        Id = "0123456789abcdef0123456789abcdef", DisplayName = "x", Program = @"C:\App\app.exe", Protocol = "TCP", RemotePorts = ["443"],
    };

    private static FirewallState State(FirewallRule live) =>
        new([live], [new FirewallProfileSettings { Profile = FirewallProfiles.Public, DefaultOutboundAction = DefaultAction.Allow, DefaultInboundAction = DefaultAction.Block }]);

    private static ChangeSet Set(ChangeOperation op) => new() { Id = RuleDraft.NewId(), Title = "t", CreatedUtc = DateTime.UtcNow, Operations = [op] };

    [Fact]
    public void An_update_of_a_rule_changed_since_it_was_opened_is_refused()
    {
        var live = Draft.ToFirewallRule() with { RemoteAddresses = AddressSet.Parse(["192.0.2.1"]) };
        var v = ChangeSetValidator.Validate(Set(ChangeOperation.Update(Draft with { RemotePorts = ["8443"] }, Draft)), State(live));
        Assert.Contains(v, x => x.Contains("was changed since", StringComparison.Ordinal));
    }

    [Fact]
    public void An_update_that_would_drop_a_hidden_condition_is_refused()
    {
        var live = Draft.ToFirewallRule() with { SecurityConditions = ["O:LSD:(A;;CC;;;S-1-5-80-0)"] };
        Assert.NotEmpty(ChangeSetValidator.Validate(Set(ChangeOperation.Update(Draft with { RemotePorts = ["8443"] }, Draft)), State(live)));
    }

    [Fact]
    public void An_update_of_an_unchanged_rule_is_accepted() =>
        Assert.Empty(ChangeSetValidator.Validate(Set(ChangeOperation.Update(Draft with { RemotePorts = ["8443"] }, Draft)), State(Draft.ToFirewallRule())));
}

public class IcmpFreshnessTests
{
    [Fact]
    public void Only_a_changed_ICMP_type_is_still_a_difference()
    {
        var d = new RuleDraft { Id = "0123456789abcdef0123456789abcdef", DisplayName = "x", Program = @"C:\a.exe", Protocol = "ICMPv4", IcmpTypes = ["8"] };
        Assert.Empty(ChangeVerifier.Differences(d, d.ToFirewallRule() with { IcmpTypes = ["8"] }, _ => null));
        Assert.NotEmpty(ChangeVerifier.Differences(d, d.ToFirewallRule() with { IcmpTypes = ["8", "0"] }, _ => null));
        Assert.Empty(ChangeVerifier.Differences(d with { IcmpTypes = [] }, d.ToFirewallRule() with { IcmpTypes = ["Any"] }, _ => null));
    }
}

public class UndoRollbackTests
{
    [Fact]
    public void Undoing_a_loosened_default_gets_the_automatic_rollback_and_validates()
    {
        var profiles = System.Collections.Immutable.ImmutableArray.Create(new FirewallProfileSettings { Profile = FirewallProfiles.Public, DefaultOutboundAction = DefaultAction.Block, DefaultInboundAction = DefaultAction.Block });
        var before = new FirewallState([], profiles);
        var applied = new ChangeSet
        {
            Id = RuleDraft.NewId(), Title = "allow out", CreatedUtc = DateTime.UtcNow,
            Operations = [ChangeOperation.SetDefault(FirewallProfiles.Public, RuleDirection.Outbound, DefaultAction.Allow)],
        };
        var undo = UndoPlanner.Plan(applied, before, "20261222-120000-fedcba98");
        Assert.True(undo.TightensDefaults);
        Assert.Equal(10, undo.RollbackMinutes);
        Assert.Empty(ChangeSetValidator.Validate(undo, before with { Profiles = [profiles[0] with { DefaultOutboundAction = DefaultAction.Allow }] }));
    }
}
