using NetAuditor.Core.Changes;
using NetAuditor.Core.Export;
using NetAuditor.Core.Firewall;
using NetAuditor.Core.Planning;

namespace NetAuditor.Core.Tests.Planning;

public class TemporaryRuleTests
{
    private static readonly DateTime Now = new(2026, 12, 28, 12, 0, 30, DateTimeKind.Utc);
    private static readonly RuleDraft Draft = new()
    {
        Id = "0123456789abcdef0123456789abcdef", DisplayName = "Temp", Description = "For a test", Program = @"C:\a\app.exe", Protocol = "TCP", RemotePorts = ["443"],
        ExpiresUtc = new DateTime(2026, 12, 28, 13, 0, 0, DateTimeKind.Utc),
    };
    private static readonly FirewallState Empty = new([], []);
    private static ChangeSet Set(RuleDraft d) => new() { Id = RuleDraft.NewId(), Title = "t", CreatedUtc = Now, Operations = [ChangeOperation.Create(d)] };
    private static IReadOnlyList<string> Validate(RuleDraft d) => ChangeSetValidator.Validate(Set(d), Empty, nowUtc: Now);

    [Fact]
    public void The_expiry_travels_in_the_description_and_reads_back()
    {
        Assert.Equal("For a test [expires 2026-12-28T13:00Z] [NetAuditor id=0123456789abcdef0123456789abcdef]", Draft.FullDescription);
        var back = RuleDraft.FromCreatedRule(Draft.ToFirewallRule())!;
        Assert.Equal(Draft.ExpiresUtc, back.ExpiresUtc);
        Assert.Equal(DateTimeKind.Utc, back.ExpiresUtc!.Value.Kind);
        Assert.Equal("For a test", back.Description);
        Assert.Null(RuleDraft.FromCreatedRule((Draft with { ExpiresUtc = null }).ToFirewallRule())!.ExpiresUtc);
    }

    [Fact]
    public void A_change_set_keeps_the_expiry_through_JSON() =>
        Assert.Equal(Draft.ExpiresUtc, ChangeSetJson.Parse(ChangeSetJson.Write(Set(Draft))).Operations[0].Rule!.ExpiresUtc);

    [Fact]
    public void Only_a_near_future_whole_minute_in_UTC_is_accepted()
    {
        Assert.Empty(Validate(Draft));
        Assert.NotEmpty(Validate(Draft with { ExpiresUtc = Now.AddMinutes(-1) }));
        Assert.NotEmpty(Validate(Draft with { ExpiresUtc = Draft.ExpiresUtc!.Value.AddDays(40) }));
        Assert.NotEmpty(Validate(Draft with { ExpiresUtc = Draft.ExpiresUtc!.Value.AddSeconds(5) }));
        Assert.NotEmpty(Validate(Draft with { ExpiresUtc = DateTime.SpecifyKind(Draft.ExpiresUtc!.Value, DateTimeKind.Local) }));
    }

    [Theory]
    [InlineData("x [expires 2026-12-28T13:00Z]")]
    [InlineData("x [expires\n2026-12-28T13:00Z]")]
    [InlineData("x [expires\u20282026-12-28T13:00Z]")]
    [InlineData("x [EXPIRES\u00852026-12-28T13:00Z]")]
    public void A_description_cannot_imitate_an_expiry(string description) =>
        Assert.Contains(RuleDraftValidator.Validate(Draft with { ExpiresUtc = null, Description = description }), p => p.IsError);

    [Fact]
    public void The_review_text_names_the_expiry() =>
        Assert.Contains("removed automatically", ChangeDescriber.Describe(ChangeOperation.Create(Draft)), StringComparison.Ordinal);

    [Fact]
    public void A_rule_that_lost_its_expiry_fails_verification() =>
        Assert.Contains(ChangeVerifier.Differences(Draft, (Draft with { ExpiresUtc = null }).ToFirewallRule(), _ => null), d => d.Contains("expir", StringComparison.Ordinal));
}

public class AuditPolicyTests
{
    private const string Header = "Machine Name,Policy Target,Subcategory,Subcategory GUID,Inclusion Setting,Exclusion Setting,Setting Value\r\n";
    private const string Connection = "{0CCE9226-69AE-11D9-BED3-505054503030}", Logon = "{0CCE9215-69AE-11D9-BED3-505054503030}";
    private static string Csv(int connection, int logon) => Header
        + $"PC,System,Filterplattformsanslutning,{Connection},X,,{connection}\r\nPC,System,\"Logon, all\",{Logon},X,,{logon}\r\nPC,,Option:CrashOnAuditFail,,Disabled,,0\r\n";

    [Fact]
    public void A_backup_reads_by_GUID_whatever_the_language()
    {
        var b = AuditPolicyBackup.Parse(Csv(1, 3));
        Assert.Equal(1, b.SystemSetting(Guid.Parse(Connection)));
        Assert.Equal(3, b.SystemSetting(Guid.Parse(Logon)));
        Assert.Null(b.SystemSetting(Guid.NewGuid()));
    }

    [Fact]
    public void Other_changes_since_the_backup_are_noticed_but_our_own_is_ignored()
    {
        var before = AuditPolicyBackup.Parse(Csv(0, 1));
        Assert.True(before.SameExcept(AuditPolicyBackup.Parse(Csv(2, 1)), Guid.Parse(Connection)));
        Assert.False(before.SameExcept(AuditPolicyBackup.Parse(Csv(2, 3)), Guid.Parse(Connection)));
    }

    [Theory]
    [InlineData("")]
    [InlineData("a,b,c\r\n1,2,3")]
    public void Something_else_is_refused(string text) => Assert.Throws<InvalidDataException>(() => AuditPolicyBackup.Parse(text));
}
