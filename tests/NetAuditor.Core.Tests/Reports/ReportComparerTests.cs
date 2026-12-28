using NetAuditor.Core.Reports;

namespace NetAuditor.Core.Tests.Reports;

public class ReportComparerTests
{
    private static AuditReport Report(RedactionOptions? r = null) => AuditReportBuilder.Build(AuditReportTests.Input(), r ?? RedactionOptions.None);

    [Fact]
    public void An_exported_report_reads_back_and_equals_itself()
    {
        var report = JsonReportReader.Parse(JsonReportWriter.Write(Report()));
        var c = ReportComparer.Compare(Report(), report);
        Assert.Empty(c.Differences);
        Assert.Empty(c.Notes);
    }

    [Fact]
    public void Rules_findings_and_settings_that_differ_are_listed()
    {
        var a = Report();
        var all = a.RuleUsage.All;
        var b = a with
        {
            Findings = [.. a.Findings.Skip(1)],
            RuleUsage = a.RuleUsage with { All = [all[0] with { Enabled = !all[0].Enabled }, .. all.Skip(2), all[1] with { Id = "new", Name = "New rule" }] },
            DefaultDeny = a.DefaultDeny with { Profiles = [.. a.DefaultDeny.Profiles.Select(p => p with { DefaultOutbound = "Block" })] },
        };
        var d = ReportComparer.Compare(a, b).Differences;
        Assert.Contains(d, x => x is { Area: "Findings", Kind: DifferenceKind.Removed });
        Assert.Contains(d, x => x is { Area: "Rules", Kind: DifferenceKind.Changed } && x.Detail.StartsWith("Enabled", StringComparison.Ordinal));
        Assert.Contains(d, x => x is { Area: "Rules", Kind: DifferenceKind.Added, Subject: "New rule" });
        Assert.Contains(d, x => x is { Area: "Rules", Kind: DifferenceKind.Removed });
        Assert.Contains(d, x => x.Area == "Settings");
    }

    [Fact]
    public void The_same_rule_with_another_ID_pairs_by_name_only_when_unambiguous()
    {
        var a = Report();
        var renamed = a with { RuleUsage = a.RuleUsage with { All = [.. a.RuleUsage.All.Select(r => r with { Id = "x" + r.Id })] } };
        Assert.DoesNotContain(ReportComparer.Compare(a, renamed).Differences, x => x.Area == "Rules");
        var twice = renamed with { RuleUsage = renamed.RuleUsage with { All = [.. renamed.RuleUsage.All, renamed.RuleUsage.All[0] with { Id = "y" }] } };
        Assert.Equal(3, ReportComparer.Compare(a, twice).Differences.Count(x => x.Area == "Rules"));
    }

    [Fact]
    public void Different_redaction_is_noted() =>
        Assert.Contains(ReportComparer.Compare(Report(), Report(RedactionOptions.All)).Notes, n => n.Contains("redacted differently", StringComparison.Ordinal));

    [Theory]
    [InlineData("")]
    [InlineData("null")]
    [InlineData("{}")]
    [InlineData("[1]")]
    public void Other_files_are_refused(string text) => Assert.Throws<InvalidDataException>(() => JsonReportReader.Parse(text));
}
