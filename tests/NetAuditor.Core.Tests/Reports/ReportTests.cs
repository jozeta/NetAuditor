using System.Text.Json;
using NetAuditor.Core.Pipe;
using NetAuditor.Core.Reports;

namespace NetAuditor.Core.Tests.Reports;

public class CsvTests
{
    [Theory]
    [InlineData("=cmd|' /C calc'!A0", "\"'=cmd|' /C calc'!A0\"")]
    [InlineData("+1+1", "\"'+1+1\"")]
    [InlineData("-2+3", "\"'-2+3\"")]
    [InlineData("@SUM(A1)", "\"'@SUM(A1)\"")]
    [InlineData("\tx", "\"'\tx\"")]
    [InlineData("\rx", "\"'\rx\"")]
    [InlineData("plain", "\"plain\"")]
    [InlineData("say \"hi\"", "\"say \"\"hi\"\"\"")]
    [InlineData("", "\"\"")]
    // A spreadsheet that splits on ';' or tab (some locales, or when pasted) would start a new cell there.
    [InlineData("foo;=1+1;", "\"foo;'=1+1;\"")]
    [InlineData("a; \"@SUM(A1)", "\"a; \"\"'@SUM(A1)\"")]
    [InlineData("a\t-2", "\"a\t'-2\"")]
    [InlineData("line\n+1", "\"line\n'+1\"")]
    [InlineData("10.0.0.1-10.0.0.9", "\"10.0.0.1-10.0.0.9\"")]
    public void Every_field_is_quoted_and_formulas_are_neutralised(string value, string expected) =>
        Assert.Equal(expected, Csv.Field(value));

    [Fact]
    public void Rows_join_fields_with_commas_and_end_with_CRLF() =>
        Assert.Equal("\"a\",\"'=b\"\r\n", Csv.Row(["a", "=b"]));
}

public class RedactorTests
{
    private static Redactor Make(bool users = true, bool host = true, bool addresses = true) =>
        new(new RedactionOptions(users, host, addresses), computerName: "DESKTOP-AB12", userNames: ["alice"], domainNames: ["CONTOSO"]);

    [Fact]
    public void Profile_paths_lose_the_user_name()
    {
        Assert.Equal(@"C:\Users\[user]\AppData\Local\x.exe", Make().Text(@"C:\Users\alice\AppData\Local\x.exe"));
        // Kernel device paths and UNC paths carry the profile name too.
        Assert.Equal(@"\Device\HarddiskVolume3\Users\[user]\x.exe", Make().Text(@"\Device\HarddiskVolume3\Users\bob\x.exe"));
        Assert.Equal(@"\\server\Users\[user]\x.exe", Make().Text(@"\\server\Users\bob\x.exe"));
        Assert.Equal(@"\\?\C:\Users\[user]\x.exe", Make().Text(@"\\?\C:\Users\bob\x.exe"));
        // A user name not passed in is still removed from a profile path.
        Assert.Equal(@"c:\users\[user]\x.exe", Make().Text(@"c:\users\bob\x.exe"));
    }

    [Fact]
    public void Account_names_SIDs_and_the_computer_name_are_replaced()
    {
        var r = Make();
        Assert.Equal(@"[domain]\[user]", r.Text(@"CONTOSO\alice"));
        Assert.Equal("[sid]", r.Text("S-1-5-21-1004336348-1177238915-682003330-1001"));
        Assert.Equal("Rules on [computer] were read", r.Text("Rules on DESKTOP-AB12 were read"));
        Assert.Equal("Rules on [computer] were read", r.Text("Rules on desktop-ab12 were read"));
        // Well-known SIDs are not personal and stay.
        Assert.Equal("S-1-5-18", r.Text("S-1-5-18"));
    }

    [Fact]
    public void Internal_addresses_get_consistent_pseudonyms_and_public_ones_stay()
    {
        var r = Make();
        string a = r.Text("192.168.1.10:443"), b = r.Text("to 192.168.1.10 again"), c = r.Text("10.0.0.5");
        Assert.Equal("[internal-1]:443", a);
        Assert.Equal("to [internal-1] again", b);
        Assert.Equal("[internal-2]", c);
        Assert.Equal("8.8.8.8:53", r.Text("8.8.8.8:53"));
        Assert.Equal("[internal-3]", r.Text("fe80::1c2b:3a4d:5e6f:7081%12"));
        Assert.Equal("[internal-4]", r.Text("fd12:3456:789a::1"));
        Assert.Equal("[internal-5]", r.Text("169.254.10.20"));
        Assert.Equal("[internal-6]", r.Text("172.20.1.1"));
        Assert.Equal("172.32.1.1", r.Text("172.32.1.1")); // outside 172.16.0.0/12
        Assert.Equal("2001:4860:4860::8888", r.Text("2001:4860:4860::8888"));
        // Version strings that merely look like addresses are left alone.
        Assert.Equal("version 10.0.26100.1", r.Text("version 10.0.26100.1"));
    }

    [Fact]
    public void Nothing_changes_when_redaction_is_off()
    {
        var r = Make(false, false, false);
        const string s = @"C:\Users\alice\x.exe CONTOSO\alice DESKTOP-AB12 192.168.1.10 S-1-5-21-1-2-3-1001";
        Assert.Equal(s, r.Text(s));
    }
}

public class AuditReportTests
{
    internal static AuditReportInput Input(string findingTitle = "Default inbound action is Allow on the Public profile", string severity = "Critical") => new(
        GeneratedUtc: new DateTime(2026, 12, 22, 12, 0, 0, DateTimeKind.Utc),
        ComputerName: "DESKTOP-AB12",
        UserNames: ["alice"],
        DomainNames: ["CONTOSO"],
        Assessment: new AssessmentInfo(new DateTime(2026, 12, 22, 11, 0, 0, DateTimeKind.Utc), new DateTime(2026, 12, 22, 11, 0, 0, DateTimeKind.Utc), 62,
            ["Start at 100.", "−25: FW-03 (Critical)."], "Standalone", ["No Group Policy or MDM rules were found."],
            [new ProfileStateRow("Domain", "True", "Block", "Allow", false), new ProfileStateRow("Private", "True", "Block", "Block", true), new ProfileStateRow("Public", "True", "Allow", "Allow", false)],
            [new FindingRow("FW-03", findingTitle, severity, ["Dangerous"], "Evaluated", [@"Profile Public on DESKTOP-AB12: DefaultInboundAction = Allow (C:\Users\alice)"],
                "Any program can accept connections.", "The default was changed.", "Set the default inbound action to Block.", [], ["CIS 9.3.1"]),
             new FindingRow("RUL-11", "Rule had no matching traffic in 30 days", "Low", ["Unused"], "Evaluated", ["Rule X"], "None.", "Unused.", "Review it.", ["r1"], [])],
            [], [], false),
        Coverage: new CoverageInfo(new DateTime(2026, 11, 22, 0, 0, 0, DateTimeKind.Utc), TimeSpan.FromHours(696),
            [new SourceHealthRow("ETW Kernel-Network", "Running", null, 1000, 0, 0, null), new SourceHealthRow("Blocked traffic (Security 5157/5152)", "Off", null, 0, 0, 0, "Auditing is off.")],
            ["Loopback traffic is not recorded."]),
        Exposure: new ExposureInfo(null, null, "Private", [new ExposureItem("TCP", 445, "0.0.0.0", 4, "System", null, "Private", "Allow", "Rule", ["r2"], ["File and Printer Sharing (SMB-In)"])]),
        Rules:
        [
            Rule("r1", "=HYPERLINK(\"http://evil\")", "Outbound", "Allow", "NoMatchingTraffic", ["Unused"]),
            Rule("r2", "File and Printer Sharing (SMB-In)", "Inbound", "Allow", "Used", []),
            Rule("r3", "Any program in", "Inbound", "Allow", "Covered", ["Dangerous"]),
        ],
        Applications: [new TopRow(@"C:\Users\alice\AppData\Local\SyncTool\synctool.exe", 716, 1000, 2000)],
        Destinations: [new TopRow("192.168.1.1", 176, 10, 20), new TopRow("telemetry.example.com", 857, 30, 40)],
        InventoryHours: 24,
        Synthetic: false,
        UnavailableSources: []);

    private static RuleRow Rule(string id, string name, string dir, string action, string usage, IReadOnlyList<string> tags) =>
        new(id, name, null, dir, action, true, "Local", "Any", null, null, null, "Any", "Any", "Any", "Any", "None", "", [], usage, null, 0, [], tags, []);

    [Fact]
    public void Executive_summary_rates_by_the_worst_finding_and_uses_formal_language()
    {
        var model = AuditReportBuilder.Build(Input(), new RedactionOptions(false, false, false));
        Assert.Equal("Critical", model.Summary.OverallRisk);
        Assert.Equal(62, model.Summary.Score);
        Assert.StartsWith("The assessment of", model.Summary.Statement, StringComparison.Ordinal);
        Assert.Contains(model.Narrative, p => p.Contains("The firewall", StringComparison.Ordinal));
        Assert.DoesNotContain(model.Narrative, p => p.Contains(" you ", StringComparison.OrdinalIgnoreCase) || p.Contains(" we ", StringComparison.OrdinalIgnoreCase));
        Assert.Equal(2, model.Findings.Count);
        Assert.Equal("Critical", model.Findings[0].Severity);

        var low = AuditReportBuilder.Build(Input(severity: "Low"), new RedactionOptions(false, false, false));
        Assert.Equal("Low", low.Summary.OverallRisk);
    }

    [Fact]
    public void Rule_usage_and_default_deny_sections_count_what_was_observed()
    {
        var model = AuditReportBuilder.Build(Input(), new RedactionOptions(false, false, false));
        Assert.Equal(1, model.RuleUsage.Used);
        Assert.Equal(1, model.RuleUsage.Covered);
        Assert.Equal(1, model.RuleUsage.Unused);
        Assert.Single(model.RuleUsage.Dangerous);
        // Default-deny: inbound Allow on Public, outbound Allow on Domain and Public.
        Assert.Equal(3, model.DefaultDeny.Gaps.Count);
        Assert.Contains(model.DefaultDeny.Gaps, g => g.Contains("Public", StringComparison.Ordinal) && g.Contains("inbound", StringComparison.Ordinal));
        Assert.Contains(model.Scope.Limitations, l => l.Contains("Loopback", StringComparison.Ordinal));
        Assert.Contains(model.Scope.Limitations, l => l.Contains("Blocked traffic", StringComparison.Ordinal));
    }

    [Fact]
    public void Redaction_reaches_every_section()
    {
        var model = AuditReportBuilder.Build(Input(), new RedactionOptions(true, true, true));
        string json = JsonReportWriter.Write(model);
        Assert.DoesNotContain("alice", json, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain("DESKTOP-AB12", json, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain("192.168.1.1", json, StringComparison.Ordinal);
        Assert.Contains("[internal-", json, StringComparison.Ordinal);
        Assert.Contains("telemetry.example.com", json, StringComparison.Ordinal);
        Assert.Equal("[computer]", model.Scope.Computer);
        Assert.Contains("usernames", model.Scope.Redaction, StringComparison.Ordinal);
    }

    [Fact]
    public void Html_is_self_contained_and_encodes_every_value()
    {
        var model = AuditReportBuilder.Build(Input("<script>alert(1)</script><img src=x onerror=alert(2)>"), new RedactionOptions(false, false, false));
        string html = HtmlReportWriter.Write(model);
        Assert.StartsWith("<!DOCTYPE html>", html, StringComparison.Ordinal);
        Assert.DoesNotContain("<script", html, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain("<img", html, StringComparison.OrdinalIgnoreCase);
        Assert.Contains("&lt;script&gt;", html, StringComparison.Ordinal);
        // No external resources: no links to other origins, no remote fonts or scripts.
        Assert.DoesNotContain("http://", html.Replace("http://evil", "", StringComparison.Ordinal), StringComparison.Ordinal);
        Assert.DoesNotContain("https://", html, StringComparison.Ordinal);
        Assert.Contains("Content-Security-Policy", html, StringComparison.Ordinal);
        foreach (string heading in new[] { "Executive risk summary", "Scope", "Assessment narrative", "Findings", "Rule usage", "Default-deny progress", "Configuration" })
            Assert.Contains(heading, html, StringComparison.Ordinal);
    }

    [Fact]
    public void Csv_files_neutralise_attacker_controlled_names()
    {
        var model = AuditReportBuilder.Build(Input(), new RedactionOptions(false, false, false));
        var files = CsvReportWriter.Files(model);
        Assert.Contains("findings.csv", files.Keys);
        Assert.Contains("rules.csv", files.Keys);
        Assert.Contains("exposure.csv", files.Keys);
        Assert.Contains("applications.csv", files.Keys);
        Assert.Contains("destinations.csv", files.Keys);
        Assert.Contains("\"'=HYPERLINK(\"\"http://evil\"\")\"", files["rules.csv"], StringComparison.Ordinal);
        Assert.DoesNotContain(",=HYPERLINK", files["rules.csv"], StringComparison.Ordinal);
        Assert.DoesNotContain("\"=", files["rules.csv"], StringComparison.Ordinal);
    }

    [Fact]
    public void Json_is_valid_and_carries_the_sections()
    {
        var model = AuditReportBuilder.Build(Input(), new RedactionOptions(false, false, false));
        using var doc = JsonDocument.Parse(JsonReportWriter.Write(model));
        foreach (string p in new[] { "summary", "scope", "narrative", "findings", "ruleUsage", "defaultDeny", "configuration" })
            Assert.True(doc.RootElement.TryGetProperty(p, out _), p);
    }

    [Fact]
    public void Synthetic_and_incomplete_inputs_are_stated_in_the_scope()
    {
        var input = Input() with { Synthetic = true, UnavailableSources = ["Exposure could not be read."] };
        var model = AuditReportBuilder.Build(input, new RedactionOptions(false, false, false));
        Assert.Contains(model.Scope.Limitations, l => l.Contains("synthetic", StringComparison.OrdinalIgnoreCase));
        Assert.Contains(model.Scope.Limitations, l => l.Contains("Exposure could not be read", StringComparison.Ordinal));
    }
}
