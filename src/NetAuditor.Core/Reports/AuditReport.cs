using System.Globalization;
using NetAuditor.Core.Pipe;

namespace NetAuditor.Core.Reports;

/// <summary>
/// Everything an audit report is built from. The app and the CLI fill it from the collector; nothing here
/// reads the system. <see cref="UnavailableSources"/> lists inputs that could not be read, so the report can
/// say what it is missing instead of implying a pass.
/// </summary>
public sealed record AuditReportInput(
    DateTime GeneratedUtc,
    string ComputerName,
    IReadOnlyList<string> UserNames,
    IReadOnlyList<string> DomainNames,
    AssessmentInfo Assessment,
    CoverageInfo? Coverage,
    ExposureInfo? Exposure,
    IReadOnlyList<RuleRow> Rules,
    IReadOnlyList<TopRow> Applications,
    IReadOnlyList<TopRow> Destinations,
    int InventoryHours,
    bool Synthetic,
    IReadOnlyList<string> UnavailableSources);

// ---- the report model: plain, already-redacted values that every writer renders the same way ----

public sealed record AuditReport(
    string Product,
    string Title,
    ReportSummary Summary,
    ReportScope Scope,
    List<string> Narrative,
    List<ReportFinding> Findings,
    RuleUsageSection RuleUsage,
    DefaultDenySection DefaultDeny,
    ConfigurationSection Configuration);

public sealed record ReportSummary(
    string OverallRisk, int Score, string Rating, string Statement,
    int Critical, int High, int Medium, int Low, int Informational, List<string> KeyRisks);

public sealed record ReportScope(
    string Computer, DateTime GeneratedUtc, DateTime RulesReadUtc, DateTime? ObservationStartUtc, string ObservationPeriod,
    List<string> DataSources, List<string> Limitations, string Redaction, bool Incomplete);

public sealed record ReportFinding(
    string Id, string Title, string Severity, string Confidence, List<string> Groups, string Description,
    List<string> Evidence, string Impact, string RootCause, string Remediation, List<string> Frameworks);

public sealed record ReportRule(
    string Id, string Name, string Direction, string Action, bool Enabled, string Origin, string Binding,
    string Usage, DateTime? LastUseUtc, long Flows, List<string> Tags);

public sealed record RuleUsageSection(
    string Period, int Total, int Used, int Covered, int Unused, int NotMeasurable,
    List<ReportRule> Dangerous, List<ReportRule> UnusedRules, List<ReportRule> All);

public sealed record ReportProfile(string Profile, string Firewall, string DefaultInbound, string DefaultOutbound, bool Active);

public sealed record DefaultDenySection(List<ReportProfile> Profiles, string Progress, List<string> Gaps);

public sealed record ReportExposure(string Port, string Address, string Program, string Profile, string FromOutside, string Basis, List<string> Reasons);

public sealed record ReportTraffic(string Name, long Connections, long BytesSent, long BytesReceived);

public sealed record ConfigurationSection(
    string Management, List<string> ManagementEvidence, List<ReportExposure> Exposure,
    string InventoryPeriod, List<ReportTraffic> Applications, List<ReportTraffic> Destinations);

/// <summary>
/// Builds the audit report from collector data: executive risk summary, scope and limitations, a narrative in
/// formal third-person language, findings, rule usage, default-deny progress, and configuration, exposure and
/// inventory. Every value passes through the <see cref="Redactor"/> before it reaches the model, so every
/// writer (HTML, CSV, JSON) gets the same redacted text.
/// </summary>
public static class AuditReportBuilder
{
    private static readonly string[] SeverityOrder = ["Critical", "High", "Medium", "Low", "Informational"];

    public static AuditReport Build(AuditReportInput input, RedactionOptions redaction)
    {
        ArgumentNullException.ThrowIfNull(input);
        ArgumentNullException.ThrowIfNull(redaction);
        var r = new Redactor(redaction, input.ComputerName, input.UserNames, input.DomainNames);
        var a = input.Assessment;
        string computer = r.Text(input.ComputerName);

        // Findings, worst first; the order within a severity is the assessment's.
        var findings = a.Findings
            .OrderBy(f => Rank(f.Severity))
            .Select(f => new ReportFinding(r.Text(f.CheckId), r.Text(f.Title), f.Severity, f.Confidence, r.Texts(f.Groups),
                Describe(f, r), r.Texts(f.Evidence), r.Text(f.Impact), r.Text(f.RootCause), r.Text(f.Remediation), r.Texts(f.Frameworks)))
            .ToList();
        int Count(string s) => a.Findings.Count(f => f.Severity == s);
        bool firewallOff = a.Profiles.Any(p => p.Enabled == "False");
        string overall = firewallOff ? "Critical" : SeverityOrder.Take(4).FirstOrDefault(s => Count(s) > 0) ?? "Low";
        string rating = ScoreRating.For(a.Score);

        var profiles = a.Profiles.Select(p => new ReportProfile(p.Profile, p.Enabled switch { "True" => "On", "False" => "Off", var e => e },
            p.DefaultInbound, p.DefaultOutbound, p.Active)).ToList();
        var gaps = new List<string>();
        foreach (var p in a.Profiles)
        {
            if (p.Enabled == "False") gaps.Add($"The firewall is turned off on the {p.Profile} profile.");
            if (p.DefaultInbound != "Block") gaps.Add($"The {p.Profile} profile allows inbound connections by default (default inbound action: {p.DefaultInbound}).");
            if (p.DefaultOutbound != "Block") gaps.Add($"The {p.Profile} profile allows outbound connections by default (default outbound action: {p.DefaultOutbound}).");
        }
        if (a.Profiles.Count == 0) gaps.Add("The profile settings could not be read, so gaps cannot be listed.");
        int inBlock = a.Profiles.Count(p => p.DefaultInbound == "Block"), outBlock = a.Profiles.Count(p => p.DefaultOutbound == "Block");
        string progress = a.Profiles.Count == 0
            ? "The profile settings could not be read."
            : $"Inbound connections are blocked by default on {inBlock} of {a.Profiles.Count} profiles; outbound connections on {outBlock} of {a.Profiles.Count}.";

        // Rule usage over the observation period.
        var rules = input.Rules.Select(x => new ReportRule(r.Text(x.Id), r.Text(x.DisplayName), x.Direction, x.Action, x.Enabled, x.Origin, x.Binding,
            UsageText(x.UsageClass), x.LastUseUtc, x.Flows, [.. x.Tags])).ToList();
        var enabled = input.Rules.Where(x => x.Enabled).ToList();
        string period = input.Coverage is { } cov0
            ? $"since {Time(cov0.ObservationStartUtc)} ({Days(input.GeneratedUtc - cov0.ObservationStartUtc)})"
            : "unknown (coverage could not be read)";
        var usage = new RuleUsageSection(period, enabled.Count,
            enabled.Count(x => x.UsageClass == "Used"), enabled.Count(x => x.UsageClass == "Covered"),
            enabled.Count(x => x.UsageClass == "NoMatchingTraffic"), enabled.Count(x => x.UsageClass == "NotMeasurable"),
            [.. rules.Where(x => x.Enabled && x.Tags.Contains("Dangerous"))],
            [.. rules.Where(x => x.Enabled && x.Usage == "No matching traffic")],
            rules);

        var exposure = (input.Exposure?.Rows ?? []).Select(e => new ReportExposure($"{e.Protocol} {e.Port.ToString(CultureInfo.InvariantCulture)}", r.Text(e.LocalAddress),
            r.Text(ProgramName(e.Program) + (string.IsNullOrEmpty(e.Service) ? "" : $" ({e.Service})")), e.Profile,
            e.Decision switch { "Allow" => "Reachable", "Block" => "Blocked", _ => "Not known" }, e.Basis, r.Texts(e.Reasons))).ToList();
        var config = new ConfigurationSection(r.Text(a.Management), r.Texts(a.ManagementEvidence), exposure,
            $"the last {input.InventoryHours.ToString(CultureInfo.InvariantCulture)} hours",
            [.. input.Applications.Select(t => new ReportTraffic(r.Text(t.Key), t.Flows, t.BytesSent, t.BytesReceived))],
            [.. input.Destinations.Select(t => new ReportTraffic(r.Text(t.Key), t.Flows, t.BytesSent, t.BytesReceived))]);

        var scope = new ReportScope(computer, input.GeneratedUtc, a.RulesReadUtc, input.Coverage?.ObservationStartUtc, period,
            DataSources(input), Limitations(input, r), RedactionText(redaction), a.Incomplete || input.UnavailableSources.Count > 0);

        var keyRisks = findings.Where(f => f.Severity is "Critical" or "High").Take(5).Select(f => $"{f.Severity}: {f.Title}").ToList();
        keyRisks.AddRange(gaps.Where(g => g.Contains("turned off", StringComparison.Ordinal)));
        string statement = $"The assessment of {computer} rates the overall firewall risk as {overall}. The configuration scored {a.Score.ToString(CultureInfo.InvariantCulture)} of 100 ({rating}) "
            + $"with {Plural(findings.Count, "finding")}, of which {Count("Critical").ToString(CultureInfo.InvariantCulture)} critical and {Count("High").ToString(CultureInfo.InvariantCulture)} high. {progress}";
        var summary = new ReportSummary(overall, a.Score, rating, statement, Count("Critical"), Count("High"), Count("Medium"), Count("Low"), Count("Informational"), keyRisks);

        var narrative = Narrative(input, computer, config.Management, rating, usage, exposure, firewallOff, progress, findings);
        return new AuditReport(ProductInfo.Name, $"Firewall audit report: {computer}", summary, scope, narrative, findings, usage,
            new DefaultDenySection(profiles, progress, gaps), config);
    }

    private static List<string> Narrative(AuditReportInput input, string computer, string management, string rating, RuleUsageSection usage,
        List<ReportExposure> exposure, bool firewallOff, string progress, List<ReportFinding> findings)
    {
        var a = input.Assessment;
        var p = new List<string>
        {
            $"The assessment of {computer} was generated on {Time(input.GeneratedUtc)} from a read of the Windows Firewall configuration taken at {Time(a.RulesReadUtc)}. "
            + $"The firewall management was determined as: {management.TrimEnd('.')}. The configuration scored {a.Score.ToString(CultureInfo.InvariantCulture)} of 100, which is rated {rating}.",
            (a.Profiles.Count == 0 ? "Whether the firewall is turned on could not be read. " : firewallOff
                ? "The firewall is turned off on at least one network profile; traffic on that profile is not filtered at all. "
                : "The firewall is turned on for every network profile that could be read. ") + progress,
        };
        if (findings.Count == 0)
            p.Add("The assessment identified no findings. The absence of findings is limited to the checks performed and the data available; it is not proof that the configuration is secure.");
        else
            p.Add($"The assessment identified {Plural(findings.Count, "finding")}: {string.Join(", ", SeverityOrder.Select(s => (s, n: findings.Count(f => f.Severity == s))).Where(x => x.n > 0).Select(x => $"{x.n.ToString(CultureInfo.InvariantCulture)} {x.s.ToLowerInvariant()}"))}. "
                  + $"The most significant is \u201C{findings[0].Title}\u201D ({findings[0].Severity.ToLowerInvariant()}).");
        if (usage.All.Count == 0) p.Add("The firewall rules and their use could not be read.");
        else p.Add($"Rule usage was evaluated from observed traffic {usage.Period}. Of {Plural(usage.Total, "enabled rule")}, {usage.Used.ToString(CultureInfo.InvariantCulture)} were the only rule that applied to observed traffic, "
              + $"{usage.Covered.ToString(CultureInfo.InvariantCulture)} only matched traffic that other rules also allowed, {usage.Unused.ToString(CultureInfo.InvariantCulture)} matched no traffic, and the usage of {usage.NotMeasurable.ToString(CultureInfo.InvariantCulture)} could not be measured. "
              + (usage.Dangerous.Count > 0 ? $"{Plural(usage.Dangerous.Count, "enabled rule")} {(usage.Dangerous.Count == 1 ? "is" : "are")} classified as dangerous." : "No enabled rule is classified as dangerous."));
        if (input.Exposure is null)
            p.Add("The exposure of listening programs could not be evaluated.");
        else
        {
            int reachable = exposure.Count(e => e.FromOutside == "Reachable");
            p.Add($"The firewall rules were evaluated against {Plural(exposure.Count, "listening port")}. {reachable.ToString(CultureInfo.InvariantCulture)} would be reachable from another computer on the profile shown. "
                  + "This evaluation is derived from the rules; it is not the result of a network scan.");
        }
        if (input.Coverage is { } cov)
            p.Add($"Network activity has been observed {usage.Period}. The collector has been running for {cov.CollectorUptime.TotalHours.ToString("0", CultureInfo.InvariantCulture)} hours in total. The limitations listed under Scope apply to every statement about observed traffic.");
        if (input.Synthetic)
            p.Add("The data in this report is synthetic test data. It does not describe a real computer.");
        if (a.Incomplete || input.UnavailableSources.Count > 0)
            p.Add("The assessment is incomplete: some input could not be read or a check failed. A missing finding is therefore not evidence that a check passed.");
        return p;
    }

    private static string Describe(FindingRow f, Redactor r) =>
        $"Check {r.Text(f.CheckId)} ({(f.Groups.Count == 0 ? "general" : string.Join(", ", f.Groups))}) reports: {r.Text(f.Title)}. Confidence: {f.Confidence}.";

    private static List<string> DataSources(AuditReportInput input)
    {
        var list = new List<string> { "Windows Firewall configuration (rules, profiles and policy stores), read by the collector service" };
        if (input.Coverage is { } c)
            list.AddRange(c.Sources.Select(s => $"{s.Source}: {s.State}, {s.Events.ToString("N0", CultureInfo.InvariantCulture)} events, {s.EventsLost.ToString("N0", CultureInfo.InvariantCulture)} lost, {s.Errors.ToString("N0", CultureInfo.InvariantCulture)} errors"));
        if (input.Exposure is not null) list.Add("Listening sockets, evaluated against the firewall rules");
        return list;
    }

    private static List<string> Limitations(AuditReportInput input, Redactor r)
    {
        var list = new List<string>();
        if (input.Synthetic) list.Add("The report was produced from synthetic test data and does not describe a real computer.");
        list.AddRange(input.UnavailableSources.Select(r.Text));
        list.AddRange(input.Assessment.CheckErrors.Select(e => "A check failed: " + r.Text(e)));
        list.AddRange(input.Assessment.SourceProblems.Select(r.Text));
        if (input.Coverage is { } c)
        {
            list.AddRange(c.Sources.Where(s => s.State is not ("Running" or "OK"))
                .Select(s => $"{s.Source} is {s.State.ToLowerInvariant()}{(string.IsNullOrEmpty(s.Detail) ? "" : ": " + r.Text(s.Detail))}"));
            list.AddRange(c.Sources.Where(s => s.EventsLost > 0)
                .Select(s => $"{s.Source} lost {s.EventsLost.ToString("N0", CultureInfo.InvariantCulture)} events; observed traffic is incomplete."));
            list.AddRange(c.KnownBlindSpots.Select(r.Text));
        }
        else list.Add("Collector coverage could not be read; observed-traffic statements cannot be qualified.");
        list.Add("Rule usage is evaluated from observed traffic. A rule without matching traffic may still be needed for events that did not occur during the observation period.");
        list.Add("Exposure is evaluated from the firewall rules; no network scan was performed.");
        return list;
    }

    private static string RedactionText(RedactionOptions o)
    {
        if (!o.Any) return "No redaction was applied. The report contains usernames, the computer name and internal addresses.";
        var parts = new List<string>();
        if (o.UserNames) parts.Add("usernames and account identifiers");
        if (o.ComputerName) parts.Add("the computer name");
        if (o.InternalAddresses) parts.Add("internal addresses (replaced by consistent pseudonyms)");
        return "Redacted: " + string.Join(", ", parts) + ".";
    }

    internal static string UsageText(string usageClass) => usageClass switch
    {
        "NoMatchingTraffic" => "No matching traffic",
        "NotMeasurable" => "Not measurable",
        var c => c,
    };

    private static string ProgramName(string? path) => string.IsNullOrEmpty(path) ? "(unknown)" : path;
    private static int Rank(string severity) { int i = Array.IndexOf(SeverityOrder, severity); return i < 0 ? SeverityOrder.Length : i; }
    private static string Plural(int n, string noun) => $"{n.ToString(CultureInfo.InvariantCulture)} {noun}{(n == 1 ? "" : "s")}";
    private static string Days(TimeSpan t) => t.TotalDays >= 1 ? $"{t.TotalDays.ToString("0", CultureInfo.InvariantCulture)} days" : $"{t.TotalHours.ToString("0", CultureInfo.InvariantCulture)} hours";
    internal static string Time(DateTime utc) => utc.ToUniversalTime().ToString("yyyy-MM-dd HH:mm 'UTC'", CultureInfo.InvariantCulture);
}

/// <summary>The word for a score, shared by the app and the reports.</summary>
public static class ScoreRating
{
    public static string For(int score) => score switch
    {
        >= 85 => "Good",
        >= 65 => "Fair",
        >= 40 => "Weak",
        _ => "Poor",
    };
}
