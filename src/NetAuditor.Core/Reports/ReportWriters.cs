using System.Globalization;
using System.Net;
using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization;

namespace NetAuditor.Core.Reports;

/// <summary>The report as JSON (camelCase, indented): the raw data for other tools.</summary>
public static class JsonReportWriter
{
    private static readonly JsonSerializerOptions Options = new(JsonSerializerDefaults.Web)
    {
        WriteIndented = true,
        Converters = { new JsonStringEnumConverter() },
    };

    public static string Write(AuditReport report) => JsonSerializer.Serialize(report, Options);
}

/// <summary>The report's tables as CSV files (name → content). Every field goes through <see cref="Csv.Field"/>.</summary>
public static class CsvReportWriter
{
    public static Dictionary<string, string> Files(AuditReport report)
    {
        ArgumentNullException.ThrowIfNull(report);
        var inv = CultureInfo.InvariantCulture;
        return new Dictionary<string, string>(StringComparer.Ordinal)
        {
            ["findings.csv"] = Csv.Table(["Id", "Severity", "Title", "Confidence", "Groups", "Description", "Evidence", "Impact", "Root cause", "Remediation", "Frameworks"],
                report.Findings.Select(f => new[] { f.Id, f.Severity, f.Title, f.Confidence, string.Join("; ", f.Groups), f.Description, string.Join(" | ", f.Evidence),
                    f.Impact, f.RootCause, f.Remediation, string.Join("; ", f.Frameworks) })),
            ["rules.csv"] = Csv.Table(["Id", "Name", "Direction", "Action", "Enabled", "Origin", "Binding", "Usage", "Last use (UTC)", "Connections", "Flags"],
                report.RuleUsage.All.Select(r => new[] { r.Id, r.Name, r.Direction, r.Action, r.Enabled ? "Yes" : "No", r.Origin, r.Binding, r.Usage,
                    r.LastUseUtc?.ToString("yyyy-MM-dd HH:mm", inv) ?? "", r.Flows.ToString(inv), string.Join("; ", r.Tags) })),
            ["profiles.csv"] = Csv.Table(["Profile", "Active", "Firewall", "Default inbound", "Default outbound"],
                report.DefaultDeny.Profiles.Select(p => new[] { p.Profile, p.Active ? "Yes" : "No", p.Firewall, p.DefaultInbound, p.DefaultOutbound })),
            ["exposure.csv"] = Csv.Table(["Port", "Address", "Program", "Profile", "From outside", "Basis", "Reasons"],
                report.Configuration.Exposure.Select(e => new[] { e.Port, e.Address, e.Program, e.Profile, e.FromOutside, e.Basis, string.Join(" | ", e.Reasons) })),
            ["applications.csv"] = Csv.Table(["Program", "Connections", "Bytes sent", "Bytes received"],
                report.Configuration.Applications.Select(t => new[] { t.Name, t.Connections.ToString(inv), t.BytesSent.ToString(inv), t.BytesReceived.ToString(inv) })),
            ["destinations.csv"] = Csv.Table(["Destination", "Connections", "Bytes sent", "Bytes received"],
                report.Configuration.Destinations.Select(t => new[] { t.Name, t.Connections.ToString(inv), t.BytesSent.ToString(inv), t.BytesReceived.ToString(inv) })),
        };
    }
}

/// <summary>
/// The report as one self-contained HTML file: inline styles, no scripts, no external resources, and a
/// Content-Security-Policy that forbids loading anything. Every value is HTML-encoded; text written by the
/// report itself is encoded too, so nothing is ever inserted raw.
/// </summary>
public static class HtmlReportWriter
{
    private const string Style = """
        :root { color-scheme: light; --ink:#191919; --ink2:#5c5c5c; --line:#e3e3e3; --card:#ffffff; --page:#f6f7f9; --accent:#2370cd;
          --crit:#b0272a; --crit-bg:#fbe3e3; --high:#a3431a; --high-bg:#fde9df; --med:#7a5000; --med-bg:#fdf1d4; --low:#555555; --low-bg:#ececec; --good:#006c10; --good-bg:#e1f4e4; }
        * { box-sizing: border-box; }
        body { margin:0; background:var(--page); color:var(--ink); font: 14px/1.5 "Segoe UI", system-ui, sans-serif; }
        main { max-width: 1040px; margin: 0 auto; padding: 32px 28px 48px; }
        header.top { background: linear-gradient(135deg,#1b64be,#2370cd 55%,#00a888); color:#fff; border-radius:14px; padding:28px 30px; margin-bottom:24px; }
        header.top h1 { margin:0 0 6px; font-size:26px; font-weight:600; }
        header.top p { margin:0; opacity:.9; }
        section { background:var(--card); border:1px solid var(--line); border-radius:12px; padding:22px 26px; margin:0 0 18px; }
        h2 { font-size:18px; margin:0 0 12px; }
        h3 { font-size:15px; margin:18px 0 6px; }
        p { margin: 0 0 10px; }
        .muted { color:var(--ink2); }
        .kpis { display:grid; grid-template-columns: repeat(auto-fit,minmax(150px,1fr)); gap:12px; margin: 6px 0 14px; }
        .kpi { border:1px solid var(--line); border-radius:10px; padding:12px 14px; }
        .kpi b { display:block; font-size:24px; font-weight:600; }
        .kpi span { color:var(--ink2); font-size:12px; }
        .meter { height:8px; border-radius:4px; background:#ececec; overflow:hidden; margin-top:8px; }
        .meter > i { display:block; height:100%; background:var(--accent); }
        .pill { display:inline-block; border-radius:11px; padding:1px 9px 2px; font-size:12px; font-weight:600; white-space:nowrap; }
        .Critical { color:var(--crit); background:var(--crit-bg); } .High { color:var(--high); background:var(--high-bg); }
        .Medium { color:var(--med); background:var(--med-bg); } .Low, .Informational { color:var(--low); background:var(--low-bg); }
        .ok { color:var(--good); background:var(--good-bg); } .gap { color:var(--high); background:var(--high-bg); }
        table { width:100%; border-collapse:collapse; font-size:13px; margin: 6px 0 4px; }
        th { text-align:left; font-size:11px; letter-spacing:.04em; text-transform:uppercase; color:var(--ink2); font-weight:600; border-bottom:1px solid var(--line); padding:6px 8px; }
        td { border-bottom:1px solid var(--line); padding:7px 8px; vertical-align:top; word-break:break-word; }
        .finding { border:1px solid var(--line); border-radius:10px; padding:14px 16px; margin:0 0 12px; }
        .finding h3 { margin:0 0 8px; }
        dl { display:grid; grid-template-columns: 140px 1fr; gap:4px 14px; margin:0; }
        dt { color:var(--ink2); } dd { margin:0; }
        ul { margin:4px 0 10px; padding-left:20px; }
        code { font-family: "Cascadia Mono", Consolas, monospace; font-size:12px; }
        footer { color:var(--ink2); font-size:12px; text-align:center; margin-top:24px; }
        @media print { body { background:#fff; } section, header.top { break-inside: avoid; } header.top { color:#000; background:#fff; border:1px solid #999; } }
        """;

    public static string Write(AuditReport report)
    {
        ArgumentNullException.ThrowIfNull(report);
        var h = new StringBuilder(64 * 1024);
        var inv = CultureInfo.InvariantCulture;
        h.Append("<!DOCTYPE html>\n<html lang=\"en\"><head><meta charset=\"utf-8\">")
         .Append("<meta http-equiv=\"Content-Security-Policy\" content=\"default-src 'none'; style-src 'unsafe-inline'\">")
         .Append("<meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">")
         .Append("<title>").Append(E(report.Title)).Append("</title><style>").Append(Style).Append("</style></head><body><main>");

        var s = report.Summary;
        h.Append("<header class=\"top\"><h1>").Append(E(report.Title)).Append("</h1><p>")
         .Append(E($"Generated {AuditReportBuilder.Time(report.Scope.GeneratedUtc)} by {report.Product}. Overall risk: {s.OverallRisk}."))
         .Append("</p></header>");

        // 1 Executive risk summary
        h.Append("<section><h2>1. Executive risk summary</h2>");
        h.Append("<div class=\"kpis\">")
         .Append(Kpi(s.OverallRisk, "Overall risk", s.OverallRisk))
         .Append(Kpi($"{s.Score.ToString(inv)} / 100", "Score (" + s.Rating + ")", null, s.Score))
         .Append(Kpi(s.Critical.ToString(inv), "Critical findings", s.Critical > 0 ? "Critical" : null))
         .Append(Kpi(s.High.ToString(inv), "High findings", s.High > 0 ? "High" : null))
         .Append(Kpi((s.Medium + s.Low + s.Informational).ToString(inv), "Medium, low and informational", null))
         .Append("</div>");
        h.Append("<p>").Append(E(s.Statement)).Append("</p>");
        if (s.KeyRisks.Count > 0) h.Append("<h3>Key risks</h3>").Append(List(s.KeyRisks));
        h.Append("</section>");

        // 2 Scope
        var sc = report.Scope;
        h.Append("<section><h2>2. Scope, observation period, data sources and limitations</h2><dl>")
         .Append(Dl("Computer", sc.Computer))
         .Append(Dl("Report generated", AuditReportBuilder.Time(sc.GeneratedUtc)))
         .Append(Dl("Firewall read", AuditReportBuilder.Time(sc.RulesReadUtc)))
         .Append(Dl("Observation period", sc.ObservationPeriod))
         .Append(Dl("Redaction", sc.Redaction))
         .Append(Dl("Completeness", sc.Incomplete ? "Incomplete: some input could not be read or a check failed." : "All inputs were read."))
         .Append("</dl><h3>Data sources</h3>").Append(List(sc.DataSources))
         .Append("<h3>Limitations</h3>").Append(List(sc.Limitations)).Append("</section>");

        // 3 Narrative
        h.Append("<section><h2>3. Assessment narrative</h2>");
        foreach (var p in report.Narrative) h.Append("<p>").Append(E(p)).Append("</p>");
        h.Append("</section>");

        // 4 Findings
        h.Append("<section><h2>4. Findings</h2>");
        if (report.Findings.Count == 0) h.Append("<p class=\"muted\">No findings.</p>");
        foreach (var f in report.Findings)
        {
            h.Append("<div class=\"finding\"><h3>").Append(Pill(f.Severity, f.Severity)).Append(' ').Append(E(f.Title))
             .Append(" <span class=\"muted\">").Append(E(f.Id)).Append("</span></h3><dl>")
             .Append(Dl("Risk", $"{f.Severity} ({f.Confidence})"))
             .Append(Dl("Description", f.Description))
             .Append("<dt>Evidence</dt><dd>").Append(List(f.Evidence)).Append("</dd>")
             .Append(Dl("Impact", f.Impact))
             .Append(Dl("Root cause", f.RootCause))
             .Append(Dl("Remediation", f.Remediation));
            if (f.Frameworks.Count > 0) h.Append(Dl("Frameworks", string.Join("; ", f.Frameworks)));
            h.Append("</dl></div>");
        }
        h.Append("</section>");

        // 5 Rule usage
        var u = report.RuleUsage;
        h.Append("<section><h2>5. Rule usage</h2><p class=\"muted\">").Append(E("Observation period: " + u.Period + ". Counts cover enabled rules.")).Append("</p>")
         .Append("<div class=\"kpis\">")
         .Append(Kpi(u.Total.ToString(inv), "Enabled rules", null))
         .Append(Kpi(u.Used.ToString(inv), "Used (only matching rule)", null))
         .Append(Kpi(u.Covered.ToString(inv), "Covered (other rules matched too)", null))
         .Append(Kpi(u.Unused.ToString(inv), "No matching traffic", null))
         .Append(Kpi(u.NotMeasurable.ToString(inv), "Not measurable", null))
         .Append(Kpi(u.Dangerous.Count.ToString(inv), "Dangerous", u.Dangerous.Count > 0 ? "High" : null))
         .Append("</div>");
        h.Append("<h3>Dangerous rules</h3>").Append(RuleTable(u.Dangerous));
        h.Append("<h3>Rules without matching traffic</h3>").Append(RuleTable(u.UnusedRules.Take(200).ToList()));
        if (u.UnusedRules.Count > 200) h.Append("<p class=\"muted\">").Append(E($"{u.UnusedRules.Count - 200} more are listed in rules.csv.")).Append("</p>");
        h.Append("</section>");

        // 6 Default-deny
        var d = report.DefaultDeny;
        h.Append("<section><h2>6. Default-deny progress and gaps</h2><p>").Append(E(d.Progress)).Append("</p>")
         .Append("<table><thead><tr><th>Profile</th><th>Firewall</th><th>Default inbound</th><th>Default outbound</th></tr></thead><tbody>");
        foreach (var p in d.Profiles)
            h.Append("<tr><td>").Append(E(p.Profile + (p.Active ? " (active)" : ""))).Append("</td><td>").Append(Pill(p.Firewall, p.Firewall == "On" ? "ok" : "Critical"))
             .Append("</td><td>").Append(Pill(p.DefaultInbound, p.DefaultInbound == "Block" ? "ok" : "gap"))
             .Append("</td><td>").Append(Pill(p.DefaultOutbound, p.DefaultOutbound == "Block" ? "ok" : "gap")).Append("</td></tr>");
        h.Append("</tbody></table>");
        h.Append("<h3>Gaps</h3>").Append(d.Gaps.Count == 0 ? "<p>No gaps: every profile blocks by default in both directions.</p>" : List(d.Gaps)).Append("</section>");

        // 7 Configuration, exposure and inventory
        var c = report.Configuration;
        h.Append("<section><h2>7. Configuration, exposure and inventory</h2><dl>").Append(Dl("Management", c.Management)).Append("</dl>")
         .Append(c.ManagementEvidence.Count > 0 ? List(c.ManagementEvidence) : "")
         .Append("<h3>Exposure of listening programs</h3>");
        if (c.Exposure.Count == 0) h.Append("<p class=\"muted\">No listening ports were evaluated.</p>");
        else
        {
            h.Append("<table><thead><tr><th>Port</th><th>Address</th><th>Program</th><th>Profile</th><th>From outside</th><th>Basis</th></tr></thead><tbody>");
            foreach (var e in c.Exposure)
                h.Append("<tr><td>").Append(E(e.Port)).Append("</td><td><code>").Append(E(e.Address)).Append("</code></td><td>").Append(E(e.Program))
                 .Append("</td><td>").Append(E(e.Profile)).Append("</td><td>").Append(Pill(e.FromOutside, e.FromOutside == "Blocked" ? "ok" : e.FromOutside == "Reachable" ? "gap" : "Low"))
                 .Append("</td><td>").Append(E(e.Basis)).Append("</td></tr>");
            h.Append("</tbody></table>");
        }
        h.Append("<h3>Applications (").Append(E(c.InventoryPeriod)).Append(")</h3>").Append(TrafficTable("Program", c.Applications))
         .Append("<h3>Destinations (").Append(E(c.InventoryPeriod)).Append(")</h3>").Append(TrafficTable("Destination", c.Destinations))
         .Append("</section>");

        h.Append("<footer>").Append(E($"{report.Product} audit report. Generated locally; nothing in this file was sent anywhere.")).Append("</footer>");
        h.Append("</main></body></html>\n");
        return h.ToString();
    }

    private static string E(string? value) => WebUtility.HtmlEncode(value ?? "");

    /// <summary>A coloured label; the class name comes from a fixed set, never from data.</summary>
    private static string Pill(string text, string cls)
    {
        string safe = cls is "Critical" or "High" or "Medium" or "Low" or "Informational" or "ok" or "gap" ? cls : "Low";
        return $"<span class=\"pill {safe}\">{E(text)}</span>";
    }

    private static string Kpi(string value, string label, string? severity, int? meter = null)
    {
        var sb = new StringBuilder("<div class=\"kpi\"><b>");
        sb.Append(severity is null ? E(value) : Pill(value, severity)).Append("</b><span>").Append(E(label)).Append("</span>");
        if (meter is { } m) sb.Append("<div class=\"meter\"><i style=\"width:").Append(Math.Clamp(m, 0, 100).ToString(CultureInfo.InvariantCulture)).Append("%\"></i></div>");
        return sb.Append("</div>").ToString();
    }

    private static string Dl(string term, string value) => $"<dt>{E(term)}</dt><dd>{E(value)}</dd>";

    private static string List(IEnumerable<string> items)
    {
        var sb = new StringBuilder("<ul>");
        foreach (var i in items) sb.Append("<li>").Append(E(i)).Append("</li>");
        return sb.Append("</ul>").ToString();
    }

    private static string RuleTable(List<ReportRule> rules)
    {
        if (rules.Count == 0) return "<p class=\"muted\">None.</p>";
        var sb = new StringBuilder("<table><thead><tr><th>Rule</th><th>Direction</th><th>Action</th><th>Origin</th><th>Binding</th><th>Usage</th><th>Flags</th></tr></thead><tbody>");
        foreach (var r in rules)
            sb.Append("<tr><td>").Append(E(r.Name)).Append("</td><td>").Append(E(r.Direction)).Append("</td><td>").Append(E(r.Action))
              .Append("</td><td>").Append(E(r.Origin)).Append("</td><td>").Append(E(r.Binding)).Append("</td><td>").Append(E(r.Usage))
              .Append("</td><td>").Append(E(string.Join(", ", r.Tags))).Append("</td></tr>");
        return sb.Append("</tbody></table>").ToString();
    }

    private static string TrafficTable(string first, List<ReportTraffic> rows)
    {
        if (rows.Count == 0) return "<p class=\"muted\">None recorded.</p>";
        var inv = CultureInfo.InvariantCulture;
        var sb = new StringBuilder("<table><thead><tr><th>").Append(E(first)).Append("</th><th>Connections</th><th>Sent</th><th>Received</th></tr></thead><tbody>");
        foreach (var t in rows)
            sb.Append("<tr><td>").Append(E(t.Name)).Append("</td><td>").Append(E(t.Connections.ToString("N0", inv))).Append("</td><td>")
              .Append(E(Bytes(t.BytesSent))).Append("</td><td>").Append(E(Bytes(t.BytesReceived))).Append("</td></tr>");
        return sb.Append("</tbody></table>").ToString();
    }

    private static string Bytes(long b) => b switch
    {
        >= 1L << 30 => (b / (double)(1L << 30)).ToString("0.0", CultureInfo.InvariantCulture) + " GB",
        >= 1L << 20 => (b / (double)(1L << 20)).ToString("0.0", CultureInfo.InvariantCulture) + " MB",
        >= 1L << 10 => (b / (double)(1L << 10)).ToString("0.0", CultureInfo.InvariantCulture) + " KB",
        _ => b.ToString(CultureInfo.InvariantCulture) + " B",
    };
}
