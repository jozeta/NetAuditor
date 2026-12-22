namespace NetAuditor.Core.Reports;

/// <summary>The files one report export consists of (name, content, whether to write a UTF-8 BOM).</summary>
public static class ReportFiles
{
    /// <param name="formats">Any of "html", "csv", "json".</param>
    public static IEnumerable<(string Name, string Content, bool Bom)> All(AuditReport report, IReadOnlySet<string> formats)
    {
        ArgumentNullException.ThrowIfNull(report);
        ArgumentNullException.ThrowIfNull(formats);
        if (formats.Contains("html")) yield return ("report.html", HtmlReportWriter.Write(report), false);
        if (formats.Contains("json")) yield return ("report.json", JsonReportWriter.Write(report), false);
        // Spreadsheet programs need the BOM to read CSV as UTF-8.
        if (formats.Contains("csv"))
            foreach (var (name, content) in CsvReportWriter.Files(report)) yield return (name, content, true);
    }
}
