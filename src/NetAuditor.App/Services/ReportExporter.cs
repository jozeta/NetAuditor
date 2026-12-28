using System.Globalization;
using System.Text;
using NetAuditor.Core;
using NetAuditor.Core.Pipe;
using NetAuditor.Core.Reports;

namespace NetAuditor.App.Services;

/// <summary>
/// Builds the audit report from what the collector (or the synthetic data) provides and writes it to a new
/// folder. Reads only; an input that cannot be read is named in the report's limitations instead of failing it.
/// </summary>
public static class ReportExporter
{
    public static async Task<(string Folder, AuditReport Report)> ExportAsync(string parentFolder, RedactionOptions redaction, IReadOnlySet<string> formats, CancellationToken ct)
    {
        var data = App.Data;
        // The assessment is required: without it there is nothing to report on.
        var assessment = await data.AssessmentAsync(complete: true, ct);
        var unavailable = new List<string>();
        var coverage = await Optional(() => data.CoverageAsync(ct), "Coverage", unavailable);
        var exposure = await Optional(() => data.ExposureAsync(ct), "Exposure", unavailable);
        var rules = await Optional(() => data.RulesAsync(ct), "Firewall rules with usage", unavailable) ?? [];
        var apps = await Optional(() => data.TopAsync("app", TimeSpan.FromHours(24), 50, ct), "Application inventory", unavailable) ?? [];
        var hosts = await Optional(() => data.TopAsync("host", TimeSpan.FromHours(24), 50, ct), "Destination inventory", unavailable) ?? [];

        var input = new AuditReportInput(DateTime.UtcNow, Environment.MachineName, [Environment.UserName], [Environment.UserDomainName],
            assessment, coverage, exposure, rules, apps, hosts, 24, App.IsSynthetic, unavailable);
        var report = await Task.Run(() => AuditReportBuilder.Build(input, redaction), ct);

        // A new folder every time, so an earlier report is never overwritten.
        string folder = Path.Combine(parentFolder, $"{ProductInfo.Name}-report-{DateTime.Now.ToString("yyyyMMdd-HHmmss", CultureInfo.InvariantCulture)}");
        Directory.CreateDirectory(folder);
        foreach (var (name, content, bom) in ReportFiles.All(report, formats))
        {
            await using var stream = new FileStream(Path.Combine(folder, name), FileMode.CreateNew, FileAccess.Write, FileShare.None);
            await using var writer = new StreamWriter(stream, new UTF8Encoding(bom));
            await writer.WriteAsync(content.AsMemory(), ct);
        }
        return (folder, report);
    }

    private static async Task<T?> Optional<T>(Func<Task<T>> read, string what, List<string> unavailable) where T : class
    {
        try { return await read(); }
        catch (DataUnavailableException ex)
        {
            unavailable.Add($"{what} could not be read ({ex.Message}).");
            return null;
        }
    }
}
