using System.Globalization;
using System.Text;
using System.Text.Json;
using NetAuditor.Core;
using NetAuditor.Core.Pipe;
using NetAuditor.Core.Reports;
using NetAuditor.Platform.Pipe;

namespace NetAuditor.Cli;

/// <summary>
/// <c>report --out folder [--redact all|none|users,host,addresses] [--format html,csv,json]</c>: writes the audit
/// report from the collector's data into a new subfolder. Read-only: it queries the collector and writes files.
/// </summary>
internal static class ReportCommand
{
    public static async Task<int> RunAsync(Dictionary<string, string> options)
    {
        if (!options.TryGetValue("out", out var outRoot))
        {
            Console.Error.WriteLine("report needs --out <folder>.");
            return 2;
        }
        if (!TryParseRedaction(options.GetValueOrDefault("redact", "none"), out var redaction))
        {
            Console.Error.WriteLine("--redact takes all, none, or a comma-separated list of users, host, addresses.");
            return 2;
        }
        var formats = options.GetValueOrDefault("format", "html,csv,json").Split(',', StringSplitOptions.TrimEntries | StringSplitOptions.RemoveEmptyEntries)
            .Select(f => f.ToLowerInvariant()).ToHashSet();
        if (formats.Count == 0 || formats.Any(f => f is not ("html" or "csv" or "json")))
        {
            Console.Error.WriteLine("--format takes html, csv and json, comma-separated.");
            return 2;
        }

        using var client = CollectorClient.Connect(options.GetValueOrDefault("pipe", ProductInfo.PipeName), TimeSpan.FromSeconds(3));
        var unavailable = new List<string>();
        // The assessment is the core of the report; without it there is nothing to report on.
        var assessment = (await client.QueryAsync(PipeVerbs.Assessment, new() { ["wait"] = "1" }, CancellationToken.None)).Deserialize<AssessmentInfo>(PipeJson.Options)
                         ?? throw new InvalidOperationException("The collector returned no assessment.");
        var coverage = await Optional<CoverageInfo>(client, PipeVerbs.Coverage, [], "Coverage", unavailable);
        var exposure = await Optional<ExposureInfo>(client, PipeVerbs.Exposure, [], "Exposure", unavailable);
        var rules = await Optional<List<RuleRow>>(client, PipeVerbs.Rules, [], "Firewall rules with usage", unavailable) ?? [];
        var top = new Dictionary<string, string> { ["since"] = "24h", ["limit"] = "50" };
        var apps = await Optional<List<TopRow>>(client, PipeVerbs.Top, new(top) { ["by"] = "app" }, "Application inventory", unavailable) ?? [];
        var hosts = await Optional<List<TopRow>>(client, PipeVerbs.Top, new(top) { ["by"] = "host" }, "Destination inventory", unavailable) ?? [];

        var input = new AuditReportInput(DateTime.UtcNow, Environment.MachineName, [Environment.UserName], [Environment.UserDomainName],
            assessment, coverage, exposure, rules, apps, hosts, 24, Synthetic: false, unavailable);
        var report = AuditReportBuilder.Build(input, redaction);

        // A new folder every time, so an earlier report is never overwritten.
        string folder = Path.Combine(Path.GetFullPath(outRoot), $"{ProductInfo.Name}-report-{DateTime.Now.ToString("yyyyMMdd-HHmmss", CultureInfo.InvariantCulture)}");
        Directory.CreateDirectory(folder);
        foreach (var (name, content, bom) in ReportFiles.All(report, formats))
            await WriteNewAsync(Path.Combine(folder, name), content, bom);

        Console.WriteLine($"Report written to {folder}");
        Console.WriteLine($"  overall risk {report.Summary.OverallRisk}, score {report.Summary.Score}/100, {report.Findings.Count} findings");
        Console.WriteLine($"  {report.Scope.Redaction}");
        foreach (var u in unavailable) Console.WriteLine($"  not included: {u}");
        return 0;
    }

    /// <summary><c>compare --old file --new file</c>: reads two report.json files and prints how they differ.</summary>
    public static int Compare(Dictionary<string, string> options, bool json)
    {
        if (!options.TryGetValue("old", out var oldPath) || !options.TryGetValue("new", out var newPath))
        {
            Console.Error.WriteLine("compare needs --old <report.json> and --new <report.json>.");
            return 2;
        }
        var c = ReportComparer.Compare(JsonReportReader.Load(oldPath), JsonReportReader.Load(newPath));
        if (json) { Console.WriteLine(JsonSerializer.Serialize(c, PipeJson.Options)); return 0; }
        Console.WriteLine($"{Table.Clean(c.OldName)} {c.OldUtc.ToLocalTime().ToString("g", CultureInfo.CurrentCulture)} (score {c.OldScore}) -> {Table.Clean(c.NewName)} {c.NewUtc.ToLocalTime().ToString("g", CultureInfo.CurrentCulture)} (score {c.NewScore})");
        foreach (var note in c.Notes) Console.WriteLine($"  ! {Table.Clean(note)}");
        if (c.Differences.Count == 0) Console.WriteLine("No differences.");
        else Table.Print(c.Differences.Select(d => new[] { d.Area, d.Kind.ToString(), d.Subject, d.Detail }), "AREA", "CHANGE", "WHAT", "DETAIL");
        return 0;
    }

    private static async Task<T?> Optional<T>(CollectorClient client, string verb, Dictionary<string, string> args, string what, List<string> unavailable) where T : class
    {
        try { return (await client.QueryAsync(verb, args, CancellationToken.None)).Deserialize<T>(PipeJson.Options); }
        catch (Exception ex) when (ex is InvalidOperationException or IOException or TimeoutException or JsonException)
        {
            unavailable.Add($"{what} could not be read ({ex.Message}).");
            return null;
        }
    }

    private static async Task WriteNewAsync(string path, string content, bool bom)
    {
        // CreateNew: never replace a file that is already there.
        await using var stream = new FileStream(path, FileMode.CreateNew, FileAccess.Write, FileShare.None);
        await using var writer = new StreamWriter(stream, new UTF8Encoding(bom));
        await writer.WriteAsync(content);
    }

    internal static bool TryParseRedaction(string value, out RedactionOptions options)
    {
        options = RedactionOptions.None;
        switch (value.ToLowerInvariant())
        {
            case "none" or "": return true;
            case "all": options = RedactionOptions.All; return true;
        }
        bool users = false, host = false, addresses = false;
        foreach (var part in value.Split(',', StringSplitOptions.TrimEntries | StringSplitOptions.RemoveEmptyEntries))
        {
            switch (part.ToLowerInvariant())
            {
                case "users": users = true; break;
                case "host": host = true; break;
                case "addresses": addresses = true; break;
                default: return false;
            }
        }
        options = new RedactionOptions(users, host, addresses);
        return true;
    }
}
