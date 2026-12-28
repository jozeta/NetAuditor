using System.Text.Json;

namespace NetAuditor.Core.Reports;

public enum DifferenceKind { Added, Removed, Changed }

/// <param name="Area">Findings, Rules, Exposure or Settings.</param>
public sealed record ReportDifference(string Area, DifferenceKind Kind, string Subject, string Detail);

public sealed record ReportComparison(
    string OldName, DateTime OldUtc, int OldScore, string NewName, DateTime NewUtc, int NewScore,
    List<ReportDifference> Differences, List<string> Notes);

/// <summary>
/// Compares two exported reports: one computer at two times, or two computers. It compares what the reports say;
/// a difference can also come from redaction or from a source that was missing when one of them was made.
/// </summary>
public static class ReportComparer
{
    public static ReportComparison Compare(AuditReport older, AuditReport newer)
    {
        ArgumentNullException.ThrowIfNull(older);
        ArgumentNullException.ThrowIfNull(newer);
        var d = new List<ReportDifference>();
        var notes = new List<string>();
        bool sameComputer = string.Equals(older.Scope.Computer, newer.Scope.Computer, StringComparison.OrdinalIgnoreCase);
        if (!sameComputer) notes.Add("The reports name different computers. Rules are paired by ID, then by name and direction.");
        if (sameComputer && older.Scope.GeneratedUtc > newer.Scope.GeneratedUtc) notes.Add("The first report is newer than the second.");
        if (older.Scope.Redaction != newer.Scope.Redaction) notes.Add("The reports were redacted differently, so some differences may only be redaction.");
        if (older.Scope.Incomplete || newer.Scope.Incomplete) notes.Add("At least one report is incomplete: something missing there is not proof that it did not exist.");

        Pair(older.DefaultDeny.Profiles, newer.DefaultDeny.Profiles, p => p.Profile, (o, n) =>
        {
            foreach (var (what, a, b) in new[] { ("Firewall", o.Firewall, n.Firewall), ("Default inbound", o.DefaultInbound, n.DefaultInbound), ("Default outbound", o.DefaultOutbound, n.DefaultOutbound) })
                if (a != b) d.Add(new("Settings", DifferenceKind.Changed, $"{n.Profile} profile", $"{what}: {a} → {b}"));
        }, null, null);

        Pair(older.Findings, newer.Findings, f => f.Id + "|" + f.Title, (o, n) =>
        {
            if (o.Severity != n.Severity) d.Add(new("Findings", DifferenceKind.Changed, $"{n.Id} {n.Title}", $"Severity: {o.Severity} → {n.Severity}"));
        },
            f => d.Add(new("Findings", DifferenceKind.Removed, $"{f.Id} {f.Title}", f.Severity)),
            f => d.Add(new("Findings", DifferenceKind.Added, $"{f.Id} {f.Title}", f.Severity)));

        Rules(older.RuleUsage.All, newer.RuleUsage.All, d);

        Pair(older.Configuration.Exposure, newer.Configuration.Exposure, e => $"{e.Port}|{e.Address}|{e.Program}|{e.Profile}", (o, n) =>
        {
            if (o.FromOutside != n.FromOutside) d.Add(new("Exposure", DifferenceKind.Changed, $"{n.Port} {n.Program}", $"From outside ({n.Profile}): {o.FromOutside} → {n.FromOutside}"));
        },
            e => d.Add(new("Exposure", DifferenceKind.Removed, $"{e.Port} {e.Program}", $"{e.Address}, {e.Profile}: {e.FromOutside}")),
            e => d.Add(new("Exposure", DifferenceKind.Added, $"{e.Port} {e.Program}", $"{e.Address}, {e.Profile}: {e.FromOutside}")));

        return new(older.Scope.Computer, older.Scope.GeneratedUtc, older.Summary.Score, newer.Scope.Computer, newer.Scope.GeneratedUtc, newer.Summary.Score, d, notes);
    }

    private static void Rules(List<ReportRule> older, List<ReportRule> newer, List<ReportDifference> d)
    {
        var newById = newer.GroupBy(r => r.Id, StringComparer.OrdinalIgnoreCase).ToDictionary(g => g.Key, g => g.First(), StringComparer.OrdinalIgnoreCase);
        var pairedNew = new HashSet<ReportRule>(ReferenceEqualityComparer.Instance);
        var leftOld = new List<ReportRule>();
        void Paired(ReportRule o, ReportRule n)
        {
            pairedNew.Add(n);
            var parts = new[] { ("Name", o.Name, n.Name), ("Direction", o.Direction, n.Direction), ("Action", o.Action, n.Action), ("Enabled", Yes(o.Enabled), Yes(n.Enabled)), ("Origin", o.Origin, n.Origin), ("Applies to", o.Binding, n.Binding) }
                .Where(x => x.Item2 != x.Item3).Select(x => $"{x.Item1}: {x.Item2} → {x.Item3}").ToList();
            if (parts.Count > 0) d.Add(new("Rules", DifferenceKind.Changed, n.Name, string.Join("; ", parts)));
        }
        foreach (var o in older)
            if (newById.TryGetValue(o.Id, out var n) && !pairedNew.Contains(n)) Paired(o, n); else leftOld.Add(o);
        // Programs give their rules a new ID on every computer. Names pair them only when there is no doubt which is which.
        var leftNew = newer.Where(r => !pairedNew.Contains(r)).GroupBy(NameKey, StringComparer.OrdinalIgnoreCase).ToDictionary(g => g.Key, g => g.ToList(), StringComparer.OrdinalIgnoreCase);
        foreach (var group in leftOld.GroupBy(NameKey, StringComparer.OrdinalIgnoreCase))
            if (group.Count() == 1 && leftNew.TryGetValue(group.Key, out var candidates) && candidates.Count == 1) Paired(group.First(), candidates[0]);
            else foreach (var gone in group) d.Add(new("Rules", DifferenceKind.Removed, gone.Name, Describe(gone)));
        foreach (var added in newer.Where(r => !pairedNew.Contains(r))) d.Add(new("Rules", DifferenceKind.Added, added.Name, Describe(added)));
    }

    private static string NameKey(ReportRule r) => r.Direction + "|" + r.Name;
    private static string Yes(bool b) => b ? "yes" : "no";
    private static string Describe(ReportRule r) => $"{r.Direction} {r.Action}, {(r.Enabled ? "enabled" : "disabled")}, {r.Origin}. {r.Binding}";

    private static void Pair<T>(List<T> older, List<T> newer, Func<T, string> key, Action<T, T> both, Action<T>? gone, Action<T>? added)
    {
        var o = older.GroupBy(key, StringComparer.OrdinalIgnoreCase).ToDictionary(g => g.Key, g => g.First(), StringComparer.OrdinalIgnoreCase);
        var n = newer.GroupBy(key, StringComparer.OrdinalIgnoreCase).ToDictionary(g => g.Key, g => g.First(), StringComparer.OrdinalIgnoreCase);
        foreach (var (k, value) in o)
            if (n.TryGetValue(k, out var other)) both(value, other); else gone?.Invoke(value);
        foreach (var (k, value) in n) if (!o.ContainsKey(k)) added?.Invoke(value);
    }
}

/// <summary>Reads a report.json back. The file may come from anywhere, so it is size-limited and checked.</summary>
public static class JsonReportReader
{
    public const long MaxBytes = 64L * 1024 * 1024;

    private static readonly JsonSerializerOptions Options = new(JsonSerializerDefaults.Web)
    {
        MaxDepth = 16, RespectNullableAnnotations = true, RespectRequiredConstructorParameters = true,
    };

    /// <exception cref="InvalidDataException">Not a report this app can read.</exception>
    public static AuditReport Parse(string json)
    {
        ArgumentNullException.ThrowIfNull(json);
        if (json.Length > MaxBytes) throw new InvalidDataException("The report is larger than 64 MB.");
        AuditReport report;
        try { report = JsonSerializer.Deserialize<AuditReport>(json, Options) ?? throw new InvalidDataException("The report is empty."); }
        catch (JsonException e) { throw new InvalidDataException("This is not a report.json exported by " + ProductInfo.Name + ": " + e.Message, e); }
        // The serializer does not check list elements for null.
        if (report.Findings.Contains(null!) || report.RuleUsage.All.Contains(null!) || report.Configuration.Exposure.Contains(null!) || report.DefaultDeny.Profiles.Contains(null!))
            throw new InvalidDataException("The report contains an empty (null) entry.");
        return report;
    }

    /// <exception cref="InvalidDataException">Not a report this app can read.</exception>
    public static AuditReport Load(string path)
    {
        var file = new FileInfo(path);
        if (!file.Exists) throw new InvalidDataException($"{path} does not exist.");
        if (file.Length > MaxBytes) throw new InvalidDataException("The report is larger than 64 MB.");
        return Parse(File.ReadAllText(path));
    }
}
