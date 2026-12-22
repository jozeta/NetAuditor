namespace NetAuditor.Cli;

/// <summary>Fixed-width console table. Values are printed as text only (no control characters).</summary>
internal static class Table
{
    private const int MaxColumnWidth = 48;

    public static void Print(IEnumerable<string[]> rows, params string[] headers)
    {
        var all = rows.Select(r => r.Select(Clean).ToArray()).ToList();
        var widths = headers.Select((h, i) => Math.Min(MaxColumnWidth, Math.Max(h.Length, all.Count == 0 ? 0 : all.Max(r => r[i].Length)))).ToArray();
        Console.WriteLine(Line(headers, widths));
        Console.WriteLine(string.Join("  ", widths.Select(w => new string('-', w))));
        foreach (var r in all) Console.WriteLine(Line(r, widths));
        Console.WriteLine($"({all.Count} rows)");
    }

    private static string Line(string[] cells, int[] widths) =>
        string.Join("  ", cells.Select((c, i) => (c.Length > widths[i] ? c[..(widths[i] - 1)] + "…" : c).PadRight(widths[i]))).TrimEnd();

    // Process names, paths and DNS names are attacker-controlled: strip control characters so
    // they cannot inject terminal escape sequences.
    private static string Clean(string value) => new(value.Select(ch => char.IsControl(ch) ? '?' : ch).ToArray());
}
