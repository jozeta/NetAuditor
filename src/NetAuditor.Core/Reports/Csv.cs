using System.Text;

namespace NetAuditor.Core.Reports;

/// <summary>
/// CSV encoding for exports. Every field is quoted, and a value that a spreadsheet would read as a formula
/// (leading = + - @ tab or carriage return) gets a leading apostrophe, so attacker-controlled names such as
/// rule names or process paths can never run as formulas (CSV injection).
/// </summary>
public static class Csv
{
    private static readonly char[] FormulaStarts = ['=', '+', '-', '@', '\t', '\r'];

    public static string Field(string? value)
    {
        value ??= "";
        var sb = new StringBuilder(value.Length + 4).Append('"');
        if (value.Length > 0 && Array.IndexOf(FormulaStarts, value[0]) >= 0) sb.Append('\'');
        sb.Append(value.Replace("\"", "\"\"", StringComparison.Ordinal));
        return sb.Append('"').ToString();
    }

    /// <summary>One record: quoted fields joined by commas, ending with CRLF (RFC 4180).</summary>
    public static string Row(IEnumerable<string?> fields) => string.Join(",", fields.Select(Field)) + "\r\n";

    public static string Table(IEnumerable<string> header, IEnumerable<IEnumerable<string?>> rows)
    {
        var sb = new StringBuilder(Row(header));
        foreach (var r in rows) sb.Append(Row(r));
        return sb.ToString();
    }
}
