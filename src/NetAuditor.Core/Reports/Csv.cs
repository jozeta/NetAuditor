using System.Text;
using System.Text.RegularExpressions;

namespace NetAuditor.Core.Reports;

/// <summary>
/// CSV encoding for exports. Every field is quoted, and a value that a spreadsheet would read as a formula
/// (leading = + - @ tab or carriage return) gets a leading apostrophe, so attacker-controlled names such as
/// rule names or process paths can never run as formulas (CSV injection). The same applies after an embedded
/// ';', tab or line break, where a spreadsheet using that separator (some locales, or pasted text) starts a new cell.
/// </summary>
public static partial class Csv
{
    private static readonly char[] FormulaStarts = ['=', '+', '-', '@', '\t', '\r'];

    public static string Field(string? value)
    {
        value ??= "";
        var sb = new StringBuilder(value.Length + 4).Append('"');
        if (value.Length > 0 && Array.IndexOf(FormulaStarts, value[0]) >= 0) sb.Append('\'');
        value = EmbeddedFormula().Replace(value, "'");
        sb.Append(value.Replace("\"", "\"\"", StringComparison.Ordinal));
        return sb.Append('"').ToString();
    }

    // A formula character after a separator other than the comma (commas inside a quoted field never split it),
    // allowing for spaces and quotes in between.
    [GeneratedRegex(@"(?<=[;\t\r\n][\s""]*)(?=[=+\-@])", RegexOptions.CultureInvariant, 1000)]
    private static partial Regex EmbeddedFormula();

    /// <summary>One record: quoted fields joined by commas, ending with CRLF (RFC 4180).</summary>
    public static string Row(IEnumerable<string?> fields) => string.Join(",", fields.Select(Field)) + "\r\n";

    public static string Table(IEnumerable<string> header, IEnumerable<IEnumerable<string?>> rows)
    {
        var sb = new StringBuilder(Row(header));
        foreach (var r in rows) sb.Append(Row(r));
        return sb.ToString();
    }
}
