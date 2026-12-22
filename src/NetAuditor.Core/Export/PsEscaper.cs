using System.Text;

namespace NetAuditor.Core.Export;

/// <summary>
/// Escaping for generated PowerShell. Every value that came from the system or the user (names, paths,
/// descriptions, addresses) goes into a script only through these methods, never by concatenation.
/// </summary>
public static class PsEscaper
{
    // PowerShell treats the ASCII apostrophe and the typographic single quotes U+2018–U+201B alike as
    // single-quote delimiters, so each of them must be doubled inside a single-quoted string.
    private static readonly char[] Quotes = ['\'', '\u2018', '\u2019', '\u201A', '\u201B'];

    /// <summary>A single-quoted literal: nothing inside it is expanded or run.</summary>
    public static string SingleQuoted(string value)
    {
        ArgumentNullException.ThrowIfNull(value);
        var sb = new StringBuilder(value.Length + 2).Append('\'');
        foreach (char c in value)
        {
            sb.Append(c);
            if (System.Array.IndexOf(Quotes, c) >= 0) sb.Append(c);
        }
        return sb.Append('\'').ToString();
    }

    /// <summary><c>@('a', 'b')</c>, each element single-quoted.</summary>
    public static string Array(IEnumerable<string> values) => "@(" + string.Join(", ", values.Select(SingleQuoted)) + ")";

    /// <summary>
    /// Text for a <c># line comment</c>. Any line break would end the comment and turn the rest into code,
    /// so line and paragraph separators and other control characters become spaces; "#&gt;" is broken up too.
    /// </summary>
    public static string Comment(string value)
    {
        ArgumentNullException.ThrowIfNull(value);
        var sb = new StringBuilder(value.Length);
        foreach (char c in value)
            sb.Append(char.IsControl(c) || c is '\u2028' or '\u2029' or '\u0085' ? ' ' : c);
        return sb.ToString().Replace("#>", "# >", StringComparison.Ordinal).Replace("<#", "< #", StringComparison.Ordinal);
    }
}
