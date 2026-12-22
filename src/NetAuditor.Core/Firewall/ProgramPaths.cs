using System.Text;

namespace NetAuditor.Core.Firewall;

/// <summary>
/// Normalises program paths from firewall rules and from processes so they can be compared.
/// Rules often store paths with environment variables (<c>%SystemRoot%\system32\svchost.exe</c>);
/// processes report full paths. Variables are expanded with values supplied by the caller (Core
/// makes no system calls), and comparison is case-insensitive, as on NTFS by default.
/// </summary>
public static class ProgramPaths
{
    /// <summary>
    /// Returns the normalised path, or null for "Any". Unknown variables are kept verbatim, so such a
    /// path never equals an expanded one by accident.
    /// </summary>
    public static string? Normalize(string? path, Func<string, string?> environment)
    {
        ArgumentNullException.ThrowIfNull(environment);
        if (string.IsNullOrWhiteSpace(path)) return null;
        string p = path.Trim().Trim('"');
        if (p.Equals("Any", StringComparison.OrdinalIgnoreCase) || p == "*") return null;
        if (p.Equals("System", StringComparison.OrdinalIgnoreCase)) return "System";

        var result = new StringBuilder(p.Length + 32);
        int i = 0;
        while (i < p.Length)
        {
            int start = p.IndexOf('%', i);
            int end = start < 0 ? -1 : p.IndexOf('%', start + 1);
            if (start < 0 || end < 0)
            {
                result.Append(p, i, p.Length - i);
                break;
            }
            result.Append(p, i, start - i);
            string name = p[(start + 1)..end];
            result.Append(environment(name) is { Length: > 0 } value ? value : $"%{name}%");
            i = end + 1;
        }
        // Collapse doubled separators and use one separator style, so "C:\\Windows\\" equals "C:\Windows\".
        string normal = result.ToString().Replace('/', '\\');
        while (normal.Contains(@"\\", StringComparison.Ordinal) && !normal.StartsWith(@"\\", StringComparison.Ordinal))
            normal = normal.Replace(@"\\", @"\", StringComparison.Ordinal);
        return normal.ToUpperInvariant();
    }
}
