using System.Text;
using System.Text.RegularExpressions;

namespace NetAuditor.Core.Firewall;

/// <summary>
/// Normalises program paths from firewall rules and from processes so they can be compared.
/// Rules often store paths with environment variables (<c>%SystemRoot%\system32\svchost.exe</c>);
/// processes report full paths. Variables are expanded with values supplied by the caller (Core
/// makes no system calls), <c>.</c> and <c>..</c> segments are resolved lexically, and comparison is
/// case-insensitive, as on NTFS by default.
/// </summary>
public static partial class ProgramPaths
{
    /// <summary>
    /// Returns the normalised path, or null for "Any". Unknown variables are kept verbatim; such a
    /// path is not <see cref="IsResolved"/>, and comparisons with it are Unknown.
    /// </summary>
    public static string? Normalize(string? path, Func<string, string?> environment)
    {
        ArgumentNullException.ThrowIfNull(environment);
        if (string.IsNullOrWhiteSpace(path)) return null;
        string p = path.Trim().Trim('"');
        if (p.Equals("Any", StringComparison.OrdinalIgnoreCase) || p == "*") return null;
        if (p.Equals("System", StringComparison.OrdinalIgnoreCase)) return "SYSTEM";

        var expanded = new StringBuilder(p.Length + 32);
        int i = 0;
        while (i < p.Length)
        {
            int start = p.IndexOf('%', i);
            int end = start < 0 ? -1 : p.IndexOf('%', start + 1);
            if (start < 0 || end < 0)
            {
                expanded.Append(p, i, p.Length - i);
                break;
            }
            expanded.Append(p, i, start - i);
            string name = p[(start + 1)..end];
            expanded.Append(environment(name) is { Length: > 0 } value ? value : $"%{name}%");
            i = end + 1;
        }

        // One separator style; keep a leading "\\" (UNC or device path) and drop empty and "." segments.
        string text = expanded.ToString().Replace('/', '\\');
        string prefix = text.StartsWith(@"\\", StringComparison.Ordinal) ? @"\\" : "";
        var segments = new List<string>();
        foreach (var segment in text[prefix.Length..].Split('\\'))
        {
            if (segment.Length == 0 || segment == ".") continue;
            if (segment == ".." && segments.Count > 1) { segments.RemoveAt(segments.Count - 1); continue; } // never above the drive
            segments.Add(segment);
        }
        return (prefix + string.Join('\\', segments)).ToUpperInvariant();
    }

    /// <summary>
    /// A normalised path names one file without further interpretation: no unexpanded variable, no
    /// <c>..</c> left (e.g. above the drive), no 8.3 short-name segment (<c>PROGRA~1</c>), and rooted.
    /// </summary>
    public static bool IsResolved(string normalized)
    {
        ArgumentNullException.ThrowIfNull(normalized);
        if (normalized == "SYSTEM") return true;
        if (normalized.Contains('%', StringComparison.Ordinal)) return false;
        if (!(normalized.Length >= 3 && char.IsAsciiLetter(normalized[0]) && normalized[1] == ':' && normalized[2] == '\\')
            && !normalized.StartsWith(@"\\", StringComparison.Ordinal)) return false;
        return normalized.Split('\\').All(s => s != ".." && !ShortName().IsMatch(s));
    }

    /// <summary>Compares two normalised paths: Unknown if either is missing or not resolved.</summary>
    public static Match Compare(string? a, string? b)
    {
        if (a is null || b is null) return Match.Unknown;
        if (a == b && IsResolved(a)) return Match.Yes;
        return IsResolved(a) && IsResolved(b) ? Match.No : Match.Unknown;
    }

    [GeneratedRegex(@"~\d", RegexOptions.CultureInvariant)]
    private static partial Regex ShortName();

    /// <summary>Variables whose value depends on the user. A service resolving them would get its own profile, not the user's.</summary>
    public static readonly IReadOnlySet<string> PerUserVariables = new HashSet<string>(StringComparer.OrdinalIgnoreCase)
    {
        "USERPROFILE", "APPDATA", "LOCALAPPDATA", "TEMP", "TMP", "HOMEDRIVE", "HOMEPATH", "HOMESHARE", "USERNAME", "USERDOMAIN",
        "ONEDRIVE", "ONEDRIVECONSUMER", "ONEDRIVECOMMERCIAL",
    };

    /// <summary>
    /// The environment as a service sees it, without per-user variables: a rule path that uses them
    /// stays unresolved (Unknown) instead of being resolved against the service account's profile
    /// and wrongly compared as "no match".
    /// </summary>
    public static Func<string, string?> WithoutPerUserVariables(Func<string, string?> environment)
    {
        ArgumentNullException.ThrowIfNull(environment);
        return name => PerUserVariables.Contains(name) ? null : environment(name);
    }
}
