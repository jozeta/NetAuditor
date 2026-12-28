using System.Globalization;

namespace NetAuditor.Core.Changes;

/// <summary>
/// The file Windows' audit-policy tool writes as a backup. Names in it are in the language of Windows, so rows are
/// identified by GUID and by their numeric setting (0 none, 1 success, 2 failure, 3 both).
/// </summary>
public sealed class AuditPolicyBackup
{
    private readonly Dictionary<string, string> _rows;

    private AuditPolicyBackup(Dictionary<string, string> rows) => _rows = rows;

    /// <exception cref="InvalidDataException">The text is not such a backup.</exception>
    public static AuditPolicyBackup Parse(string text)
    {
        ArgumentNullException.ThrowIfNull(text);
        var rows = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        bool anySubcategory = false;
        foreach (var line in text.Split('\n').Skip(1).Select(l => l.TrimEnd('\r')).Where(l => l.Length > 0))
        {
            var f = Fields(line);
            if (f.Count != 7) throw new InvalidDataException("The audit policy backup has an unexpected format.");
            bool subcategory = Guid.TryParse(f[3], out var id);
            anySubcategory |= subcategory;
            // Target (System or a user) and subcategory identify a row; options have no GUID and use their name.
            rows[f[1] + "|" + (subcategory ? id.ToString("D") : f[2])] = subcategory ? f[6] : f[4] + "|" + f[6];
        }
        return anySubcategory ? new(rows) : throw new InvalidDataException("The audit policy backup contains no settings.");
    }

    public int? SystemSetting(Guid subcategory) =>
        _rows.TryGetValue("System|" + subcategory.ToString("D"), out var v) && int.TryParse(v, NumberStyles.None, CultureInfo.InvariantCulture, out int n) && n is >= 0 and <= 3 ? n : null;

    /// <summary>Whether every setting except <paramref name="subcategory"/> is the same in both.</summary>
    public bool SameExcept(AuditPolicyBackup other, Guid subcategory)
    {
        ArgumentNullException.ThrowIfNull(other);
        string own = "System|" + subcategory.ToString("D");
        return _rows.Keys.Union(other._rows.Keys, StringComparer.OrdinalIgnoreCase).Where(k => !k.Equals(own, StringComparison.OrdinalIgnoreCase))
            .All(k => string.Equals(_rows.GetValueOrDefault(k), other._rows.GetValueOrDefault(k), StringComparison.OrdinalIgnoreCase));
    }

    private static List<string> Fields(string line)
    {
        var fields = new List<string>();
        var current = new System.Text.StringBuilder();
        bool quoted = false;
        for (int i = 0; i < line.Length; i++)
        {
            char c = line[i];
            if (c == '"') { if (quoted && i + 1 < line.Length && line[i + 1] == '"') { current.Append('"'); i++; } else quoted = !quoted; }
            else if (c == ',' && !quoted) { fields.Add(current.ToString()); current.Clear(); }
            else current.Append(c);
        }
        fields.Add(current.ToString());
        return fields;
    }
}
