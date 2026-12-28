using NetAuditor.Core.Review;
using NetAuditor.Core.Ruleset;

namespace NetAuditor.Collector.Storage;

public sealed partial class HistoryQueries
{
    /// <summary>The most recent signature facts and hash per program path (lower case).</summary>
    public Dictionary<string, BaselineApp> FileIdentities()
    {
        using var c = Open();
        using var cmd = c.CreateCommand();
        cmd.CommandText = "SELECT path, publisher, sig_status, sha256 FROM file_identity ORDER BY checked_ms;";
        var result = new Dictionary<string, BaselineApp>(StringComparer.OrdinalIgnoreCase);
        using var r = cmd.ExecuteReader();
        while (r.Read())
        {
            string path = r.GetString(0);
            result[path] = new BaselineApp(path, S(r, 1), S(r, 2), S(r, 3));
        }
        return result;
    }

    /// <summary>Every version of every program file the collector checked, including one that came back after another.</summary>
    public List<FileVersionSeen> FileVersions()
    {
        using var c = Open();
        using var cmd = c.CreateCommand();
        cmd.CommandText = "SELECT path, sha256, publisher, sig_status, version, seen_ms FROM file_seen ORDER BY id;";
        var result = new List<FileVersionSeen>();
        using var r = cmd.ExecuteReader();
        while (r.Read()) result.Add(new FileVersionSeen(r.GetString(0), r.GetString(1), S(r, 2), S(r, 3), S(r, 4), HistoryStore.FromMs(r.GetInt64(5))));
        return result;
    }

    /// <summary>How often the collector started: each start is usually a restart of the computer.</summary>
    public int CollectorStarts()
    {
        using var c = Open();
        using var cmd = c.CreateCommand();
        cmd.CommandText = "SELECT COUNT(*) FROM collector_run;";
        return Convert.ToInt32(cmd.ExecuteScalar(), System.Globalization.CultureInfo.InvariantCulture);
    }
}
