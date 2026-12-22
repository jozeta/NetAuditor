using NetAuditor.Core.Pipe;

namespace NetAuditor.Collector.Storage;

/// <summary>Queries behind the app's Overview and Connections chart.</summary>
public sealed partial class HistoryQueries
{
    /// <summary>
    /// Programs and remote hosts whose first flow (in the kept history) started after <paramref name="afterUtc"/>.
    /// "First" is relative to the retained history: something seen before the retention window is "new" again.
    /// </summary>
    public NewSinceInfo NewSince(DateTime afterUtc, int limit)
    {
        using var c = Open();
        long after = HistoryStore.Ms(afterUtc);
        var apps = Read(c, """
            SELECT p.path, MIN(f.first_seen_ms), COUNT(*) FROM flow f JOIN process p ON p.id = f.process_id
            WHERE p.path IS NOT NULL AND p.path_unverified = 0
            GROUP BY lower(p.path) HAVING MIN(f.first_seen_ms) > $after ORDER BY 2 DESC LIMIT $limit;
            """, after, limit);
        var hosts = Read(c, """
            SELECT COALESCE(f.hostname, f.remote_addr), MIN(f.first_seen_ms), COUNT(*) FROM flow f
            WHERE f.remote_addr NOT LIKE '127.%' AND f.remote_addr <> '::1'
            GROUP BY lower(COALESCE(f.hostname, f.remote_addr)) HAVING MIN(f.first_seen_ms) > $after ORDER BY 2 DESC LIMIT $limit;
            """, after, limit);
        return new NewSinceInfo(afterUtc, apps, hosts);
    }

    private static List<NewItem> Read(Microsoft.Data.Sqlite.SqliteConnection c, string sql, long after, int limit)
    {
        using var cmd = c.CreateCommand();
        cmd.CommandText = sql;
        cmd.Parameters.AddWithValue("$after", after);
        cmd.Parameters.AddWithValue("$limit", limit);
        var rows = new List<NewItem>();
        using var r = cmd.ExecuteReader();
        while (r.Read()) rows.Add(new NewItem(r.GetString(0), HistoryStore.FromMs(r.GetInt64(1)), r.GetInt64(2)));
        return rows;
    }

    /// <summary>Flows and bytes per hour since <paramref name="sinceUtc"/>, from the hourly summary.</summary>
    public List<TrafficPoint> Traffic(DateTime sinceUtc)
    {
        using var c = Open();
        using var cmd = c.CreateCommand();
        cmd.CommandText = """
            SELECT hour_ms, SUM(flows), SUM(bytes_sent), SUM(bytes_recv) FROM flow_hourly
            WHERE hour_ms >= $since GROUP BY hour_ms ORDER BY hour_ms;
            """;
        cmd.Parameters.AddWithValue("$since", HistoryStore.Ms(sinceUtc) / 3_600_000 * 3_600_000);
        var rows = new List<TrafficPoint>();
        using var r = cmd.ExecuteReader();
        while (r.Read()) rows.Add(new TrafficPoint(HistoryStore.FromMs(r.GetInt64(0)), r.GetInt64(1), r.GetInt64(2), r.GetInt64(3)));
        return rows;
    }
}
