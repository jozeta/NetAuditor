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
        // Verified and unverified paths are grouped apart; programs with no path are one "unknown" entry.
        var apps = Read(c, """
            SELECT COALESCE(p.path, '(unknown program)'), MIN(f.first_seen_ms), COUNT(*), MAX(p.path IS NULL OR p.path_unverified = 1)
            FROM flow f JOIN process p ON p.id = f.process_id
            GROUP BY lower(COALESCE(p.path, '')), (p.path IS NULL OR p.path_unverified = 1)
            HAVING MIN(f.first_seen_ms) > $after ORDER BY 2 DESC LIMIT $limit;
            """, after, limit + 1);
        // By address: a hostname from DNS events can be forged, so it only labels the address.
        var hosts = Read(c, """
            SELECT f.remote_addr || COALESCE(' (' || (SELECT h.hostname FROM flow h WHERE h.remote_addr = f.remote_addr AND h.hostname IS NOT NULL
                                                      ORDER BY h.last_seen_ms DESC LIMIT 1) || ')', ''),
                   MIN(f.first_seen_ms), COUNT(*), 0
            FROM flow f
            WHERE f.remote_addr NOT LIKE '127.%' AND f.remote_addr <> '::1'
            GROUP BY f.remote_addr HAVING MIN(f.first_seen_ms) > $after ORDER BY 2 DESC LIMIT $limit;
            """, after, limit + 1);
        // One extra row was read to tell whether the lists are complete. Names (paths can be long) are
        // also held to a character budget so the answer stays well under the pipe's 4 MiB limit.
        bool truncated = apps.Count > limit || hosts.Count > limit;
        int budget = NewSinceCharacterBudget;
        var keptHosts = Within(hosts.Take(limit), ref budget, ref truncated); // addresses first: the highlights use them
        var keptApps = Within(apps.Take(limit), ref budget, ref truncated);
        return new NewSinceInfo(afterUtc, keptApps, keptHosts, truncated);
    }

    /// <summary>Characters of names allowed in one new-since answer (about 1 MiB of UTF-16, under 2 MiB as JSON).</summary>
    public const int NewSinceCharacterBudget = 512 * 1024;

    private static List<NewItem> Within(IEnumerable<NewItem> items, ref int budget, ref bool truncated)
    {
        var kept = new List<NewItem>();
        foreach (var item in items)
        {
            if (item.Name.Length > budget) { truncated = true; break; }
            budget -= item.Name.Length;
            kept.Add(item);
        }
        return kept;
    }

    private static List<NewItem> Read(Microsoft.Data.Sqlite.SqliteConnection c, string sql, long after, int limit)
    {
        using var cmd = c.CreateCommand();
        cmd.CommandText = sql;
        cmd.Parameters.AddWithValue("$after", after);
        cmd.Parameters.AddWithValue("$limit", limit);
        var rows = new List<NewItem>();
        using var r = cmd.ExecuteReader();
        while (r.Read()) rows.Add(new NewItem(r.GetString(0), HistoryStore.FromMs(r.GetInt64(1)), r.GetInt64(2), r.GetInt64(3) == 1));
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
