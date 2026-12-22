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
        // By address: a hostname from DNS events can be forged, so it only labels the address (and the
        // label is read separately, so it can never push an address out of the answer).
        var hosts = new List<(string Address, string? Label, DateTime First, long Flows)>();
        using (var cmd = c.CreateCommand())
        {
            cmd.CommandText = """
                SELECT f.remote_addr,
                       substr((SELECT h.hostname FROM flow h WHERE h.remote_addr = f.remote_addr AND h.hostname IS NOT NULL
                               ORDER BY h.last_seen_ms DESC LIMIT 1), 1, $labelMax),
                       MIN(f.first_seen_ms), COUNT(*)
                FROM flow f
                WHERE f.remote_addr NOT LIKE '127.%' AND f.remote_addr <> '::1'
                GROUP BY f.remote_addr HAVING MIN(f.first_seen_ms) > $after ORDER BY 3 DESC LIMIT $limit;
                """;
            cmd.Parameters.AddWithValue("$after", after);
            cmd.Parameters.AddWithValue("$limit", limit + 1);
            cmd.Parameters.AddWithValue("$labelMax", MaxHostnameLabel);
            using var r = cmd.ExecuteReader();
            while (r.Read()) hosts.Add((r.GetString(0), r.IsDBNull(1) ? null : r.GetString(1), HistoryStore.FromMs(r.GetInt64(2)), r.GetInt64(3)));
        }

        // One extra row was read to tell whether the lists are complete.
        bool truncated = apps.Count > limit || hosts.Count > limit;

        // Every address is kept (an address is at most 45 characters); labels are added while their
        // own budget lasts. Programs have a separate budget; an overlong path is shortened, not a stop.
        int labelBudget = LabelCharacterBudget;
        var keptHosts = new List<NewItem>();
        foreach (var h in hosts.Take(limit))
        {
            string name = h.Address;
            if (h.Label is { } label)
            {
                if (label.Length <= labelBudget) { name += $" ({label})"; labelBudget -= label.Length; }
                else truncated = true;
            }
            keptHosts.Add(new NewItem(name, h.First, h.Flows));
        }
        int appBudget = ProgramCharacterBudget;
        var keptApps = new List<NewItem>();
        foreach (var a in apps.Take(limit))
        {
            var item = a.Name.Length > MaxProgramName ? a with { Name = "…" + a.Name[^(MaxProgramName - 1)..] } : a;
            if (item.Name.Length > appBudget) { truncated = true; break; }
            appBudget -= item.Name.Length;
            keptApps.Add(item);
        }
        return new NewSinceInfo(afterUtc, keptApps, keptHosts, truncated);
    }

    /// <summary>DNS names are at most 253 characters; a longer "hostname" is cut to that.</summary>
    public const int MaxHostnameLabel = 253;
    public const int MaxProgramName = 1024;
    public const int LabelCharacterBudget = 256 * 1024;
    public const int ProgramCharacterBudget = 256 * 1024;

    /// <summary>Worst case in characters: all addresses (5,001 × 45 plus framing) + labels + programs.</summary>
    public const int NewSinceMaxCharacters = 5001 * 64 + LabelCharacterBudget + ProgramCharacterBudget;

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
