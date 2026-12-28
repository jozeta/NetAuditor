using Microsoft.Data.Sqlite;
using NetAuditor.Core.Dns;
using NetAuditor.Core.Model;
using NetAuditor.Core.Firewall;
using NetAuditor.Core.Pipe;

namespace NetAuditor.Collector.Storage;

/// <summary>
/// Read-only queries for the pipe. Opens its own read-only connection per call, so it never
/// competes with the writer (WAL mode allows concurrent readers). Every value is bound as a parameter.
/// </summary>
public sealed partial class HistoryQueries(string databasePath)
{
    private SqliteConnection Open()
    {
        var c = new SqliteConnection(new SqliteConnectionStringBuilder
        {
            DataSource = databasePath, Mode = SqliteOpenMode.ReadOnly, Pooling = false,
        }.ToString());
        c.Open();
        return c;
    }

    public (DateTime FirstDataUtc, long Flows) Totals()
    {
        using var c = Open();
        using var cmd = c.CreateCommand();
        cmd.CommandText = "SELECT (SELECT MIN(started_ms) FROM collector_run), (SELECT COUNT(*) FROM flow);";
        using var r = cmd.ExecuteReader();
        r.Read();
        return (r.IsDBNull(0) ? DateTime.MinValue : HistoryStore.FromMs(r.GetInt64(0)), r.GetInt64(1));
    }

    /// <param name="filter">Case-insensitive substring matched against path, service, hostname and remote address.</param>
    public List<ConnectionRow> Connections(DateTime sinceUtc, int limit, string? filter, int offset = 0)
    {
        using var c = Open();
        using var cmd = c.CreateCommand();
        cmd.CommandText = """
            SELECT f.id, f.first_seen_ms, f.last_seen_ms, p.pid, p.start_ms, p.path, f.service, f.protocol, f.direction,
                   f.direction_basis, f.local_addr, f.local_port, f.remote_addr, f.remote_port, f.hostname, f.hostname_source,
                   f.bytes_sent, f.bytes_recv, f.closed, p.path_unverified,
                   f.profile, f.rule_outcome,
                   (SELECT group_concat(fr.rule_id || char(31) || fr.credit, char(30)) FROM flow_rule fr WHERE fr.flow_id = f.id),
                   fi.sig_status, fi.publisher, p.user_sid, p.path_matches_running, f.service_known
            FROM flow f JOIN process p ON p.id = f.process_id
            LEFT JOIN file_identity fi ON fi.path = p.path AND fi.sha256 = p.sha256
            WHERE f.last_seen_ms >= $since
              AND ($filter IS NULL OR instr(lower(COALESCE(p.path,'') || ' ' || f.service || ' ' || COALESCE(f.hostname,'') || ' ' || f.remote_addr), lower($filter)) > 0)
            ORDER BY f.last_seen_ms DESC, f.id DESC LIMIT $limit OFFSET $offset;
            """;
        cmd.Parameters.AddWithValue("$offset", offset);
        cmd.Parameters.AddWithValue("$since", HistoryStore.Ms(sinceUtc));
        cmd.Parameters.AddWithValue("$filter", (object?)filter ?? DBNull.Value);
        cmd.Parameters.AddWithValue("$limit", limit);
        var rows = new List<ConnectionRow>();
        using var r = cmd.ExecuteReader();
        while (r.Read())
        {
            rows.Add(new ConnectionRow(
                r.GetInt64(0), HistoryStore.FromMs(r.GetInt64(1)), HistoryStore.FromMs(r.GetInt64(2)),
                r.GetInt32(3), HistoryStore.FromMs(r.GetInt64(4)), r.IsDBNull(5) ? null : r.GetString(5),
                r.GetString(6), ((TransportProtocol)r.GetInt32(7)).ToString(), ((FlowDirection)r.GetInt32(8)).ToString(),
                ((DirectionBasis)r.GetInt32(9)).ToString(), Endpoint(r.GetString(10), r.GetInt32(11)), Endpoint(r.GetString(12), r.GetInt32(13)),
                r.IsDBNull(14) ? null : r.GetString(14), ((HostnameSource)r.GetInt32(15)).ToString(),
                r.GetInt64(16), r.GetInt64(17), r.GetInt64(18) != 0, r.GetInt64(19) == 1,
                r.IsDBNull(20) ? null : ((FirewallProfiles)r.GetInt32(20)).ToString(), r.IsDBNull(21) ? null : r.GetString(21),
                r.IsDBNull(22) ? [] : CreditedRules(r.GetString(22)),
                // The file's signature is passed on only when the same process instance still reported
                // that path while the file was pinned; otherwise it is not this process's identity.
                SignatureFor(r, 23), SignatureFor(r, 24),
                r.IsDBNull(25) ? null : r.GetString(25), r.IsDBNull(27) ? null : r.GetInt64(27) != 0));
        }
        return rows;
    }

    /// <param name="by">app | service | remote | host</param>
    public List<TopRow> Top(DateTime sinceUtc, string by, int limit)
    {
        string key = by switch
        {
            "service" => "service",
            "remote" => "remote_addr",
            "host" => "COALESCE(hostname, remote_addr)",
            _ => "app_path",
        };
        using var c = Open();
        using var cmd = c.CreateCommand();
        // The key expression is chosen from a fixed list above, never from client input.
        cmd.CommandText = $"""
            SELECT {key} AS k, SUM(flows), SUM(bytes_sent), SUM(bytes_recv)
            FROM flow_hourly WHERE hour_ms >= $since GROUP BY k ORDER BY SUM(bytes_sent) + SUM(bytes_recv) DESC LIMIT $limit;
            """;
        cmd.Parameters.AddWithValue("$since", HistoryStore.Ms(new DateTime(sinceUtc.Year, sinceUtc.Month, sinceUtc.Day, sinceUtc.Hour, 0, 0, DateTimeKind.Utc)));
        cmd.Parameters.AddWithValue("$limit", limit);
        var rows = new List<TopRow>();
        using var r = cmd.ExecuteReader();
        while (r.Read()) rows.Add(new TopRow(r.IsDBNull(0) ? "" : r.GetString(0), r.GetInt64(1), r.GetInt64(2), r.GetInt64(3)));
        return rows;
    }

    public List<ProcessRow> Processes(int limit)
    {
        using var c = Open();
        using var cmd = c.CreateCommand();
        cmd.CommandText = """
            SELECT p.pid, p.start_ms, p.exit_ms, p.path, p.parent_pid, p.user_sid, p.services,
                   fi.sha256, fi.version, fi.sig_status, fi.publisher, p.first_seen_ms, p.path_matches_running, p.path_unverified
            FROM process p
            LEFT JOIN file_identity fi ON fi.path = p.path AND fi.sha256 = p.sha256
            ORDER BY p.first_seen_ms DESC LIMIT $limit;
            """;
        cmd.Parameters.AddWithValue("$limit", limit);
        var rows = new List<ProcessRow>();
        using var r = cmd.ExecuteReader();
        while (r.Read())
        {
            rows.Add(new ProcessRow(r.GetInt32(0), HistoryStore.FromMs(r.GetInt64(1)),
                r.IsDBNull(2) ? null : HistoryStore.FromMs(r.GetInt64(2)), Str(r, 3), r.GetInt32(4), Str(r, 5), Str(r, 6),
                Str(r, 7), Str(r, 8), Str(r, 9), Str(r, 10), HistoryStore.FromMs(r.GetInt64(11)),
                r.IsDBNull(12) ? null : r.GetInt64(12) == 1, r.GetInt64(13) == 1));
        }
        return rows;
    }

    public List<SourceHealthRow> Health()
    {
        using var c = Open();
        using var cmd = c.CreateCommand();
        cmd.CommandText = "SELECT source, state, last_event_ms, events, events_lost, errors, detail FROM source_health ORDER BY source;";
        var rows = new List<SourceHealthRow>();
        using var r = cmd.ExecuteReader();
        while (r.Read())
            rows.Add(new SourceHealthRow(r.GetString(0), r.GetString(1), r.IsDBNull(2) ? null : HistoryStore.FromMs(r.GetInt64(2)),
                r.GetInt64(3), r.GetInt64(4), r.GetInt64(5), Str(r, 6)));
        return rows;
    }

    /// <summary>Total time covered by collector runs (heartbeat gaps after a crash are not counted).</summary>
    public (DateTime FirstStartUtc, TimeSpan Uptime) Uptime()
    {
        using var c = Open();
        using var cmd = c.CreateCommand();
        cmd.CommandText = "SELECT MIN(started_ms), COALESCE(SUM(heartbeat_ms - started_ms), 0) FROM collector_run;";
        using var r = cmd.ExecuteReader();
        r.Read();
        return (r.IsDBNull(0) ? DateTime.MinValue : HistoryStore.FromMs(r.GetInt64(0)), TimeSpan.FromMilliseconds(r.GetInt64(1)));
    }

    private static string? Str(SqliteDataReader r, int i) => r.IsDBNull(i) ? null : r.GetString(i);

    private static string? SignatureFor(SqliteDataReader r, int column) =>
        r.IsDBNull(column) || r.GetInt64(19) == 1 || r.IsDBNull(26) || r.GetInt64(26) != 1 ? null : r.GetString(column);

    /// <summary>Rule IDs with their credit, "id (Sole)". The pipe server replaces IDs with display names.</summary>
    private static List<string> CreditedRules(string packed) =>
        [.. packed.Split('\u001e').Select(x => x.Split('\u001f')).Where(p => p.Length == 2)
            .Select(p => $"{p[0]}\u001f{(int.TryParse(p[1], System.Globalization.CultureInfo.InvariantCulture, out int c) ? ((NetAuditor.Core.Usage.RuleCredit)c).ToString() : "?")}")];

    private static string Endpoint(string address, int port) => address.Contains(':', StringComparison.Ordinal) ? $"[{address}]:{port}" : $"{address}:{port}";
}
