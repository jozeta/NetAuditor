using System.Collections.Immutable;
using System.Text.Json;
using Microsoft.Data.Sqlite;
using NetAuditor.Core.Firewall;
using NetAuditor.Core.Planning;
using NetAuditor.Core.Model;
using NetAuditor.Core.Pipe;
using NetAuditor.Core.Usage;

namespace NetAuditor.Collector.Storage;

/// <summary>Read-only queries for rule usage, changes and blocked traffic. Every value is bound as a parameter.</summary>
public sealed partial class HistoryQueries
{
    /// <summary>When the open version of each rule started.</summary>
    public Dictionary<string, (string Hash, DateTime SinceUtc)> OpenRuleVersions()
    {
        using var c = Open();
        using var cmd = c.CreateCommand();
        cmd.CommandText = "SELECT rule_id, hash, valid_from_ms FROM rule_version WHERE valid_to_ms IS NULL;";
        var result = new Dictionary<string, (string, DateTime)>(StringComparer.OrdinalIgnoreCase);
        using var r = cmd.ExecuteReader();
        while (r.Read()) result[r.GetString(0)] = (r.GetString(1), HistoryStore.FromMs(r.GetInt64(2)));
        return result;
    }

    /// <summary>Usage of the given rule versions, summed over their days. Detail sets are merged and capped.</summary>
    public Dictionary<string, RuleUsageSummary> UsageSummaries(IReadOnlyDictionary<string, string> hashByRule, int maxDetail = 50)
    {
        using var c = Open();
        using var cmd = c.CreateCommand();
        cmd.CommandText = "SELECT rule_id, rule_hash, sole, shared, possible, bytes, first_ms, last_ms, profiles, apps, addrs, ports, comatched, truncated FROM rule_usage_daily;";
        var acc = new Dictionary<string, Acc>(StringComparer.OrdinalIgnoreCase);
        using (var r = cmd.ExecuteReader())
        {
            while (r.Read())
            {
                string id = r.GetString(0);
                if (!hashByRule.TryGetValue(id, out var hash) || hash != r.GetString(1)) continue; // older versions are kept, not counted
                if (!acc.TryGetValue(id, out var a)) acc[id] = a = new Acc();
                a.Sole += r.GetInt64(2); a.Shared += r.GetInt64(3); a.Possible += r.GetInt64(4); a.Bytes += r.GetInt64(5);
                if (!r.IsDBNull(6)) a.First = a.First is null ? r.GetInt64(6) : Math.Min(a.First.Value, r.GetInt64(6));
                if (!r.IsDBNull(7)) a.Last = a.Last is null ? r.GetInt64(7) : Math.Max(a.Last.Value, r.GetInt64(7));
                if (r.GetInt64(2) + r.GetInt64(3) > 0) a.Days++;
                a.Profiles |= r.GetInt32(8);
                a.Truncated |= Add(a.Apps, r.GetString(9), maxDetail) | Add(a.Addrs, r.GetString(10), maxDetail) | Add(a.Co, r.GetString(12), maxDetail) | r.GetInt64(13) != 0;
                foreach (int p in JsonSerializer.Deserialize<int[]>(r.GetString(11)) ?? [])
                    if (a.Ports.Count < maxDetail) a.Ports.Add(p); else if (!a.Ports.Contains(p)) a.Truncated = true;
            }
        }
        return acc.ToDictionary(kv => kv.Key, kv => new RuleUsageSummary
        {
            RuleId = kv.Key, SoleFlows = kv.Value.Sole, SharedFlows = kv.Value.Shared, PossibleFlows = kv.Value.Possible, Bytes = kv.Value.Bytes,
            FirstUseUtc = kv.Value.First is { } f ? HistoryStore.FromMs(f) : null, LastUseUtc = kv.Value.Last is { } l ? HistoryStore.FromMs(l) : null,
            ActiveDays = kv.Value.Days, Profiles = (FirewallProfiles)kv.Value.Profiles,
            Applications = [.. kv.Value.Apps.Order(StringComparer.OrdinalIgnoreCase)], RemoteAddresses = [.. kv.Value.Addrs.Order(StringComparer.Ordinal)],
            Ports = [.. kv.Value.Ports.Order()], CoMatched = [.. kv.Value.Co], DetailTruncated = kv.Value.Truncated,
        }, StringComparer.OrdinalIgnoreCase);
    }

    private sealed class Acc
    {
        public long Sole, Shared, Possible, Bytes;
        public long? First, Last;
        public int Days, Profiles;
        public bool Truncated;
        public HashSet<string> Apps { get; } = new(StringComparer.OrdinalIgnoreCase);
        public HashSet<string> Addrs { get; } = new(StringComparer.OrdinalIgnoreCase);
        public HashSet<string> Co { get; } = new(StringComparer.OrdinalIgnoreCase);
        public HashSet<int> Ports { get; } = [];
    }

    private static bool Add(HashSet<string> set, string json, int cap)
    {
        bool truncated = false;
        foreach (var v in JsonSerializer.Deserialize<string[]>(json) ?? [])
            if (!set.Contains(v)) { if (set.Count < cap) set.Add(v); else truncated = true; }
        return truncated;
    }

    /// <summary>Collector runs, active profiles per day and lost events per day.</summary>
    public ObservationCoverage Coverage(DateTime nowUtc, bool blockedTrafficObserved)
    {
        using var c = Open();
        var runs = ImmutableArray.CreateBuilder<(DateTime, DateTime)>();
        using (var cmd = c.CreateCommand())
        {
            cmd.CommandText = "SELECT started_ms, heartbeat_ms FROM collector_run ORDER BY started_ms;";
            using var r = cmd.ExecuteReader();
            while (r.Read()) runs.Add((HistoryStore.FromMs(r.GetInt64(0)), HistoryStore.FromMs(r.GetInt64(1))));
        }
        var profileDays = new HashSet<(FirewallProfiles, DateOnly)>();
        var lost = new Dictionary<DateOnly, long>();
        var blocked = new Dictionary<DateOnly, (long Seconds, long Lost)>();
        using (var cmd = c.CreateCommand())
        {
            cmd.CommandText = "SELECT day_ms, domain_s, private_s, public_s, events_lost, blocked_s, blocked_lost FROM observation_day;";
            using var r = cmd.ExecuteReader();
            while (r.Read())
            {
                var day = DateOnly.FromDateTime(HistoryStore.FromMs(r.GetInt64(0)));
                if (r.GetInt64(1) > 0) profileDays.Add((FirewallProfiles.Domain, day));
                if (r.GetInt64(2) > 0) profileDays.Add((FirewallProfiles.Private, day));
                if (r.GetInt64(3) > 0) profileDays.Add((FirewallProfiles.Public, day));
                if (r.GetInt64(4) > 0) lost[day] = r.GetInt64(4);
                if (r.GetInt64(5) > 0 || r.GetInt64(6) > 0) blocked[day] = (r.GetInt64(5), r.GetInt64(6));
            }
        }
        return new ObservationCoverage
        {
            Runs = runs.ToImmutable(), ProfileDays = profileDays, LostByDay = lost, BlockedByDay = blocked,
            BlockedTrafficObserved = blockedTrafficObserved, NowUtc = nowUtc,
        };
    }

    public List<RuleChangeRow> RuleChanges(DateTime sinceUtc, int limit)
    {
        using var c = Open();
        using var cmd = c.CreateCommand();
        cmd.CommandText = """
            SELECT detected_ms, window_start_ms, kind, rule_id, display_name, description, changed_fields, resp_app, resp_user, resp_event, resp_time_ms
            FROM rule_change WHERE detected_ms >= $since ORDER BY detected_ms DESC, id DESC LIMIT $limit;
            """;
        cmd.Parameters.AddWithValue("$since", HistoryStore.Ms(sinceUtc));
        cmd.Parameters.AddWithValue("$limit", limit);
        var rows = new List<RuleChangeRow>();
        using var r = cmd.ExecuteReader();
        while (r.Read())
            rows.Add(new RuleChangeRow(HistoryStore.FromMs(r.GetInt64(0)), HistoryStore.FromMs(r.GetInt64(1)), ((RuleChangeKind)r.GetInt32(2)).ToString(),
                r.GetString(3), r.GetString(4), r.GetString(5), JsonSerializer.Deserialize<string[]>(r.GetString(6)) ?? [],
                S(r, 7), S(r, 8), r.IsDBNull(9) ? null : r.GetInt32(9), r.IsDBNull(10) ? null : HistoryStore.FromMs(r.GetInt64(10))));
        return rows;
    }

    public List<BlockedRow> Blocked(DateTime sinceUtc, int limit, string? filter)
    {
        using var c = Open();
        using var cmd = c.CreateCommand();
        cmd.CommandText = """
            SELECT time_ms, source, direction, protocol, local_addr, local_port, remote_addr, remote_port, app_path, filter_name, filter_origin, layer,
                   basis, rule_ids, evaluated_rule_ids, explanation, profile
            FROM blocked_event WHERE time_ms >= $since
              AND ($filter IS NULL OR instr(lower(COALESCE(app_path,'') || ' ' || COALESCE(remote_addr,'') || ' ' || COALESCE(filter_name,'') || ' ' || COALESCE(filter_origin,'')), lower($filter)) > 0)
            ORDER BY time_ms DESC LIMIT $limit;
            """;
        cmd.Parameters.AddWithValue("$since", HistoryStore.Ms(sinceUtc));
        cmd.Parameters.AddWithValue("$limit", limit);
        cmd.Parameters.AddWithValue("$filter", (object?)filter ?? DBNull.Value);
        var rows = new List<BlockedRow>();
        using var r = cmd.ExecuteReader();
        while (r.Read())
        {
            rows.Add(new BlockedRow(HistoryStore.FromMs(r.GetInt64(0)), ((BlockSource)r.GetInt32(1)).ToString(),
                r.IsDBNull(2) ? null : ((RuleDirection)r.GetInt32(2)).ToString(), r.IsDBNull(3) ? null : r.GetInt32(3),
                Ep(S(r, 4), r.IsDBNull(5) ? null : r.GetInt32(5)), Ep(S(r, 6), r.IsDBNull(7) ? null : r.GetInt32(7)), S(r, 8), S(r, 9), S(r, 10), S(r, 11),
                ((BlockBasis)r.GetInt32(12)).ToString(), JsonSerializer.Deserialize<string[]>(r.GetString(13)) ?? [],
                JsonSerializer.Deserialize<string[]>(r.GetString(14)) ?? [], r.GetString(15), r.IsDBNull(16) ? null : ((FirewallProfiles)r.GetInt32(16)).ToString()));
        }
        return rows;
    }

    /// <summary>From a rule to the connections evaluated against it (detail history, 30 days by default).</summary>
    /// <param name="programPath">Only this program (case-insensitive); with <paramref name="unverified"/> selecting verified or event-only paths.</param>
    public List<RuleTrafficRow> RuleTraffic(string ruleId, DateTime sinceUtc, int limit, string? programPath = null, bool unverified = false)
    {
        using var c = Open();
        using var cmd = c.CreateCommand();
        cmd.CommandText = """
            SELECT f.id, f.first_seen_ms, p.path, f.service, f.protocol, f.direction, f.local_addr, f.local_port, f.remote_addr, f.remote_port,
                   f.hostname, fr.credit, f.profile, f.bytes_sent, f.bytes_recv, p.path_unverified
            FROM flow_rule fr JOIN flow f ON f.id = fr.flow_id JOIN process p ON p.id = f.process_id
            WHERE fr.rule_id = $rule AND f.last_seen_ms >= $since
              AND ($all = 1 OR (lower(COALESCE(p.path, '')) = lower($path) AND (p.path IS NULL OR p.path_unverified = 1) = $unverified))
            ORDER BY f.first_seen_ms DESC LIMIT $limit;
            """;
        cmd.Parameters.AddWithValue("$all", programPath is null ? 1 : 0);
        cmd.Parameters.AddWithValue("$path", programPath ?? "");
        cmd.Parameters.AddWithValue("$unverified", unverified ? 1 : 0);
        cmd.Parameters.AddWithValue("$rule", ruleId);
        cmd.Parameters.AddWithValue("$since", HistoryStore.Ms(sinceUtc));
        cmd.Parameters.AddWithValue("$limit", limit);
        var rows = new List<RuleTrafficRow>();
        using var r = cmd.ExecuteReader();
        while (r.Read())
            rows.Add(new RuleTrafficRow(r.GetInt64(0), HistoryStore.FromMs(r.GetInt64(1)), S(r, 2), S(r, 3),
                ((TransportProtocol)r.GetInt32(4)).ToString(), ((FlowDirection)r.GetInt32(5)).ToString(),
                Ep(r.GetString(6), r.GetInt32(7))!, Ep(r.GetString(8), r.GetInt32(9))!, S(r, 10), ((RuleCredit)r.GetInt32(11)).ToString(),
                r.IsDBNull(12) ? null : ((FirewallProfiles)r.GetInt32(12)).ToString(), r.GetInt64(13), r.GetInt64(14), r.GetInt64(15) == 1));
        return rows;
    }

    /// <summary>
    /// Distinct connection shapes since a time, with how often each occurred, for replaying a rule draft.
    /// Verified and event-only paths stay apart; at most <paramref name="limit"/> shapes, most frequent first.
    /// </summary>
    public List<HistoryFlow> DraftFlows(DateTime sinceUtc, int limit)
    {
        using var c = Open();
        using var cmd = c.CreateCommand();
        cmd.CommandText = """
            SELECT p.path, NULLIF(f.service, ''), f.direction, f.protocol, f.remote_addr, f.remote_port, f.local_port, f.profile, p.package, COUNT(*),
                   (p.path IS NULL OR p.path_unverified = 1), MAX(f.hostname), MIN(f.first_seen_ms), MAX(f.last_seen_ms), f.service_known
            FROM flow f JOIN process p ON p.id = f.process_id
            WHERE f.last_seen_ms >= $since AND f.direction IN (1, 2) AND f.profile IS NOT NULL
            GROUP BY lower(COALESCE(p.path, '')), (p.path IS NULL OR p.path_unverified = 1), f.service, f.service_known, f.direction, f.protocol, f.remote_addr, f.remote_port,
                     CASE WHEN f.direction = 2 THEN f.local_port ELSE 0 END, f.profile, p.package
            ORDER BY 10 DESC LIMIT $limit;
            """;
        cmd.Parameters.AddWithValue("$since", HistoryStore.Ms(sinceUtc));
        cmd.Parameters.AddWithValue("$limit", limit);
        // The history holds package family names; firewall rules name packages by SID.
        var packageSids = new Dictionary<string, string?>(StringComparer.OrdinalIgnoreCase);
        string? PackageSid(string? family, bool unverified)
        {
            if (family is null) return unverified ? null : ""; // "" = not packaged: known, as the process was inspected
            if (!packageSids.TryGetValue(family, out var sid)) packageSids[family] = sid = Platform.Firewall.NetworkContextReader.PackageSid(family);
            return sid;
        }
        var rows = new List<HistoryFlow>();
        using var r = cmd.ExecuteReader();
        while (r.Read())
        {
            var direction = (FlowDirection)r.GetInt32(2) == FlowDirection.Inbound ? RuleDirection.Inbound : RuleDirection.Outbound;
            // An unparseable stored address stays unknown (null): the evaluator then treats address conditions as Unknown.
            var remote = System.Net.IPAddress.TryParse(r.GetString(4), out var parsed) ? parsed : null;
            rows.Add(new HistoryFlow(S(r, 0), S(r, 1), direction, r.GetInt32(3), remote, r.GetInt32(5), r.GetInt32(6),
                (FirewallProfiles)r.GetInt32(7), PackageSid(S(r, 8), r.GetInt64(10) == 1), r.GetInt64(9), r.GetInt64(10) == 1,
                S(r, 11), HistoryStore.FromMs(r.GetInt64(12)), HistoryStore.FromMs(r.GetInt64(13)))
                { ServiceKnown = r.IsDBNull(14) ? null : r.GetInt64(14) != 0 });
        }
        return rows;
    }

    /// <summary>Per-program totals of the connections credited to a rule, most connections first.</summary>
    public List<RuleAppRow> RuleApplications(string ruleId, DateTime sinceUtc, int limit)
    {
        using var c = Open();
        using var cmd = c.CreateCommand();
        // Verified and event-only paths are grouped apart, as everywhere else: a forged path never merges with a real one.
        cmd.CommandText = """
            SELECT p.path, MAX(p.path IS NULL OR p.path_unverified = 1), group_concat(DISTINCT NULLIF(f.service, '')),
                   COUNT(*), SUM(fr.credit = 0), SUM(fr.credit = 1), SUM(fr.credit = 2),
                   SUM(f.bytes_sent), SUM(f.bytes_recv), MIN(f.first_seen_ms), MAX(f.last_seen_ms),
                   COUNT(DISTINCT f.remote_addr), group_concat(DISTINCT f.remote_port)
            FROM flow_rule fr JOIN flow f ON f.id = fr.flow_id JOIN process p ON p.id = f.process_id
            WHERE fr.rule_id = $rule AND f.last_seen_ms >= $since
            GROUP BY lower(COALESCE(p.path, '')), (p.path IS NULL OR p.path_unverified = 1)
            ORDER BY 4 DESC LIMIT $limit;
            """;
        cmd.Parameters.AddWithValue("$rule", ruleId);
        cmd.Parameters.AddWithValue("$since", HistoryStore.Ms(sinceUtc));
        cmd.Parameters.AddWithValue("$limit", limit);
        var rows = new List<RuleAppRow>();
        using var r = cmd.ExecuteReader();
        while (r.Read())
        {
            // Ports in order of first appearance in the group; at most 20 are listed.
            var ports = (S(r, 12) ?? "").Split(',', StringSplitOptions.RemoveEmptyEntries)
                .Select(x => int.TryParse(x, System.Globalization.CultureInfo.InvariantCulture, out int n) ? n : -1).Where(n => n >= 0).Take(20).ToList();
            rows.Add(new RuleAppRow(S(r, 0), r.GetInt64(1) == 1, S(r, 2), r.GetInt64(3), r.GetInt64(4), r.GetInt64(5), r.GetInt64(6),
                r.GetInt64(7), r.GetInt64(8), HistoryStore.FromMs(r.GetInt64(9)), HistoryStore.FromMs(r.GetInt64(10)), r.GetInt32(11), ports));
        }
        return rows;
    }

    private static string? S(SqliteDataReader r, int i) => r.IsDBNull(i) ? null : r.GetString(i);

    private static string? Ep(string? address, int? port) =>
        address is null ? null : port is null ? address : address.Contains(':', StringComparison.Ordinal) ? $"[{address}]:{port}" : $"{address}:{port}";
}
