using System.Collections.Immutable;
using System.Text.Json;
using Microsoft.Data.Sqlite;
using NetAuditor.Core.Firewall;
using NetAuditor.Core.Usage;

namespace NetAuditor.Collector.Storage;

/// <summary>A rule change ready to store, with the Windows log entry that names who made it (if any).</summary>
public sealed record RuleChangeRecord(RuleChange Change, DateTime WindowStartUtc, ChangeResponsible? Responsible);

/// <summary>A blocked event with its attribution, ready to store.</summary>
public sealed record BlockedRecord(BlockedEvent Event, BlockAttribution Attribution, FirewallProfiles Profile);

/// <summary>Schema v2 (Phase 3): rule versions, change journal, rule usage, blocked traffic, observation coverage.</summary>
public sealed partial class HistoryStore
{
    private void MigrateToV2(SqliteTransaction tx)
    {
        Exec(_db, """
            ALTER TABLE flow ADD COLUMN profile INTEGER;
            ALTER TABLE flow ADD COLUMN rule_outcome TEXT;
            ALTER TABLE flow ADD COLUMN rule_explanation TEXT;
            CREATE TABLE flow_rule(flow_id INTEGER NOT NULL, rule_id TEXT NOT NULL, credit INTEGER NOT NULL, PRIMARY KEY(flow_id, rule_id));
            CREATE INDEX flow_rule_rule ON flow_rule(rule_id);
            CREATE TABLE rule_version(
                rule_id TEXT NOT NULL, hash TEXT NOT NULL, display_name TEXT NOT NULL, fields TEXT NOT NULL,
                valid_from_ms INTEGER NOT NULL, valid_to_ms INTEGER, PRIMARY KEY(rule_id, valid_from_ms));
            CREATE INDEX rule_version_open ON rule_version(valid_to_ms, rule_id);
            CREATE TABLE rule_change(
                id INTEGER PRIMARY KEY, detected_ms INTEGER NOT NULL, window_start_ms INTEGER NOT NULL, kind INTEGER NOT NULL,
                rule_id TEXT NOT NULL, display_name TEXT NOT NULL, before_hash TEXT, after_hash TEXT, changed_fields TEXT NOT NULL,
                description TEXT NOT NULL, resp_app TEXT, resp_user TEXT, resp_event INTEGER, resp_time_ms INTEGER);
            CREATE INDEX rule_change_time ON rule_change(detected_ms);
            CREATE TABLE rule_usage_daily(
                rule_id TEXT NOT NULL, rule_hash TEXT NOT NULL, day_ms INTEGER NOT NULL,
                sole INTEGER NOT NULL, shared INTEGER NOT NULL, possible INTEGER NOT NULL, bytes INTEGER NOT NULL,
                first_ms INTEGER, last_ms INTEGER, profiles INTEGER NOT NULL,
                apps TEXT NOT NULL, addrs TEXT NOT NULL, ports TEXT NOT NULL, comatched TEXT NOT NULL, truncated INTEGER NOT NULL,
                PRIMARY KEY(rule_id, rule_hash, day_ms));
            CREATE TABLE blocked_event(
                id INTEGER PRIMARY KEY, time_ms INTEGER NOT NULL, source INTEGER NOT NULL, direction INTEGER, protocol INTEGER,
                local_addr TEXT, local_port INTEGER, remote_addr TEXT, remote_port INTEGER, app_path TEXT, user_sid TEXT,
                filter_name TEXT, filter_provider TEXT, filter_origin TEXT, layer TEXT, profile INTEGER,
                basis INTEGER NOT NULL, rule_ids TEXT NOT NULL, evaluated_rule_ids TEXT NOT NULL, explanation TEXT NOT NULL);
            CREATE INDEX blocked_event_time ON blocked_event(time_ms);
            CREATE TABLE observation_day(
                day_ms INTEGER PRIMARY KEY, uptime_s INTEGER NOT NULL, domain_s INTEGER NOT NULL, private_s INTEGER NOT NULL,
                public_s INTEGER NOT NULL, events_lost INTEGER NOT NULL,
                blocked_s INTEGER NOT NULL DEFAULT 0, blocked_lost INTEGER NOT NULL DEFAULT 0);
            """, tx);
    }

    private static long DayMs(DateOnly day) => Ms(day.ToDateTime(TimeOnly.MinValue, DateTimeKind.Utc));

    // ---- flow evaluation ---------------------------------------------------------------------

    private void WriteEvaluations(IReadOnlyList<FlowRow> flows, SqliteTransaction tx)
    {
        using var update = Cmd("UPDATE flow SET profile = $p, rule_outcome = $o, rule_explanation = $e WHERE id = $id AND (rule_outcome IS NULL OR rule_outcome = 'NotEvaluated');", tx);
        var u = Params(update, "$p", "$o", "$e", "$id");
        using var link = Cmd("INSERT OR IGNORE INTO flow_rule(flow_id, rule_id, credit) VALUES ($f, $r, $c);", tx);
        var l = Params(link, "$f", "$r", "$c");
        foreach (var row in flows)
        {
            if (row.Evaluation is not { } ev) continue;
            u[0].Value = ev.Profile == FirewallProfiles.None ? DBNull.Value : (int)ev.Profile;
            u[1].Value = ev.Match.Outcome.ToString(); u[2].Value = ev.Match.Explanation; u[3].Value = row.Flow.FlowId;
            if (update.ExecuteNonQuery() == 0) continue; // evaluated before: the credits stay those of that evaluation
            foreach (var credit in ev.Match.Credits)
            {
                l[0].Value = row.Flow.FlowId; l[1].Value = credit.RuleId; l[2].Value = (int)credit.Credit;
                link.ExecuteNonQuery();
            }
        }
    }

    // ---- rule versions and change journal ------------------------------------------------------

    /// <summary>The open (current) version of every rule, as last stored.</summary>
    public Dictionary<string, StoredRuleVersion> LoadCurrentRuleVersions()
    {
        var result = new Dictionary<string, StoredRuleVersion>(StringComparer.OrdinalIgnoreCase);
        using var cmd = Cmd("SELECT rule_id, hash, display_name, fields FROM rule_version WHERE valid_to_ms IS NULL;");
        using var r = cmd.ExecuteReader();
        while (r.Read())
        {
            var fields = JsonSerializer.Deserialize<Dictionary<string, string>>(r.GetString(3)) ?? [];
            result[r.GetString(0)] = new StoredRuleVersion(r.GetString(1), r.GetString(2), fields.ToImmutableDictionary());
        }
        return result;
    }

    public bool HasRuleVersions() => Scalar<long?>("SELECT 1 FROM rule_version LIMIT 1") is not null;

    /// <summary>
    /// Closes changed and removed versions, opens new ones, and journals each change. With
    /// <paramref name="baseline"/> (the very first snapshot) versions are opened without journal entries.
    /// </summary>
    public void ApplyRuleChanges(IReadOnlyList<RuleChangeRecord> changes, DateTime nowUtc, bool baseline)
    {
        ArgumentNullException.ThrowIfNull(changes);
        if (changes.Count == 0) return;
        using var tx = _db.BeginTransaction();
        using var close = Cmd("UPDATE rule_version SET valid_to_ms = $t WHERE rule_id = $id AND valid_to_ms IS NULL;", tx);
        var c = Params(close, "$t", "$id");
        using var open = Cmd("INSERT OR REPLACE INTO rule_version(rule_id, hash, display_name, fields, valid_from_ms, valid_to_ms) VALUES ($id, $h, $n, $f, $t, NULL);", tx);
        var o = Params(open, "$id", "$h", "$n", "$f", "$t");
        using var journal = Cmd("""
            INSERT INTO rule_change(detected_ms, window_start_ms, kind, rule_id, display_name, before_hash, after_hash, changed_fields, description, resp_app, resp_user, resp_event, resp_time_ms)
            VALUES ($d, $w, $k, $id, $n, $bh, $ah, $cf, $desc, $ra, $ru, $re, $rt);
            """, tx);
        var j = Params(journal, "$d", "$w", "$k", "$id", "$n", "$bh", "$ah", "$cf", "$desc", "$ra", "$ru", "$re", "$rt");
        long now = Ms(nowUtc);
        foreach (var rec in changes)
        {
            var ch = rec.Change;
            if (ch.Kind != RuleChangeKind.Added) { c[0].Value = now; c[1].Value = ch.RuleId; close.ExecuteNonQuery(); }
            if (ch.After is { } after)
            {
                o[0].Value = ch.RuleId; o[1].Value = after.Hash; o[2].Value = after.DisplayName;
                o[3].Value = JsonSerializer.Serialize(after.Fields); o[4].Value = now;
                open.ExecuteNonQuery();
            }
            if (baseline) continue;
            j[0].Value = now; j[1].Value = Ms(rec.WindowStartUtc); j[2].Value = (int)ch.Kind; j[3].Value = ch.RuleId; j[4].Value = ch.DisplayName;
            j[5].Value = (object?)ch.BeforeHash ?? DBNull.Value; j[6].Value = (object?)ch.AfterHash ?? DBNull.Value;
            j[7].Value = JsonSerializer.Serialize(ch.ChangedFields); j[8].Value = ch.Describe();
            j[9].Value = (object?)rec.Responsible?.Application ?? DBNull.Value; j[10].Value = (object?)rec.Responsible?.User ?? DBNull.Value;
            j[11].Value = (object?)rec.Responsible?.EventId ?? DBNull.Value;
            j[12].Value = rec.Responsible is { } r ? Ms(r.TimeUtc) : DBNull.Value;
            journal.ExecuteNonQuery();
        }
        tx.Commit();
    }

    // ---- rule usage ----------------------------------------------------------------------------

    /// <summary>Adds one flush worth of usage to the daily rows (counts summed, detail sets merged and capped).</summary>
    public void WriteUsage(IReadOnlyCollection<RuleUsageDay> days, int maxDetail = 50)
    {
        ArgumentNullException.ThrowIfNull(days);
        if (days.Count == 0) return;
        using var tx = _db.BeginTransaction();
        using var read = Cmd("SELECT sole, shared, possible, bytes, first_ms, last_ms, profiles, apps, addrs, ports, comatched, truncated FROM rule_usage_daily WHERE rule_id=$id AND rule_hash=$h AND day_ms=$d;", tx);
        var rp = Params(read, "$id", "$h", "$d");
        using var write = Cmd("""
            INSERT OR REPLACE INTO rule_usage_daily(rule_id, rule_hash, day_ms, sole, shared, possible, bytes, first_ms, last_ms, profiles, apps, addrs, ports, comatched, truncated)
            VALUES ($id, $h, $d, $s, $sh, $p, $b, $f, $l, $pr, $a, $ad, $po, $c, $t);
            """, tx);
        var wp = Params(write, "$id", "$h", "$d", "$s", "$sh", "$p", "$b", "$f", "$l", "$pr", "$a", "$ad", "$po", "$c", "$t");
        foreach (var day in days)
        {
            long dayMs = DayMs(day.Day);
            rp[0].Value = day.RuleId; rp[1].Value = day.RuleHash; rp[2].Value = dayMs;
            long sole = day.SoleFlows, shared = day.SharedFlows, possible = day.PossibleFlows, bytes = day.Bytes;
            long? first = day.FirstUtc == DateTime.MaxValue ? null : Ms(day.FirstUtc), last = day.LastUtc == DateTime.MinValue ? null : Ms(day.LastUtc);
            int profiles = (int)day.Profiles;
            var apps = new HashSet<string>(day.Applications, StringComparer.OrdinalIgnoreCase);
            var addrs = new HashSet<string>(day.RemoteAddresses, StringComparer.OrdinalIgnoreCase);
            var ports = new HashSet<int>(day.Ports);
            var co = new HashSet<string>(day.CoMatched, StringComparer.OrdinalIgnoreCase);
            bool truncated = day.DetailTruncated;
            using (var r = read.ExecuteReader())
            {
                if (r.Read())
                {
                    sole += r.GetInt64(0); shared += r.GetInt64(1); possible += r.GetInt64(2); bytes += r.GetInt64(3);
                    if (!r.IsDBNull(4)) first = first is null ? r.GetInt64(4) : Math.Min(first.Value, r.GetInt64(4));
                    if (!r.IsDBNull(5)) last = last is null ? r.GetInt64(5) : Math.Max(last.Value, r.GetInt64(5));
                    profiles |= r.GetInt32(6);
                    truncated |= Merge(apps, r.GetString(7), maxDetail) | Merge(addrs, r.GetString(8), maxDetail) | Merge(co, r.GetString(10), maxDetail) | r.GetInt64(11) != 0;
                    foreach (int port in JsonSerializer.Deserialize<int[]>(r.GetString(9)) ?? [])
                        if (ports.Count < maxDetail) ports.Add(port); else if (!ports.Contains(port)) truncated = true;
                }
            }
            wp[0].Value = day.RuleId; wp[1].Value = day.RuleHash; wp[2].Value = dayMs; wp[3].Value = sole; wp[4].Value = shared;
            wp[5].Value = possible; wp[6].Value = bytes; wp[7].Value = (object?)first ?? DBNull.Value; wp[8].Value = (object?)last ?? DBNull.Value;
            wp[9].Value = profiles; wp[10].Value = JsonSerializer.Serialize(apps); wp[11].Value = JsonSerializer.Serialize(addrs);
            wp[12].Value = JsonSerializer.Serialize(ports.Order()); wp[13].Value = JsonSerializer.Serialize(co); wp[14].Value = truncated ? 1 : 0;
            write.ExecuteNonQuery();
        }
        tx.Commit();
    }

    private static bool Merge(HashSet<string> target, string json, int cap)
    {
        bool truncated = false;
        foreach (var v in JsonSerializer.Deserialize<string[]>(json) ?? [])
        {
            if (target.Contains(v)) continue;
            if (target.Count < cap) target.Add(v); else truncated = true;
        }
        return truncated;
    }

    // ---- blocked traffic -----------------------------------------------------------------------

    public void WriteBlocked(IReadOnlyList<BlockedRecord> rows)
    {
        ArgumentNullException.ThrowIfNull(rows);
        if (rows.Count == 0) return;
        using var tx = _db.BeginTransaction();
        using var cmd = Cmd("""
            INSERT INTO blocked_event(time_ms, source, direction, protocol, local_addr, local_port, remote_addr, remote_port, app_path, user_sid,
                                      filter_name, filter_provider, filter_origin, layer, profile, basis, rule_ids, evaluated_rule_ids, explanation)
            VALUES ($t, $s, $d, $p, $la, $lp, $ra, $rp, $app, $sid, $fn, $fp, $fo, $l, $pr, $b, $ids, $eids, $x);
            """, tx);
        var p = Params(cmd, "$t", "$s", "$d", "$p", "$la", "$lp", "$ra", "$rp", "$app", "$sid", "$fn", "$fp", "$fo", "$l", "$pr", "$b", "$ids", "$eids", "$x");
        foreach (var row in rows)
        {
            var e = row.Event;
            p[0].Value = Ms(e.TimeUtc); p[1].Value = (int)e.Source; p[2].Value = e.Direction is { } d ? (int)d : DBNull.Value;
            p[3].Value = (object?)e.Protocol ?? DBNull.Value; p[4].Value = (object?)e.LocalAddress?.ToString() ?? DBNull.Value;
            p[5].Value = (object?)e.LocalPort ?? DBNull.Value; p[6].Value = (object?)e.RemoteAddress?.ToString() ?? DBNull.Value;
            p[7].Value = (object?)e.RemotePort ?? DBNull.Value; p[8].Value = (object?)e.AppPath ?? DBNull.Value; p[9].Value = (object?)e.UserSid ?? DBNull.Value;
            p[10].Value = (object?)e.FilterName ?? DBNull.Value; p[11].Value = (object?)e.FilterProvider ?? DBNull.Value;
            p[12].Value = (object?)e.FilterOrigin ?? DBNull.Value; p[13].Value = (object?)e.Layer ?? DBNull.Value;
            p[14].Value = row.Profile == FirewallProfiles.None ? DBNull.Value : (int)row.Profile;
            p[15].Value = (int)row.Attribution.Basis; p[16].Value = JsonSerializer.Serialize(row.Attribution.RuleIds);
            p[17].Value = JsonSerializer.Serialize(row.Attribution.EvaluatedRuleIds); p[18].Value = row.Attribution.Explanation;
            cmd.ExecuteNonQuery();
        }
        tx.Commit();
    }

    // ---- observation coverage ------------------------------------------------------------------

    /// <summary>
    /// Adds observed time to a day: collector uptime, time per active profile, events lost, and the
    /// time blocked traffic was really observed (with blocked events lost), so block rules are
    /// measured only over that time.
    /// </summary>
    public void AddObservation(DateOnly day, int uptimeSeconds, FirewallProfiles activeProfiles, long eventsLost, int blockedSeconds = 0, long blockedLost = 0)
    {
        using var cmd = Cmd("""
            INSERT INTO observation_day(day_ms, uptime_s, domain_s, private_s, public_s, events_lost, blocked_s, blocked_lost) VALUES ($d, $u, $dom, $priv, $pub, $l, $bs, $bl)
            ON CONFLICT(day_ms) DO UPDATE SET uptime_s = uptime_s + excluded.uptime_s, domain_s = domain_s + excluded.domain_s,
                private_s = private_s + excluded.private_s, public_s = public_s + excluded.public_s, events_lost = events_lost + excluded.events_lost,
                blocked_s = blocked_s + excluded.blocked_s, blocked_lost = blocked_lost + excluded.blocked_lost;
            """);
        cmd.Parameters.AddWithValue("$bs", blockedSeconds);
        cmd.Parameters.AddWithValue("$bl", blockedLost);
        cmd.Parameters.AddWithValue("$d", DayMs(day));
        cmd.Parameters.AddWithValue("$u", uptimeSeconds);
        cmd.Parameters.AddWithValue("$dom", (activeProfiles & FirewallProfiles.Domain) != 0 ? uptimeSeconds : 0);
        cmd.Parameters.AddWithValue("$priv", (activeProfiles & FirewallProfiles.Private) != 0 ? uptimeSeconds : 0);
        cmd.Parameters.AddWithValue("$pub", (activeProfiles & FirewallProfiles.Public) != 0 ? uptimeSeconds : 0);
        cmd.Parameters.AddWithValue("$l", eventsLost);
        cmd.ExecuteNonQuery();
    }
}
