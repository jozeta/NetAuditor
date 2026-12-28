using System.Security.AccessControl;
using System.Security.Principal;
using Microsoft.Data.Sqlite;
using NetAuditor.Core.Review;
using NetAuditor.Core.Dns;
using NetAuditor.Core.Flows;
using NetAuditor.Core.Model;
using NetAuditor.Core.Processes;
using NetAuditor.Platform.Identity;

namespace NetAuditor.Collector.Storage;

/// <summary>A flow plus the attribution the collector resolved for it, ready to persist.</summary>
public sealed record FlowRow(
    FlowSnapshot Flow,
    long ProcessRowId,
    string AppPath,
    string Service,
    string? Hostname,
    HostnameSource HostnameSource)
{
    /// <summary>Set only on the flush in which the flow was first evaluated against the rules.</summary>
    public FlowEvaluation? Evaluation { get; init; }

    /// <summary>False when the services of the process could not be read: an empty <see cref="Service"/> then does not mean "no service".</summary>
    public bool ServiceKnown { get; init; } = true;
}

/// <summary>The rule evaluation of one flow, stored once: profile, outcome and the rules credited.</summary>
public sealed record FlowEvaluation(NetAuditor.Core.Firewall.FirewallProfiles Profile, NetAuditor.Core.Usage.FlowMatch Match);

public sealed record HealthRow(string Source, string State, DateTime? LastEventUtc, long Events, long EventsLost, long Errors, string? Detail);

/// <summary>
/// SQLite history database. Single writer: only the collector loop calls the write methods.
/// Times are stored as Unix milliseconds (UTC).
/// </summary>
public sealed partial class HistoryStore : IDisposable
{
    private const int SchemaVersion = 4;
    private readonly SqliteConnection _db;

    public string Path { get; }

    private HistoryStore(string path, SqliteConnection db) { Path = path; _db = db; }

    /// <param name="secureDirectory">Restrict the directory to SYSTEM and Administrators. Connection
    /// history is sensitive. Only tests pass false.</param>
    public static HistoryStore Open(string path, bool secureDirectory = true)
    {
        var dir = System.IO.Path.GetDirectoryName(System.IO.Path.GetFullPath(path))!;
        string? movedAside = secureDirectory ? EnsureSecureDirectory(dir) : null;
        if (!secureDirectory) Directory.CreateDirectory(dir);

        var db = new SqliteConnection(new SqliteConnectionStringBuilder
        {
            DataSource = path, Mode = SqliteOpenMode.ReadWriteCreate, Pooling = false,
        }.ToString());
        db.Open();
        Exec(db, "PRAGMA journal_mode=WAL; PRAGMA synchronous=NORMAL; PRAGMA foreign_keys=ON; PRAGMA busy_timeout=5000;");
        var store = new HistoryStore(path, db) { UntrustedDirectoryMovedTo = movedAside };
        try
        {
            store.Migrate();
            store.VerifySchema();
        }
        catch
        {
            store.Dispose();
            throw;
        }
        return store;
    }

    /// <summary>
    /// Makes sure the data directory exists with an explicit, non-inherited ACL: SYSTEM and
    /// Administrators full control, nobody else.
    /// A standard user can create folders under %ProgramData%, so an existing directory is trusted
    /// only if it is not a link, is owned by SYSTEM or Administrators, and already carries exactly
    /// this protected ACL (which only an administrator can set). Anything else may contain planted
    /// files or links: it is renamed aside, never used, and a fresh directory is created.
    /// Returns the path it was moved to, or null.
    /// </summary>
    public static string? EnsureSecureDirectory(string dir)
    {
        var security = SecureAcl();
        var info = new DirectoryInfo(dir);
        string? movedTo = null;
        if (info.Exists || File.Exists(dir))
        {
            if (info.Exists && IsTrusted(info)) return null;
            movedTo = $"{dir}.untrusted-{DateTime.UtcNow:yyyyMMddHHmmss}";
            if (info.Exists) info.MoveTo(movedTo); else File.Move(dir, movedTo);
            info = new DirectoryInfo(dir);
        }
        info.Create(security);
        // Create succeeds on an existing directory: re-check in case one appeared in between.
        info.Refresh();
        if (!IsTrusted(info)) throw new IOException($"The data directory {dir} was replaced while it was being created; refusing to use it.");
        return movedTo;
    }

    /// <summary>
    /// Returns the database path to use, with its directory secured. If the configured directory is
    /// untrusted and cannot even be moved aside (a standard user can hold it open to stop the
    /// collector), a sibling directory with an unpredictable name is used instead: an existing
    /// trusted one is reused so history survives restarts, otherwise a new one is created.
    /// <paramref name="warning"/> explains any deviation from the configured path.
    /// </summary>
    public static string ResolveSecureDatabasePath(string databasePath, out string? warning)
    {
        string dir = System.IO.Path.GetDirectoryName(System.IO.Path.GetFullPath(databasePath))!;
        string file = System.IO.Path.GetFileName(databasePath);
        warning = null;
        try
        {
            if (EnsureSecureDirectory(dir) is { } moved)
                warning = $"The data directory {dir} did not have the expected owner and ACL (another user may have created it). It was moved to {moved} and not used.";
            return databasePath;
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            string parent = System.IO.Path.GetDirectoryName(dir)!, name = System.IO.Path.GetFileName(dir);
            string? fallback = Directory.EnumerateDirectories(parent, name + ".fallback-*")
                .FirstOrDefault(IsTrustedNoThrow);
            if (fallback is null)
            {
                fallback = System.IO.Path.Combine(parent, $"{name}.fallback-{Convert.ToHexString(System.Security.Cryptography.RandomNumberGenerator.GetBytes(8))}");
                var info = new DirectoryInfo(fallback);
                info.Create(SecureAcl());
                info.Refresh();
                if (!IsTrusted(info)) throw new IOException($"Could not create a trusted data directory (tried {dir} and {fallback}).", ex);
            }
            warning = $"The data directory {dir} is not trusted and could not be moved aside ({ex.Message}). Using {fallback} instead. An administrator should remove {dir}.";
            return System.IO.Path.Combine(fallback, file);
        }
    }

    /// <summary>
    /// Key linking a process to an identity row. An unpinned read gets its own key, so a later
    /// verified result for the same path and hash can never upgrade that process.
    /// </summary>
    private static string JoinKey(FileIdentity f) => f.Sha256 is null ? "" : f.Pinned ? f.Sha256 : "unpinned:" + f.Sha256;

    private static readonly SecurityIdentifier SystemSid = new(WellKnownSidType.LocalSystemSid, null);
    private static readonly SecurityIdentifier AdminsSid = new(WellKnownSidType.BuiltinAdministratorsSid, null);

    private static DirectorySecurity SecureAcl()
    {
        var security = new DirectorySecurity();
        security.SetAccessRuleProtection(isProtected: true, preserveInheritance: false);
        const InheritanceFlags inherit = InheritanceFlags.ContainerInherit | InheritanceFlags.ObjectInherit;
        foreach (var sid in new[] { SystemSid, AdminsSid })
            security.AddAccessRule(new FileSystemAccessRule(sid, FileSystemRights.FullControl, inherit, PropagationFlags.None, AccessControlType.Allow));
        security.SetOwner(AdminsSid);
        return security;
    }

    /// <summary>A candidate that cannot even be inspected (planted with a hostile ACL) is untrusted.</summary>
    private static bool IsTrustedNoThrow(string dir)
    {
        try { return IsTrusted(new DirectoryInfo(dir)); }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or System.Security.SecurityException
                                   or InvalidOperationException or IdentityNotMappedException) { return false; }
    }

    internal static bool IsTrusted(DirectoryInfo info)
    {
        if (info.Attributes.HasFlag(FileAttributes.ReparsePoint)) return false;
        var acl = info.GetAccessControl(AccessControlSections.Access | AccessControlSections.Owner);
        var owner = acl.GetOwner(typeof(SecurityIdentifier)) as SecurityIdentifier;
        if (owner is null || !(owner.Equals(SystemSid) || owner.Equals(AdminsSid))) return false;
        if (!acl.AreAccessRulesProtected) return false;
        foreach (FileSystemAccessRule rule in acl.GetAccessRules(true, true, typeof(SecurityIdentifier)))
        {
            if (rule.AccessControlType != AccessControlType.Allow) continue;
            var sid = (SecurityIdentifier)rule.IdentityReference;
            if (!sid.Equals(SystemSid) && !sid.Equals(AdminsSid)) return false;
        }
        return true;
    }

    /// <summary>Set when an existing data directory was not trusted and was renamed to this path.</summary>
    public string? UntrustedDirectoryMovedTo { get; private init; }

    /// <summary>
    /// Schema version 1 is the baseline of the first release. Databases written by earlier
    /// development builds may carry version 1 with a different shape: refuse them with a clear
    /// message instead of failing row by row. Later schema changes get numbered migrations.
    /// </summary>
    private void VerifySchema()
    {
        var required = new Dictionary<string, string[]>
        {
            ["process"] = ["sha256", "path_matches_running", "path_unverified"],
            ["file_identity"] = ["sha256", "checked_ms"],
            ["flow"] = ["process_id", "profile", "rule_outcome", "service_known"],
            ["rule_version"] = ["fields"],
        };
        foreach (var (table, columns) in required)
        {
            var present = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            using var cmd = Cmd("SELECT name FROM pragma_table_info($t);");
            cmd.Parameters.AddWithValue("$t", table);
            using (var r = cmd.ExecuteReader()) while (r.Read()) present.Add(r.GetString(0));
            var missing = columns.Where(c => !present.Contains(c)).ToList();
            if (missing.Count > 0)
                throw new InvalidOperationException(
                    $"The history database {Path} was written by an incompatible development build (table {table} lacks {string.Join(", ", missing)}). Move it aside to start a new history.");
        }
    }

    private void Migrate()
    {
        Exec(_db, "CREATE TABLE IF NOT EXISTS schema_version(version INTEGER NOT NULL);");
        long current = Scalar<long?>("SELECT MAX(version) FROM schema_version") ?? 0;
        if (current >= SchemaVersion) return;

        using var tx = _db.BeginTransaction();
        if (current < 1)
        {
            Exec(_db, """
                CREATE TABLE process(
                    id INTEGER PRIMARY KEY, pid INTEGER NOT NULL, start_ms INTEGER NOT NULL, exit_ms INTEGER,
                    path TEXT, parent_pid INTEGER, parent_start_ms INTEGER, user_sid TEXT, package TEXT,
                    services TEXT, started_before_collector INTEGER NOT NULL, first_seen_ms INTEGER NOT NULL,
                    sha256 TEXT, path_matches_running INTEGER, path_unverified INTEGER NOT NULL DEFAULT 0,
                    UNIQUE(pid, start_ms));
                CREATE TABLE file_identity(
                    path TEXT NOT NULL, size INTEGER NOT NULL, mtime_ms INTEGER NOT NULL, sha256 TEXT NOT NULL, version TEXT,
                    product TEXT, sig_status TEXT, sig_kind TEXT, publisher TEXT, sig_detail TEXT, checked_ms INTEGER NOT NULL,
                    PRIMARY KEY(path, sha256));
                CREATE TABLE flow(
                    id INTEGER PRIMARY KEY, process_id INTEGER NOT NULL REFERENCES process(id),
                    protocol INTEGER NOT NULL, local_addr TEXT NOT NULL, local_port INTEGER NOT NULL,
                    remote_addr TEXT NOT NULL, remote_port INTEGER NOT NULL,
                    direction INTEGER NOT NULL, direction_basis INTEGER NOT NULL,
                    first_seen_ms INTEGER NOT NULL, last_seen_ms INTEGER NOT NULL,
                    bytes_sent INTEGER NOT NULL, bytes_recv INTEGER NOT NULL, closed INTEGER NOT NULL,
                    preexisting INTEGER NOT NULL, service TEXT NOT NULL, hostname TEXT, hostname_source INTEGER NOT NULL);
                CREATE INDEX flow_last_seen ON flow(last_seen_ms);
                CREATE INDEX flow_process ON flow(process_id);
                CREATE TABLE flow_hourly(
                    hour_ms INTEGER NOT NULL, app_path TEXT NOT NULL, service TEXT NOT NULL, protocol INTEGER NOT NULL,
                    direction INTEGER NOT NULL, remote_addr TEXT NOT NULL, remote_port INTEGER NOT NULL, hostname TEXT,
                    flows INTEGER NOT NULL, bytes_sent INTEGER NOT NULL, bytes_recv INTEGER NOT NULL,
                    PRIMARY KEY(hour_ms, app_path, service, protocol, direction, remote_addr, remote_port));
                CREATE TABLE dns_answer(id INTEGER PRIMARY KEY, time_ms INTEGER NOT NULL, pid INTEGER, name TEXT NOT NULL, addresses TEXT NOT NULL);
                CREATE INDEX dns_answer_time ON dns_answer(time_ms);
                CREATE TABLE source_health(
                    source TEXT PRIMARY KEY, state TEXT NOT NULL, last_event_ms INTEGER, events INTEGER NOT NULL,
                    events_lost INTEGER NOT NULL, errors INTEGER NOT NULL, detail TEXT, updated_ms INTEGER NOT NULL);
                CREATE TABLE collector_run(
                    id INTEGER PRIMARY KEY, started_ms INTEGER NOT NULL, heartbeat_ms INTEGER NOT NULL, stopped_ms INTEGER, clean_stop INTEGER NOT NULL DEFAULT 0);
                CREATE TABLE setting(key TEXT PRIMARY KEY, value TEXT NOT NULL);
                """, tx);
        }
        if (current < 2)
        {
            try { MigrateToV2(tx); }
            catch (SqliteException ex)
            {
                throw new InvalidOperationException(
                    $"The history database {Path} was written by an incompatible development build and cannot be upgraded ({ex.Message}). Move it aside to start a new history.", ex);
            }
        }
        // NULL = recorded before version 3: whether "no service" was known is itself not known.
        if (current < 3) Exec(_db, "ALTER TABLE flow ADD COLUMN service_known INTEGER;", tx);
        // file_identity keeps one row per file content, so a file that was replaced and put back looks unchanged.
        // This table only grows: a row each time a path has another content or signature than the last time.
        if (current < 4)
            Exec(_db, """
                CREATE TABLE file_seen(id INTEGER PRIMARY KEY, path TEXT NOT NULL COLLATE NOCASE, sha256 TEXT NOT NULL, publisher TEXT, sig_status TEXT NOT NULL, version TEXT, seen_ms INTEGER NOT NULL);
                CREATE INDEX file_seen_path ON file_seen(path, id);
                INSERT INTO file_seen(path, sha256, publisher, sig_status, version, seen_ms)
                    SELECT path, sha256, publisher, sig_status, version, checked_ms FROM file_identity WHERE sig_status IN ('Valid', 'NotSigned', 'Invalid') ORDER BY checked_ms;
                """, tx);
        Exec(_db, $"INSERT INTO schema_version(version) VALUES ({SchemaVersion});", tx);
        tx.Commit();
    }

    // ---- collector runs (uptime and observation coverage) ---------------------------------

    public long StartRun(DateTime nowUtc)
    {
        using var cmd = Cmd("INSERT INTO collector_run(started_ms, heartbeat_ms) VALUES ($t, $t) RETURNING id;");
        cmd.Parameters.AddWithValue("$t", Ms(nowUtc));
        return (long)cmd.ExecuteScalar()!;
    }

    public void Heartbeat(long runId, DateTime nowUtc, bool stopped = false)
    {
        using var cmd = Cmd(stopped
            ? "UPDATE collector_run SET heartbeat_ms=$t, stopped_ms=$t, clean_stop=1 WHERE id=$id;"
            : "UPDATE collector_run SET heartbeat_ms=$t WHERE id=$id;");
        cmd.Parameters.AddWithValue("$t", Ms(nowUtc));
        cmd.Parameters.AddWithValue("$id", runId);
        cmd.ExecuteNonQuery();
    }

    /// <summary>The last heartbeat of any earlier run: rule changes since then are attributed to that window.</summary>
    public DateTime? LastHeartbeat() => Scalar<long?>("SELECT MAX(heartbeat_ms) FROM collector_run") is { } ms ? FromMs(ms) : null;

    /// <summary>First flow ID for this run, so IDs stay unique across restarts.</summary>
    public long NextFlowId() => (Scalar<long?>("SELECT MAX(id) FROM flow") ?? 0) + 1;

    // ---- processes ------------------------------------------------------------------------

    public long UpsertProcess(ProcessRecord p, string services, DateTime nowUtc)
    {
        ArgumentNullException.ThrowIfNull(p);
        using var cmd = Cmd("""
            INSERT INTO process(pid, start_ms, exit_ms, path, path_unverified, parent_pid, parent_start_ms, user_sid, package, services, started_before_collector, first_seen_ms)
            VALUES ($pid, $start, $exit, $path, $unverified, $ppid, $pstart, $sid, $pkg, $svc, $before, $now)
            ON CONFLICT(pid, start_ms) DO UPDATE SET
                exit_ms = COALESCE(excluded.exit_ms, exit_ms),
                -- a path read from the live process replaces one that came only from an event, never the reverse
                path = CASE WHEN excluded.path IS NOT NULL AND (path IS NULL OR path_unverified = 1 OR excluded.path_unverified = 0) THEN excluded.path ELSE path END,
                path_unverified = CASE WHEN excluded.path IS NOT NULL AND (path IS NULL OR path_unverified = 1 OR excluded.path_unverified = 0) THEN excluded.path_unverified ELSE path_unverified END,
                user_sid = COALESCE(excluded.user_sid, user_sid), package = COALESCE(excluded.package, package),
                services = CASE WHEN excluded.services <> '' THEN excluded.services ELSE services END
            RETURNING id;
            """);
        cmd.Parameters.AddWithValue("$pid", p.Key.Pid);
        cmd.Parameters.AddWithValue("$start", Ms(p.Key.CreateTimeUtc));
        cmd.Parameters.AddWithValue("$exit", (object?)MsOrNull(p.ExitTimeUtc) ?? DBNull.Value);
        cmd.Parameters.AddWithValue("$path", (object?)p.ImagePath ?? DBNull.Value);
        cmd.Parameters.AddWithValue("$unverified", p.PathFromEventOnly ? 1 : 0);
        cmd.Parameters.AddWithValue("$ppid", p.ParentPid);
        cmd.Parameters.AddWithValue("$pstart", (object?)MsOrNull(p.ParentKey?.CreateTimeUtc) ?? DBNull.Value);
        cmd.Parameters.AddWithValue("$sid", (object?)p.UserSid ?? DBNull.Value);
        cmd.Parameters.AddWithValue("$pkg", (object?)p.PackageFamilyName ?? DBNull.Value);
        cmd.Parameters.AddWithValue("$svc", services);
        cmd.Parameters.AddWithValue("$before", p.StartedBeforeCollector ? 1 : 0);
        cmd.Parameters.AddWithValue("$now", Ms(nowUtc));
        return (long)cmd.ExecuteScalar()!;
    }

    public void SetProcessExit(long processRowId, DateTime exitUtc)
    {
        using var cmd = Cmd("UPDATE process SET exit_ms=$e WHERE id=$id AND exit_ms IS NULL;");
        cmd.Parameters.AddWithValue("$e", Ms(exitUtc));
        cmd.Parameters.AddWithValue("$id", processRowId);
        cmd.ExecuteNonQuery();
    }

    /// <summary>
    /// Stores the identity of one file version and links it to the process instance that ran it.
    /// Processes are linked by content hash, so a binary replaced at the same path never inherits
    /// the earlier result. An unhashed file (not checked, or unreadable) has the empty hash.
    /// </summary>
    public void UpsertFileIdentity(FileIdentity f, long processRowId, DateTime nowUtc)
    {
        ArgumentNullException.ThrowIfNull(f);
        using (var link = Cmd("UPDATE process SET sha256 = $h, path_matches_running = $c WHERE id = $id;"))
        {
            link.Parameters.AddWithValue("$h", JoinKey(f));
            link.Parameters.AddWithValue("$c", f.PathMatchesRunningProcess is { } c ? (c ? 1 : 0) : DBNull.Value);
            link.Parameters.AddWithValue("$id", processRowId);
            link.ExecuteNonQuery();
        }
        using var cmd = Cmd("""
            INSERT OR REPLACE INTO file_identity(path, size, mtime_ms, sha256, version, product, sig_status, sig_kind, publisher, sig_detail, checked_ms)
            VALUES ($p, $s, $m, $h, $v, $pr, $st, $k, $pub, $d, $now);
            """);
        cmd.Parameters.AddWithValue("$p", f.Path);
        cmd.Parameters.AddWithValue("$s", f.Size);
        cmd.Parameters.AddWithValue("$m", Ms(f.LastWriteUtc));
        cmd.Parameters.AddWithValue("$h", JoinKey(f));
        cmd.Parameters.AddWithValue("$v", (object?)f.FileVersion ?? DBNull.Value);
        cmd.Parameters.AddWithValue("$pr", (object?)f.ProductName ?? DBNull.Value);
        cmd.Parameters.AddWithValue("$st", f.Signature.ToString());
        cmd.Parameters.AddWithValue("$k", f.SignatureKind.ToString());
        cmd.Parameters.AddWithValue("$pub", (object?)f.Publisher ?? DBNull.Value);
        cmd.Parameters.AddWithValue("$d", (object?)f.SignatureDetail ?? DBNull.Value);
        cmd.Parameters.AddWithValue("$now", Ms(nowUtc));
        cmd.ExecuteNonQuery();
        if (!ProgramChangeDetector.IsConclusive(f.Signature.ToString())) return;
        using var seen = Cmd("""
            INSERT INTO file_seen(path, sha256, publisher, sig_status, version, seen_ms)
            SELECT $p, $h, $pub, $st, $v, $now WHERE NOT EXISTS (
                SELECT 1 FROM file_seen WHERE id = (SELECT MAX(id) FROM file_seen WHERE path = $p) AND sha256 = $h AND sig_status = $st AND publisher IS $pub);
            """);
        foreach (Microsoft.Data.Sqlite.SqliteParameter p in cmd.Parameters)
            if (p.ParameterName is "$p" or "$h" or "$pub" or "$st" or "$v" or "$now") seen.Parameters.AddWithValue(p.ParameterName, p.Value);
        seen.ExecuteNonQuery();
    }

    // ---- flows, hourly summary, DNS: one transaction per flush ------------------------------

    public void WriteBatch(IReadOnlyList<FlowRow> flows, IReadOnlyList<FlowHourlyDelta> hourly, IReadOnlyList<DnsObservation> dns)
    {
        ArgumentNullException.ThrowIfNull(flows);
        ArgumentNullException.ThrowIfNull(hourly);
        ArgumentNullException.ThrowIfNull(dns);
        if (flows.Count == 0 && hourly.Count == 0 && dns.Count == 0) return;

        using var tx = _db.BeginTransaction();
        using (var cmd = Cmd("""
            INSERT INTO flow(id, process_id, protocol, local_addr, local_port, remote_addr, remote_port, direction, direction_basis,
                             first_seen_ms, last_seen_ms, bytes_sent, bytes_recv, closed, preexisting, service, hostname, hostname_source, service_known)
            VALUES ($id, $pr, $proto, $la, $lp, $ra, $rp, $dir, $basis, $first, $last, $sent, $recv, $closed, $pre, $svc, $host, $hs, $sk)
            ON CONFLICT(id) DO UPDATE SET
                direction = excluded.direction, direction_basis = excluded.direction_basis, last_seen_ms = excluded.last_seen_ms,
                bytes_sent = excluded.bytes_sent, bytes_recv = excluded.bytes_recv, closed = excluded.closed,
                service = CASE WHEN excluded.service <> '' THEN excluded.service ELSE service END,
                service_known = MAX(COALESCE(service_known, 0), excluded.service_known),
                hostname = COALESCE(hostname, excluded.hostname),
                hostname_source = CASE WHEN hostname IS NULL THEN excluded.hostname_source ELSE hostname_source END;
            """, tx))
        {
            var p = Params(cmd, "$id", "$pr", "$proto", "$la", "$lp", "$ra", "$rp", "$dir", "$basis", "$first", "$last", "$sent", "$recv", "$closed", "$pre", "$svc", "$host", "$hs", "$sk");
            foreach (var row in flows)
            {
                var f = row.Flow;
                p[0].Value = f.FlowId; p[1].Value = row.ProcessRowId; p[2].Value = (int)f.Endpoints.Protocol;
                p[3].Value = f.Endpoints.LocalAddress.ToString(); p[4].Value = f.Endpoints.LocalPort;
                p[5].Value = f.Endpoints.RemoteAddress.ToString(); p[6].Value = f.Endpoints.RemotePort;
                p[7].Value = (int)f.Direction; p[8].Value = (int)f.DirectionBasis;
                p[9].Value = Ms(f.FirstSeenUtc); p[10].Value = Ms(f.LastSeenUtc);
                p[11].Value = f.BytesSent; p[12].Value = f.BytesReceived; p[13].Value = f.Closed ? 1 : 0;
                p[14].Value = f.StartedBeforeObservation ? 1 : 0; p[15].Value = row.Service;
                p[16].Value = (object?)row.Hostname ?? DBNull.Value; p[17].Value = (int)row.HostnameSource; p[18].Value = row.ServiceKnown ? 1 : 0;
                cmd.ExecuteNonQuery();
            }
        }

        WriteEvaluations(flows, tx);
        var byId = flows.ToDictionary(f => f.Flow.FlowId);
        using (var cmd = Cmd("""
            INSERT INTO flow_hourly(hour_ms, app_path, service, protocol, direction, remote_addr, remote_port, hostname, flows, bytes_sent, bytes_recv)
            VALUES ($h, $app, $svc, $proto, $dir, $ra, $rp, $host, $n, $sent, $recv)
            ON CONFLICT(hour_ms, app_path, service, protocol, direction, remote_addr, remote_port) DO UPDATE SET
                flows = flows + excluded.flows, bytes_sent = bytes_sent + excluded.bytes_sent,
                bytes_recv = bytes_recv + excluded.bytes_recv, hostname = COALESCE(hostname, excluded.hostname);
            """, tx))
        {
            var p = Params(cmd, "$h", "$app", "$svc", "$proto", "$dir", "$ra", "$rp", "$host", "$n", "$sent", "$recv");
            foreach (var d in hourly)
            {
                // Every delta belongs to a flow that changed in the same flush (bytes or creation make it dirty).
                if (!byId.TryGetValue(d.FlowId, out var row)) continue;
                var f = row.Flow;
                p[0].Value = Ms(d.HourStartUtc); p[1].Value = row.AppPath; p[2].Value = row.Service;
                p[3].Value = (int)f.Endpoints.Protocol; p[4].Value = (int)f.Direction;
                p[5].Value = f.Endpoints.RemoteAddress.ToString(); p[6].Value = f.Endpoints.RemotePort;
                p[7].Value = (object?)row.Hostname ?? DBNull.Value; p[8].Value = d.NewFlows;
                p[9].Value = d.BytesSent; p[10].Value = d.BytesReceived;
                cmd.ExecuteNonQuery();
            }
        }

        using (var cmd = Cmd("INSERT INTO dns_answer(time_ms, pid, name, addresses) VALUES ($t, $pid, $n, $a);", tx))
        {
            var p = Params(cmd, "$t", "$pid", "$n", "$a");
            foreach (var o in dns)
            {
                p[0].Value = Ms(o.TimestampUtc); p[1].Value = (object?)o.ClientPid ?? DBNull.Value;
                p[2].Value = o.QueryName; p[3].Value = string.Join(';', o.Addresses);
                cmd.ExecuteNonQuery();
            }
        }
        tx.Commit();
    }

    public void WriteHealth(IEnumerable<HealthRow> rows, DateTime nowUtc)
    {
        ArgumentNullException.ThrowIfNull(rows);
        using var tx = _db.BeginTransaction();
        using var cmd = Cmd("INSERT OR REPLACE INTO source_health(source, state, last_event_ms, events, events_lost, errors, detail, updated_ms) VALUES ($s,$st,$l,$e,$lost,$err,$d,$u);", tx);
        var p = Params(cmd, "$s", "$st", "$l", "$e", "$lost", "$err", "$d", "$u");
        foreach (var r in rows)
        {
            p[0].Value = r.Source; p[1].Value = r.State; p[2].Value = (object?)MsOrNull(r.LastEventUtc) ?? DBNull.Value;
            p[3].Value = r.Events; p[4].Value = r.EventsLost; p[5].Value = r.Errors; p[6].Value = (object?)r.Detail ?? DBNull.Value;
            p[7].Value = Ms(nowUtc);
            cmd.ExecuteNonQuery();
        }
        tx.Commit();
    }

    /// <summary>Deletes detail older than <paramref name="detailRetention"/> and hourly summaries older than <paramref name="summaryRetention"/>.</summary>
    public (int Flows, int Hourly, int Dns, int Processes) ApplyRetention(DateTime nowUtc, TimeSpan detailRetention, TimeSpan summaryRetention)
    {
        long detailCutoff = Ms(nowUtc - detailRetention), summaryCutoff = Ms(nowUtc - summaryRetention);
        using var tx = _db.BeginTransaction();
        Exec(_db, $"DELETE FROM flow_rule WHERE flow_id IN (SELECT id FROM flow WHERE last_seen_ms < {detailCutoff});", tx);
        int flows = Exec(_db, $"DELETE FROM flow WHERE last_seen_ms < {detailCutoff};", tx);
        Exec(_db, $"DELETE FROM blocked_event WHERE time_ms < {detailCutoff};", tx);
        Exec(_db, $"DELETE FROM rule_change WHERE detected_ms < {summaryCutoff};", tx);
        // Usage summaries are kept as long as the rule exists: only versions that ended before the summary cutoff go.
        Exec(_db, $"DELETE FROM rule_usage_daily WHERE (rule_id, rule_hash) IN (SELECT rule_id, hash FROM rule_version GROUP BY rule_id, hash HAVING SUM(valid_to_ms IS NULL) = 0 AND MAX(valid_to_ms) < {summaryCutoff});", tx);
        int dns = Exec(_db, $"DELETE FROM dns_answer WHERE time_ms < {detailCutoff};", tx);
        int hourly = Exec(_db, $"DELETE FROM flow_hourly WHERE hour_ms < {summaryCutoff};", tx);
        // A row without an exit time is from a process still running or from an earlier run that did not see it end; the
        // collector stores a process again when it has new traffic. Rows named as the parent of a kept process stay.
        int processes = Exec(_db, $"""
            DELETE FROM process WHERE COALESCE(exit_ms, first_seen_ms) < {detailCutoff} AND id NOT IN (SELECT process_id FROM flow)
              AND (exit_ms IS NOT NULL OR (pid, start_ms) NOT IN
                   (SELECT parent_pid, parent_start_ms FROM process WHERE parent_start_ms IS NOT NULL AND id IN (SELECT process_id FROM flow)));
            """, tx);
        tx.Commit();
        return (flows, hourly, dns, processes);
    }

    public string SqliteVersion() => Scalar<string>("SELECT sqlite_version();")!;

    // ---- helpers ----------------------------------------------------------------------------

    public static long Ms(DateTime utc) => new DateTimeOffset(DateTime.SpecifyKind(utc, DateTimeKind.Utc)).ToUnixTimeMilliseconds();

    private static long? MsOrNull(DateTime? utc) => utc is { } u ? Ms(u) : null;

    public static DateTime FromMs(long ms) => DateTimeOffset.FromUnixTimeMilliseconds(ms).UtcDateTime;

    private SqliteCommand Cmd(string sql, SqliteTransaction? tx = null)
    {
        var cmd = _db.CreateCommand();
        cmd.CommandText = sql;
        cmd.Transaction = tx;
        return cmd;
    }

    private static SqliteParameter[] Params(SqliteCommand cmd, params string[] names) =>
        names.Select(n => cmd.Parameters.Add(new SqliteParameter(n, null))).ToArray();

    private static int Exec(SqliteConnection db, string sql, SqliteTransaction? tx = null)
    {
        using var cmd = db.CreateCommand();
        cmd.CommandText = sql;
        cmd.Transaction = tx;
        return cmd.ExecuteNonQuery();
    }

    private T? Scalar<T>(string sql)
    {
        using var cmd = Cmd(sql);
        var v = cmd.ExecuteScalar();
        return v is null or DBNull ? default : (T)Convert.ChangeType(v, Nullable.GetUnderlyingType(typeof(T)) ?? typeof(T), System.Globalization.CultureInfo.InvariantCulture);
    }

    public void Dispose() => _db.Dispose();
}
