using NetAuditor.Core.Model;

namespace NetAuditor.Core.Processes;

/// <summary>What the collector knows about one process instance.</summary>
public sealed record ProcessRecord
{
    public required ProcessKey Key { get; init; }
    public string? ImagePath { get; init; }

    /// <summary>
    /// True if <see cref="ImagePath"/> comes only from an ETW event, which any running program could
    /// have written. A path read from the live process replaces it.
    /// </summary>
    public bool PathFromEventOnly { get; init; }
    public ProcessKey? ParentKey { get; init; }
    public int ParentPid { get; init; }
    public string? UserSid { get; init; }
    public string? PackageFamilyName { get; init; }
    public DateTime? ExitTimeUtc { get; set; }

    /// <summary>True if this record came from a snapshot at collector start rather than a start event.</summary>
    public bool StartedBeforeCollector { get; init; }
}

/// <summary>
/// Maps (PID, event time) to the process instance that owned the PID at that moment.
/// Windows reuses PIDs, so the same PID can belong to several instances over time.
/// Thread-safe.
/// </summary>
public sealed class ProcessRegistry
{
    // Event timestamps and process creation times come from different clocks (ETW QPC vs kernel
    // creation time). A small tolerance avoids attributing a process's first packet to its predecessor.
    /// <summary>Clock difference allowed between sources reporting the same process start.</summary>
    public static readonly TimeSpan StartTimeTolerance = TimeSpan.FromMilliseconds(50);

    // Network events (e.g. a TCP close) can be logged shortly after the owning process has exited.
    private static readonly TimeSpan ExitGrace = TimeSpan.FromSeconds(5);

    private readonly Dictionary<int, List<ProcessRecord>> _byPid = new();
    private readonly Lock _lock = new();

    public int Count { get { lock (_lock) return _byPid.Values.Sum(l => l.Count); } }

    public void Register(ProcessRecord record)
    {
        ArgumentNullException.ThrowIfNull(record);
        lock (_lock)
        {
            if (!_byPid.TryGetValue(record.Key.Pid, out var list))
                _byPid[record.Key.Pid] = list = new List<ProcessRecord>(1);
            int existing = list.FindIndex(r => r.Key == record.Key);
            if (existing >= 0) list[existing] = Merge(list[existing], record);
            else list.Add(record);
            list.Sort((a, b) => b.Key.CreateTimeUtc.CompareTo(a.Key.CreateTimeUtc)); // newest first
        }
    }

    public void MarkExited(int pid, DateTime createTimeUtc, DateTime exitTimeUtc)
    {
        lock (_lock)
        {
            if (!_byPid.TryGetValue(pid, out var list)) return;
            var record = list.Find(r => r.Key.CreateTimeUtc == createTimeUtc)
                         // Creation time unknown: the newest live instance, but never one that started after this exit.
                         ?? list.Find(r => r.ExitTimeUtc is null && r.Key.CreateTimeUtc <= exitTimeUtc);
            if (record is not null) record.ExitTimeUtc = exitTimeUtc;
        }
    }

    /// <summary>
    /// Returns the instance that owned <paramref name="pid"/> at <paramref name="timeUtc"/>, or
    /// <see cref="ProcessKey.Unknown(int)"/> if no known instance fits.
    /// </summary>
    public ProcessKey Resolve(int pid, DateTime timeUtc)
    {
        lock (_lock)
        {
            if (!_byPid.TryGetValue(pid, out var list)) return ProcessKey.Unknown(pid);
            foreach (var record in list) // newest first
            {
                if (record.Key.CreateTimeUtc > timeUtc + StartTimeTolerance) continue; // started after the event
                if (record.ExitTimeUtc is { } exit && exit + ExitGrace < timeUtc) return ProcessKey.Unknown(pid); // newest candidate already gone
                return record.Key;
            }
            return ProcessKey.Unknown(pid);
        }
    }

    public ProcessRecord? Get(ProcessKey key)
    {
        lock (_lock)
            return _byPid.TryGetValue(key.Pid, out var list) ? list.Find(r => r.Key == key) : null;
    }

    public IReadOnlyList<ProcessRecord> Live()
    {
        lock (_lock)
            return _byPid.Values.SelectMany(l => l).Where(r => r.ExitTimeUtc is null).ToList();
    }

    /// <summary>
    /// Marks instances as exited whose PID is not in use any more. Their stop event was missed, or their start event was
    /// forged: without this they would be kept for ever.
    /// </summary>
    /// <param name="snapshotUtc">A time just before <paramref name="runningPids"/> was read; later starts are left alone.</param>
    public int MarkMissingExited(IReadOnlySet<int> runningPids, DateTime snapshotUtc)
    {
        ArgumentNullException.ThrowIfNull(runningPids);
        int marked = 0;
        lock (_lock)
        {
            foreach (var record in _byPid.Where(kv => !runningPids.Contains(kv.Key)).SelectMany(kv => kv.Value))
                if (record.ExitTimeUtc is null && record.Key.CreateTimeUtc < snapshotUtc) { record.ExitTimeUtc = snapshotUtc; marked++; }
        }
        return marked;
    }

    /// <summary>Forgets instances that exited before <paramref name="olderThanUtc"/>.</summary>
    public int PruneExited(DateTime olderThanUtc)
    {
        int removed = 0;
        lock (_lock)
        {
            foreach (var pid in _byPid.Keys.ToList())
            {
                var list = _byPid[pid];
                removed += list.RemoveAll(r => r.ExitTimeUtc is { } exit && exit < olderThanUtc);
                if (list.Count == 0) _byPid.Remove(pid);
            }
        }
        return removed;
    }

    private static bool TakeUpdatePath(ProcessRecord old, ProcessRecord update) =>
        update.ImagePath is not null && (old.ImagePath is null || old.PathFromEventOnly || !update.PathFromEventOnly);

    private static ProcessRecord Merge(ProcessRecord old, ProcessRecord update) => old with
    {
        // A path read from the live process always wins over one that came only from an event.
        ImagePath = TakeUpdatePath(old, update) ? update.ImagePath : old.ImagePath,
        PathFromEventOnly = TakeUpdatePath(old, update) ? update.PathFromEventOnly : old.PathFromEventOnly,
        ParentKey = update.ParentKey ?? old.ParentKey,
        ParentPid = update.ParentPid != 0 ? update.ParentPid : old.ParentPid,
        UserSid = update.UserSid ?? old.UserSid,
        PackageFamilyName = update.PackageFamilyName ?? old.PackageFamilyName,
        ExitTimeUtc = update.ExitTimeUtc ?? old.ExitTimeUtc,
        StartedBeforeCollector = old.StartedBeforeCollector && update.StartedBeforeCollector,
    };
}
