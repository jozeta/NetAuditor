using NetAuditor.Core.Model;

namespace NetAuditor.Core.Processes;

/// <summary>
/// The Windows services each process instance hosts. The service control manager lists them by PID, but a PID is reused,
/// and a service started on demand can connect before the list is read again. So the answer is kept per instance and is
/// "not known" (null) unless the list was read while that instance was running. Not thread-safe.
/// </summary>
public sealed class ProcessServices
{
    private readonly Dictionary<ProcessKey, IReadOnlyList<string>> _byProcess = [];
    private DateTime _readUtc = DateTime.MinValue;

    /// <summary>Takes a new list.</summary>
    /// <param name="readUtc">A time just before the list was read.</param>
    /// <param name="ownerOf">The process instance that has a PID now; <see cref="ProcessKey.Unknown(int)"/> if none is known.</param>
    public void Update(IReadOnlyDictionary<int, IReadOnlyList<string>> byPid, DateTime readUtc, Func<int, ProcessKey> ownerOf)
    {
        ArgumentNullException.ThrowIfNull(byPid);
        ArgumentNullException.ThrowIfNull(ownerOf);
        _readUtc = readUtc;
        foreach (var (pid, services) in byPid)
            if (ownerOf(pid) is { IsUnknown: false } key) _byProcess[key] = services;
    }

    /// <summary>True when the list is too old to say anything about this instance and none was kept for it.</summary>
    public bool IsStaleFor(ProcessKey process) => !process.IsUnknown && process.CreateTimeUtc > _readUtc && !_byProcess.ContainsKey(process);

    /// <summary>
    /// The services hosted by the instance: empty when it hosts none, null when that is not known. A service host
    /// (svchost) always hosts a service, so "none" is never reported for it.
    /// </summary>
    public IReadOnlyList<string>? Of(ProcessKey process, DateTime? exitUtc, string? imagePath)
    {
        if (process.IsUnknown) return null;
        if (_byProcess.TryGetValue(process, out var services)) return services;
        bool readWhileRunning = process.CreateTimeUtc <= _readUtc && (exitUtc is null || exitUtc > _readUtc);
        return readWhileRunning && !IsServiceHost(imagePath) ? [] : null;
    }

    /// <summary>Forgets instances the caller no longer tracks.</summary>
    public void Prune(Func<ProcessKey, bool> isTracked)
    {
        ArgumentNullException.ThrowIfNull(isTracked);
        foreach (var key in _byProcess.Keys.Where(k => !isTracked(k)).ToList()) _byProcess.Remove(key);
    }

    /// <summary>svchost.exe runs only as the host of one or more services.</summary>
    public static bool IsServiceHost(string? imagePath) =>
        imagePath is not null && imagePath[(imagePath.LastIndexOfAny(['\\', '/']) + 1)..].Equals("svchost.exe", StringComparison.OrdinalIgnoreCase);
}
