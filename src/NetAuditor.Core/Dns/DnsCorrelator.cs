using System.Net;
using NetAuditor.Core.Network;

namespace NetAuditor.Core.Dns;

/// <summary>Where a hostname came from. Always shown next to the name.</summary>
public enum HostnameSource
{
    Unknown = 0,
    /// <summary>A DNS answer observed for the same process before the connection.</summary>
    ObservedDnsSameProcess = 1,
    /// <summary>A DNS answer observed for another process (or the DNS cache service); weaker.</summary>
    ObservedDnsOtherProcess = 2,
    /// <summary>Read from the Windows DNS client cache at startup (not yet implemented, Phase 1 note).</summary>
    DnsCache = 3,
    /// <summary>Reverse DNS lookup (opt-in: sends queries).</summary>
    ReverseDns = 4,
}

/// <summary>Result of looking up an address. More than one candidate means the mapping is ambiguous.</summary>
public sealed record HostnameResult(HostnameSource Source, IReadOnlyList<string> Candidates)
{
    public static readonly HostnameResult None = new(HostnameSource.Unknown, []);
    public bool IsAmbiguous => Candidates.Count > 1;
    public string Display => Candidates.Count switch
    {
        0 => "unknown",
        1 => Candidates[0],
        _ => string.Join(" | ", Candidates),
    };
}

/// <summary>One parsed DNS answer from the DNS-Client ETW provider.</summary>
/// <param name="FromSystemResolver">True when the event was written by the Windows DNS Client
/// service itself. Any process can write events under the DNS-Client provider, so an answer from
/// elsewhere is believed only for the process that wrote it.</param>
public sealed record DnsObservation(DateTime TimestampUtc, int? ClientPid, string QueryName, IReadOnlyList<IPAddress> Addresses, bool FromSystemResolver = true);

/// <summary>
/// Correlates remote addresses with DNS names observed shortly before. One address can serve
/// many names (CDNs, shared hosting), so all candidates are kept and returned. Thread-safe.
/// </summary>
public sealed class DnsCorrelator
{
    private readonly TimeSpan _window;
    private readonly int _maxEntries;
    private readonly Dictionary<IPAddress, List<Entry>> _byAddress = new();
    private readonly Lock _lock = new();
    private int _entryCount;

    // DNS answers are attacker-influenced (any site can return many records), so every dimension is bounded.
    public const int MaxNamesPerAddress = 32;
    public const int MaxAddressesPerAnswer = 64;
    public const int MaxNameLength = 255;
    /// <summary>Self-reported answers (not from the system resolver) per address; they never displace resolver answers.</summary>
    public const int MaxUntrustedNamesPerAddress = 8;

    /// <param name="window">How long an answer may be used for correlation. Applications can cache
    /// beyond the DNS TTL, so the default is generous; ambiguity is reported rather than hidden.</param>
    public DnsCorrelator(TimeSpan? window = null, int maxEntries = 200_000)
    {
        _window = window ?? TimeSpan.FromHours(6);
        _maxEntries = maxEntries;
    }

    public void Record(DnsObservation observation)
    {
        ArgumentNullException.ThrowIfNull(observation);
        string name = observation.QueryName.TrimEnd('.').ToLowerInvariant();
        if (name.Length is 0 or > MaxNameLength) return;
        lock (_lock)
        {
            foreach (var raw in observation.Addresses.Take(MaxAddressesPerAnswer))
            {
                var address = AddressDecoding.Normalize(raw);
                if (!_byAddress.TryGetValue(address, out var list)) _byAddress[address] = list = new List<Entry>(2);
                int existing = list.FindIndex(e => e.Name == name && e.Pid == observation.ClientPid && e.Trusted == observation.FromSystemResolver);
                if (existing >= 0) { 
                    // Both ends are kept: a repeat answer must not hide that the name was known earlier.
                    var known = list[existing];
                    list[existing] = known with
                    {
                        FirstUtc = observation.TimestampUtc < known.FirstUtc ? observation.TimestampUtc : known.FirstUtc,
                        TimeUtc = observation.TimestampUtc > known.TimeUtc ? observation.TimestampUtc : known.TimeUtc,
                    };
                    continue;
                }
                bool trusted = observation.FromSystemResolver;
                if (!trusted && list.Count(e => !e.Trusted) >= MaxUntrustedNamesPerAddress)
                {
                    list.RemoveAt(OldestIndex(list, untrustedOnly: true));
                    _entryCount--;
                }
                else if (list.Count >= MaxNamesPerAddress)
                {
                    // Make room by dropping a self-reported answer first; a self-reported answer
                    // never evicts one from the system resolver.
                    int victim = list.Exists(e => !e.Trusted) ? OldestIndex(list, untrustedOnly: true) : trusted ? OldestIndex(list, untrustedOnly: false) : -1;
                    if (victim < 0) continue;
                    list.RemoveAt(victim);
                    _entryCount--;
                }
                list.Add(new Entry(name, observation.ClientPid, observation.TimestampUtc, observation.TimestampUtc, observation.FromSystemResolver));
                _entryCount++;
            }
            if (_entryCount > _maxEntries) Prune(observation.TimestampUtc);
        }
    }

    /// <summary>
    /// Names for <paramref name="address"/> as known at <paramref name="timeUtc"/>. Answers given to
    /// the same process are preferred; otherwise answers to any process are returned with the weaker source.
    /// </summary>
    /// <param name="processStartUtc">When the process started. PIDs are reused, so an answer last seen before that belongs
    /// to an earlier process. Null (not known) means no answer can be tied to this process.</param>
    public HostnameResult Lookup(IPAddress address, int pid, DateTime? processStartUtc, DateTime timeUtc)
    {
        ArgumentNullException.ThrowIfNull(address);
        var key = AddressDecoding.Normalize(address);
        lock (_lock)
        {
            if (!_byAddress.TryGetValue(key, out var list)) return HostnameResult.None;
            // Allow a little clock skew: the answer event can be timestamped just after the connect.
            var usable = list.Where(e => e.FirstUtc <= timeUtc + TimeSpan.FromSeconds(2) && timeUtc - e.TimeUtc <= _window).ToList();
            var same = usable.Where(e => e.Pid == pid && processStartUtc is { } start && e.TimeUtc >= start - Processes.ProcessRegistry.StartTimeTolerance).ToList();
            if (same.Count > 0) return new HostnameResult(HostnameSource.ObservedDnsSameProcess, Names(same));
            // Another process's answer is used only if the system resolver reported it: a
            // self-reported answer must not label someone else's traffic.
            var trusted = usable.Where(e => e.Trusted).ToList();
            if (trusted.Count > 0) return new HostnameResult(HostnameSource.ObservedDnsOtherProcess, Names(trusted));
            return HostnameResult.None;
        }
    }

    private static List<string> Names(List<Entry> entries) =>
        entries.OrderByDescending(e => e.TimeUtc).Select(e => e.Name).Distinct(StringComparer.Ordinal).ToList();

    private void Prune(DateTime nowUtc)
    {
        foreach (var address in _byAddress.Keys.ToList())
        {
            var list = _byAddress[address];
            _entryCount -= list.RemoveAll(e => nowUtc - e.TimeUtc > _window);
            if (list.Count == 0) _byAddress.Remove(address);
        }
        // Still too many inside the window: evict the oldest down to 90 %, so the cap is strict
        // and pruning does not run on every insert.
        int target = _maxEntries * 9 / 10;
        if (_entryCount <= target) return;
        var oldest = _byAddress.SelectMany(kv => kv.Value.Select(e => (kv.Key, e)))
                               .OrderBy(x => x.e.Trusted).ThenBy(x => x.e.TimeUtc) // self-reported answers go first
                               .Take(_entryCount - target).ToList();
        foreach (var (address, entry) in oldest)
        {
            var list = _byAddress[address];
            list.Remove(entry);
            _entryCount--;
            if (list.Count == 0) _byAddress.Remove(address);
        }
    }

    public int EntryCount { get { lock (_lock) return _entryCount; } }

    private static int OldestIndex(List<Entry> list, bool untrustedOnly)
    {
        int oldest = -1;
        for (int i = 0; i < list.Count; i++)
        {
            if (untrustedOnly && list[i].Trusted) continue;
            if (oldest < 0 || list[i].TimeUtc < list[oldest].TimeUtc) oldest = i;
        }
        return oldest;
    }

    /// <summary>
    /// Parses the DNS-Client <c>QueryResults</c> payload, e.g.
    /// <c>"type:  5 edge.example.net;104.20.23.154;::ffff:172.66.147.243;"</c>.
    /// CNAME entries ("type: 5 …") are skipped; addresses are normalised.
    /// </summary>
    public static IReadOnlyList<IPAddress> ParseQueryResults(string? results)
    {
        if (string.IsNullOrWhiteSpace(results)) return [];
        var addresses = new List<IPAddress>();
        foreach (var token in results.Split(';', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries))
        {
            if (token.StartsWith("type:", StringComparison.OrdinalIgnoreCase)) continue;
            if (IPAddress.TryParse(token, out var ip))
            {
                var normalized = AddressDecoding.Normalize(ip);
                if (!addresses.Contains(normalized)) addresses.Add(normalized);
            }
        }
        return addresses;
    }

    /// <param name="FirstUtc">When the answer was first seen; <paramref name="TimeUtc"/> is when it was last seen.</param>
    private sealed record Entry(string Name, int? Pid, DateTime FirstUtc, DateTime TimeUtc, bool Trusted);
}
