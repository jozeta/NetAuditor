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
public sealed record DnsObservation(DateTime TimestampUtc, int? ClientPid, string QueryName, IReadOnlyList<IPAddress> Addresses);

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
        if (name.Length == 0) return;
        lock (_lock)
        {
            foreach (var raw in observation.Addresses)
            {
                var address = AddressDecoding.Normalize(raw);
                if (!_byAddress.TryGetValue(address, out var list)) _byAddress[address] = list = new List<Entry>(2);
                int existing = list.FindIndex(e => e.Name == name && e.Pid == observation.ClientPid);
                if (existing >= 0) list[existing] = list[existing] with { TimeUtc = observation.TimestampUtc };
                else { list.Add(new Entry(name, observation.ClientPid, observation.TimestampUtc)); _entryCount++; }
            }
            if (_entryCount > _maxEntries) Prune(observation.TimestampUtc);
        }
    }

    /// <summary>
    /// Names for <paramref name="address"/> as known at <paramref name="timeUtc"/>. Answers given to
    /// the same process are preferred; otherwise answers to any process are returned with the weaker source.
    /// </summary>
    public HostnameResult Lookup(IPAddress address, int pid, DateTime timeUtc)
    {
        ArgumentNullException.ThrowIfNull(address);
        var key = AddressDecoding.Normalize(address);
        lock (_lock)
        {
            if (!_byAddress.TryGetValue(key, out var list)) return HostnameResult.None;
            // Allow a little clock skew: the answer event can be timestamped just after the connect.
            var usable = list.Where(e => e.TimeUtc <= timeUtc + TimeSpan.FromSeconds(2) && timeUtc - e.TimeUtc <= _window).ToList();
            var same = usable.Where(e => e.Pid == pid).ToList();
            if (same.Count > 0) return new HostnameResult(HostnameSource.ObservedDnsSameProcess, Names(same));
            if (usable.Count > 0) return new HostnameResult(HostnameSource.ObservedDnsOtherProcess, Names(usable));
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

    private sealed record Entry(string Name, int? Pid, DateTime TimeUtc);
}
