using System.Collections.Concurrent;
using System.Globalization;
using System.Net;
using NetAuditor.Core.Geo;
using NetAuditor.Platform.Geo;

namespace NetAuditor.App.Services;

/// <summary>
/// Location estimates for public addresses, from the MMDB files the user imported into
/// %LOCALAPPDATA%\NetAuditor\geo. Nothing is downloaded: the user fetches the file and imports it.
/// Lookups are cached per address; the cache is dropped when the data changes (<see cref="Version"/>).
/// </summary>
public sealed class LocationService : IDisposable
{
    public static string Directory => Path.Combine(AppSettings.Directory, "geo");

    private ILocationLookup? _lookup;
    private MmdbLocationLookup? _mmdb;
    private ConcurrentDictionary<IPAddress, LocationInfo?> _cache = new();
    private readonly object _gate = new();

    /// <summary>Changes whenever the location data changes; pages compare it to know when to re-read.</summary>
    public int Version { get; private set; }

    public bool IsSynthetic { get; private set; }

    public string? Description => _lookup?.Description;

    public bool HasData => _lookup?.Description is not null;

    public IReadOnlyList<GeoDatabaseInfo> Databases => _mmdb?.Databases ?? [];

    /// <summary>Problems opening or reading the files, for Settings and Coverage.</summary>
    public IReadOnlyList<string> Problems => _mmdb?.Problems ?? (_loadProblem is { } p ? [p] : []);
    private string? _loadProblem;

    /// <summary>DB-IP Lite (CC BY 4.0) must be credited wherever its results are shown.</summary>
    public bool RequiresAttribution => _mmdb?.RequiresDbIpAttribution ?? false;

    public void Load()
    {
        lock (_gate)
        {
            _mmdb?.Dispose();
            _mmdb = null;
            _loadProblem = null;
            try
            {
                _mmdb = MmdbLocationLookup.Open(Directory);
                _lookup = _mmdb;
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
            {
                _loadProblem = $"The location data folder could not be read: {ex.Message}";
                _lookup = null;
            }
            Changed();
        }
    }

    /// <summary>Synthetic mode: made-up locations for the made-up addresses. Nothing is read from disk.</summary>
    public void UseSynthetic()
    {
        lock (_gate)
        {
            IsSynthetic = true;
            _lookup = new SyntheticLocationLookup();
            Changed();
        }
    }

    public LocationInfo? Lookup(IPAddress? address)
    {
        if (address is null || _lookup is not { } lookup) return null;
        return _cache.GetOrAdd(address, a =>
        {
            // Under the lock, and with the current data: an import closes the files that "lookup" would read.
            lock (_gate) return ReferenceEquals(lookup, _lookup) ? lookup.Lookup(a) : _lookup?.Lookup(a);
        });
    }

    /// <summary>Checks and stores a file the user chose (.mmdb or .mmdb.gz), then reloads.</summary>
    public async Task<GeoDatabaseInfo> ImportAsync(string path)
    {
        // The open files are memory-mapped: close them before the importer replaces one.
        lock (_gate)
        {
            _mmdb?.Dispose();
            _mmdb = null;
            _lookup = null;
        }
        try
        {
            return await Task.Run(() => GeoDatabaseImporter.Import(path, Directory));
        }
        finally
        {
            Load();
        }
    }

    public void RemoveAll()
    {
        lock (_gate)
        {
            _mmdb?.Dispose();
            _mmdb = null;
            _lookup = null;
        }
        try { GeoDatabaseImporter.RemoveAll(Directory); }
        finally { Load(); }
    }

    private void Changed()
    {
        _cache = new();
        Version++;
    }

    public void Dispose() { lock (_gate) { _mmdb?.Dispose(); _mmdb = null; _lookup = null; } }
}

/// <summary>Made-up locations for the addresses SyntheticData uses. Labelled as made up wherever shown.</summary>
internal sealed class SyntheticLocationLookup : ILocationLookup
{
    private static readonly Dictionary<string, (string Code, string Country, string City, double Lat, double Lon, long Asn, string Org)> ByPrefix = new()
    {
        ["142.250"] = ("SE", "Sweden", "Stockholm", 59.33, 18.07, 15169, "Google LLC"),
        ["20.72"] = ("NL", "Netherlands", "Amsterdam", 52.37, 4.90, 8075, "Microsoft Corporation"),
        ["23.47"] = ("DE", "Germany", "Frankfurt am Main", 50.11, 8.68, 20940, "Akamai International B.V."),
        ["13.107"] = ("IE", "Ireland", "Dublin", 53.35, -6.26, 8068, "Microsoft Corporation"),
        ["23.33"] = ("US", "United States", "Seattle", 47.61, -122.33, 16625, "Akamai Technologies"),
        ["93.184"] = ("US", "United States", "Norwell", 42.16, -70.79, 15133, "Edgecast Inc."),
        ["198.51"] = ("JP", "Japan", "Tokyo", 35.68, 139.69, 64500, "Example Documentation Net"),
        ["203.0"] = ("BR", "Brazil", "São Paulo", -23.55, -46.63, 64501, "Example Telemetry Ltd"),
    };

    public string? Description => "made-up locations for the synthetic data";

    public LocationInfo? Lookup(IPAddress address)
    {
        var a = address.IsIPv4MappedToIPv6 ? address.MapToIPv4() : address;
        var b = a.GetAddressBytes();
        if (b.Length != 4) return null;
        string prefix = string.Create(CultureInfo.InvariantCulture, $"{b[0]}.{b[1]}");
        if (!ByPrefix.TryGetValue(prefix, out var e)) return null;
        return new LocationInfo
        {
            CountryCode = e.Code, CountryName = e.Country, City = e.City, Point = new GeoPoint(e.Lon, e.Lat),
            Asn = e.Asn, Organisation = e.Org, Source = Description!,
        };
    }
}
