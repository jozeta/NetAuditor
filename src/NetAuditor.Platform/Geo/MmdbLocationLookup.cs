using System.Globalization;
using System.Net;
using MaxMind.Db;
using NetAuditor.Core.Geo;

namespace NetAuditor.Platform.Geo;

/// <summary>Which kind of location database a file is.</summary>
public enum GeoDatabaseKind { City, Country, Asn }

/// <summary>One loaded database file and what its metadata says about it.</summary>
public sealed record GeoDatabaseInfo(GeoDatabaseKind Kind, string Path, string DatabaseType, DateTime BuildDateUtc, long Bytes)
{
    /// <summary>DB-IP Lite data is CC BY 4.0 and requires this attribution wherever results are shown.</summary>
    public bool IsDbIp => DatabaseType.StartsWith("DBIP", StringComparison.OrdinalIgnoreCase) || DatabaseType.StartsWith("DB-IP", StringComparison.OrdinalIgnoreCase);

    public string Description => string.Create(CultureInfo.InvariantCulture, $"{DatabaseType}, built {BuildDateUtc:yyyy-MM-dd}");
}

/// <summary>
/// Looks up public addresses in the imported MMDB files (one city or country file, and one ASN file).
/// Runs in the unelevated app: the file comes from the user and is parsed with user rights only.
/// A lookup that fails because the file is damaged is reported once in <see cref="Problems"/> and returns null.
/// </summary>
public sealed class MmdbLocationLookup : ILocationLookup, IDisposable
{
    public const string AttributionText = "IP Geolocation by DB-IP";
    public static readonly Uri AttributionLink = new("https://db-ip.com");
    public static readonly Uri DownloadPage = new("https://db-ip.com/db/lite.php");

    private readonly Reader? _place;
    private readonly Reader? _asn;
    private readonly List<string> _problems = [];
    private readonly string _source;

    private MmdbLocationLookup(Reader? place, Reader? asn, IReadOnlyList<GeoDatabaseInfo> databases, List<string> problems)
    {
        _place = place;
        _asn = asn;
        Databases = databases;
        _problems = problems;
        _source = string.Join("; ", databases.Select(d => d.Description));
    }

    public IReadOnlyList<GeoDatabaseInfo> Databases { get; }

    /// <summary>Files that could not be opened, and damaged entries met during lookups.</summary>
    public IReadOnlyList<string> Problems { get { lock (_problems) return [.. _problems]; } }

    public string? Description => Databases.Count == 0 ? null : _source;

    public bool RequiresDbIpAttribution => Databases.Any(d => d.IsDbIp);

    /// <summary>Opens city.mmdb (or country.mmdb) and asn.mmdb from <paramref name="directory"/>, whichever exist.</summary>
    public static MmdbLocationLookup Open(string directory)
    {
        var problems = new List<string>();
        var infos = new List<GeoDatabaseInfo>();
        Reader? place = null, asn = null;
        foreach (var kind in new[] { GeoDatabaseKind.City, GeoDatabaseKind.Country, GeoDatabaseKind.Asn })
        {
            if (kind == GeoDatabaseKind.Country && place is not null) continue; // a city file includes the country
            string path = System.IO.Path.Combine(directory, GeoDatabaseImporter.FileName(kind));
            if (!File.Exists(path)) continue;
            try
            {
                var reader = new Reader(path, FileAccessMode.MemoryMapped);
                infos.Add(Describe(kind, path, reader));
                if (kind == GeoDatabaseKind.Asn) asn = reader; else place = reader;
            }
            catch (Exception ex) when (ex is InvalidDatabaseException or IOException or UnauthorizedAccessException)
            {
                problems.Add($"{System.IO.Path.GetFileName(path)} could not be opened: {ex.Message}");
            }
        }
        return new MmdbLocationLookup(place, asn, infos, problems);
    }

    internal static GeoDatabaseInfo Describe(GeoDatabaseKind kind, string path, Reader reader) =>
        new(kind, path, reader.Metadata.DatabaseType, reader.Metadata.BuildDate, new FileInfo(path).Length);

    public LocationInfo? Lookup(IPAddress address)
    {
        ArgumentNullException.ThrowIfNull(address);
        if (LocationInfo.ScopeOf(address) != AddressScope.Public || (_place is null && _asn is null)) return null;
        var a = address.IsIPv4MappedToIPv6 ? address.MapToIPv4() : address;
        var place = Find(_place, a);
        var asn = Find(_asn, a);
        if (place is null && asn is null) return null;

        var country = Map(place, "country") ?? Map(place, "registered_country");
        var location = Map(place, "location");
        double? lat = Number(location, "latitude"), lon = Number(location, "longitude");
        return new LocationInfo
        {
            CountryCode = Text(country, "iso_code"),
            CountryName = Name(country),
            City = Name(Map(place, "city")),
            Point = lat is { } y && lon is { } x && y is >= -90 and <= 90 && x is >= -180 and <= 180 ? new GeoPoint(x, y) : null,
            Asn = Number(asn, "autonomous_system_number") is { } n && n is > 0 and <= uint.MaxValue ? (long)n : null,
            Organisation = Text(asn, "autonomous_system_organization"),
            Source = _source,
        };
    }

    private Dictionary<string, object>? Find(Reader? reader, IPAddress address)
    {
        if (reader is null) return null;
        try { return reader.Find<Dictionary<string, object>>(address); }
        catch (Exception ex) when (ex is InvalidDatabaseException or DeserializationException or InvalidCastException)
        {
            lock (_problems)
                if (_problems.Count < 20) _problems.Add($"Damaged entry for {address}: {ex.Message}");
            return null;
        }
    }

    private static Dictionary<string, object>? Map(Dictionary<string, object>? d, string key) =>
        d is not null && d.TryGetValue(key, out var v) ? v as Dictionary<string, object> : null;

    private static string? Text(Dictionary<string, object>? d, string key) =>
        d is not null && d.TryGetValue(key, out var v) && v is string s && s.Length > 0 ? Clip(s) : null;

    /// <summary>The English name, otherwise the first one in the file.</summary>
    private static string? Name(Dictionary<string, object>? d)
    {
        var names = Map(d, "names");
        if (names is null) return null;
        if (names.TryGetValue("en", out var en) && en is string e && e.Length > 0) return Clip(e);
        return names.Values.OfType<string>().Select(Clip).FirstOrDefault(s => s.Length > 0);
    }

    private static double? Number(Dictionary<string, object>? d, string key) =>
        d is not null && d.TryGetValue(key, out var v) && v is IConvertible c and not string
            ? c.ToDouble(CultureInfo.InvariantCulture) : null;

    // Values come from a file the user imported; keep them to a sane length for display.
    private static string Clip(string s) => s.Length <= 200 ? s : s[..200];

    public void Dispose()
    {
        _place?.Dispose();
        _asn?.Dispose();
    }
}
