using System.Collections.Immutable;
using System.Text.Json;

namespace NetAuditor.Core.Geo;

/// <summary>Longitude and latitude in degrees (WGS 84).</summary>
public readonly record struct GeoPoint(double Longitude, double Latitude);

/// <summary>A country outline: ISO 3166-1 alpha-2 code (empty for disputed areas without one), name, label point, rings.</summary>
public sealed record MapCountry(string Code, string Name, GeoPoint Label, ImmutableArray<ImmutableArray<GeoPoint>> Rings);

/// <summary>
/// Country outlines in the app's compact format, made from Natural Earth by tools/mapdata/convert.py:
/// coordinates are integers in hundredths of a degree, stored as flat [lon, lat, lon, lat, …] rings.
/// </summary>
public sealed class WorldMap
{
    private readonly Dictionary<string, MapCountry> _byCode;

    private WorldMap(string source, ImmutableArray<MapCountry> countries)
    {
        Source = source;
        Countries = countries;
        _byCode = countries.Where(c => c.Code.Length > 0).GroupBy(c => c.Code, StringComparer.OrdinalIgnoreCase)
            .ToDictionary(g => g.Key, g => g.First(), StringComparer.OrdinalIgnoreCase);
    }

    public string Source { get; }
    public ImmutableArray<MapCountry> Countries { get; }

    public MapCountry? Find(string? code) => string.IsNullOrEmpty(code) ? null : _byCode.GetValueOrDefault(code);

    /// <exception cref="InvalidDataException">The data is not a valid map file.</exception>
    public static WorldMap Parse(string json)
    {
        try
        {
            using var doc = JsonDocument.Parse(json);
            var root = doc.RootElement;
            string source = root.TryGetProperty("source", out var s) && s.ValueKind == JsonValueKind.String ? s.GetString()! : "unknown source";
            var countries = ImmutableArray.CreateBuilder<MapCountry>();
            foreach (var c in root.GetProperty("countries").EnumerateArray())
            {
                var rings = ImmutableArray.CreateBuilder<ImmutableArray<GeoPoint>>();
                foreach (var ring in c.GetProperty("p").EnumerateArray())
                {
                    int n = ring.GetArrayLength();
                    if (n % 2 != 0 || n < 6) throw new InvalidDataException("A ring needs an even number of values and at least three points.");
                    var points = ImmutableArray.CreateBuilder<GeoPoint>(n / 2);
                    using var values = ring.EnumerateArray();
                    while (values.MoveNext())
                    {
                        int lon = values.Current.GetInt32();
                        values.MoveNext();
                        points.Add(Point(lon, values.Current.GetInt32()));
                    }
                    rings.Add(points.MoveToImmutable());
                }
                countries.Add(new MapCountry(c.GetProperty("c").GetString() ?? "", c.GetProperty("n").GetString() ?? "",
                    Point(c.GetProperty("lx").GetInt32(), c.GetProperty("ly").GetInt32()), rings.ToImmutable()));
            }
            return new WorldMap(source, countries.ToImmutable());
        }
        catch (Exception ex) when (ex is JsonException or InvalidOperationException or KeyNotFoundException or FormatException)
        {
            throw new InvalidDataException("The map data could not be read: " + ex.Message, ex);
        }
    }

    private static GeoPoint Point(int lon, int lat)
    {
        if (lon is < -18000 or > 18000 || lat is < -9000 or > 9000) throw new InvalidDataException("A coordinate is out of range.");
        return new GeoPoint(lon / 100.0, lat / 100.0);
    }
}

/// <summary>A point on the drawing surface, in device-independent pixels.</summary>
public readonly record struct ScreenPoint(double X, double Y);

/// <summary>Equirectangular (plate carrée) projection: simple, and every country keeps its place on a grid.</summary>
public static class MapProjection
{
    public static ScreenPoint Project(GeoPoint p, double width, double height) =>
        new((p.Longitude + 180) / 360 * width, (90 - p.Latitude) / 180 * height);

    public static GeoPoint Unproject(ScreenPoint p, double width, double height) =>
        new((p.X / width * 360) - 180, 90 - (p.Y / height * 180));
}
