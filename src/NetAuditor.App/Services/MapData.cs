using System.Globalization;
using NetAuditor.Core.Geo;

namespace NetAuditor.App.Services;

/// <summary>
/// The country outlines shipped with the app (Natural Earth, public domain): 1:110m for the whole world,
/// 1:50m when zoomed in. Loaded once, on first use.
/// </summary>
public static class MapData
{
    private static readonly Lazy<WorldMap> OverviewMap = new(() => Load("countries-110m.json"));
    private static readonly Lazy<WorldMap> DetailMap = new(() => Load("countries-50m.json"));

    public static WorldMap Overview => OverviewMap.Value;
    public static WorldMap Detail => DetailMap.Value;

    private static WorldMap Load(string name) =>
        WorldMap.Parse(File.ReadAllText(Path.Combine(AppContext.BaseDirectory, "Assets", "map", name)));

    /// <summary>
    /// Where lines on the map start: the country chosen in Settings, otherwise the Windows region setting.
    /// Neither is a measurement of where the computer is, and the map says so.
    /// </summary>
    public static (MapCountry? Country, string Basis) Home()
    {
        string? chosen = App.Settings.HomeCountry;
        if (chosen is { Length: > 0 } && Overview.Find(chosen) is { } c) return (c, "chosen in Settings");
        string region;
        try { region = RegionInfo.CurrentRegion.TwoLetterISORegionName; }
        catch (ArgumentException) { region = ""; }
        return Overview.Find(region) is { } r ? (r, "the Windows region setting, not a measurement") : (null, "not known: choose your country in Settings");
    }
}
