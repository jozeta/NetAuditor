using NetAuditor.App.ViewModels;
using NetAuditor.Core.Pipe;

namespace NetAuditor.App.Services;

/// <summary>
/// The connection history the Connections list and the Map share: one load per time range, with the
/// search text and range kept in step between the two pages ("filtered together").
/// </summary>
public sealed class ConnectionCache
{
    private Snapshot? _current;

    /// <summary>The search text both pages use.</summary>
    public string Query { get; set; } = "";

    /// <summary>The time range both pages use, in hours.</summary>
    public int RangeHours { get; set; } = 24;

    public sealed record Snapshot(int RangeHours, DateTime LoadedUtc, int LocationVersion, IReadOnlyList<ConnectionItem> Items, bool AtLimit, long ElapsedMs);

    /// <summary>Returns the loaded connections, loading them when the range, the location data or the age (over 2 minutes) says so.</summary>
    public async Task<Snapshot> GetAsync(bool force, IProgress<int>? progress)
    {
        var cached = _current;
        if (!force && cached is not null && cached.RangeHours == RangeHours && cached.LocationVersion == App.Locations.Version
            && DateTime.UtcNow - cached.LoadedUtc < TimeSpan.FromMinutes(2))
            return cached;
        var watch = System.Diagnostics.Stopwatch.StartNew();
        int hours = RangeHours, locationVersion = App.Locations.Version;
        var rows = await App.Data.ConnectionsAsync(TimeSpan.FromHours(hours), App.Settings.MaxConnections, progress, CancellationToken.None);
        var items = await Task.Run(() => (IReadOnlyList<ConnectionItem>)[.. rows.Select(r => new ConnectionItem(r, Locate(r)))]);
        var snapshot = new Snapshot(hours, DateTime.UtcNow, locationVersion, items, rows.Count >= App.Settings.MaxConnections, watch.ElapsedMilliseconds);
        _current = snapshot;
        return snapshot;
    }

    public void Invalidate() => _current = null;

    private static NetAuditor.Core.Geo.LocationInfo? Locate(ConnectionRow r)
    {
        var (address, _) = Format.Endpoint(r.RemoteEndpoint);
        return App.Locations.Lookup(address);
    }
}
