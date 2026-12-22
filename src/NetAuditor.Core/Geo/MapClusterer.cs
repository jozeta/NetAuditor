namespace NetAuditor.Core.Geo;

/// <summary>Something to draw at a point, with a weight (for example its number of connections).</summary>
public sealed record MapItem<T>(ScreenPoint Point, T Value, double Weight);

/// <summary>Items drawn as one marker: at their weighted centre, with their combined weight.</summary>
public sealed class MapCluster<T>
{
    internal MapCluster(List<MapItem<T>> members)
    {
        Members = members;
        Weight = members.Sum(m => m.Weight);
        double w = Weight > 0 ? Weight : members.Count;
        Centre = new ScreenPoint(
            members.Sum(m => m.Point.X * (Weight > 0 ? m.Weight : 1)) / w,
            members.Sum(m => m.Point.Y * (Weight > 0 ? m.Weight : 1)) / w);
    }

    public IReadOnlyList<MapItem<T>> Members { get; }
    public double Weight { get; }
    public ScreenPoint Centre { get; }
}

/// <summary>
/// Groups nearby markers so the map stays readable. Items are first binned into a grid of the given
/// cell size; then any two clusters whose centres are closer than half a cell are merged, until none are.
/// The result does not depend on the order of the input.
/// </summary>
public static class MapClusterer
{
    public static IReadOnlyList<MapCluster<T>> Cluster<T>(IEnumerable<MapItem<T>> items, double cellSize)
    {
        ArgumentNullException.ThrowIfNull(items);
        ArgumentOutOfRangeException.ThrowIfNegativeOrZero(cellSize);
        var cells = new SortedDictionary<(long, long), List<MapItem<T>>>();
        foreach (var item in items)
        {
            var key = ((long)Math.Floor(item.Point.X / cellSize), (long)Math.Floor(item.Point.Y / cellSize));
            if (!cells.TryGetValue(key, out var list)) cells[key] = list = [];
            list.Add(item);
        }
        // Sort members so the centre (a floating-point sum) does not depend on input order.
        var clusters = cells.Values.Select(l => new MapCluster<T>(Sorted(l))).ToList();
        double minDistance = cellSize / 2;
        bool merged = true;
        while (merged)
        {
            merged = false;
            for (int i = 0; i < clusters.Count && !merged; i++)
                for (int j = i + 1; j < clusters.Count && !merged; j++)
                {
                    if (Distance(clusters[i].Centre, clusters[j].Centre) >= minDistance) continue;
                    clusters[i] = new MapCluster<T>(Sorted([.. clusters[i].Members, .. clusters[j].Members]));
                    clusters.RemoveAt(j);
                    merged = true;
                }
        }
        return clusters;
    }

    private static List<MapItem<T>> Sorted<T>(List<MapItem<T>> items)
    {
        items.Sort((a, b) => a.Point.X != b.Point.X ? a.Point.X.CompareTo(b.Point.X) : a.Point.Y != b.Point.Y ? a.Point.Y.CompareTo(b.Point.Y) : a.Weight.CompareTo(b.Weight));
        return items;
    }

    private static double Distance(ScreenPoint a, ScreenPoint b) => Math.Sqrt(((a.X - b.X) * (a.X - b.X)) + ((a.Y - b.Y) * (a.Y - b.Y)));
}
