using System.Collections.Immutable;
using System.Globalization;

namespace NetAuditor.Core.Firewall;

/// <summary>
/// An immutable set of non-negative integers stored as sorted, disjoint, non-adjacent closed
/// ranges. Used for ports (0–65535), IPv4 (as 32-bit numbers) and IPv6 (128-bit numbers), so that
/// "is rule A covered by rule B" can be proven with exact set operations instead of sampling.
/// </summary>
public sealed class IntervalSet : IEquatable<IntervalSet>
{
    public static readonly IntervalSet Empty = new([]);

    public ImmutableArray<(UInt128 Lo, UInt128 Hi)> Ranges { get; }

    private IntervalSet(ImmutableArray<(UInt128 Lo, UInt128 Hi)> normalised) => Ranges = normalised;

    public static IntervalSet Point(UInt128 value) => new([(value, value)]);

    public static IntervalSet Range(UInt128 lo, UInt128 hi) =>
        lo <= hi ? new([(lo, hi)]) : throw new ArgumentException($"Range start {lo} is after its end {hi}.");

    public static IntervalSet From(IEnumerable<(UInt128 Lo, UInt128 Hi)> ranges)
    {
        var sorted = ranges.Select(r => r.Lo <= r.Hi ? r : throw new ArgumentException($"Range start {r.Lo} is after its end {r.Hi}."))
                           .OrderBy(r => r.Lo).ToList();
        var merged = ImmutableArray.CreateBuilder<(UInt128, UInt128)>();
        foreach (var (lo, hi) in sorted)
        {
            if (merged.Count > 0)
            {
                var (plo, phi) = merged[^1];
                // Merge overlapping or adjacent ranges (phi + 1 == lo), without overflowing at the maximum.
                if (lo <= phi || (phi != UInt128.MaxValue && lo == phi + 1))
                {
                    merged[^1] = (plo, UInt128.Max(phi, hi));
                    continue;
                }
            }
            merged.Add((lo, hi));
        }
        return new IntervalSet(merged.ToImmutable());
    }

    public bool IsEmpty => Ranges.IsEmpty;

    public bool Contains(UInt128 value)
    {
        foreach (var (lo, hi) in Ranges)
        {
            if (value < lo) return false;
            if (value <= hi) return true;
        }
        return false;
    }

    public IntervalSet Union(IntervalSet other) => From(Ranges.Concat(other.Ranges));

    public IntervalSet Intersect(IntervalSet other)
    {
        var result = new List<(UInt128, UInt128)>();
        int i = 0, j = 0;
        while (i < Ranges.Length && j < other.Ranges.Length)
        {
            var (alo, ahi) = Ranges[i];
            var (blo, bhi) = other.Ranges[j];
            var lo = UInt128.Max(alo, blo);
            var hi = UInt128.Min(ahi, bhi);
            if (lo <= hi) result.Add((lo, hi));
            if (ahi < bhi) i++; else j++;
        }
        return From(result);
    }

    public IntervalSet Except(IntervalSet other)
    {
        var result = new List<(UInt128, UInt128)>();
        foreach (var (lo, hi) in Ranges)
        {
            UInt128 start = lo;
            bool done = false;
            foreach (var (blo, bhi) in other.Ranges)
            {
                if (bhi < start || blo > hi) continue;
                if (blo > start) result.Add((start, blo - 1));
                if (bhi >= hi) { done = true; break; }
                start = bhi + 1;
            }
            if (!done) result.Add((start, hi));
        }
        return From(result);
    }

    public bool IsSubsetOf(IntervalSet other) => Except(other).IsEmpty;

    public bool Overlaps(IntervalSet other) => !Intersect(other).IsEmpty;

    public bool Equals(IntervalSet? other) => other is not null && Ranges.SequenceEqual(other.Ranges);

    public override bool Equals(object? obj) => Equals(obj as IntervalSet);

    public override int GetHashCode()
    {
        var hash = new HashCode();
        foreach (var r in Ranges) hash.Add(r);
        return hash.ToHashCode();
    }

    public override string ToString() => string.Join(",", Ranges.Select(r =>
        r.Lo == r.Hi ? r.Lo.ToString(CultureInfo.InvariantCulture) : $"{r.Lo.ToString(CultureInfo.InvariantCulture)}-{r.Hi.ToString(CultureInfo.InvariantCulture)}"));
}
