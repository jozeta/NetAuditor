using System.Collections.Immutable;
using System.Globalization;

namespace NetAuditor.Core.Firewall;

/// <summary>
/// Ports of a firewall rule: "Any", literal ports and ranges, and keywords such as <c>RPC</c> or
/// <c>RPCEPMap</c> whose actual ports are decided at run time by Windows. A keyword is kept as an
/// opaque atom: a port matches it as Unknown, and a set with a keyword is a subset only of a set
/// with the same keyword or of Any.
/// </summary>
public sealed class PortSet : IEquatable<PortSet>
{
    public static readonly PortSet Any = new(isAny: true, IntervalSet.Empty, []);

    public bool IsAny { get; }
    public IntervalSet Ports { get; }
    public ImmutableSortedSet<string> Keywords { get; }

    private PortSet(bool isAny, IntervalSet ports, ImmutableSortedSet<string> keywords)
    {
        IsAny = isAny;
        Ports = ports;
        Keywords = keywords;
    }

    public static PortSet Of(IntervalSet ports, IEnumerable<string>? keywords = null) =>
        new(false, ports, (keywords ?? []).ToImmutableSortedSet(StringComparer.OrdinalIgnoreCase));

    /// <summary>Parses the values of <c>MSFT_NetProtocolPortFilter.LocalPort/RemotePort</c>.</summary>
    /// <exception cref="FormatException">A value is neither a port, a range nor a keyword.</exception>
    public static PortSet Parse(IEnumerable<string>? values)
    {
        var list = (values ?? []).Select(v => v.Trim()).Where(v => v.Length > 0).ToList();
        if (list.Count == 0 || list.Any(v => v.Equals("Any", StringComparison.OrdinalIgnoreCase) || v == "*")) return Any;

        var ranges = new List<(UInt128, UInt128)>();
        var keywords = new List<string>();
        foreach (var value in list)
        {
            if (char.IsAsciiDigit(value[0]))
            {
                int dash = value.IndexOf('-', StringComparison.Ordinal);
                ushort lo = ParsePort(dash < 0 ? value : value[..dash], value);
                ushort hi = dash < 0 ? lo : ParsePort(value[(dash + 1)..], value);
                if (lo > hi) throw new FormatException($"Port range '{value}' starts after it ends.");
                ranges.Add((lo, hi));
            }
            else if (value.All(c => char.IsAsciiLetterOrDigit(c) || c is '-' or '_') && char.IsAsciiLetter(value[0]))
            {
                keywords.Add(value); // RPC, RPCEPMap, IPHTTPSIn, IPHTTPSOut, Teredo, PlayToDiscovery, mDNS, …
            }
            else
            {
                throw new FormatException($"'{value}' is not a port, port range or port keyword.");
            }
        }
        return Of(IntervalSet.From(ranges), keywords);
    }

    private static ushort ParsePort(string text, string whole) =>
        ushort.TryParse(text, NumberStyles.None, CultureInfo.InvariantCulture, out ushort port)
            ? port
            : throw new FormatException($"'{whole}' is not a valid port (0–65535).");

    /// <summary>
    /// Any, or a literal range that leaves at most a few hundred ports out (e.g. "1-65535"): for
    /// exposure that is the same as Any, and a rule must not escape the "any port" checks by
    /// spelling Any as a range.
    /// </summary>
    public bool IsEffectivelyAny => IsAny || Count(Ports) >= 65_000;

    private static UInt128 Count(IntervalSet set) => set.Ranges.Aggregate(UInt128.Zero, (n, r) => n + (r.Hi - r.Lo + 1));

    public Match Contains(int port)
    {
        if (IsAny) return Match.Yes;
        if (port is >= 0 and <= ushort.MaxValue && Ports.Contains((UInt128)port)) return Match.Yes;
        return Keywords.IsEmpty ? Match.No : Match.Unknown;
    }

    public bool IsSubsetOf(PortSet other)
    {
        if (other.IsAny) return true;
        if (IsAny) return false; // Any also covers traffic that has no ports
        return Ports.IsSubsetOf(other.Ports) && Keywords.IsSubsetOf(other.Keywords);
    }

    /// <summary>Yes if the sets share a literal port, No if they provably share none, otherwise Unknown.</summary>
    public Match Overlaps(PortSet other)
    {
        if (IsAny || other.IsAny) return Match.Yes;
        if (Ports.Overlaps(other.Ports) || Keywords.Overlaps(other.Keywords)) return Match.Yes;
        return Keywords.IsEmpty && other.Keywords.IsEmpty ? Match.No : Match.Unknown;
    }

    public PortSet Union(PortSet other) =>
        IsAny || other.IsAny ? Any : Of(Ports.Union(other.Ports), Keywords.Union(other.Keywords));

    public bool Equals(PortSet? other) =>
        other is not null && IsAny == other.IsAny && Ports.Equals(other.Ports) && Keywords.SetEquals(other.Keywords);

    public override bool Equals(object? obj) => Equals(obj as PortSet);

    public override int GetHashCode() => HashCode.Combine(IsAny, Ports, string.Join(",", Keywords).ToUpperInvariant());

    public override string ToString() =>
        IsAny ? "Any" : string.Join(",", new[] { Ports.ToString() }.Where(s => s.Length > 0).Concat(Keywords));
}
