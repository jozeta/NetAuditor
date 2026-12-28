using System.Buffers.Binary;
using System.Collections.Immutable;
using System.Globalization;
using System.Net;
using System.Net.Sockets;
using NetAuditor.Core.Network;

namespace NetAuditor.Core.Firewall;

/// <summary>
/// Addresses of a firewall rule: "Any", literal IPv4/IPv6 addresses, subnets (prefix or mask
/// notation) and ranges, and keywords such as <c>LocalSubnet</c> or <c>DNS</c> that Windows resolves
/// at run time. Literal addresses are held as exact interval sets; keywords are opaque, so a
/// question that depends on them is answered Unknown.
/// </summary>
public sealed class AddressSet : IEquatable<AddressSet>
{
    public static readonly AddressSet Any = new(true, IntervalSet.Empty, IntervalSet.Empty, []);

    /// <summary>Address keywords documented for firewall rules (the LocalAddress and RemoteAddress parameters of the NetSecurity module).</summary>
    public static readonly ImmutableHashSet<string> KnownKeywords = ImmutableHashSet.Create(StringComparer.OrdinalIgnoreCase,
        "LocalSubnet", "LocalSubnet4", "LocalSubnet6", "DNS", "DNS4", "DNS6", "DHCP", "DHCP4", "DHCP6", "WINS", "WINS4", "WINS6",
        "DefaultGateway", "DefaultGateway4", "DefaultGateway6", "Internet", "Intranet", "IntranetRemoteAccess", "PlayToDevice",
        "Captive Portal Addresses", "CaptivePortal");

    public bool IsAny { get; }
    public IntervalSet V4 { get; }
    public IntervalSet V6 { get; }
    public ImmutableSortedSet<string> Keywords { get; }

    private AddressSet(bool isAny, IntervalSet v4, IntervalSet v6, ImmutableSortedSet<string> keywords)
    {
        IsAny = isAny;
        V4 = v4;
        V6 = v6;
        Keywords = keywords;
    }

    public static AddressSet Of(IntervalSet v4, IntervalSet v6, IEnumerable<string>? keywords = null) =>
        new(false, v4, v6, (keywords ?? []).ToImmutableSortedSet(StringComparer.OrdinalIgnoreCase));

    /// <summary>Parses the values of <c>MSFT_NetAddressFilter.LocalAddress/RemoteAddress</c>.</summary>
    /// <exception cref="FormatException">A value is not an address, subnet, range or known keyword.</exception>
    public static AddressSet Parse(IEnumerable<string>? values)
    {
        var list = (values ?? []).Select(v => v.Trim()).Where(v => v.Length > 0).ToList();
        if (list.Count == 0 || list.Any(v => v.Equals("Any", StringComparison.OrdinalIgnoreCase) || v == "*")) return Any;

        var v4 = new List<(UInt128, UInt128)>();
        var v6 = new List<(UInt128, UInt128)>();
        var keywords = new List<string>();
        foreach (var value in list)
        {
            if (KnownKeywords.Contains(value)) { keywords.Add(value); continue; }
            var (family, lo, hi) = ParseEntry(value);
            (family == AddressFamily.InterNetwork ? v4 : v6).Add((lo, hi));
        }
        return Of(IntervalSet.From(v4), IntervalSet.From(v6), keywords);
    }

    private static (AddressFamily Family, UInt128 Lo, UInt128 Hi) ParseEntry(string value)
    {
        int slash = value.IndexOf('/', StringComparison.Ordinal);
        if (slash >= 0)
        {
            var network = ParseAddress(value[..slash], value);
            string suffix = value[(slash + 1)..];
            int bits = Width(network.AddressFamily);
            int prefix;
            if (suffix.Contains('.', StringComparison.Ordinal) || suffix.Contains(':', StringComparison.Ordinal))
                prefix = PrefixFromMask(ParseAddress(suffix, value), bits, value);
            else if (!int.TryParse(suffix, NumberStyles.None, CultureInfo.InvariantCulture, out prefix) || prefix > bits)
                throw new FormatException($"'{value}' has an invalid prefix length.");
            UInt128 n = ToNumber(network);
            UInt128 hostMask = prefix == 0 ? Max(bits) : (prefix == bits ? UInt128.Zero : Max(bits) >> prefix);
            return (network.AddressFamily, n & ~hostMask & Max(bits), n | hostMask);
        }

        int dash = value.IndexOf('-', StringComparison.Ordinal);
        if (dash >= 0)
        {
            var first = ParseAddress(value[..dash], value);
            var last = ParseAddress(value[(dash + 1)..], value);
            if (first.AddressFamily != last.AddressFamily) throw new FormatException($"'{value}' mixes IPv4 and IPv6.");
            UInt128 lo = ToNumber(first), hi = ToNumber(last);
            if (lo > hi) throw new FormatException($"Address range '{value}' starts after it ends.");
            return (first.AddressFamily, lo, hi);
        }

        var single = ParseAddress(value, value);
        UInt128 v = ToNumber(single);
        return (single.AddressFamily, v, v);
    }

    private static IPAddress ParseAddress(string text, string whole) =>
        !IsUnusualIpv4(text) && IPAddress.TryParse(text, out var address) && address.AddressFamily is AddressFamily.InterNetwork or AddressFamily.InterNetworkV6
            ? AddressDecoding.Normalize(address)
            : throw new FormatException($"'{whole}' is not an address, subnet, range or address keyword.");

    /// <summary>
    /// IPv4 text that is not four plain decimal numbers. .NET accepts it with an old meaning: "192.168.1" is 192.168.0.1,
    /// and "010" is 8. The preview would then show another address than the one meant.
    /// </summary>
    private static bool IsUnusualIpv4(string text)
    {
        if (text.Contains(':', StringComparison.Ordinal)) return false;
        var parts = text.Split('.');
        return parts.Length != 4 || parts.Any(p => p.Length is 0 or > 3 || !p.All(char.IsAsciiDigit) || (p.Length > 1 && p[0] == '0'));
    }

    private static int PrefixFromMask(IPAddress mask, int bits, string whole)
    {
        UInt128 m = ToNumber(mask);
        int prefix = 0;
        for (int bit = bits - 1; bit >= 0 && ((m >> bit) & 1) == 1; bit--) prefix++;
        // A valid mask is contiguous ones followed by zeros.
        UInt128 expected = prefix == 0 ? UInt128.Zero : Max(bits) ^ (prefix == bits ? UInt128.Zero : Max(bits) >> prefix);
        if (m != expected) throw new FormatException($"'{whole}' has a non-contiguous subnet mask.");
        return prefix;
    }

    private static int Width(AddressFamily family) => family == AddressFamily.InterNetwork ? 32 : 128;

    private static UInt128 Max(int bits) => bits == 128 ? UInt128.MaxValue : ((UInt128)1 << bits) - 1;

    public static UInt128 ToNumber(IPAddress address)
    {
        Span<byte> bytes = stackalloc byte[16];
        address.TryWriteBytes(bytes, out int written);
        return written == 4
            ? BinaryPrimitives.ReadUInt32BigEndian(bytes)
            : BinaryPrimitives.ReadUInt128BigEndian(bytes);
    }

    /// <summary>
    /// Any, the <c>Internet</c> keyword, or literal ranges covering at least half of the IPv4 space
    /// or half of the IPv6 global unicast range (2000::/3, where internet hosts are): for exposure,
    /// a rule open to that much of the internet is open to anyone, and a rule must not escape the
    /// "any address" checks by spelling Any as a range.
    /// </summary>
    public bool IsEffectivelyAny =>
        IsAny || Keywords.Contains("Internet") || Count(V4) >= (UInt128)1 << 31 || Count(V6.Intersect(GlobalUnicast)) >= (UInt128)1 << 124;

    private static readonly IntervalSet GlobalUnicast = IntervalSet.Range((UInt128)0x2 << 124, ((UInt128)0x4 << 124) - 1);

    private static UInt128 Count(IntervalSet set) =>
        set.Ranges.Aggregate(UInt128.Zero, (n, r) => r.Hi - r.Lo == UInt128.MaxValue ? UInt128.MaxValue : n + (r.Hi - r.Lo + 1));

    public Match Contains(IPAddress address)
    {
        ArgumentNullException.ThrowIfNull(address);
        if (IsAny) return Match.Yes;
        var a = AddressDecoding.Normalize(address);
        var set = a.AddressFamily == AddressFamily.InterNetwork ? V4 : V6;
        if (set.Contains(ToNumber(a))) return Match.Yes;
        return Keywords.IsEmpty ? Match.No : Match.Unknown;
    }

    public bool IsSubsetOf(AddressSet other)
    {
        if (other.IsAny) return true;
        if (IsAny) return false;
        return V4.IsSubsetOf(other.V4) && V6.IsSubsetOf(other.V6) && Keywords.IsSubsetOf(other.Keywords);
    }

    public Match Overlaps(AddressSet other)
    {
        if (IsAny || other.IsAny) return Match.Yes;
        if (V4.Overlaps(other.V4) || V6.Overlaps(other.V6) || Keywords.Overlaps(other.Keywords)) return Match.Yes;
        return Keywords.IsEmpty && other.Keywords.IsEmpty ? Match.No : Match.Unknown;
    }

    public AddressSet Union(AddressSet other) =>
        IsAny || other.IsAny ? Any : Of(V4.Union(other.V4), V6.Union(other.V6), Keywords.Union(other.Keywords));

    public bool Equals(AddressSet? other) =>
        other is not null && IsAny == other.IsAny && V4.Equals(other.V4) && V6.Equals(other.V6) && Keywords.SetEquals(other.Keywords);

    public override bool Equals(object? obj) => Equals(obj as AddressSet);

    public override int GetHashCode() => HashCode.Combine(IsAny, V4, V6, string.Join(",", Keywords).ToUpperInvariant());

    public override string ToString()
    {
        if (IsAny) return "Any";
        var parts = new List<string>();
        foreach (var (lo, hi) in V4.Ranges) parts.Add(Format(lo, hi, 4));
        foreach (var (lo, hi) in V6.Ranges) parts.Add(Format(lo, hi, 16));
        parts.AddRange(Keywords);
        return string.Join(",", parts);
    }

    private static string Format(UInt128 lo, UInt128 hi, int bytes) =>
        lo == hi ? ToAddress(lo, bytes).ToString() : $"{ToAddress(lo, bytes)}-{ToAddress(hi, bytes)}";

    private static IPAddress ToAddress(UInt128 value, int bytes)
    {
        Span<byte> buffer = stackalloc byte[16];
        if (bytes == 4) BinaryPrimitives.WriteUInt32BigEndian(buffer, (uint)value);
        else BinaryPrimitives.WriteUInt128BigEndian(buffer, value);
        return new IPAddress(buffer[..bytes]);
    }
}
