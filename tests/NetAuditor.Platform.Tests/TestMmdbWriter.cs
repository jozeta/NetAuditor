using System.Net;
using System.Text;

namespace NetAuditor.Platform.Tests;

/// <summary>
/// Writes small MMDB files (format 2.0, IPv6 tree, 24-bit records) for tests, so location tests need no
/// downloaded database. Follows https://maxmind.github.io/MaxMind-DB/.
/// </summary>
[System.Diagnostics.CodeAnalysis.SuppressMessage("Design", "CA1001", Justification = "In-memory test buffer; nothing to release.")]
internal sealed class TestMmdbWriter(string databaseType)
{
    private readonly List<int[]> _nodes = [[-1, -1]];
    private readonly MemoryStream _data = new();
    private readonly List<(int Node, int Side, long DataOffset)> _leaves = [];

    public TestMmdbWriter Add(string cidr, object record)
    {
        var (address, length) = (IPAddress.Parse(cidr.Split('/')[0]), int.Parse(cidr.Split('/')[1], System.Globalization.CultureInfo.InvariantCulture));
        byte[] bits = address.AddressFamily == System.Net.Sockets.AddressFamily.InterNetwork ? [.. new byte[12], .. address.GetAddressBytes()] : address.GetAddressBytes();
        if (address.AddressFamily == System.Net.Sockets.AddressFamily.InterNetwork) length += 96;
        long offset = _data.Length;
        Encode(_data, record);
        int node = 0;
        for (int i = 0; i < length; i++)
        {
            int bit = (bits[i / 8] >> (7 - (i % 8))) & 1;
            if (i == length - 1) { _leaves.Add((node, bit, offset)); _nodes[node][bit] = -2; break; }
            if (_nodes[node][bit] < 0) { _nodes.Add([-1, -1]); _nodes[node][bit] = _nodes.Count - 1; }
            node = _nodes[node][bit];
        }
        return this;
    }

    public void Write(string path, DateTime? built = null)
    {
        int count = _nodes.Count;
        var tree = new MemoryStream();
        for (int n = 0; n < count; n++)
            for (int side = 0; side < 2; side++)
            {
                long value = _nodes[n][side] switch
                {
                    -1 => count,
                    -2 => count + 16 + _leaves.Single(l => l.Node == n && l.Side == side).DataOffset,
                    var child => child,
                };
                tree.Write([(byte)(value >> 16), (byte)(value >> 8), (byte)value]);
            }
        using var f = File.Create(path);
        tree.WriteTo(f);
        f.Write(new byte[16]);
        _data.WriteTo(f);
        f.Write([0xAB, 0xCD, 0xEF, .. "MaxMind.com"u8]);
        Encode(f, new Dictionary<string, object>
        {
            ["binary_format_major_version"] = (ushort)2,
            ["binary_format_minor_version"] = (ushort)0,
            ["build_epoch"] = (ulong)new DateTimeOffset(built ?? new DateTime(2026, 12, 1, 0, 0, 0, DateTimeKind.Utc)).ToUnixTimeSeconds(),
            ["database_type"] = databaseType,
            ["description"] = new Dictionary<string, object> { ["en"] = "test" },
            ["ip_version"] = (ushort)6,
            ["languages"] = new object[] { "en" },
            ["node_count"] = (uint)count,
            ["record_size"] = (ushort)24,
        });
    }

    private static void Encode(Stream s, object value)
    {
        switch (value)
        {
            case string str: { var b = Encoding.UTF8.GetBytes(str); Control(s, 2, b.Length); s.Write(b); break; }
            case double d: { Control(s, 3, 8); var b = BitConverter.GetBytes(d); Array.Reverse(b); s.Write(b); break; }
            case ushort u: Unsigned(s, 5, u); break;
            case uint u: Unsigned(s, 6, u); break;
            case ulong u: Unsigned(s, 9, u); break;
            case Dictionary<string, object> map:
                Control(s, 7, map.Count);
                foreach (var (k, v) in map) { Encode(s, k); Encode(s, v); }
                break;
            case object[] array: Control(s, 11, array.Length); foreach (var v in array) Encode(s, v); break;
            default: throw new ArgumentException($"Unsupported {value.GetType()}");
        }
    }

    private static void Unsigned(Stream s, int type, ulong v)
    {
        var bytes = new List<byte>();
        for (ulong x = v; x > 0; x >>= 8) bytes.Insert(0, (byte)x);
        Control(s, type, bytes.Count);
        s.Write([.. bytes]);
    }

    private static void Control(Stream s, int type, int size)
    {
        if (size >= 29 + 256) throw new ArgumentException("Test writer supports sizes below 285 only.");
        int marker = size < 29 ? size : 29;
        if (type <= 7) s.WriteByte((byte)((type << 5) | marker));
        else { s.WriteByte((byte)marker); s.WriteByte((byte)(type - 7)); }
        if (size >= 29) s.WriteByte((byte)(size - 29));
    }
}
