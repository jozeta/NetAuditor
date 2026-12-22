using System.Buffers.Binary;

namespace NetAuditor.Core.Pipe;

/// <summary>Raised when a peer violates the pipe protocol. The connection must be dropped.</summary>
public sealed class PipeProtocolException(string message) : Exception(message);

/// <summary>
/// Length-prefixed framing for the collector pipe: a 4-byte little-endian length, then that many
/// bytes of UTF-8 JSON. The reader enforces a maximum so a client cannot make the service allocate
/// arbitrary memory.
/// </summary>
public static class PipeFraming
{
    public const int MaxRequestBytes = 64 * 1024;
    public const int MaxResponseBytes = 4 * 1024 * 1024;

    public static async Task WriteAsync(Stream stream, ReadOnlyMemory<byte> payload, int maxBytes, CancellationToken ct)
    {
        ArgumentNullException.ThrowIfNull(stream);
        if (payload.Length > maxBytes) throw new PipeProtocolException($"Message of {payload.Length} bytes exceeds the limit of {maxBytes}.");
        var header = new byte[4];
        BinaryPrimitives.WriteInt32LittleEndian(header, payload.Length);
        await stream.WriteAsync(header, ct);
        await stream.WriteAsync(payload, ct);
        await stream.FlushAsync(ct);
    }

    /// <returns>The payload, or null if the peer closed the stream cleanly before a new message.</returns>
    public static async Task<byte[]?> ReadAsync(Stream stream, int maxBytes, CancellationToken ct)
    {
        ArgumentNullException.ThrowIfNull(stream);
        var header = new byte[4];
        int got = await ReadFullyAsync(stream, header, ct);
        if (got == 0) return null;
        if (got < 4) throw new PipeProtocolException("Truncated length header.");
        int length = BinaryPrimitives.ReadInt32LittleEndian(header);
        if (length < 0 || length > maxBytes) throw new PipeProtocolException($"Declared length {length} is outside 0..{maxBytes}.");
        var payload = new byte[length];
        if (await ReadFullyAsync(stream, payload, ct) < length) throw new PipeProtocolException("Truncated message body.");
        return payload;
    }

    private static async Task<int> ReadFullyAsync(Stream stream, byte[] buffer, CancellationToken ct)
    {
        int total = 0;
        while (total < buffer.Length)
        {
            int n = await stream.ReadAsync(buffer.AsMemory(total), ct);
            if (n == 0) break;
            total += n;
        }
        return total;
    }
}
