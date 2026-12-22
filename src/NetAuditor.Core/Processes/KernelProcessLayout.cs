using System.Buffers.Binary;
using System.Runtime.InteropServices;

namespace NetAuditor.Core.Processes;

/// <summary>
/// Reads the image name from the raw payload of a Microsoft-Windows-Kernel-Process ProcessStart
/// event (ID 1). TraceEvent stops decoding version 4 at the variable-length <c>MandatoryLabel</c>
/// SID, so every field after it, including <c>ImageName</c>, is missing (verified 2026-12-22,
/// Windows 11 26H2, TraceEvent 4.0.2). The layout below is the manifest's; it is applied only to
/// version 4, cross-checked against the PID that TraceEvent did decode, and anything that is not a
/// well-formed path is refused (never guessed).
/// </summary>
public static class KernelProcessLayout
{
    // ProcessID u32, ProcessSequenceNumber u64, CreateTime u64, ParentProcessID u32,
    // ParentProcessSequenceNumber u64, SessionID u32, Flags u32, ProcessTokenElevationType u32,
    // ProcessTokenIsElevated u32 = 48 bytes, then MandatoryLabel (SID), then ImageName.
    private const int SidOffsetV4 = 48;
    private const int MaxSubAuthorities = 15; // SID_MAX_SUB_AUTHORITIES
    private const int MaxImageChars = 32_767;

    public static string? TryReadStartImageName(ReadOnlySpan<byte> data, int version, int expectedPid)
    {
        if (version != 4 || data.Length < SidOffsetV4 + 8) return null;
        if (BinaryPrimitives.ReadUInt32LittleEndian(data) != unchecked((uint)expectedPid)) return null;

        var sid = data[SidOffsetV4..];
        if (sid[0] != 1 || sid[1] > MaxSubAuthorities) return null; // SID revision and sub-authority count
        int sidLength = 8 + 4 * sid[1];
        if (data.Length < SidOffsetV4 + sidLength + 2) return null;

        var chars = MemoryMarshal.Cast<byte, char>(data[(SidOffsetV4 + sidLength)..][..((data.Length - SidOffsetV4 - sidLength) & ~1)]);
        int end = chars.IndexOf('\0');
        if (end <= 0 || end > MaxImageChars) return null;
        var name = chars[..end];
        foreach (char c in name) if (char.IsControl(c)) return null;
        string image = new(name);
        bool isPath = image.StartsWith(@"\Device\", StringComparison.OrdinalIgnoreCase)
                      || (image.Length > 3 && image[1] == ':' && image[2] == '\\');
        return isPath ? image : null;
    }
}
