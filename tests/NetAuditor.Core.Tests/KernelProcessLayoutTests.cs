using System.Buffers.Binary;
using System.Text;
using NetAuditor.Core.Processes;

namespace NetAuditor.Core.Tests;

public class KernelProcessLayoutTests
{
    // Kernel-Process event 1 (ProcessStart) version 4, as listed by the provider manifest:
    // ProcessID u32, ProcessSequenceNumber u64, CreateTime u64, ParentProcessID u32,
    // ParentProcessSequenceNumber u64, SessionID u32, Flags u32, ProcessTokenElevationType u32,
    // ProcessTokenIsElevated u32, MandatoryLabel SID, ImageName UTF-16 string, ...
    private static byte[] Build(uint pid, byte[] sid, string image, bool terminate = true)
    {
        var bytes = new List<byte>();
        void U32(uint v) { var b = new byte[4]; BinaryPrimitives.WriteUInt32LittleEndian(b, v); bytes.AddRange(b); }
        void U64(ulong v) { var b = new byte[8]; BinaryPrimitives.WriteUInt64LittleEndian(b, v); bytes.AddRange(b); }
        U32(pid); U64(55972); U64(134_000_000_000_000_000); U32(33528); U64(55935); U32(7); U32(0); U32(2); U32(1);
        bytes.AddRange(sid);
        bytes.AddRange(Encoding.Unicode.GetBytes(image));
        if (terminate) bytes.AddRange([0, 0]);
        U32(0xABCD); // ImageChecksum and later fields follow
        return [.. bytes];
    }

    // S-1-16-12288 (High mandatory level): revision 1, 1 sub-authority, authority 16.
    private static readonly byte[] HighLabel = [1, 1, 0, 0, 0, 0, 0, 16, 0x00, 0x30, 0, 0];

    [Fact]
    public void Reads_image_name_after_the_variable_length_sid()
    {
        var data = Build(17412, HighLabel, @"\Device\HarddiskVolume3\Windows\System32\cmd.exe");
        Assert.Equal(@"\Device\HarddiskVolume3\Windows\System32\cmd.exe", KernelProcessLayout.TryReadStartImageName(data, version: 4, expectedPid: 17412));
    }

    [Fact]
    public void Refuses_when_the_pid_does_not_match_the_decoded_field()
    {
        var data = Build(17412, HighLabel, @"\Device\HarddiskVolume3\x.exe");
        Assert.Null(KernelProcessLayout.TryReadStartImageName(data, version: 4, expectedPid: 99));
    }

    [Fact]
    public void Refuses_other_versions_whose_layout_is_not_verified()
    {
        var data = Build(17412, HighLabel, @"\Device\HarddiskVolume3\x.exe");
        Assert.Null(KernelProcessLayout.TryReadStartImageName(data, version: 3, expectedPid: 17412));
    }

    [Theory]
    [InlineData("cmd.exe")]                    // not a path
    [InlineData("")]                           // empty
    [InlineData("\\Device\\Harddisk\u0001.exe")] // control character
    public void Refuses_values_that_are_not_paths(string image) =>
        Assert.Null(KernelProcessLayout.TryReadStartImageName(Build(5, HighLabel, image), version: 4, expectedPid: 5));

    [Fact]
    public void Refuses_truncated_or_malformed_data()
    {
        var full = Build(5, HighLabel, @"\Device\HarddiskVolume3\x.exe", terminate: false);
        Assert.Null(KernelProcessLayout.TryReadStartImageName(full.AsSpan(0, full.Length - 6), version: 4, expectedPid: 5)); // no terminator
        Assert.Null(KernelProcessLayout.TryReadStartImageName(full.AsSpan(0, 20), version: 4, expectedPid: 5));
        byte[] badSid = [2, 1, 0, 0, 0, 0, 0, 16, 0, 0x30, 0, 0]; // revision must be 1
        Assert.Null(KernelProcessLayout.TryReadStartImageName(Build(5, badSid, @"\Device\x\y.exe"), version: 4, expectedPid: 5));
        byte[] hugeSid = [1, 200, 0, 0, 0, 0, 0, 16];             // more sub-authorities than allowed
        Assert.Null(KernelProcessLayout.TryReadStartImageName(Build(5, hugeSid, @"\Device\x\y.exe"), version: 4, expectedPid: 5));
    }
}
