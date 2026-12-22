using System.Net;
using NetAuditor.Core.Views;

namespace NetAuditor.Core.Tests.Views;

public class HighlightTests
{
    private static readonly DateTime T0 = new(2026, 12, 22, 10, 0, 0, DateTimeKind.Utc);

    private static AppActivity Activity(string path = @"C:\Program Files\App\app.exe", string? signature = "Valid", bool? userWritable = false,
        params (string Remote, int Port, DateTime At, bool FirstTime)[] connections) => new()
    {
        ProgramPath = path, SignatureStatus = signature, PathUserWritable = userWritable,
        Connections = [.. connections.Select(c => new ActivityConnection(IPAddress.Parse(c.Remote), c.Port, c.At, c.FirstTime, null))],
    };

    private static IReadOnlyList<Highlight> H(AppActivity a) => ReviewHighlighter.Find(a);

    [Fact]
    public void Nothing_to_highlight_for_a_signed_program_on_common_ports()
    {
        Assert.Empty(H(Activity(connections: ("93.184.216.34", 443, T0, false))));
    }

    [Fact]
    public void Unsigned_and_user_writable_programs_are_highlighted_with_evidence()
    {
        var h = H(Activity(path: @"C:\Users\a\AppData\Local\Tool\tool.exe", signature: "NotSigned", userWritable: true, ("93.184.216.34", 443, T0, false)));
        Assert.Contains(h, x => x.Kind == HighlightKind.NotSigned);
        Assert.Contains(h, x => x.Kind == HighlightKind.UserWritablePath);
        Assert.All(h, x => Assert.False(string.IsNullOrWhiteSpace(x.Evidence)));
        Assert.All(h, x => Assert.DoesNotContain("malicious", x.Evidence, StringComparison.OrdinalIgnoreCase));
    }

    [Fact]
    public void Unknown_signature_is_not_called_unsigned()
    {
        Assert.DoesNotContain(H(Activity(signature: null, connections: ("93.184.216.34", 443, T0, false))), x => x.Kind == HighlightKind.NotSigned);
        Assert.DoesNotContain(H(Activity(signature: "NotChecked", connections: ("93.184.216.34", 443, T0, false))), x => x.Kind == HighlightKind.NotSigned);
        Assert.DoesNotContain(H(Activity(signature: "Error", connections: ("93.184.216.34", 443, T0, false))), x => x.Kind == HighlightKind.NotSigned);
        Assert.Contains(H(Activity(signature: "Invalid", connections: ("93.184.216.34", 443, T0, false))), x => x.Kind == HighlightKind.NotSigned);
    }

    [Theory]
    [InlineData(@"C:\Users\a\AppData\Local\x.exe", true)]
    [InlineData(@"C:\ProgramData\x\x.exe", true)]
    [InlineData(@"D:\Users\a\x.exe", true)]
    [InlineData(@"C:\Windows\Temp\x.exe", true)]
    [InlineData(@"C:\Program Files\x\x.exe", false)]
    [InlineData(@"C:\Windows\System32\x.exe", false)]
    [InlineData(@"System", false)]
    public void Usually_writable_locations(string path, bool expected)
    {
        Assert.Equal(expected, ReviewHighlighter.IsUsuallyUserWritable(path));
    }

    [Fact]
    public void First_time_destinations_and_unusual_ports()
    {
        var h = H(Activity(connections: [("203.0.113.7", 443, T0, true), ("203.0.113.8", 4444, T0, false)]));
        Assert.Contains(h, x => x.Kind == HighlightKind.FirstTimeDestination && x.Evidence.Contains("203.0.113.7", StringComparison.Ordinal));
        Assert.Contains(h, x => x.Kind == HighlightKind.UnusualPort && x.Evidence.Contains("4444", StringComparison.Ordinal));
    }

    [Fact]
    public void Regular_intervals_to_one_destination_are_beacon_like()
    {
        var regular = Enumerable.Range(0, 10).Select(i => ("203.0.113.9", 443, T0.AddSeconds(i * 300 + (i % 2)), false)).ToArray();
        var h = H(Activity(connections: regular));
        var b = Assert.Single(h, x => x.Kind == HighlightKind.RegularInterval);
        Assert.Contains("every 5 min", b.Evidence, StringComparison.Ordinal);

        var irregular = new[] { 0, 7, 300, 1300, 1400, 4000, 4100, 9000 }.Select(s => ("203.0.113.9", 443, T0.AddSeconds(s), false)).ToArray();
        Assert.DoesNotContain(H(Activity(connections: irregular)), x => x.Kind == HighlightKind.RegularInterval);
        // Too few samples say nothing.
        Assert.DoesNotContain(H(Activity(connections: regular[..4])), x => x.Kind == HighlightKind.RegularInterval);
    }

    [Theory]
    [InlineData(@"C:\Program Files\Microsoft Office\root\Office16\WINWORD.EXE")]
    [InlineData(@"C:\Windows\System32\wscript.exe")]
    [InlineData(@"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe")]
    [InlineData(@"C:\Windows\System32\mshta.exe")]
    public void Office_and_script_hosts_with_external_connections(string path)
    {
        var h = H(Activity(path: path, connections: ("93.184.216.34", 443, T0, false)));
        Assert.Contains(h, x => x.Kind == HighlightKind.ScriptOrOfficeHost);
        // Local traffic only: not highlighted.
        Assert.DoesNotContain(H(Activity(path: path, connections: ("192.168.1.5", 443, T0, false))), x => x.Kind == HighlightKind.ScriptOrOfficeHost);
    }
}
