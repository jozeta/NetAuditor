using System.Diagnostics;
using NetAuditor.Core.Assessment;
using NetAuditor.Core.Firewall;
using NetAuditor.Platform.Firewall;

namespace NetAuditor.Platform.Tests;

// Read-only: queries the effective firewall policy and compares it with the NetSecurity module's view.
public class FirewallReaderTests
{
    [Fact]
    public void Rule_count_and_origins_match_Get_NetFirewallRule()
    {
        var snapshot = CimFirewallReader.Read();

        // Reference: the documented cmdlet, read-only, started by absolute path.
        var psi = new ProcessStartInfo(Path.Combine(Environment.SystemDirectory, @"WindowsPowerShell\v1.0\powershell.exe"))
        {
            ArgumentList = { "-NoProfile", "-NonInteractive", "-Command",
                "Get-NetFirewallRule -PolicyStore ActiveStore | Group-Object { [int]$_.PolicyStoreSourceType } | ForEach-Object { \"$($_.Name)=$($_.Count)\" }" },
            UseShellExecute = false, RedirectStandardOutput = true, CreateNoWindow = true, WorkingDirectory = Environment.SystemDirectory,
        };
        using var ps = Process.Start(psi)!;
        string output = ps.StandardOutput.ReadToEnd();
        ps.WaitForExit();
        var expected = output.Split('\n', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries)
            .Select(l => l.Split('=')).ToDictionary(p => (RuleOrigin)int.Parse(p[0], System.Globalization.CultureInfo.InvariantCulture), p => int.Parse(p[1], System.Globalization.CultureInfo.InvariantCulture));
        var actual = snapshot.Rules.GroupBy(r => r.Origin).ToDictionary(g => g.Key, g => g.Count());

        Assert.True(snapshot.Rules.Length > 0);
        Assert.Equal(expected.OrderBy(k => k.Key), actual.OrderBy(k => k.Key));
    }

    [Fact]
    public void Reads_three_profiles_and_reports_unreadable_filters_when_unelevated()
    {
        var snapshot = CimFirewallReader.Read();
        Assert.Equal(3, snapshot.Profiles.Length);
        Assert.NotNull(snapshot.FirewallService);
        if (!snapshot.Elevated)
        {
            Assert.Contains(snapshot.Problems, p => p.Source.StartsWith("MSFT_NetProtocolPortFilter", StringComparison.Ordinal));
            Assert.All(snapshot.Rules, r => Assert.True(r.Unreadable.HasFlag(UnreadableParts.PortsAndProtocol)));
        }
        // Programs are readable without elevation, and some built-in rule names one.
        Assert.Contains(snapshot.Rules, r => r.Program is not null);
    }

    [Theory]
    [InlineData(0x61100u, true)]   // common "on, up to date" value
    [InlineData(0x60100u, false)]
    [InlineData(0x63100u, null)]
    public void Decodes_security_center_state(uint state, bool? enabled) => Assert.Equal(enabled, CimFirewallReader.DecodeEnabled(state));

    [Fact]
    public void Live_assessment_runs_every_check_without_errors()
    {
        var snapshot = CimFirewallReader.Read();
        var result = Assessor.Assess(new AssessmentContext(snapshot, name => Environment.GetEnvironmentVariable(name)));
        Assert.Empty(result.CheckErrors);
        Assert.Equal(snapshot.Problems.IsEmpty ? false : true, result.Incomplete);
        Assert.NotEmpty(result.Score.Calculation);
    }

    [Fact]
    public void Profile_folder_is_user_writable_and_system32_is_not()
    {
        Assert.True(FileFactsProvider.UserWritable(Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "x.exe"), fileExists: false));
        Assert.False(FileFactsProvider.UserWritable(Path.Combine(Environment.SystemDirectory, "svchost.exe"), fileExists: true));
    }
}
