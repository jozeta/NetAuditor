using System.Diagnostics;
using NetAuditor.Platform.Identity;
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
        // Build servers may run as the built-in Administrator, whose folders are rightly not "user-writable".
        using var me = System.Security.Principal.WindowsIdentity.GetCurrent();
        if (!FileFactsProvider.IsNonAdministrative(me.User!)) Assert.Skip("The tests run as a built-in administrator account.");
        var provider = new FileFactsProvider(new FileIdentityReader());
        Assert.True(provider.UserWritable(Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "x.exe"), fileExists: false));
        Assert.False(provider.UserWritable(Path.Combine(Environment.SystemDirectory, "svchost.exe"), fileExists: true));
        var system32 = provider.Lookup(@"%SystemRoot%\System32\svchost.exe")!;
        Assert.Equal((true, false, FileSignature.Valid), (system32.Exists, system32.UserWritable, system32.Signature));
    }

    [Theory]
    [InlineData(@"\\localhost\c$\Windows\notepad.exe")]
    [InlineData(@"//localhost/c$/Windows/notepad.exe")]
    [InlineData(@"\\?\UNC\localhost\c$\x.exe")]
    [InlineData(@"relative\x.exe")]
    public void Network_and_relative_paths_are_unknown_and_never_opened(string path)
    {
        var facts = new FileFactsProvider(new FileIdentityReader()).Lookup(path)!;
        Assert.Equal((null as bool?, null as bool?, FileSignature.Unknown), (facts.Exists, facts.UserWritable, facts.Signature));
    }

    [Fact]
    public void Missing_file_is_reported_missing_and_its_folder_is_still_checked()
    {
        var facts = new FileFactsProvider(new FileIdentityReader()).Lookup(Path.Combine(Environment.SystemDirectory, "no-such-file-" + Guid.NewGuid().ToString("N") + ".exe"))!;
        Assert.Equal((false, false), (facts.Exists, facts.UserWritable));
    }

    [Fact]
    public void Path_through_a_junction_gives_unknown_facts()
    {
        string root = Path.Combine(Path.GetTempPath(), "na-fjunction-" + Guid.NewGuid().ToString("N"));
        string target = Path.Combine(root, "target"), link = Path.Combine(root, "link");
        Directory.CreateDirectory(target);
        File.Copy(Path.Combine(Environment.SystemDirectory, "cmd.exe"), Path.Combine(target, "x.exe"));
        try
        {
            var psi = new ProcessStartInfo(Path.Combine(Environment.SystemDirectory, "cmd.exe"), $"/c mklink /J \"{link}\" \"{target}\"")
            { UseShellExecute = false, CreateNoWindow = true, WorkingDirectory = Environment.SystemDirectory, RedirectStandardOutput = true };
            using (var p = Process.Start(psi)!) p.WaitForExit();
            var reader = new FileIdentityReader();
            var facts = new FileFactsProvider(reader).Lookup(Path.Combine(link, "x.exe"))!;
            Assert.Equal((null as bool?, null as bool?), (facts.Exists, facts.UserWritable));
            Assert.Null(reader.ReadDacl(link, directory: true, out bool notFound));
            Assert.False(notFound);
            Assert.NotNull(reader.ReadDacl(target, directory: true, out _));
        }
        finally
        {
            if (Directory.Exists(link)) Directory.Delete(link);
            Directory.Delete(root, recursive: true);
        }
    }

    [Theory]
    [InlineData("S-1-5-18", false)]
    [InlineData("S-1-5-32-544", false)]
    [InlineData("S-1-5-80-956008885-3425870976-2464297811-1438701282-1218010025", false)] // TrustedInstaller
    [InlineData("S-1-5-21-1-2-3-500", false)]
    [InlineData("S-1-5-21-1-2-3-1001", true)]
    [InlineData("S-1-12-1-111-222-333-444", true)] // Entra ID user
    [InlineData("S-1-5-11", true)]
    [InlineData("S-1-5-32-545", true)]
    public void Only_known_privileged_accounts_are_administrative(string sid, bool nonAdmin) =>
        Assert.Equal(nonAdmin, FileFactsProvider.IsNonAdministrative(new System.Security.Principal.SecurityIdentifier(sid)));

    [Fact]
    public void Drive_root_acl_is_readable()
    {
        string root = Path.GetPathRoot(Environment.SystemDirectory)!;
        Assert.NotNull(new FileIdentityReader().ReadDacl(root, directory: true, out _));
    }
}
