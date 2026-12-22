using System.Text.RegularExpressions;

namespace NetAuditor.Core.Tests;

/// <summary>
/// Enforces the privilege boundary: only NetAuditor.RuleHelper may contain code that changes
/// firewall, WFP or audit configuration. Everything else observes. A source scan is deliberately
/// blunt: a false positive is a prompt to look, never a reason to weaken the list.
/// </summary>
public partial class ArchitectureTests
{
    private static readonly string[] ForbiddenOutsideRuleHelper =
    [
        "New-NetFirewallRule", "Set-NetFirewallRule", "Remove-NetFirewallRule", "Enable-NetFirewallRule", "Disable-NetFirewallRule",
        "Set-NetFirewallProfile", "Set-NetFirewallSetting", "New-NetFirewallDynamicKeywordAddress",
        "INetFwPolicy2", "INetFwRule", "HNetCfg.FwPolicy2",
        "FwpmFilterAdd", "FwpmFilterDelete", "FwpmEngineSetOption", "FwpmCalloutAdd", "FwpmSubLayerAdd", "FwpmProviderAdd",
        "advfirewall set", "advfirewall import", "advfirewall reset", "advfirewall firewall add", "advfirewall firewall delete", "advfirewall firewall set",
        "auditpol /set", "AuditSetSystemPolicy",
        "ModifyInstance", "CreateInstance", "DeleteInstance",
        // System.Management write paths: methods (e.g. MSFT_NetFirewallRule.Enable) and Put() of changed instances.
        "InvokeMethod", ".Put(",
        "CiTool", "--update-policy",
    ];

    [Fact]
    public void Only_RuleHelper_contains_configuration_changing_calls()
    {
        var root = RepoRoot();
        var offenders = new List<string>();
        foreach (var file in Directory.EnumerateFiles(Path.Combine(root, "src"), "*.cs", SearchOption.AllDirectories))
        {
            if (file.Contains($"{Path.DirectorySeparatorChar}NetAuditor.RuleHelper{Path.DirectorySeparatorChar}", StringComparison.Ordinal)) continue;
            if (IsBuildOutput().IsMatch(file)) continue;
            var text = File.ReadAllText(file);
            foreach (var token in ForbiddenOutsideRuleHelper)
                if (text.Contains(token, StringComparison.OrdinalIgnoreCase))
                    offenders.Add($"{Path.GetRelativePath(root, file)}: {token}");
        }
        Assert.True(offenders.Count == 0, "Configuration-changing calls outside RuleHelper:\n" + string.Join("\n", offenders));
    }

    [Fact]
    public void Child_processes_are_started_by_absolute_path()
    {
        // new ProcessStartInfo("netstat", …) would resolve through PATH and the current directory (CWE-426).
        var root = RepoRoot();
        var offenders = Directory.EnumerateFiles(Path.Combine(root, "src"), "*.cs", SearchOption.AllDirectories)
            .Where(f => !IsBuildOutput().IsMatch(f))
            .SelectMany(f => BareProcessStart().Matches(File.ReadAllText(f)).Select(m => $"{Path.GetRelativePath(root, f)}: {m.Value}"))
            .ToList();
        Assert.True(offenders.Count == 0, "Process started by bare name:\n" + string.Join("\n", offenders));
    }

    private static string RepoRoot()
    {
        var dir = new DirectoryInfo(AppContext.BaseDirectory);
        while (dir is not null && !File.Exists(Path.Combine(dir.FullName, "NetAuditor.slnx"))) dir = dir.Parent;
        return dir?.FullName ?? throw new InvalidOperationException("Repository root not found.");
    }

    [GeneratedRegex(@"[\\/](bin|obj)[\\/]")]
    private static partial Regex IsBuildOutput();

    [GeneratedRegex("""(ProcessStartInfo|Process\.Start)\(\s*"[^"\\/:]+["]""")]
    private static partial Regex BareProcessStart();
}
