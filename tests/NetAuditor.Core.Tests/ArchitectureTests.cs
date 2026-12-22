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
            if (file.Contains(ScriptingFolder, StringComparison.Ordinal)) continue; // text only: see the next test
            if (IsBuildOutput().IsMatch(file)) continue;
            var text = File.ReadAllText(file);
            foreach (var token in ForbiddenOutsideRuleHelper)
                if (text.Contains(token, StringComparison.OrdinalIgnoreCase))
                    offenders.Add($"{Path.GetRelativePath(root, file)}: {token}");
        }
        Assert.True(offenders.Count == 0, "Configuration-changing calls outside RuleHelper:\n" + string.Join("\n", offenders));
    }

    private static readonly string ScriptingFolder = $"{Path.DirectorySeparatorChar}NetAuditor.Scripting{Path.DirectorySeparatorChar}";

    // NetAuditor.Scripting may name configuration-changing cmdlets because it only writes script text
    // that RuleHelper runs after review, or that the user runs elsewhere. It must not be able to run
    // anything itself: no processes, files, registry, CIM/WMI, COM, native calls or reflection loading.
    private static readonly string[] ForbiddenInScripting =
    [
        "System.Diagnostics.Process", "Process.Start", "ProcessStartInfo", "System.IO.File", "File.", "Directory.", "FileStream",
        "Registry", "System.Management", "Microsoft.Management", "DllImport", "LibraryImport", "ComImport", "Marshal.",
        "Assembly.Load", "Activator.", "System.Net.Http", "Socket", "Environment.SetEnvironmentVariable",
    ];

    [Fact]
    public void Scripting_only_produces_text()
    {
        var root = RepoRoot();
        var folder = Path.Combine(root, "src", "NetAuditor.Scripting");
        var offenders = new List<string>();
        foreach (var file in Directory.EnumerateFiles(folder, "*.cs", SearchOption.AllDirectories).Where(f => !IsBuildOutput().IsMatch(f)))
        {
            // String literals are the scripts themselves; only the C# code outside them must stay inert.
            var code = StringLiteral().Replace(File.ReadAllText(file), "\"\"");
            foreach (var token in ForbiddenInScripting)
                if (Regex.IsMatch(code, @"(?<![A-Za-z0-9_])" + Regex.Escape(token))) // whole identifiers: "backupFile." is not "File."
                    offenders.Add($"{Path.GetRelativePath(root, file)}: {token}");
        }
        var project = File.ReadAllText(Path.Combine(folder, "NetAuditor.Scripting.csproj"));
        if (project.Contains("PackageReference", StringComparison.Ordinal)) offenders.Add("NetAuditor.Scripting.csproj: package references");
        Assert.True(offenders.Count == 0, "Scripting must only build text:\n" + string.Join("\n", offenders));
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

    /// <summary>The installer scripts name the product once; it must be the same name as ProductInfo.Name.</summary>
    [Fact]
    public void Installer_scripts_use_the_product_name()
    {
        var scripts = Directory.GetFiles(Path.Combine(RepoRoot(), "installer"), "*.ps1");
        Assert.NotEmpty(scripts);
        foreach (var script in scripts)
        {
            var line = File.ReadLines(script).FirstOrDefault(l => l.TrimStart().StartsWith("$Product =", StringComparison.Ordinal));
            Assert.True(line is not null, $"{Path.GetFileName(script)} does not define $Product.");
            Assert.Contains($"'{NetAuditor.Core.ProductInfo.Name}'", line, StringComparison.Ordinal);
        }
    }

    /// <summary>
    /// PowerShell variable names ignore case, so a script variable such as $removeRules is the -RemoveRules switch:
    /// assigning to it silently discards what the administrator passed (found in the VM: -RemoveRules still asked).
    /// No elevated installer script assigns to one of its own parameters.
    /// </summary>
    [Theory]
    [InlineData("Install.ps1")]
    [InlineData("Uninstall.ps1")]
    [InlineData("Clear-History.ps1")]
    public void Installer_scripts_never_overwrite_their_parameters(string name)
    {
        string text = File.ReadAllText(Path.Combine(RepoRoot(), "installer", name));
        var param = Regex.Match(text, @"^param\((.*?)\)\s*$", RegexOptions.Singleline | RegexOptions.Multiline);
        Assert.True(param.Success, $"{name} has no param block.");
        string body = text[(param.Index + param.Length)..];
        foreach (Match p in Regex.Matches(param.Groups[1].Value, @"\$(\w+)"))
        {
            var assignment = Regex.Match(body, @"\$" + p.Groups[1].Value + @"\b\s*(=[^=]|\+=|-=)", RegexOptions.IgnoreCase);
            Assert.False(assignment.Success, $"{name} assigns to its parameter ${p.Groups[1].Value} (names ignore case): {(assignment.Success ? body.Substring(assignment.Index, Math.Min(60, body.Length - assignment.Index)) : "")}");
        }
    }

    /// <summary>Elevated installer scripts pin the module path and turn auto-loading off before any other cmdlet runs.</summary>
    [Theory]
    [InlineData("Install.ps1")]
    [InlineData("Uninstall.ps1")]
    [InlineData("Clear-History.ps1")]
    public void Elevated_installer_scripts_pin_their_modules(string name)
    {
        var lines = File.ReadAllLines(Path.Combine(RepoRoot(), "installer", name));
        int pin = Array.FindIndex(lines, l => l == "$PSModuleAutoLoadingPreference = 'None'");
        Assert.True(pin > 0, $"{name} does not turn module auto-loading off.");
        // Between the help block and that line: only param(), $ErrorActionPreference, comments and the module path.
        int help = Array.FindIndex(lines, l => l.StartsWith("#>", StringComparison.Ordinal));
        bool inParam = false;
        foreach (var raw in lines[(help + 1)..pin])
        {
            string l = raw.Trim();
            if (l.StartsWith("param(", StringComparison.Ordinal)) { inParam = !l.EndsWith(')'); continue; }
            if (inParam) { if (l == ")") inParam = false; else Assert.Matches(@"^(\[[^\]]+\]\s*)+\$\w+(,\s*(\[[^\]]+\]\s*)+\$\w+)*,?$|^$", l); continue; }
            Assert.Matches(@"^($|#|\$ErrorActionPreference = 'Stop'$|\$SystemModules = \[IO\.Path\]::Combine\(\[Environment\]::SystemDirectory|\$env:PSModulePath = \[IO\.Path\]::Combine\(\$PSHOME)", l);
        }
    }

    /// <summary>
    /// The installer scripts run elevated and inherit the user's environment, which the user can change: folder
    /// paths must come from the known-folder API, never from $env:.
    /// </summary>
    [Fact]
    public void Installer_scripts_take_no_paths_from_the_environment()
    {
        foreach (var script in Directory.GetFiles(Path.Combine(RepoRoot(), "installer"), "*.ps1"))
        {
            // The one allowed use pins the module path to the system folders.
            var offending = File.ReadLines(script).Where(l => !l.TrimStart().StartsWith('#') && l.Contains("$env:", StringComparison.OrdinalIgnoreCase)
                && !l.StartsWith("$env:PSModulePath = [IO.Path]::Combine($PSHOME, 'Modules')", StringComparison.Ordinal)).ToList();
            Assert.True(offending.Count == 0, $"{Path.GetFileName(script)}: {string.Join(" | ", offending)}");
        }
    }

    private static string RepoRoot()
    {
        var dir = new DirectoryInfo(AppContext.BaseDirectory);
        while (dir is not null && !File.Exists(Path.Combine(dir.FullName, "NetAuditor.slnx"))) dir = dir.Parent;
        return dir?.FullName ?? throw new InvalidOperationException("Repository root not found.");
    }

    // Regular, verbatim, raw and character literals. Approximate: it only has to separate script text
    // from the C# code that builds it in this one small project.
    [GeneratedRegex(@"""""""[\s\S]*?""""""|@""(?:[^""]|"""")*""|\$?""(?:[^""\\\n]|\\.)*""|'(?:[^'\\]|\\.)'")]
    private static partial Regex StringLiteral();

    [GeneratedRegex(@"[\\/](bin|obj)[\\/]")]
    private static partial Regex IsBuildOutput();

    [GeneratedRegex("""(ProcessStartInfo|Process\.Start)\(\s*"[^"\\/:]+["]""")]
    private static partial Regex BareProcessStart();
}
