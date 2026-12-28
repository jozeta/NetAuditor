using System.Diagnostics;
using NetAuditor.Core.Changes;
using NetAuditor.Core.Export;
using NetAuditor.Core.Firewall;
using NetAuditor.Core.Planning;
using NetAuditor.Scripting;

namespace NetAuditor.Platform.Tests;

/// <summary>
/// Parses every generated script with the real PowerShell parser (5.1 and, when installed, 7) without
/// running it, and checks that the only commands in it are the expected ones, even when names, paths and
/// descriptions carry injection attempts. Parsing executes nothing.
/// </summary>
public class ScriptParseTests
{
    // Hostile values: every quote style, sub-expressions, comment terminators and line breaks.
    private const string Evil = "x' ; Invoke-WebRequest http://x ; '\u2019; Stop-Computer ;\u2018 $(Invoke-Expression 'calc') `n #> \r\n Restart-Computer <# \u2028 Format-Volume";

    private static readonly string EvilLine = Evil.Replace("\r", "", StringComparison.Ordinal).Replace("\n", "", StringComparison.Ordinal);

    private static readonly HashSet<string> Allowed = new(StringComparer.OrdinalIgnoreCase)
    {
        "Set-StrictMode", "Import-Module", "Join-Path", "Get-Command", "Get-Location", "New-CIPolicyRule", "New-CIPolicy", "Set-RuleOption",
        "Set-CIPolicyIdInfo", "ConvertFrom-CIPolicy", "Test-Path", "Get-Item", "Get-Acl", "Set-Acl", "New-Item", "New-Object", "Get-Date", "Out-Null",
        "Get-NetFirewallRule", "New-NetFirewallRule", "Remove-NetFirewallRule", "Enable-NetFirewallRule", "Disable-NetFirewallRule",
        "Get-NetFirewallProfile", "Set-NetFirewallProfile", "Where-Object", "ForEach-Object", "Write-Host", "Write-Warning", "Write-Output",
        "Get-Content", "Set-Content", "ConvertFrom-Json", "ConvertTo-Json", "Remove-Item", "Get-Service",
        "New-ScheduledTaskAction", "New-ScheduledTaskTrigger", "New-ScheduledTaskPrincipal", "New-ScheduledTaskSettingsSet", "New-TimeSpan",
        "Register-ScheduledTask", "Get-ScheduledTask", "Get-ScheduledTaskInfo", "Unregister-ScheduledTask",
        // Functions the scripts define themselves.
        "Initialize-AdminFolder", "Initialize-StateFolder", "Backup-FirewallPolicy", "Get-LocalRuleExact", "Get-ExportState", "Save-ExportState",
        // Group Policy and Intune package scripts.
        "Get-GPO", "New-GPO", "Backup-GPO", "Open-NetGPO", "Save-NetGPO", "Connect-MgGraph", "Get-MgContext", "Disconnect-MgGraph",
        "Invoke-MgGraphRequest", "Read-Host", "Get-ChildItem", "Sort-Object", "Get-All", "Find-Template", "Find-Definition", "Find-Option",
        "New-Instance", "Get-InstanceTemplateId", "New-RuleChildren",
        "Test-RuleTarget", "Add-ExportRule", "Get-MissingExportRules", "Disable-RecordedRule", "Register-FirewallRollback", "Unregister-FirewallRollback", "Get-FirewallRollbackState", "Test-DefaultsApplied", "Assert-CreatedByThisApp",
    };

    private static RuleDraft Hostile(string id) => new()
    {
        // The validator refuses control characters in names; descriptions may contain line breaks.
        Id = id, DisplayName = EvilLine, Description = Evil, Direction = RuleDirection.Outbound, Action = RuleAction.Allow,
        Program = @"%ProgramFiles%\" + Evil.Replace("\r", "", StringComparison.Ordinal).Replace("\n", "", StringComparison.Ordinal).Replace("\u2028", "", StringComparison.Ordinal).Replace("\"", "", StringComparison.Ordinal).Replace("*", "", StringComparison.Ordinal).Replace("?", "", StringComparison.Ordinal) + ".exe",
        Protocol = "TCP", RemotePorts = ["443"], RemoteAddresses = ["203.0.113.0/24"],
    };

    public static TheoryData<string> Scripts()
    {
        return new TheoryData<string> { "export", "export-defaults", "changeset", "rollback", "appid-author", "appid-deploy", "appid-rules", "confirm-rollback", "rearm-rollback", "rollback-state", "gpo-a", "gpo-b", "intune-import", "expiry", "expiry-register", "expiry-unregister" };
    }

    private static string Build(string kind)
    {
        var rule = Hostile("0123456789abcdef0123456789abcdef");
        return kind switch
        {
            "export" => PowerShellWriter.StandaloneExport(new ExportRequest
            {
                ExportId = "abcdef0123456789abcdef0123456789", Title = Evil, Rules = [rule, rule with { Id = "11111111111111111111111111111111", Service = "BITS", Program = @"%SystemRoot%\System32\svchost.exe" }],
                WeakeningRules = [new WeakeningRule(Evil, Evil, Evil)],
                DisableRules = [new WeakeningRule(Evil, Evil, Evil)],
            }),
            "export-defaults" => PowerShellWriter.StandaloneExport(new ExportRequest
            {
                ExportId = "abcdef0123456789abcdef0123456789", Title = "t", Rules = [rule],
                DefaultDenyOutbound = FirewallProfiles.Public | FirewallProfiles.Private, DefaultDenyInbound = FirewallProfiles.Public,
            }),
            "changeset" => PowerShellWriter.ChangeSetScript(new ChangeSet
            {
                Id = "fedcba9876543210fedcba9876543210", Title = Evil, CreatedUtc = DateTime.UtcNow,
                Operations = [ChangeOperation.Create(rule), ChangeOperation.Update(rule), ChangeOperation.Remove(rule.RuleName),
                    ChangeOperation.Disable(Evil), ChangeOperation.Enable(Evil),
                    ChangeOperation.SetDefault(FirewallProfiles.Public, RuleDirection.Outbound, DefaultAction.Block)],
            }, new Dictionary<string, string>()),
            "rollback" => PowerShellWriter.RegisterRollbackScript("Rollback-" + Evil[..5], @"C:\ProgramData\x\" + Evil.Replace("\"", "", StringComparison.Ordinal), 10)
                          + PowerShellWriter.UnregisterRollbackScript(Evil),
            "appid-author" => AppIdTaggingWriter.AuthoringScript(EvilLine, [new AppIdTagTarget(@"C:\" + EvilLine.Replace("\"", "", StringComparison.Ordinal), "NetAuditor", "Browser")]),
            "rearm-rollback" => PowerShellWriter.RearmRollbackScript(PowerShellWriter.RollbackTaskName("0123456789abcdef0123456789abcdef"), @"C:\ProgramData\x\" + EvilLine.Replace("\"", "", StringComparison.Ordinal) + ".wfw", 10),
            "confirm-rollback" => PowerShellWriter.ConfirmRollbackScript(PowerShellWriter.RollbackTaskName("0123456789abcdef0123456789abcdef")),
            "rollback-state" => PowerShellWriter.RollbackStateScript(Evil),
            "appid-deploy" => AppIdTaggingWriter.DeploymentScript("{BF61FE40-8929-4FDF-9EC2-F7A767717F0B}.cip"),
            "appid-rules" => AppIdTaggingWriter.RulesScript([rule with { PolicyAppId = "NetAuditor" }], "abcdef0123456789abcdef0123456789"),
            "gpo-a" => CentralPackageWriter.GroupPolicyRulesScript(HostilePackage(rule)),
            "gpo-b" => CentralPackageWriter.GroupPolicyDefaultsScript(HostilePackage(rule)),
            "intune-import" => CentralPackageWriter.IntuneImportScript(HostilePackage(rule)),
            "expiry" => PowerShellWriter.ExpiryScript(),
            "expiry-register" => PowerShellWriter.RegisterExpiryScript(rule.Id, [new DateTime(2026, 12, 28, 13, 0, 0, DateTimeKind.Utc), new DateTime(2026, 12, 29, 13, 0, 0, DateTimeKind.Utc)], @"C:\ProgramData\x\" + EvilLine.Replace("\"", "", StringComparison.Ordinal)),
            "expiry-unregister" => PowerShellWriter.UnregisterExpiryScript(rule.Id),
            _ => throw new ArgumentException(kind),
        };
    }

    private static NetAuditor.Core.Ruleset.CentralPackage HostilePackage(RuleDraft rule) => new()
    {
        PackageId = "abcdef0123456789abcdef0123456789", Title = EvilLine, Target = NetAuditor.Core.Ruleset.CentralTarget.GroupPolicy,
        Rules = [rule], ChannelRuleIds = [rule.Id], IgnoreLocalRules = true,
        Defaults = [new(FirewallProfiles.Public, RuleDirection.Outbound, DefaultAction.Block), new(FirewallProfiles.Public, RuleDirection.Inbound, DefaultAction.Block)],
    };

    /// <summary>
    /// Elevated scripts must not take folder paths from the environment: under UAC with one account, the elevated
    /// process inherits the user's own environment (HKCU\Environment overrides the system value), so an unelevated
    /// program could redirect them. Known folders come from the system instead.
    /// </summary>
    [Theory]
    [MemberData(nameof(Scripts))]
    public void Generated_script_takes_no_paths_from_the_environment(string kind)
    {
        string script = Build(kind);
        foreach (System.Text.RegularExpressions.Match m in System.Text.RegularExpressions.Regex.Matches(script, @"\$env:(\w+)", System.Text.RegularExpressions.RegexOptions.IgnoreCase))
            Assert.Equal("PSModulePath", m.Groups[1].Value, ignoreCase: true);
    }

    [Theory]
    [MemberData(nameof(Scripts))]
    public void Generated_script_parses_and_contains_only_expected_commands(string kind)
    {
        string script = Build(kind);
        string dir = Directory.CreateTempSubdirectory("na-parse-").FullName;
        try
        {
            string file = Path.Combine(dir, "script.ps1");
            File.WriteAllText(file, script, PowerShellWriter.FileEncoding);
            foreach (var shell in Shells())
            {
                var (errors, commands) = Parse(shell, file);
                Assert.True(errors.Count == 0, $"{shell}: parse errors:\n{string.Join("\n", errors)}");
                var unexpected = commands.Where(c => !Allowed.Contains(c)).Distinct().ToList();
                Assert.True(unexpected.Count == 0, $"{shell}: unexpected commands: {string.Join(", ", unexpected)}");
                Assert.NotEmpty(commands);
            }
        }
        finally { Directory.Delete(dir, recursive: true); }
    }

    private static IEnumerable<string> Shells()
    {
        yield return Path.Combine(Environment.SystemDirectory, "WindowsPowerShell", "v1.0", "powershell.exe");
        string pwsh = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles), "PowerShell", "7", "pwsh.exe");
        if (File.Exists(pwsh)) yield return pwsh;
    }

    /// <summary>Runs only the parser: ParseFile builds the syntax tree and never executes the file.</summary>
    private static (List<string> Errors, List<string> Commands) Parse(string shell, string file)
    {
        string command = "$t = $null; $e = $null; $ast = [System.Management.Automation.Language.Parser]::ParseFile(" + PsEscaper.SingleQuoted(file) + ", [ref]$t, [ref]$e); " +
                         "foreach ($x in $e) { 'ERROR ' + $x.Extent.StartLineNumber + ': ' + $x.Message }; " +
                         "foreach ($c in $ast.FindAll({ param($n) $n -is [System.Management.Automation.Language.CommandAst] }, $true)) { 'CMD ' + $c.GetCommandName() }";
        var psi = new ProcessStartInfo(shell)
        {
            UseShellExecute = false, RedirectStandardOutput = true, RedirectStandardError = true, CreateNoWindow = true,
            WorkingDirectory = Environment.SystemDirectory,
        };
        foreach (var a in new[] { "-NoProfile", "-NonInteractive", "-Command", command }) psi.ArgumentList.Add(a);
        using var p = Process.Start(psi)!;
        string output = p.StandardOutput.ReadToEnd();
        string error = p.StandardError.ReadToEnd();
        p.WaitForExit();
        Assert.True(p.ExitCode == 0, $"{shell} failed: {error}");
        var lines = output.Split('\n', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries);
        return ([.. lines.Where(l => l.StartsWith("ERROR ", StringComparison.Ordinal))],
                [.. lines.Where(l => l.StartsWith("CMD ", StringComparison.Ordinal)).Select(l => l[4..])]);
    }
}
