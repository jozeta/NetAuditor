using System.Diagnostics;
using System.Management;
using NetAuditor.Core;
using NetAuditor.Core.Changes;
using NetAuditor.Core.Firewall;
using NetAuditor.Core.Planning;
using NetAuditor.Platform.Firewall;
using NetAuditor.RuleHelper;
using NetAuditor.Scripting;

namespace NetAuditor.VmTests;

public class WriteGateTests
{
    [Fact]
    public void Without_the_variable_the_audit_policy_is_not_touched()
    {
        if (!WriteGate.IsDevelopmentBuild) Assert.Skip("Release build: the gate is for development builds.");
        if (Environment.GetEnvironmentVariable(ProductInfo.AllowFirewallWritesVariable) == "1") Assert.Skip("The variable is set (test VM).");
        Assert.Contains(ProductInfo.AllowFirewallWritesVariable, Assert.Throws<InvalidOperationException>(() => AuditPolicyChanger.TurnOn()).Message, StringComparison.Ordinal);
        Assert.Contains(ProductInfo.AllowFirewallWritesVariable, Assert.Throws<InvalidOperationException>(() => AuditPolicyChanger.Restore()).Message, StringComparison.Ordinal);
    }

    [Fact]
    public void Without_the_variable_a_development_build_throws_before_touching_anything()
    {
        if (!WriteGate.IsDevelopmentBuild) Assert.Skip("Release build: the gate is for development builds.");
        if (Environment.GetEnvironmentVariable(ProductInfo.AllowFirewallWritesVariable) == "1") Assert.Skip("The variable is set (test VM).");
        // A prepared change that never read the firewall: Apply must throw on the gate, before any backup or script.
        var set = new ChangeSet { Id = RuleDraft.NewId(), Title = "gate", CreatedUtc = DateTime.UtcNow, Operations = [ChangeOperation.Remove("x")] };
        var prepared = new PreparedChange(set, new FirewallState([], []), [], [], "throw 'must not run'", new Dictionary<string, string>());
        var calls = 0;
        var e = Assert.Throws<InvalidOperationException>(() => ChangeApplier.Apply(prepared, _ => calls++));
        Assert.Contains(ProductInfo.AllowFirewallWritesVariable, e.Message, StringComparison.Ordinal);
        Assert.Equal(0, calls);
    }
}

/// <summary>
/// Real firewall writes. Skipped unless: the variable is "1", the process is elevated, and the computer
/// reports itself as a virtual machine. Each test cleans up after itself through the product's own undo.
/// </summary>
[Trait("Category", "FirewallWrite")]
public class FirewallWriteTests
{
    private static void RequireVm()
    {
        if (Environment.GetEnvironmentVariable(ProductInfo.AllowFirewallWritesVariable) != "1") Assert.Skip($"{ProductInfo.AllowFirewallWritesVariable} is not 1.");
        if (!CimFirewallReader.IsElevated()) Assert.Skip("Not elevated.");
        if (!IsVirtualMachine()) Assert.Skip("Not a virtual machine: firewall writes never run on a physical computer.");
    }

    private static bool IsVirtualMachine()
    {
        using var searcher = new ManagementObjectSearcher("SELECT Manufacturer, Model FROM Win32_ComputerSystem");
        foreach (ManagementObject o in searcher.Get())
            using (o)
            {
                string text = $"{o["Manufacturer"]} {o["Model"]}";
                if (new[] { "VMware", "Virtual Machine", "VirtualBox", "KVM", "QEMU", "Xen", "Parallels" }.Any(v => text.Contains(v, StringComparison.OrdinalIgnoreCase)))
                    return true;
            }
        return false;
    }

    private static RuleDraft Rule(string name) => new()
    {
        Id = RuleDraft.NewId(), DisplayName = "VM test " + name, Description = "Created by NetAuditor.VmTests",
        Direction = RuleDirection.Outbound, Action = RuleAction.Allow, Program = @"%SystemRoot%\System32\curl.exe",
        Protocol = "TCP", RemotePorts = ["443", "8443"], RemoteAddresses = ["203.0.113.0/24"], Profiles = FirewallProfiles.Private | FirewallProfiles.Public,
    };

    private static ChangeSet Set(string title, params ChangeOperation[] ops)
    {
        var set = new ChangeSet { Id = RuleDraft.NewId(), Title = title, CreatedUtc = DateTime.UtcNow, Operations = [.. ops] };
        return set.TightensDefaults ? set with { RollbackMinutes = 10 } : set;
    }

    private static ChangeRecord ApplyVerified(ChangeSet set)
    {
        var prepared = ChangeApplier.Prepare(set);
        Assert.True(prepared.CanApply, string.Join("\n", prepared.Violations));
        var result = ChangeApplier.Apply(prepared, _ => { });
        Assert.True(result.Record.Status == ChangeStatus.Verified, $"{result.Record.Status}: {string.Join("\n", result.Record.Problems)}\n{result.Output}");
        return result.Record;
    }

    [Fact]
    public void Create_verify_and_undo_a_rule()
    {
        RequireVm();
        var draft = Rule("create");
        var record = ApplyVerified(Set("create", ChangeOperation.Create(draft)));
        Assert.NotNull(CimFirewallReader.ReadLocal().ToState().Find(draft.RuleName));
        ApplyVerified(record.Undo!);
        Assert.Null(CimFirewallReader.ReadLocal().ToState().Find(draft.RuleName));
    }

    [Fact]
    public void A_temporary_rule_is_removed_when_its_time_has_passed_and_others_stay()
    {
        RequireVm();
        var now = DateTime.UtcNow;
        var soon = new DateTime(now.Ticks / TimeSpan.TicksPerMinute * TimeSpan.TicksPerMinute, DateTimeKind.Utc).AddMinutes(2);
        var temporary = Rule("temporary") with { ExpiresUtc = soon };
        var permanent = Rule("permanent");
        ApplyVerified(Set("temporary", ChangeOperation.Create(temporary)));
        var kept = ApplyVerified(Set("permanent", ChangeOperation.Create(permanent)));
        var deadline = soon.AddMinutes(4);
        while (DateTime.UtcNow < deadline && CimFirewallReader.ReadLocal().ToState().Find(temporary.RuleName) is not null) Thread.Sleep(5000);
        var state = CimFirewallReader.ReadLocal().ToState();
        Assert.Null(state.Find(temporary.RuleName));
        Assert.NotNull(state.Find(permanent.RuleName));
        ApplyVerified(kept.Undo!);
    }

    [Fact]
    public void Block_auditing_is_turned_on_and_put_back()
    {
        RequireVm();
        var before = FirewallEventLogReader.QueryAudit(FirewallEventLogReader.FilteringPlatformConnection);
        if (before.Failure) Assert.Skip("Auditing is already on in this VM.");
        AuditPolicyChanger.TurnOn();
        Assert.True(FirewallEventLogReader.QueryAudit(FirewallEventLogReader.FilteringPlatformConnection).Failure);
        AuditPolicyChanger.Restore();
        Assert.Equal(before, FirewallEventLogReader.QueryAudit(FirewallEventLogReader.FilteringPlatformConnection));
    }

    [Fact]
    public void Update_then_undo_restores_the_original_definition()
    {
        RequireVm();
        var draft = Rule("update");
        var created = ApplyVerified(Set("create", ChangeOperation.Create(draft)));
        var updated = ApplyVerified(Set("update", ChangeOperation.Update(draft with { RemotePorts = ["9443"] }, draft)));
        ApplyVerified(updated.Undo!);
        var rule = CimFirewallReader.ReadLocal().ToState().Find(draft.RuleName)!;
        Assert.Empty(ChangeVerifier.Differences(draft, rule, Environment.GetEnvironmentVariable));
        ApplyVerified(created.Undo!);
    }

    [Fact]
    public void Disable_and_undo_a_local_rule()
    {
        RequireVm();
        var draft = Rule("disable");
        var created = ApplyVerified(Set("create", ChangeOperation.Create(draft)));
        var disabled = ApplyVerified(Set("disable", ChangeOperation.Disable(draft.RuleName)));
        Assert.False(CimFirewallReader.ReadLocal().ToState().Find(draft.RuleName)!.Enabled);
        ApplyVerified(disabled.Undo!);
        Assert.True(CimFirewallReader.ReadLocal().ToState().Find(draft.RuleName)!.Enabled);
        ApplyVerified(created.Undo!);
    }

    [Fact]
    public void Default_outbound_block_and_undo()
    {
        RequireVm();
        var before = CimFirewallReader.ReadLocal().ToState().Profiles.Single(p => p.Profile == FirewallProfiles.Public).DefaultOutboundAction;
        var record = ApplyVerified(Set("default", ChangeOperation.SetDefault(FirewallProfiles.Public, RuleDirection.Outbound, DefaultAction.Block)));
        ApplyVerified(record.Undo!);
        Assert.Equal(before, CimFirewallReader.ReadLocal().ToState().Profiles.Single(p => p.Profile == FirewallProfiles.Public).DefaultOutboundAction);
    }

    [Fact]
    public void The_script_refuses_to_remove_a_rule_it_did_not_create()
    {
        RequireVm();
        // A foreign rule that only looks like ours by name: the script's own check must stop the removal.
        var draft = Rule("foreign");
        string create = $"New-NetFirewallRule -Name {Core.Export.PsEscaper.SingleQuoted(draft.RuleName)} -DisplayName 'foreign' -Direction Outbound -Action Allow -PolicyStore PersistentStore | Out-Null";
        Assert.Equal(0, RunPowerShell(create).ExitCode);
        try
        {
            string script = PowerShellWriter.ChangeSetScript(Set("remove", ChangeOperation.Remove(draft.RuleName)), new Dictionary<string, string>());
            var (exit, _) = RunPowerShellFile(script);
            Assert.NotEqual(0, exit);
            Assert.NotNull(CimFirewallReader.ReadLocal().ToState().Find(draft.RuleName));
        }
        finally
        {
            RunPowerShell($"Remove-NetFirewallRule -Name {Core.Export.PsEscaper.SingleQuoted(draft.RuleName)} -PolicyStore PersistentStore");
        }
    }

    [Fact]
    public void Export_script_is_idempotent_and_removes_only_its_own_rules()
    {
        RequireVm();
        var other = Rule("other export");
        var request = new ExportRequest { ExportId = RuleDraft.NewId(), Title = "VM export", Rules = [Rule("export 1"), Rule("export 2")] };
        string otherScript = PowerShellWriter.StandaloneExport(new ExportRequest { ExportId = RuleDraft.NewId(), Title = "other", Rules = [other] });
        string script = PowerShellWriter.StandaloneExport(request);
        Assert.Equal(0, RunPowerShellFile(otherScript).ExitCode);
        try
        {
            var first = RunPowerShellFile(script);
            Assert.True(first.ExitCode == 0, first.Output);
            Assert.Contains("Created: 2", first.Output, StringComparison.Ordinal);
            var second = RunPowerShellFile(script);
            Assert.Contains("Created: 0   Skipped (already present): 2", second.Output, StringComparison.Ordinal);
            var state = CimFirewallReader.ReadLocal().ToState();
            foreach (var d in request.Rules) Assert.Empty(ChangeVerifier.Differences(d, state.Find(d.RuleName)!, Environment.GetEnvironmentVariable));

            Assert.Equal(0, RunPowerShellFile(script, "-Remove").ExitCode);
            state = CimFirewallReader.ReadLocal().ToState();
            Assert.All(request.Rules, d => Assert.Null(state.Find(d.RuleName)));
            Assert.NotNull(state.Find(other.RuleName));
        }
        finally
        {
            RunPowerShellFile(otherScript, "-Remove");
        }
    }

    private static (int ExitCode, string Output) RunPowerShell(string command) =>
        Run(["-NoProfile", "-NonInteractive", "-Command", command]);

    private static (int ExitCode, string Output) RunPowerShellFile(string script, params string[] args)
    {
        string dir = Directory.CreateTempSubdirectory("na-vm-").FullName;
        string file = Path.Combine(dir, "script.ps1");
        File.WriteAllText(file, script, PowerShellWriter.FileEncoding);
        try { return Run(["-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-File", file, .. args]); }
        finally { Directory.Delete(dir, true); }
    }

    private static (int ExitCode, string Output) Run(string[] arguments)
    {
        var psi = new ProcessStartInfo(Path.Combine(Environment.SystemDirectory, "WindowsPowerShell", "v1.0", "powershell.exe"))
        {
            UseShellExecute = false, RedirectStandardOutput = true, RedirectStandardError = true, CreateNoWindow = true, WorkingDirectory = Environment.SystemDirectory,
        };
        foreach (var a in arguments) psi.ArgumentList.Add(a);
        using var p = Process.Start(psi)!;
        string output = p.StandardOutput.ReadToEnd() + p.StandardError.ReadToEnd();
        p.WaitForExit();
        return (p.ExitCode, output);
    }
}

public class EnvironmentTests
{
    [Fact]
    public void Child_processes_get_an_allowlisted_environment_only()
    {
        var psi = new ProcessStartInfo(Path.Combine(Environment.SystemDirectory, "cmd.exe"));
        psi.Environment["COR_ENABLE_PROFILING"] = "1";
        psi.Environment["DOTNET_STARTUP_HOOKS"] = @"C:\evil.dll";
        psi.Environment["PSModulePath"] = @"C:\Users\x\Documents\WindowsPowerShell\Modules";
        ChangeApplier.ScrubEnvironment(psi);
        Assert.False(psi.Environment.ContainsKey("COR_ENABLE_PROFILING"));
        Assert.False(psi.Environment.ContainsKey("DOTNET_STARTUP_HOOKS"));
        Assert.Equal(Path.Combine(Environment.SystemDirectory, "WindowsPowerShell", "v1.0", "Modules"), psi.Environment["PSModulePath"]);
        Assert.Equal(Environment.GetFolderPath(Environment.SpecialFolder.Windows), psi.Environment["SystemRoot"]);
    }
}

public class TripwireTests
{
    [Fact]
    public void Any_runtime_configuration_variable_trips_the_wire()
    {
        // Process-level variables only; restored afterwards. DOTNET_GCName loads a GC DLL by name.
        string[] names = ["DOTNET_GCName", "COMPlus_EnableDiagnostics", "CORECLR_PROFILER_PATH"];
        try
        {
            foreach (var n in names) Environment.SetEnvironmentVariable(n, "x");
            Environment.SetEnvironmentVariable("DOTNET_NOLOGO", "1");
            var found = ChangeApplier.SuspiciousEnvironment();
            Assert.All(names, n => Assert.Contains(n, found, StringComparer.OrdinalIgnoreCase));
            Assert.DoesNotContain("DOTNET_NOLOGO", found, StringComparer.OrdinalIgnoreCase);
        }
        finally
        {
            foreach (var n in names) Environment.SetEnvironmentVariable(n, null);
            Environment.SetEnvironmentVariable("DOTNET_NOLOGO", null);
        }
    }
}
