using System.Collections.Immutable;
using System.Globalization;
using System.Text;
using NetAuditor.Core;
using NetAuditor.Core.Changes;
using NetAuditor.Core.Export;
using NetAuditor.Core.Firewall;
using NetAuditor.Core.Planning;

namespace NetAuditor.Scripting;

/// <summary>An existing rule on the target that would weaken the exported ruleset (identified by its rule Name).</summary>
public sealed record WeakeningRule(string Name, string DisplayName, string Reason);

/// <summary>What the standalone export script contains (prompt §9).</summary>
public sealed record ExportRequest
{
    /// <summary>32 lowercase hex characters. -Remove removes only rules carrying this ID.</summary>
    public required string ExportId { get; init; }
    public required string Title { get; init; }
    public ImmutableArray<RuleDraft> Rules { get; init; } = [];
    public ImmutableArray<WeakeningRule> WeakeningRules { get; init; } = [];
    /// <summary>
    /// Existing local rules the script switches off unconditionally (the user chose this in the rules builder).
    /// They are disabled, never deleted, only in the local store, and -Remove enables them again.
    /// </summary>
    public ImmutableArray<WeakeningRule> DisableRules { get; init; } = [];
    /// <summary>Profiles whose default outbound action the script sets to Block. Off (None) by default.</summary>
    public FirewallProfiles DefaultDenyOutbound { get; init; }
    /// <summary>Profiles whose default inbound action the script sets to Block. Off (None) by default.</summary>
    public FirewallProfiles DefaultDenyInbound { get; init; }
    public int RollbackMinutes { get; init; } = 10;
    public DateTime CreatedUtc { get; init; } = DateTime.UtcNow;
}

/// <summary>
/// Writes PowerShell for Windows PowerShell 5.1 and PowerShell 7 using only the built-in NetSecurity
/// and ScheduledTasks modules. Every value goes through <see cref="PsEscaper"/>; nothing is concatenated
/// into code unescaped. Save the result with <see cref="FileEncoding"/> (UTF-8 with BOM, which 5.1 needs
/// to read non-ASCII text correctly).
/// </summary>
public static class PowerShellWriter
{
    public static readonly Encoding FileEncoding = new UTF8Encoding(encoderShouldEmitUTF8Identifier: true);

    private const string Store = "-PolicyStore PersistentStore";

    /// <summary>The marker that ties a rule to one export, for -Remove.</summary>
    public static string ExportMarker(string exportId) => $"[{ProductInfo.Name} export={exportId}]";

    /// <summary>One <c>New-NetFirewallRule</c> command for a draft, every condition named explicitly.</summary>
    public static string NewRuleCommand(RuleDraft d, string? extraDescription = null)
    {
        ArgumentNullException.ThrowIfNull(d);
        string description = OneLine(d.FullDescription + (extraDescription is null ? "" : " " + extraDescription));
        // The text as written decides when the rule is removed, so check that and not only the draft.
        if (RuleDraft.ExpiryFromDescription(description) != d.ExpiresUtc)
            throw new ArgumentException($"{d.DisplayName}: the description does not say when the rule ends as intended.", nameof(d));
        var sb = new StringBuilder("New-NetFirewallRule");
        void Arg(string name, string value) => sb.Append(" -").Append(name).Append(' ').Append(PsEscaper.SingleQuoted(value));
        void List(string name, ImmutableArray<string> values) { if (!values.IsDefaultOrEmpty) sb.Append(" -").Append(name).Append(' ').Append(PsEscaper.Array(values)); }

        Arg("Name", d.RuleName);
        Arg("DisplayName", OneLine(d.DisplayName));
        Arg("Description", description);
        Arg("Group", ProductInfo.FirewallRuleGroup);
        Arg("Direction", d.Direction.ToString());
        Arg("Action", d.Action.ToString());
        Arg("Enabled", d.Enabled ? "True" : "False");
        Arg("Profile", ProfileText(d.Profiles));
        if (!string.IsNullOrEmpty(d.Program)) Arg("Program", d.Program);
        if (!string.IsNullOrEmpty(d.Service)) Arg("Service", d.Service);
        if (!string.IsNullOrEmpty(d.PackageSid)) Arg("Package", d.PackageSid);
        if (!string.IsNullOrEmpty(d.PolicyAppId)) Arg("PolicyAppId", d.PolicyAppId);
        Arg("Protocol", ProtocolText(d.Protocol));
        List("LocalPort", d.LocalPorts);
        List("RemotePort", d.RemotePorts);
        List("LocalAddress", d.LocalAddresses);
        List("RemoteAddress", d.RemoteAddresses);
        List("IcmpType", d.IcmpTypes);
        if (d.InterfaceTypes != InterfaceTypes.Any) Arg("InterfaceType", d.InterfaceTypes.ToString());
        return sb.ToString();
    }

    public static string ProfileText(FirewallProfiles profiles) =>
        (profiles & FirewallProfiles.All) == FirewallProfiles.All ? "Any"
        : string.Join(", ", new[] { FirewallProfiles.Domain, FirewallProfiles.Private, FirewallProfiles.Public }.Where(p => profiles.HasFlag(p)));

    private static string ProtocolText(string protocol) => IpProtocol.Parse(protocol).ToString();

    /// <summary>Descriptions and names become one line: Windows shows them on one line, and a line break would hide text in the review.</summary>
    private static string OneLine(string text) => string.Join(' ', text.Split((char[])['\r', '\n', '\u2028', '\u2029', '\u0085'], StringSplitOptions.RemoveEmptyEntries)).Trim();

    private static string Num(int value) => value.ToString(CultureInfo.InvariantCulture);

    // ---------------------------------------------------------------- shared script parts

    /// <summary>
    /// First lines of every script: modules load only from the PowerShell and System32 folders, never from
    /// a per-user module path (a standard user could otherwise plant a NetSecurity module that runs with
    /// administrator rights), and nothing loads automatically.
    /// </summary>
    /// <summary>Pins the module path to the system folders and imports the modules the scripts use by absolute path.</summary>
    internal const string SafeModules = """
        $SystemModules = [IO.Path]::Combine([Environment]::SystemDirectory, 'WindowsPowerShell', 'v1.0', 'Modules')
        $env:PSModulePath = [IO.Path]::Combine($PSHOME, 'Modules') + ';' + $SystemModules
        $PSModuleAutoLoadingPreference = 'None'
        foreach ($m in 'Microsoft.PowerShell.Management', 'Microsoft.PowerShell.Utility', 'Microsoft.PowerShell.Security') {
            Import-Module ([IO.Path]::Combine($PSHOME, 'Modules', $m)) -ErrorAction Stop
        }
        foreach ($m in 'NetSecurity', 'ScheduledTasks') { Import-Module ([IO.Path]::Combine($SystemModules, $m)) -ErrorAction Stop }
        """;


    /// <summary>
    /// Functions every generated script uses: an admin-only state folder (refuses reparse points and
    /// folders owned by anyone but SYSTEM or Administrators), and the absolute path to netsh.exe.
    /// </summary>
    private static void Prelude(StringBuilder sb)
    {
        sb.AppendLine("""
            Set-StrictMode -Version 2.0
            $ErrorActionPreference = 'Stop'
            """);
        sb.AppendLine(SafeModules);
        sb.AppendLine("""
            $Netsh = Join-Path ([Environment]::SystemDirectory) 'netsh.exe'
            $AdminSids = @('S-1-5-18', 'S-1-5-32-544')   # SYSTEM, Administrators

            # Creates (or checks) a folder only SYSTEM and Administrators can change. A folder that already
            # exists must be owned by one of them and must not be a link: otherwise someone else could have
            # prepared it to swap the backup or the rollback script.
            function Initialize-AdminFolder([string]$Path) {
                if (Test-Path -LiteralPath $Path) {
                    $item = Get-Item -LiteralPath $Path -Force
                    if (-not $item.PSIsContainer -or ($item.Attributes -band [IO.FileAttributes]::ReparsePoint)) {
                        throw "$Path is not a plain folder. Remove it and run the script again."
                    }
                    $owner = (Get-Acl -LiteralPath $Path).GetOwner([Security.Principal.SecurityIdentifier]).Value
                    if ($AdminSids -notcontains $owner) { throw "$Path is owned by $owner, not by SYSTEM or Administrators. Remove it and run the script again." }
                } else {
                    New-Item -ItemType Directory -Path $Path | Out-Null
                }
                $acl = New-Object Security.AccessControl.DirectorySecurity
                $acl.SetAccessRuleProtection($true, $false)
                foreach ($sid in $AdminSids) {
                    $id = New-Object Security.Principal.SecurityIdentifier $sid
                    $acl.AddAccessRule((New-Object Security.AccessControl.FileSystemAccessRule($id, 'FullControl', 'ContainerInherit, ObjectInherit', 'None', 'Allow')))
                }
                $acl.SetOwner((New-Object Security.Principal.SecurityIdentifier 'S-1-5-32-544'))
                Set-Acl -LiteralPath $Path -AclObject $acl
            }

            # Every level below ProgramData is secured, so no other user can rename a folder in the chain.
            """);
        // The known folder, not $env:ProgramData: an elevated process inherits the user's environment, which the user can change.
        sb.Append("$StateRoot = Join-Path ([Environment]::GetFolderPath([Environment+SpecialFolder]::CommonApplicationData)) ").AppendLine(PsEscaper.SingleQuoted(ProductInfo.Name));
        sb.AppendLine("""
            function Initialize-StateFolder([string]$Name) {
                Initialize-AdminFolder $StateRoot
                $path = Join-Path $StateRoot $Name
                Initialize-AdminFolder $path
                return $path
            }

            # Rule names are matched exactly: -Name accepts wildcards, and a rule name is attacker-controlled text.
            function Get-LocalRuleExact([string]$Name) {
                return @(Get-NetFirewallRule -PolicyStore PersistentStore | Where-Object { $_.Name -ceq $Name })
            }

            function Backup-FirewallPolicy([string]$Folder, [string]$Id) {
                $file = Join-Path $Folder ('{0}-{1}.wfw' -f (Get-Date -Format 'yyyyMMdd-HHmmss'), $Id.Substring(0, 8))
                & $Netsh advfirewall export $file | Out-Null
                if ($LASTEXITCODE -ne 0 -or -not (Test-Path -LiteralPath $file)) { throw "The firewall backup failed (netsh exit code $LASTEXITCODE). Nothing was changed." }
                return $file
            }
            """);
    }

    /// <summary>
    /// Registers a one-time SYSTEM task that imports the backup after the given minutes. It runs after a
    /// restart (StartWhenAvailable), without network, and whether or not any app is running. The script
    /// refuses to continue when the task cannot be registered.
    /// </summary>
    private static void RollbackFunctions(StringBuilder sb)
    {
        string taskPath = PsEscaper.SingleQuoted($"\\{ProductInfo.Name}\\");
        sb.AppendLine(CultureInfo.InvariantCulture, $$"""
            $RollbackTaskPath = {{taskPath}}

            function Register-FirewallRollback([string]$TaskName, [string]$BackupFile, [int]$Minutes) {
                $action = New-ScheduledTaskAction -Execute $Netsh -Argument ('advfirewall import "{0}"' -f $BackupFile)
                $trigger = New-ScheduledTaskTrigger -Once -At (Get-Date).AddMinutes($Minutes)
                $principal = New-ScheduledTaskPrincipal -UserId 'S-1-5-18' -LogonType ServiceAccount -RunLevel Highest
                $settings = New-ScheduledTaskSettingsSet -StartWhenAvailable -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -ExecutionTimeLimit (New-TimeSpan -Minutes 5)
                Register-ScheduledTask -TaskName $TaskName -TaskPath $RollbackTaskPath -Action $action -Trigger $trigger -Principal $principal -Settings $settings -Force | Out-Null
                if (-not (Get-ScheduledTask -TaskName $TaskName -TaskPath $RollbackTaskPath -ErrorAction SilentlyContinue)) {
                    throw 'The rollback task could not be registered. Nothing further was changed.'
                }
            }

            # 'Pending' = registered and not yet run; 'Ran' = it already restored the backup; 'None' = no task.
            function Get-FirewallRollbackState([string]$TaskName) {
                $task = Get-ScheduledTask -TaskName $TaskName -TaskPath $RollbackTaskPath -ErrorAction SilentlyContinue
                if (-not $task) { return 'None' }
                $info = Get-ScheduledTaskInfo -TaskName $TaskName -TaskPath $RollbackTaskPath
                # A task that never ran reports a last run time in 1999.
                if ($info.LastRunTime -and $info.LastRunTime.Year -ge 2000) { return 'Ran' }
                return 'Pending'
            }

            function Unregister-FirewallRollback([string]$TaskName) {
                Unregister-ScheduledTask -TaskName $TaskName -TaskPath $RollbackTaskPath -Confirm:$false -ErrorAction SilentlyContinue
            }
            """);
    }

    // ---------------------------------------------------------------- temporary rules

    /// <summary>One script for every temporary rule; it is not specific to a rule, so it can stay in the scripts folder.</summary>
    public const string ExpiryScriptFileName = "Expire-TemporaryRules.ps1";

    public static string ExpiryTaskName(string ruleId) =>
        RuleDraft.IsValidId(ruleId) ? "Expire-" + ruleId : throw new ArgumentException("Not a rule ID.", nameof(ruleId));

    /// <summary>
    /// Removes local rules that this app created and marked with a time that has passed; nothing else. The time is
    /// read from the rule itself, so a task started too early (clock or time-zone change) removes nothing and tries
    /// again an hour later. A task ends itself only when no marked rule needs it and no automatic rollback is pending,
    /// because importing a backup can bring a rule back. The three hours protect a task whose rule is being created.
    /// </summary>
    public static string ExpiryScript()
    {
        var sb = new StringBuilder();
        sb.AppendLine("#Requires -RunAsAdministrator");
        sb.AppendLine("Set-StrictMode -Version 2.0");
        sb.AppendLine("$ErrorActionPreference = 'Stop'");
        sb.AppendLine(SafeModules);
        sb.Append("$RuleGroup = ").AppendLine(PsEscaper.SingleQuoted(ProductInfo.FirewallRuleGroup));
        sb.Append("$Product = ").AppendLine(PsEscaper.SingleQuoted(ProductInfo.Name));
        sb.AppendLine("""
            $Now = [DateTime]::UtcNow
            $Invariant = [Globalization.CultureInfo]::InvariantCulture
            $Styles = [Globalization.DateTimeStyles]'AssumeUniversal, AdjustToUniversal'
            $Failed = $false
            # Read before the rules: a rollback that runs in between brings rules back that this list would miss.
            $RollbackPending = $false
            foreach ($task in @(Get-ScheduledTask -TaskPath "\$Product\" -ErrorAction SilentlyContinue)) {
                if ($task.TaskName -cnotlike 'Rollback-*') { continue }
                $info = Get-ScheduledTaskInfo -TaskName $task.TaskName -TaskPath $task.TaskPath
                # A task that never ran reports a last run time in 1999.
                if (-not $info.LastRunTime -or $info.LastRunTime.Year -lt 2000) { $RollbackPending = $true }
            }
            $Needed = @{}
            foreach ($rule in @(Get-NetFirewallRule -PolicyStore PersistentStore)) {
                # All three must agree that this app made the rule: its group, its exact name and the marker with the same ID.
                if ($rule.Group -cne $RuleGroup -or $rule.Name -cnotmatch ('^' + $Product + '-([0-9a-f]{32})$')) { continue }
                $id = $Matches[1]
                if (-not $rule.Description -or $rule.Description -cnotmatch ('\[expires ([0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2})Z\] \[' + $Product + ' id=' + $id + '\]')) { continue }
                $end = [DateTime]::MinValue
                if (-not [DateTime]::TryParseExact($Matches[1], "yyyy-MM-dd'T'HH:mm", $Invariant, $Styles, [ref]$end)) { continue }
                if ($end -gt $Now) { $Needed[$id] = $true; continue }
                # One rule that cannot be removed must not keep the others.
                try { $rule | Remove-NetFirewallRule; Write-Output "REMOVED $($rule.Name)" }
                catch { $Failed = $true; $Needed[$id] = $true; Write-Output "FAILED $($rule.Name): $($_.Exception.Message)" }
            }
            foreach ($task in @(Get-ScheduledTask -TaskPath "\$Product\" -ErrorAction SilentlyContinue)) {
                if ($RollbackPending -or $task.TaskName -cnotmatch '^Expire-([0-9a-f]{32})$' -or $Needed.ContainsKey($Matches[1])) { continue }
                $recent = @($task.Triggers | Where-Object { [DateTime]::Parse($_.StartBoundary, $Invariant, $Styles).AddHours(3) -gt $Now })
                if ($recent.Count -gt 0) { continue }
                Unregister-ScheduledTask -TaskName $task.TaskName -TaskPath $task.TaskPath -Confirm:$false
            }
            if ($Failed) { exit 1 }
            Write-Output 'DONE'
            """);
        return sb.ToString();
    }

    /// <summary>
    /// Registers the SYSTEM task that ends one temporary rule: at its time, then hourly until the script ends it.
    /// An update gives both the old and the new time, since the change may fail or be rolled back; the script reads
    /// the time from the rule, so an extra start does no harm.
    /// It changes no rule itself; RuleHelper runs it before creating the rule and refuses the change if it fails.
    /// </summary>
    public static string RegisterExpiryScript(string ruleId, IReadOnlyCollection<DateTime> timesUtc, string scriptFile)
    {
        ArgumentNullException.ThrowIfNull(scriptFile);
        ArgumentNullException.ThrowIfNull(timesUtc);
        if (scriptFile.Contains('"', StringComparison.Ordinal)) throw new ArgumentException("The script path cannot contain quotes.", nameof(scriptFile));
        if (timesUtc.Count == 0 || timesUtc.Any(t => t.Kind != DateTimeKind.Utc)) throw new ArgumentException("Give at least one time, in UTC.", nameof(timesUtc));
        var sb = new StringBuilder();
        sb.AppendLine("#Requires -RunAsAdministrator");
        sb.AppendLine("Set-StrictMode -Version 2.0");
        sb.AppendLine("$ErrorActionPreference = 'Stop'");
        sb.AppendLine(SafeModules);
        sb.Append("$TaskName = ").AppendLine(PsEscaper.SingleQuoted(ExpiryTaskName(ruleId)));
        sb.Append("$TaskPath = ").AppendLine(PsEscaper.SingleQuoted($"\\{ProductInfo.Name}\\"));
        sb.Append("$ScriptFile = ").AppendLine(PsEscaper.SingleQuoted(scriptFile));
        // The trailing Z makes the task run at that moment whatever the time zone is by then.
        sb.Append("$Starts = @(").AppendJoin(", ", timesUtc.Distinct().Order().Select(t => PsEscaper.SingleQuoted(t.AddMinutes(1).ToString("yyyy-MM-dd'T'HH:mm:ss'Z'", CultureInfo.InvariantCulture)))).AppendLine(")");
        sb.AppendLine("""
            $shell = [IO.Path]::Combine([Environment]::SystemDirectory, 'WindowsPowerShell', 'v1.0', 'powershell.exe')
            $action = New-ScheduledTaskAction -Execute $shell -Argument ('-NoProfile -NonInteractive -ExecutionPolicy Bypass -File "{0}"' -f $ScriptFile)
            $triggers = @(foreach ($start in $Starts) {
                $trigger = New-ScheduledTaskTrigger -Once -At (Get-Date) -RepetitionInterval (New-TimeSpan -Hours 1)
                $trigger.StartBoundary = $start
                $trigger
            })
            $principal = New-ScheduledTaskPrincipal -UserId 'S-1-5-18' -LogonType ServiceAccount -RunLevel Highest
            $settings = New-ScheduledTaskSettingsSet -StartWhenAvailable -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -ExecutionTimeLimit (New-TimeSpan -Minutes 5)
            Register-ScheduledTask -TaskName $TaskName -TaskPath $TaskPath -Action $action -Trigger $triggers -Principal $principal -Settings $settings -Force | Out-Null
            if (-not (Get-ScheduledTask -TaskName $TaskName -TaskPath $TaskPath -ErrorAction SilentlyContinue)) {
                throw 'The task that ends the temporary rule could not be registered.'
            }
            Write-Output 'DONE'
            """);
        return sb.ToString();
    }

    /// <summary>Removes the task of a temporary rule that was never created.</summary>
    public static string UnregisterExpiryScript(string ruleId)
    {
        var sb = new StringBuilder();
        sb.AppendLine("#Requires -RunAsAdministrator");
        sb.AppendLine("Set-StrictMode -Version 2.0");
        sb.AppendLine("$ErrorActionPreference = 'Stop'");
        sb.AppendLine(SafeModules);
        sb.Append("Unregister-ScheduledTask -TaskName ").Append(PsEscaper.SingleQuoted(ExpiryTaskName(ruleId))).Append(" -TaskPath ")
          .Append(PsEscaper.SingleQuoted($"\\{ProductInfo.Name}\\")).AppendLine(" -Confirm:$false -ErrorAction SilentlyContinue");
        sb.AppendLine("Write-Output 'DONE'");
        return sb.ToString();
    }

    // ---------------------------------------------------------------- standalone export (§9)

    // Part of -Remove: restores the defaults this export changed (outbound only; inbound never back to Allow).
    private const string RemoveDefaultsPart = """
                foreach ($d in @($state.Defaults)) {
                    if ($d.Direction -eq 'Inbound' -and $d.Previous -eq 'Allow') {
                        Write-Warning ("The inbound default of the {0} profile was Allow before. This script never sets inbound to Allow; restore the backup {1} with 'netsh advfirewall import' if that is really wanted." -f $d.Profile, $state.Backup)
                        continue
                    }
                    if ($Cmdlet.ShouldProcess($d.Profile, ('Restore the {0} default to {1}' -f $d.Direction, $d.Previous))) {
                        if ($d.Direction -eq 'Outbound') { Set-NetFirewallProfile -Profile $d.Profile -PolicyStore PersistentStore -DefaultOutboundAction $d.Previous }
                        else { Set-NetFirewallProfile -Profile $d.Profile -PolicyStore PersistentStore -DefaultInboundAction $d.Previous }
                    } else { $Incomplete = $true }
                }
                # A rollback still pending would later import the old backup and undo whatever changed after -Remove.
                if ((Get-FirewallRollbackState $RollbackTask) -ne 'None' -and $Cmdlet.ShouldProcess($RollbackTask, 'Cancel the timed rollback')) {
                    Unregister-FirewallRollback $RollbackTask
                }
            """ + "\n";

    public static string StandaloneExport(ExportRequest r)
    {
        ArgumentNullException.ThrowIfNull(r);
        if (!RuleDraft.IsValidId(r.ExportId)) throw new ArgumentException("The export ID must be 32 lowercase hex characters.", nameof(r));
        var problems = r.Rules.SelectMany(d => RuleDraftValidator.Validate(d).Where(p => p.IsError).Select(p => $"{d.DisplayName}: {p.Text}")).ToList();
        // Only RuleHelper registers the task that ends a temporary rule: exported, the rule would stay for good.
        problems.AddRange(r.Rules.Where(d => d.ExpiresUtc is not null).Select(d => $"{d.DisplayName}: a temporary rule can only be applied with RuleHelper, not exported."));
        if (problems.Count > 0) throw new ArgumentException("The ruleset contains invalid rules:\n" + string.Join("\n", problems), nameof(r));

        bool defaults = r.DefaultDenyOutbound != FirewallProfiles.None || r.DefaultDenyInbound != FirewallProfiles.None;
        string marker = ExportMarker(r.ExportId);
        string task = $"Rollback-{r.ExportId[..8]}";
        var sb = new StringBuilder();

        sb.AppendLine("#Requires -RunAsAdministrator");
        sb.AppendLine("#Requires -Version 5.1");
        sb.AppendLine("<#");
        sb.AppendLine(".SYNOPSIS");
        sb.Append("    ").AppendLine(PsEscaper.Comment($"{r.Title}: Windows Firewall rules exported by {ProductInfo.Name}."));
        sb.AppendLine(".DESCRIPTION");
        sb.Append("    Export ").Append(r.ExportId).Append(", created ").Append(r.CreatedUtc.ToString("yyyy-MM-dd HH:mm 'UTC'", CultureInfo.InvariantCulture)).AppendLine(".");
        sb.Append("    Creates ").Append(Num(r.Rules.Length)).AppendLine(" rule(s) in the local firewall policy, after backing up the current policy.");
        sb.AppendLine("    Rules that already exist are skipped, so the script can run again safely.");
        if (defaults)
        {
            sb.AppendLine("    ALSO CHANGES PROFILE DEFAULTS (selected separately):");
            if (r.DefaultDenyOutbound != FirewallProfiles.None) sb.Append("      default outbound action Block on: ").AppendLine(ProfileText(r.DefaultDenyOutbound));
            if (r.DefaultDenyInbound != FirewallProfiles.None) sb.Append("      default inbound action Block on: ").AppendLine(ProfileText(r.DefaultDenyInbound));
            sb.Append("    The defaults are applied last, after a rollback task is registered that restores the backup after ")
              .Append(Num(r.RollbackMinutes)).AppendLine(" minutes.");
            sb.AppendLine("    Run the script again with -ConfirmWorking once everything works, to cancel the rollback.");
        }
        sb.AppendLine(".PARAMETER Remove");
        sb.AppendLine("    Removes only the rules of this export, enables again the rules this export disabled, and restores the outbound defaults it changed.");
        sb.AppendLine(".PARAMETER DisableWeakeningRules");
        sb.AppendLine("    Disables the existing allow rules listed below that would weaken this ruleset. Off unless given.");
        if (defaults)
        {
            sb.AppendLine(".PARAMETER ConfirmWorking");
            sb.AppendLine("    Cancels the timed rollback after the defaults were changed and everything was checked.");
        }
        sb.AppendLine(".NOTES");
        sb.AppendLine("    Rules in this export:");
        int n = 0;
        foreach (var d in r.Rules) sb.Append("      ").Append(Num(++n)).Append(". ").AppendLine(PsEscaper.Comment(ChangeDescriber.Summary(d)));
        if (!r.WeakeningRules.IsEmpty)
        {
            sb.AppendLine("    Existing rules that would weaken this ruleset (disabled only with -DisableWeakeningRules):");
            foreach (var w in r.WeakeningRules) sb.Append("      - ").AppendLine(PsEscaper.Comment($"{w.DisplayName} ({w.Name}): {w.Reason}"));
        }
        if (!r.DisableRules.IsEmpty)
        {
            sb.AppendLine("    Existing local rules this export turns off (disabled, not deleted; -Remove enables them again):");
            foreach (var w in r.DisableRules) sb.Append("      - ").AppendLine(PsEscaper.Comment($"{w.DisplayName} ({w.Name}): {w.Reason}"));
        }
        sb.AppendLine("#>");
        sb.Append("[CmdletBinding(SupportsShouldProcess = $true, ConfirmImpact = 'Medium')]\nparam(\n    [switch]$Remove,\n    [switch]$DisableWeakeningRules");
        if (defaults) sb.Append(",\n    [switch]$ConfirmWorking");
        sb.AppendLine("\n)");
        sb.AppendLine();
        Prelude(sb);
        if (defaults) RollbackFunctions(sb);

        sb.Append("$ExportId = ").AppendLine(PsEscaper.SingleQuoted(r.ExportId));
        sb.Append("$ExportMarker = ").AppendLine(PsEscaper.SingleQuoted(marker));
        sb.Append("$RuleGroup = ").AppendLine(PsEscaper.SingleQuoted(ProductInfo.FirewallRuleGroup));
        sb.Append("$RollbackTask = ").AppendLine(PsEscaper.SingleQuoted(task));
        sb.Append("$WeakeningRules = ").AppendLine(PsEscaper.Array(r.WeakeningRules.Select(w => w.Name)));
        sb.Append("$DisableRules = ").AppendLine(PsEscaper.Array(r.DisableRules.Select(w => w.Name)));
        sb.Append("$ExportRules = ").AppendLine(PsEscaper.Array(r.Rules.Select(d => d.RuleName)));
        sb.AppendLine("""
            # This export's rules that are not in the local store and enabled right now: failed, declined under -Confirm,
            # or skipped because a rule of that name already existed but is switched off. Existing rules are turned off and
            # defaults set to Block only when none is missing. Under -WhatIf nothing is created, so nothing counts as missing.
            function Get-MissingExportRules {
                if ($WhatIfPreference) { return }
                $enabled = @(Get-NetFirewallRule -PolicyStore PersistentStore -ErrorAction SilentlyContinue | Where-Object { [string]$_.Enabled -eq 'True' } | ForEach-Object { $_.Name })
                $ExportRules | Where-Object { $enabled -cnotcontains $_ }
            }
            """);
        sb.Append("$Cmdlet = $PSCmdlet\n");
        sb.AppendLine("""
            $Created = New-Object Collections.Generic.List[string]
            $Skipped = New-Object Collections.Generic.List[string]
            $Failed  = New-Object Collections.Generic.List[string]
            $StateFile = $null
            $DefaultsSkipped = $false
            $DisableSkipped = $false

            function Get-ExportState {
                if (-not $script:StateFile -or -not (Test-Path -LiteralPath $script:StateFile)) {
                    return [pscustomobject]@{ DisabledRules = @(); Defaults = @(); Backup = $null }
                }
                return Get-Content -LiteralPath $script:StateFile -Raw | ConvertFrom-Json
            }

            function Save-ExportState($State) {
                $State | ConvertTo-Json -Depth 4 | Set-Content -LiteralPath $script:StateFile -Encoding UTF8
            }

            # Records the rule before switching it off, so that -Remove can switch it on again even if the script
            # stops half-way. Called only after ShouldProcess, so never under -WhatIf.
            function Disable-RecordedRule($Rule) {
                $state = Get-ExportState
                $names = @(@($state.DisabledRules) | Where-Object { $_ } | ForEach-Object { [string]$_ })
                if ($names -cnotcontains $Rule.Name) {
                    $state.DisabledRules = @($names + [string]$Rule.Name)
                    Save-ExportState $state
                }
                $Rule | Disable-NetFirewallRule
            }
            """);

        if (defaults)
        {
            sb.Append("$Defaults = @(");
            var items = new List<string>();
            foreach (var p in new[] { FirewallProfiles.Domain, FirewallProfiles.Private, FirewallProfiles.Public })
            {
                if (r.DefaultDenyOutbound.HasFlag(p)) items.Add($"@{{ Profile = {PsEscaper.SingleQuoted(p.ToString())}; Direction = 'Outbound' }}");
                if (r.DefaultDenyInbound.HasFlag(p)) items.Add($"@{{ Profile = {PsEscaper.SingleQuoted(p.ToString())}; Direction = 'Inbound' }}");
            }
            sb.Append(string.Join(", ", items)).AppendLine(")");
            sb.Append("$RollbackMinutes = ").AppendLine(Num(r.RollbackMinutes));
            sb.AppendLine("""
                function Test-DefaultsApplied {
                    foreach ($d in $Defaults) {
                        $p = Get-NetFirewallProfile -Profile $d.Profile -PolicyStore PersistentStore
                        $value = if ($d.Direction -eq 'Outbound') { [string]$p.DefaultOutboundAction } else { [string]$p.DefaultInboundAction }
                        if ($value -ne 'Block') { return $false }
                    }
                    return $true
                }

                # ---- -ConfirmWorking: cancel the timed rollback, only while it is pending and the defaults are in place.
                if ($ConfirmWorking) {
                    switch (Get-FirewallRollbackState $RollbackTask) {
                        'None' { Write-Warning 'There is no pending rollback for this export. Nothing to confirm.'; exit 1 }
                        'Ran'  {
                            Unregister-FirewallRollback $RollbackTask
                            Write-Warning 'The rollback already ran: the previous firewall configuration was restored. Run the script again to retry.'
                            exit 1
                        }
                    }
                    if (-not (Test-DefaultsApplied)) {
                        Write-Warning 'The profile defaults are not Block, so there is nothing to keep. The rollback stays registered.'
                        exit 1
                    }
                    if ($Cmdlet.ShouldProcess($RollbackTask, 'Cancel the timed rollback')) {
                        Unregister-FirewallRollback $RollbackTask
                        Write-Host 'The rollback was cancelled. The new firewall configuration stays.'
                    }
                    return
                }
                """);
        }

        // -Remove
        sb.AppendLine("""
            # ---- -Remove: only this export's rules, identified by the export marker in the description.
            if ($Remove) {
                if (-not $WhatIfPreference) { $StateFile = Join-Path (Initialize-StateFolder 'exports') ($ExportId + '.json') }
                $state = Get-ExportState
                $Incomplete = $false   # something was declined or failed: the record is kept, so -Remove can run again
                $ours = @(Get-NetFirewallRule -Group $RuleGroup -PolicyStore PersistentStore -ErrorAction SilentlyContinue |
                          Where-Object { $_.Description -and $_.Description.Contains($ExportMarker) })
                foreach ($rule in $ours) {
                    if ($Cmdlet.ShouldProcess($rule.DisplayName, 'Remove firewall rule')) {
                        try { $rule | Remove-NetFirewallRule; $Created.Add($rule.DisplayName) }
                        catch { $Failed.Add($rule.DisplayName); Write-Warning ("Could not remove {0}: {1}" -f $rule.DisplayName, $_) }
                    } else { $Incomplete = $true }
                }
                foreach ($name in @($state.DisabledRules)) {
                    if ($Cmdlet.ShouldProcess($name, 'Enable the rule this export disabled')) {
                        try { Get-LocalRuleExact $name | Enable-NetFirewallRule }
                        catch { $Failed.Add($name); Write-Warning ("Could not enable {0}: {1}" -f $name, $_) }
                    } else { $Incomplete = $true }
                }
            """);
        if (defaults) sb.Append(RemoveDefaultsPart);
        sb.AppendLine("""
                Write-Host ("Removed: {0}   Failed: {1}" -f $Created.Count, $Failed.Count)
                if ($WhatIfPreference) { return }
                if ($Failed.Count -gt 0 -or $Incomplete) {
                    Write-Warning 'Not everything was undone. The record of this export is kept: run the script with -Remove again.'
                    exit 1
                }
                if ($StateFile -and (Test-Path -LiteralPath $StateFile)) { Remove-Item -LiteralPath $StateFile }
                return
            }
            """);

        // Local rules ignored?
        var profilesUsed = r.Rules.Aggregate(FirewallProfiles.None, (a, d) => a | d.Profiles) | r.DefaultDenyOutbound | r.DefaultDenyInbound;
        sb.Append("# ---- Stop if central policy makes Windows ignore local rules on the profiles this export uses.\n$UsedProfiles = ")
          .AppendLine(PsEscaper.Array(new[] { FirewallProfiles.Domain, FirewallProfiles.Private, FirewallProfiles.Public }.Where(p => profilesUsed.HasFlag(p)).Select(p => p.ToString())));
        sb.AppendLine("""
            $ignored = @(Get-NetFirewallProfile -PolicyStore ActiveStore | Where-Object { $UsedProfiles -contains [string]$_.Name -and [string]$_.AllowLocalFirewallRules -eq 'False' })
            if ($ignored.Count -gt 0) {
                throw ("Central policy (Group Policy or MDM) tells Windows to ignore local firewall rules on: {0}. Rules created by this script would have no effect. Use the Group Policy or Intune export instead." -f (($ignored | ForEach-Object { $_.Name }) -join ', '))
            }

            # ---- Back up the current policy first.
            $Backup = $null
            if (-not $WhatIfPreference) {
                $StateFile = Join-Path (Initialize-StateFolder 'exports') ($ExportId + '.json')
                $Backup = Backup-FirewallPolicy (Initialize-StateFolder 'backups') $ExportId
                Write-Host "Backup of the current firewall policy: $Backup"
            }

            function Test-RuleTarget([string]$Program, [string]$Service, [string]$DisplayName) {
                if ($Program -and $Program -ne 'System') {
                    $expanded = [Environment]::ExpandEnvironmentVariables($Program)
                    if (-not (Test-Path -LiteralPath $expanded)) { Write-Warning ("{0}: the program {1} does not exist on this computer. The rule is created anyway." -f $DisplayName, $expanded) }
                }
                if ($Service -and -not (Get-Service -Name $Service -ErrorAction SilentlyContinue)) {
                    Write-Warning ("{0}: the service {1} does not exist on this computer. The rule is created anyway." -f $DisplayName, $Service)
                }
            }

            function Add-ExportRule([string]$Name, [string]$DisplayName, [string]$Program, [string]$Service, [scriptblock]$Create) {
                if (Get-NetFirewallRule -Name $Name -PolicyStore PersistentStore -ErrorAction SilentlyContinue) {
                    $Skipped.Add($DisplayName); return
                }
                Test-RuleTarget $Program $Service $DisplayName
                if ($Cmdlet.ShouldProcess($DisplayName, 'Create firewall rule')) {
                    try { & $Create | Out-Null; $Created.Add($DisplayName) }
                    catch { $Failed.Add($DisplayName); Write-Warning ("Could not create {0}: {1}" -f $DisplayName, $_) }
                }
            }

            """);

        n = 0;
        foreach (var d in r.Rules)
        {
            n++;
            sb.Append("# ---- Rule ").Append(Num(n)).Append(" of ").Append(Num(r.Rules.Length)).Append(": ").AppendLine(PsEscaper.Comment(d.DisplayName));
            sb.Append("# What: ").AppendLine(PsEscaper.Comment(ChangeDescriber.Summary(d)));
            if (!string.IsNullOrWhiteSpace(d.Description)) sb.Append("# Why:  ").AppendLine(PsEscaper.Comment(d.Description));
            sb.Append("Add-ExportRule -Name ").Append(PsEscaper.SingleQuoted(d.RuleName))
              .Append(" -DisplayName ").Append(PsEscaper.SingleQuoted(OneLine(d.DisplayName)))
              .Append(" -Program ").Append(PsEscaper.SingleQuoted(d.Program ?? ""))
              .Append(" -Service ").Append(PsEscaper.SingleQuoted(d.Service ?? ""))
              .AppendLine(" -Create {");
            sb.Append("    ").Append(NewRuleCommand(d, marker)).Append(' ').AppendLine(Store);
            sb.AppendLine("}");
            sb.AppendLine();
        }

        // Weakening rules.
        sb.AppendLine("""
            # ---- Existing allow rules that would weaken this ruleset.
            $weak = @(Get-NetFirewallRule -PolicyStore PersistentStore | Where-Object { $WeakeningRules -ccontains $_.Name -and [string]$_.Enabled -eq 'True' })
            if ($weak.Count -gt 0) {
                Write-Host 'These enabled rules would weaken the ruleset:'
                $weak | ForEach-Object { Write-Host ('  - {0} ({1})' -f $_.DisplayName, $_.Name) }
                if ($DisableWeakeningRules) {
                    foreach ($rule in $weak) {
                        if ($Cmdlet.ShouldProcess($rule.DisplayName, 'Disable firewall rule')) {
                            try { Disable-RecordedRule $rule }
                            catch { $Failed.Add($rule.DisplayName); Write-Warning ("Could not disable {0}: {1}" -f $rule.DisplayName, $_) }
                        }
                    }
                } else {
                    Write-Host 'They were left enabled. Run again with -DisableWeakeningRules to disable them (-Remove enables them again).'
                }
            }

            """);

        if (!r.DisableRules.IsEmpty)
        {
            sb.AppendLine("""
                # ---- Existing local rules this export turns off. Local store only: Group Policy and MDM rules are never touched.
                $local = @(Get-NetFirewallRule -PolicyStore PersistentStore -ErrorAction SilentlyContinue)
                foreach ($name in $DisableRules) {
                    if (-not ($local | Where-Object { $_.Name -ceq $name })) { Write-Warning ("Rule {0} is not in the local store; it was left alone." -f $name) }
                }
                $off = @($local | Where-Object { $DisableRules -ccontains $_.Name -and [string]$_.Enabled -eq 'True' })
                $missing = @(Get-MissingExportRules)
                if ($off.Count -gt 0 -and ($Failed.Count -gt 0 -or $missing.Count -gt 0)) {
                    # Fail closed: the plan's new rules are incomplete, so the rules it replaces stay on.
                    Write-Warning 'Some rules of this export failed or are not present and enabled, so no existing rule was switched off. Fix that and run the script again.'
                    $DisableSkipped = $true
                } elseif ($off.Count -gt 0) {
                    foreach ($rule in $off) {
                        if ($Cmdlet.ShouldProcess($rule.DisplayName, 'Disable firewall rule')) {
                            try { Disable-RecordedRule $rule }
                            catch { $Failed.Add($rule.DisplayName); Write-Warning ("Could not disable {0}: {1}" -f $rule.DisplayName, $_) }
                        }
                    }
                }

                """);
        }

        if (defaults)
        {
            sb.AppendLine("# ---- Profile defaults: last, and only with a registered rollback.");
            sb.AppendLine("""
                $rollbackState = Get-FirewallRollbackState $RollbackTask
                if ($rollbackState -eq 'Ran') { Unregister-FirewallRollback $RollbackTask; $rollbackState = 'None' }   # an old, finished rollback
                if ($Failed.Count -gt 0) {
                    Write-Warning 'Some rules failed, so the profile defaults were not changed. Fix the failures and run the script again.'
                    $DefaultsSkipped = $true
                } elseif (@(Get-MissingExportRules).Count -gt 0) {
                    Write-Warning ('These rules of this export are not present and enabled, so the profile defaults were not changed: ' + (@(Get-MissingExportRules) -join ', ') + '. Create or enable them and run the script again.')
                    $DefaultsSkipped = $true
                } elseif ($rollbackState -eq 'Pending') {
                    # A pending rollback must keep restoring the configuration from before the first run;
                    # replacing it with a backup taken now would make it restore the new configuration.
                    Write-Warning 'A timed rollback from an earlier run is still pending. Run the script with -ConfirmWorking to keep the change, or wait for the rollback, then run it again.'
                    $DefaultsSkipped = $true
                } elseif ($Cmdlet.ShouldProcess(($Defaults | ForEach-Object { '{0} {1}' -f $_.Profile, $_.Direction }) -join ', ', 'Set the default action to Block')) {
                    if ($Backup) { Register-FirewallRollback $RollbackTask $Backup $RollbackMinutes }
                    $state = Get-ExportState
                    if (-not $state.Backup) { $state.Backup = $Backup }
                    $previous = New-Object Collections.Generic.List[object]
                    foreach ($x in @($state.Defaults)) { $previous.Add($x) }
                    # The previous defaults are recorded before any is changed, so -Remove can restore them after a failure.
                    foreach ($d in $Defaults) {
                        $profile = Get-NetFirewallProfile -Profile $d.Profile -PolicyStore PersistentStore
                        $old = if ($d.Direction -eq 'Outbound') { [string]$profile.DefaultOutboundAction } else { [string]$profile.DefaultInboundAction }
                        if (-not ($previous | Where-Object { $_.Profile -eq $d.Profile -and $_.Direction -eq $d.Direction })) {
                            $previous.Add([pscustomobject]@{ Profile = $d.Profile; Direction = $d.Direction; Previous = $old })
                        }
                    }
                    $state.Defaults = $previous.ToArray()
                    Save-ExportState $state
                    foreach ($d in $Defaults) {
                        if ($d.Direction -eq 'Outbound') { Set-NetFirewallProfile -Profile $d.Profile -PolicyStore PersistentStore -DefaultOutboundAction Block }
                        else { Set-NetFirewallProfile -Profile $d.Profile -PolicyStore PersistentStore -DefaultInboundAction Block }
                    }
                    Write-Host ''
                    Write-Host ("The default action is now Block. The previous configuration is restored automatically in {0} minutes." -f $RollbackMinutes) -ForegroundColor Yellow
                    Write-Host 'Check that everything you need still works, then run this script again with -ConfirmWorking to keep the change.' -ForegroundColor Yellow
                }

                """);
        }

        sb.AppendLine("""
            Write-Host ''
            Write-Host ('Created: {0}   Skipped (already present): {1}   Failed: {2}' -f $Created.Count, $Skipped.Count, $Failed.Count)
            if ($DisableSkipped) { Write-Host 'No existing rule was switched off.' }
            if ($Failed.Count -gt 0) { Write-Host ('Failed: ' + ($Failed -join '; ')); exit 1 }
            if ($DefaultsSkipped) { Write-Host 'The profile defaults were NOT changed.'; exit 1 }
            """);
        return sb.ToString();
    }

    // ---------------------------------------------------------------- RuleHelper change sets

    /// <summary>
    /// The script RuleHelper shows and then runs for a validated change set. It stops at the first error;
    /// RuleHelper then verifies, and offers to restore the backup it made before running it.
    /// Removal re-checks in the script that the rule carries this app's group and marker.
    /// </summary>
    /// <param name="backupFiles">Backup ID → absolute path of the .wfw file in the admin-only backup folder (for RestoreBackup).</param>
    public static string ChangeSetScript(ChangeSet set, IReadOnlyDictionary<string, string> backupFiles)
    {
        ArgumentNullException.ThrowIfNull(set);
        ArgumentNullException.ThrowIfNull(backupFiles);
        var sb = new StringBuilder();
        sb.AppendLine("#Requires -RunAsAdministrator");
        sb.Append("# ").AppendLine(PsEscaper.Comment($"{ProductInfo.Name} change set {set.Id}: {set.Title}"));
        sb.AppendLine("Set-StrictMode -Version 2.0");
        sb.AppendLine("$ErrorActionPreference = 'Stop'");
        sb.AppendLine(SafeModules);
        sb.Append("$RuleGroup = ").AppendLine(PsEscaper.SingleQuoted(ProductInfo.FirewallRuleGroup));
        sb.AppendLine("""
            $Netsh = Join-Path ([Environment]::SystemDirectory) 'netsh.exe'

            # Refuses to touch a rule this app did not create, even if the change set was altered after review.
            function Assert-CreatedByThisApp([string]$Name, [string]$Marker) {
                $rule = Get-NetFirewallRule -Name $Name -PolicyStore PersistentStore
                if ($rule.Group -ne $RuleGroup -or -not $rule.Description -or -not $rule.Description.Contains($Marker)) {
                    throw "The rule $Name was not created by this app. Nothing more is changed."
                }
            }

            # Exact match: -Name accepts wildcards. Throws unless exactly one local rule has this name.
            function Get-LocalRuleExact([string]$Name) {
                $found = @(Get-NetFirewallRule -PolicyStore PersistentStore | Where-Object { $_.Name -ceq $Name })
                if ($found.Count -ne 1) { throw "Expected one local rule named $Name, found $($found.Count). Nothing more is changed." }
                return $found[0]
            }

            """);
        int i = 0;
        foreach (var op in set.Operations)
        {
            i++;
            sb.Append("# ---- Change ").Append(Num(i)).Append(": ").AppendLine(PsEscaper.Comment(ChangeDescriber.Describe(op)));
            sb.Append("Write-Output ").AppendLine(PsEscaper.SingleQuoted($"STEP {Num(i)}"));
            switch (op.Kind)
            {
                case ChangeKind.CreateRule:
                    sb.Append(NewRuleCommand(op.Rule!)).Append(' ').Append(Store).AppendLine(" | Out-Null");
                    break;
                case ChangeKind.UpdateCreatedRule:
                    sb.Append("Assert-CreatedByThisApp ").Append(PsEscaper.SingleQuoted(op.Rule!.RuleName)).Append(' ').AppendLine(PsEscaper.SingleQuoted(op.Rule.Marker));
                    sb.Append("Remove-NetFirewallRule -Name ").Append(PsEscaper.SingleQuoted(op.Rule.RuleName)).Append(' ').AppendLine(Store);
                    sb.Append(NewRuleCommand(op.Rule)).Append(' ').Append(Store).AppendLine(" | Out-Null");
                    break;
                case ChangeKind.RemoveCreatedRule:
                    string id = op.RuleId!.StartsWith(ProductInfo.Name + "-", StringComparison.Ordinal) ? op.RuleId[(ProductInfo.Name.Length + 1)..] : "";
                    if (!RuleDraft.IsValidId(id)) throw new ArgumentException($"{op.RuleId} is not a rule this app created.", nameof(set));
                    sb.Append("Assert-CreatedByThisApp ").Append(PsEscaper.SingleQuoted(op.RuleId)).Append(' ').AppendLine(PsEscaper.SingleQuoted($"[{ProductInfo.Name} id={id}]"));
                    sb.Append("Remove-NetFirewallRule -Name ").Append(PsEscaper.SingleQuoted(op.RuleId)).Append(' ').AppendLine(Store);
                    break;
                case ChangeKind.DisableRule:
                case ChangeKind.EnableRule:
                    sb.Append("Get-LocalRuleExact ").Append(PsEscaper.SingleQuoted(op.RuleId!)).Append(" | ")
                      .AppendLine(op.Kind == ChangeKind.DisableRule ? "Disable-NetFirewallRule" : "Enable-NetFirewallRule");
                    break;
                case ChangeKind.SetDefaultAction:
                    if (op.Direction == RuleDirection.Inbound && op.Action == DefaultAction.Allow)
                        throw new ArgumentException("The default inbound action is never set to Allow.", nameof(set));
                    sb.Append("Set-NetFirewallProfile -Profile ").Append(PsEscaper.SingleQuoted(op.Profile.ToString())).Append(' ').Append(Store)
                      .Append(op.Direction == RuleDirection.Inbound ? " -DefaultInboundAction " : " -DefaultOutboundAction ")
                      .AppendLine(PsEscaper.SingleQuoted(op.Action.ToString()));
                    break;
                case ChangeKind.RestoreBackup:
                    if (op.BackupId is null || !backupFiles.TryGetValue(op.BackupId, out var file))
                        throw new ArgumentException($"Backup {op.BackupId} was not found.", nameof(set));
                    sb.Append("& $Netsh advfirewall import ").AppendLine(PsEscaper.SingleQuoted(file));
                    sb.AppendLine("if ($LASTEXITCODE -ne 0) { throw \"netsh could not import the backup (exit code $LASTEXITCODE).\" }");
                    break;
            }
            sb.AppendLine();
        }
        sb.AppendLine("Write-Output 'DONE'");
        return sb.ToString();
    }

    /// <summary>
    /// The rollback scheduled-task script for RuleHelper's local default-deny route (prompt §8 step 6).
    /// It registers the task and changes nothing else; RuleHelper runs it before setting the defaults.
    /// </summary>
    public static string RegisterRollbackScript(string taskName, string backupFile, int minutes)
    {
        ArgumentNullException.ThrowIfNull(taskName);
        ArgumentNullException.ThrowIfNull(backupFile);
        if (backupFile.Contains('"', StringComparison.Ordinal)) throw new ArgumentException("The backup path cannot contain quotes.", nameof(backupFile));
        var sb = new StringBuilder();
        sb.AppendLine("#Requires -RunAsAdministrator");
        sb.AppendLine("Set-StrictMode -Version 2.0");
        sb.AppendLine("$ErrorActionPreference = 'Stop'");
        sb.AppendLine(SafeModules);
        sb.AppendLine("$Netsh = Join-Path ([Environment]::SystemDirectory) 'netsh.exe'");
        RollbackFunctions(sb);
        sb.Append("Register-FirewallRollback ").Append(PsEscaper.SingleQuoted(taskName)).Append(' ').Append(PsEscaper.SingleQuoted(backupFile)).Append(' ').AppendLine(Num(minutes));
        sb.AppendLine("Write-Output 'DONE'");
        return sb.ToString();
    }

    /// <summary>The name of the rollback task for one change set: \NetAuditor\Rollback-&lt;change id&gt;.</summary>
    public static string RollbackTaskName(string changeSetId) =>
        RuleDraft.IsValidId(changeSetId) ? "Rollback-" + changeSetId : throw new ArgumentException("Not a change set ID.", nameof(changeSetId));

    /// <summary>
    /// Confirms a change: removes the rollback task only if it has not run yet. Prints CONFIRMED, RAN (the backup
    /// was already restored) or NONE (no such task).
    /// </summary>
    public static string ConfirmRollbackScript(string taskName)
    {
        ArgumentNullException.ThrowIfNull(taskName);
        var sb = new StringBuilder();
        sb.AppendLine("#Requires -RunAsAdministrator");
        sb.AppendLine("Set-StrictMode -Version 2.0");
        sb.AppendLine("$ErrorActionPreference = 'Stop'");
        sb.AppendLine(SafeModules);
        sb.AppendLine("$Netsh = Join-Path ([Environment]::SystemDirectory) 'netsh.exe'");
        RollbackFunctions(sb);
        sb.Append("$TaskName = ").AppendLine(PsEscaper.SingleQuoted(taskName));
        sb.AppendLine("""
            switch (Get-FirewallRollbackState $TaskName) {
                'Pending' { Unregister-FirewallRollback $TaskName; if ((Get-FirewallRollbackState $TaskName) -ne 'None') { throw 'The rollback task could not be removed.' }; Write-Output 'CONFIRMED' }
                'Ran'     { Unregister-FirewallRollback $TaskName; Write-Output 'RAN' }
                default   { Write-Output 'NONE' }
            }
            """);
        return sb.ToString();
    }

    /// <summary>
    /// Read-only: prints STATE Pending, STATE Ran or STATE None. The due time alone does not tell: a computer that
    /// was asleep or off at that time runs the task some minutes after it is back.
    /// </summary>
    public static string RollbackStateScript(string taskName)
    {
        ArgumentNullException.ThrowIfNull(taskName);
        var sb = new StringBuilder();
        sb.AppendLine("#Requires -RunAsAdministrator");
        sb.AppendLine("Set-StrictMode -Version 2.0");
        sb.AppendLine("$ErrorActionPreference = 'Stop'");
        sb.AppendLine(SafeModules);
        sb.AppendLine("$Netsh = Join-Path ([Environment]::SystemDirectory) 'netsh.exe'");
        RollbackFunctions(sb);
        sb.Append("Write-Output ('STATE ' + (Get-FirewallRollbackState ").Append(PsEscaper.SingleQuoted(taskName)).AppendLine("))");
        return sb.ToString();
    }

    /// <summary>
    /// Run after the change: restarts the countdown from now, so a slow change never eats into the time the user
    /// has to check. Prints REARMED, or RAN if the rollback already ran during the change.
    /// </summary>
    public static string RearmRollbackScript(string taskName, string backupFile, int minutes)
    {
        ArgumentNullException.ThrowIfNull(taskName);
        ArgumentNullException.ThrowIfNull(backupFile);
        if (backupFile.Contains('"', StringComparison.Ordinal)) throw new ArgumentException("The backup path cannot contain quotes.", nameof(backupFile));
        var sb = new StringBuilder();
        sb.AppendLine("#Requires -RunAsAdministrator");
        sb.AppendLine("Set-StrictMode -Version 2.0");
        sb.AppendLine("$ErrorActionPreference = 'Stop'");
        sb.AppendLine(SafeModules);
        sb.AppendLine("$Netsh = Join-Path ([Environment]::SystemDirectory) 'netsh.exe'");
        RollbackFunctions(sb);
        sb.Append("$TaskName = ").AppendLine(PsEscaper.SingleQuoted(taskName));
        sb.Append("if ((Get-FirewallRollbackState $TaskName) -ne 'Pending') { Write-Output 'RAN'; return }").AppendLine();
        sb.Append("Register-FirewallRollback $TaskName ").Append(PsEscaper.SingleQuoted(backupFile)).Append(' ').AppendLine(Num(minutes));
        sb.AppendLine("Write-Output 'REARMED'");
        return sb.ToString();
    }

    public static string UnregisterRollbackScript(string taskName)
    {
        ArgumentNullException.ThrowIfNull(taskName);
        var sb = new StringBuilder();
        sb.AppendLine("#Requires -RunAsAdministrator");
        sb.AppendLine("Set-StrictMode -Version 2.0");
        sb.AppendLine("$ErrorActionPreference = 'Stop'");
        sb.AppendLine(SafeModules);
        sb.AppendLine("$Netsh = Join-Path ([Environment]::SystemDirectory) 'netsh.exe'");
        RollbackFunctions(sb);
        sb.Append("Unregister-FirewallRollback ").AppendLine(PsEscaper.SingleQuoted(taskName));
        sb.AppendLine("Write-Output 'DONE'");
        return sb.ToString();
    }
}
