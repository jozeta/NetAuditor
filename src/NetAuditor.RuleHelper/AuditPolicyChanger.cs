using System.Globalization;
using System.Text.Json;
using NetAuditor.Core;
using NetAuditor.Core.Changes;
using NetAuditor.Core.Firewall;
using NetAuditor.Platform.Firewall;

namespace NetAuditor.RuleHelper;

/// <summary>What was there before auditing was turned on; kept with the backups, which only administrators can write.</summary>
internal sealed record AuditState(string BackupFile, int PreviousSetting, DateTime ChangedUtc);

/// <summary>
/// The opt-in for auditing blocked connections (event 5157). One subcategory, failure only: successful connections
/// (5156) and dropped packets (5152) would flood the log. A complete backup is made first and used to put things back.
/// </summary>
internal static class AuditPolicyChanger
{
    private static readonly Guid Connection = FirewallEventLogReader.FilteringPlatformConnection;
    private static readonly TimeSpan Timeout = TimeSpan.FromMinutes(1);
    private static string StateFile => Path.Combine(ProductInfo.BackupsDirectory, "audit-state.json");
    private static string Tool => ChangeApplier.SystemTool("auditpol.exe");

    /// <summary>Why the change cannot be made, or null. Reads only.</summary>
    public static string? WhyNot(bool turnOn)
    {
        if (!turnOn) return File.Exists(StateFile) ? null : $"{ProductInfo.Name} has not turned this auditing on, so there is nothing to put back.";
        if (FirewallEventLogReader.QueryAudit(Connection).Failure) return "Windows already records blocked connections. Nothing needs changing.";
        var snapshot = CimFirewallReader.Read();
        if (snapshot.Evidence.DomainJoined == true || ManagementDetector.Detect(snapshot).Kind != ManagementKind.Standalone)
            return "This computer is managed centrally, so its audit policy is the administrator's to change. Ask for failure auditing of \"Filtering Platform Connection\" (Object Access).";
        return null;
    }

    public static string TurnOn()
    {
        WriteGate.EnsureAllowed();
        using var _ = ChangeApplier.AcquireChangeLock();
        AdminFolders.Ensure(ProductInfo.BackupsDirectory);
        string file = Path.Combine(ProductInfo.BackupsDirectory, $"audit-policy-{DateTime.Now.ToString("yyyyMMdd-HHmmss", CultureInfo.InvariantCulture)}.csv");
        int previous = Backup(file).SystemSetting(Connection) ?? throw new InvalidDataException("The backup does not name the setting to change, so nothing was changed.");
        // Saved before the change, so it can always be put back. An earlier state is the original one: keep that.
        if (!File.Exists(StateFile)) File.WriteAllText(StateFile, JsonSerializer.Serialize(new AuditState(file, previous, DateTime.UtcNow)));
        Set(failure: true);
        if (!FirewallEventLogReader.QueryAudit(Connection).Failure) throw new IOException("Windows accepted the change, but auditing is still off. A policy may control it.");
        return $"Windows now records blocked connections. The previous audit policy is saved in {file}.";
    }

    public static string Restore()
    {
        WriteGate.EnsureAllowed();
        using var _ = ChangeApplier.AcquireChangeLock();
        AdminFolders.Ensure(ProductInfo.BackupsDirectory);
        var state = JsonSerializer.Deserialize<AuditState>(File.ReadAllText(StateFile)) ?? throw new InvalidDataException("The saved audit state is empty.");
        if (!string.Equals(Path.GetDirectoryName(state.BackupFile), ProductInfo.BackupsDirectory, StringComparison.OrdinalIgnoreCase) || state.PreviousSetting is < 0 or > 3)
            throw new InvalidDataException("The saved audit state is not valid.");
        bool failureBefore = (state.PreviousSetting & 2) != 0;
        string now = Path.Combine(ProductInfo.BackupsDirectory, $"audit-policy-{DateTime.Now.ToString("yyyyMMdd-HHmmss", CultureInfo.InvariantCulture)}-before-restore.csv");
        var current = Backup(now);
        bool complete = File.Exists(state.BackupFile) && AuditPolicyBackup.Parse(File.ReadAllText(state.BackupFile)).SameExcept(current, Connection);
        if (complete) Check(ChangeApplier.Run(Tool, ["/restore", "/file:" + state.BackupFile], Timeout), "restore");
        else Set(failureBefore);   // other settings were changed since: restoring the whole backup would undo those too
        if (FirewallEventLogReader.QueryAudit(Connection).Failure != failureBefore) throw new IOException("Windows accepted the change, but the setting did not return to its earlier value. A policy may control it.");
        File.Move(StateFile, StateFile + ".restored", overwrite: true);
        return complete ? "The audit policy is back as it was." : "Auditing of blocked connections is back as it was. Other audit settings have changed since and were left alone.";
    }

    private static AuditPolicyBackup Backup(string file)
    {
        Check(ChangeApplier.Run(Tool, ["/backup", "/file:" + file], Timeout), "backup");
        return AuditPolicyBackup.Parse(File.ReadAllText(file));
    }

    // The GUID, because subcategory names are in the language of Windows. Only failure is named: success stays as it is.
    private static void Set(bool failure) =>
        Check(ChangeApplier.Run(Tool, ["/set", $"/subcategory:{Connection:B}", failure ? "/failure:enable" : "/failure:disable"], Timeout), "change");

    private static void Check((int ExitCode, string Output) result, string what)
    {
        if (result.ExitCode != 0) throw new IOException($"The audit policy {what} failed (exit code {result.ExitCode}): {result.Output.Trim()}");
    }
}
