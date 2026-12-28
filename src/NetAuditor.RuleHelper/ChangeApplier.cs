using System.Diagnostics;
using System.Globalization;
using System.Security.Principal;
using System.Text;
using NetAuditor.Core;
using NetAuditor.Core.Changes;
using NetAuditor.Core.Firewall;
using NetAuditor.Core.Planning;
using NetAuditor.Platform.Firewall;
using NetAuditor.Scripting;

namespace NetAuditor.RuleHelper;

/// <summary>A change set read once from disk, validated against the firewall as it is now.</summary>
internal sealed record PreparedChange(
    ChangeSet Set, FirewallState Before, IReadOnlyList<string> Violations, IReadOnlyList<string> ReadProblems,
    string Script, IReadOnlyDictionary<string, string> BackupFiles)
{
    public bool CanApply => Violations.Count == 0;
}

internal sealed record ApplyResult(ChangeRecord Record, string Output);

/// <summary>
/// Prepare → review (in the window) → apply. Apply is: gate, backup, write the reviewed script to the
/// admin-only folder, run it with Windows PowerShell by absolute path, read back, verify, record.
/// </summary>
internal static class ChangeApplier
{
    public static readonly TimeSpan ScriptTimeout = TimeSpan.FromMinutes(5);

    internal static string SystemTool(params string[] parts) => Path.Combine([Environment.SystemDirectory, .. parts]);

    /// <summary>Reads the change set file once (the app wrote it to a folder the user controls), with a size cap.</summary>
    /// <exception cref="InvalidDataException">Too large or malformed.</exception>
    public static ChangeSet ReadChangeSet(string path)
    {
        using var stream = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.Read);
        if (stream.Length > ChangeSetJson.MaxBytes) throw new InvalidDataException("The change set is larger than 4 MiB.");
        var buffer = new byte[ChangeSetJson.MaxBytes + 1];
        int total = 0, read;
        while (total < buffer.Length && (read = stream.Read(buffer, total, buffer.Length - total)) > 0) total += read;
        if (total > ChangeSetJson.MaxBytes) throw new InvalidDataException("The change set is larger than 4 MiB.");
        return ChangeSetJson.Parse(new UTF8Encoding(false, throwOnInvalidBytes: true).GetString(buffer, 0, total));
    }

    public static PreparedChange Prepare(ChangeSet set)
    {
        ArgumentNullException.ThrowIfNull(set);
        var view = CimFirewallReader.ReadLocal();
        var before = view.ToState();
        var violations = ChangeSetValidator.Validate(set, before, Environment.GetEnvironmentVariable).ToList();
        violations.AddRange(PendingRollbackConflicts(set, DateTime.UtcNow));

        var backups = new Dictionary<string, string>(StringComparer.Ordinal);
        foreach (var op in set.Operations.Where(o => o.Kind == ChangeKind.RestoreBackup && o.BackupId is not null))
        {
            string file = Path.Combine(ProductInfo.BackupsDirectory, op.BackupId + ".wfw");
            if (File.Exists(file)) backups[op.BackupId!] = file;
            else violations.Add($"The backup {op.BackupId} does not exist in {ProductInfo.BackupsDirectory}.");
        }

        string script = "";
        if (violations.Count == 0)
        {
            try { script = PowerShellWriter.ChangeSetScript(set, backups); }
            catch (ArgumentException e) { violations.Add(e.Message); }
        }
        return new PreparedChange(set, before, violations, [.. view.Problems.Select(p => $"{p.Source}: {p.Message}")], script, backups);
    }

    /// <summary>Reads a record, retrying briefly when another program has the file open. Null when it stays unreadable.</summary>
    private static ChangeRecord? ReadRecordWithRetry(string file)
    {
        for (int attempt = 0; ; attempt++)
        {
            try { return ChangeRecord.Parse(File.ReadAllText(file)); }
            catch (IOException) when (attempt < 5) { Thread.Sleep(200); }
            catch (Exception e) when (e is IOException or UnauthorizedAccessException or InvalidDataException) { return null; }
        }
    }

    private static List<ChangeRecord> PendingRollbacks(DateTime nowUtc)
    {
        var list = new List<ChangeRecord>();
        if (!Directory.Exists(ProductInfo.ChangesDirectory)) return list;
        foreach (var file in Directory.EnumerateFiles(ProductInfo.ChangesDirectory, "*.json"))
        {
            // Fail closed: a record that cannot be read could be a pending rollback.
            if (ReadRecordWithRetry(file) is { } r) { if (r.RollbackPending(nowUtc)) list.Add(r); continue; }
            if (RollbackTaskExists(Path.GetFileNameWithoutExtension(file)))
                throw new InvalidOperationException($"The change record {Path.GetFileName(file)} could not be read and its rollback task is still scheduled. Close other programs that may have it open and try again.");
        }
        return list;
    }

    /// <summary>
    /// While a change waits for its "everything works" confirmation, its rollback would import the backup taken
    /// before it, silently undoing anything applied meanwhile. So only the undo of that change is accepted until
    /// it is confirmed or has rolled back.
    /// </summary>
    internal static List<string> PendingRollbackConflicts(ChangeSet set, DateTime nowUtc)
    {
        var problems = new List<string>();
        if (set.UndoOf is { } undoOf && (VerifiedUndoTarget(set) is null))
            problems.Add($"This undo does not match the undo recorded for change {undoOf}, or that change was already undone.");
        if (!Directory.Exists(ProductInfo.ChangesDirectory)) return problems;
        // A second run under the same ID would overwrite the record, and with it the undo, of the first one.
        if (RuleDraftIdOk(set.Id) && File.Exists(Path.Combine(ProductInfo.ChangesDirectory, set.Id + ".json")))
            problems.Add("This change set was applied before. Create the change again in the app.");
        foreach (var file in Directory.EnumerateFiles(ProductInfo.ChangesDirectory, "*.json"))
        {
            if (ReadRecordWithRetry(file) is not { } record)
            {
                if (RollbackTaskExists(Path.GetFileNameWithoutExtension(file)))
                    problems.Add($"The change record {Path.GetFileName(file)} could not be read and its rollback task is still scheduled. Confirm or restore that change first.");
                continue;
            }
            // Exempt only the undo RuleHelper itself recorded for that change, not anything that merely names it.
            if (!record.RollbackPending(nowUtc) || record.IsRecordedUndo(set)) continue;
            problems.Add($"\"{record.Applied.Title}\" is waiting for your confirmation that everything works (automatic rollback at "
                + record.RollbackDueUtc!.Value.ToLocalTime().ToString("t", CultureInfo.CurrentCulture)
                + "). Confirm it or let it roll back first; until then only its undo can be applied.");
        }
        return problems;
    }

    /// <summary>
    /// Changes whose rollback time has passed although the task has not run yet (the computer was asleep or off).
    /// The task would import its old backup minutes after a new change and silently undo it.
    /// </summary>
    private static List<string> OverdueRollbackConflicts(ChangeSet set, DateTime nowUtc)
    {
        var problems = new List<string>();
        foreach (var file in Directory.EnumerateFiles(ProductInfo.ChangesDirectory, "*.json"))
        {
            if (ReadRecordWithRetry(file) is not { } record)
            {
                // Fail closed: a standard user can hold a record open, and that must not hide a rollback.
                if (RollbackTaskExists(Path.GetFileNameWithoutExtension(file)))
                    problems.Add($"The change record {Path.GetFileName(file)} could not be read, and its automatic rollback task still exists. Close other programs that may have it open and try again.");
                continue;
            }
            if (!record.RollbackProbablyRan(nowUtc)
                || record.IsRecordedUndo(set) || !RollbackTaskExists(record.Applied.Id)) continue;
            var (exit, output) = RunScript(record.Applied.Id + "-state", PowerShellWriter.RollbackStateScript(PowerShellWriter.RollbackTaskName(record.Applied.Id)), TimeSpan.FromMinutes(2));
            if (exit != 0) problems.Add($"Whether the automatic rollback of \"{record.Applied.Title}\" has run could not be read: {output.Trim()}");
            else if (output.Contains("STATE Pending", StringComparison.Ordinal))
                problems.Add($"The automatic rollback of \"{record.Applied.Title}\" is overdue and runs in a few minutes. Wait for it, or undo that change first.");
        }
        return problems;
    }

    /// <summary>The change this set undoes, if the set is exactly the undo RuleHelper recorded for it.</summary>
    internal static ChangeRecord? VerifiedUndoTarget(ChangeSet set)
    {
        if (set.UndoOf is not { } id || !RuleDraftIdOk(id)) return null;
        try { return LoadRecord(id) is { } r && r.IsRecordedUndo(set) ? r : null; }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException or InvalidDataException) { return null; }
    }

    /// <summary>Differences, between two reads, in the rules a change touches and in the profile defaults.</summary>
    internal static List<string> Staleness(ChangeSet set, FirewallState reviewed, FirewallState now)
    {
        var problems = new List<string>();
        var ids = set.Operations.Select(o => o.RuleId ?? o.Rule?.RuleName).OfType<string>().Distinct(StringComparer.OrdinalIgnoreCase);
        foreach (var id in ids)
        {
            var a = reviewed.Find(id);
            var b = now.Find(id);
            if ((a is null) != (b is null) || (a is not null && b is not null && RuleFingerprint.Compute(a) != RuleFingerprint.Compute(b)))
                problems.Add($"The rule {id} changed.");
        }
        foreach (var p in now.Profiles)
        {
            var old = reviewed.Profiles.FirstOrDefault(x => x.Profile == p.Profile);
            if (old is null || old.DefaultInboundAction != p.DefaultInboundAction || old.DefaultOutboundAction != p.DefaultOutboundAction
                || old.AllowLocalFirewallRules != p.AllowLocalFirewallRules || old.Enabled != p.Enabled)
                problems.Add($"The {p.Profile} profile settings changed.");
        }
        return problems;
    }

    /// <summary>Applies a prepared, reviewed change. Throws before touching anything when the write gate is closed.</summary>
    public static ApplyResult Apply(PreparedChange prepared, Action<string> progress)
    {
        ArgumentNullException.ThrowIfNull(prepared);
        ArgumentNullException.ThrowIfNull(progress);
        WriteGate.EnsureAllowed();
        if (!prepared.CanApply) throw new InvalidOperationException("The change set did not pass validation.");

        using var _ = AcquireChangeLock();
        return ApplyLocked(prepared, progress);
    }

    /// <summary>
    /// One change, confirmation or restore at a time on this computer. The lock is a file in the admin-only
    /// scripts folder, opened without sharing: a standard user can neither create it nor hold it.
    /// </summary>
    internal static FileStream AcquireChangeLock()
    {
        AdminFolders.Ensure(ProductInfo.ScriptsDirectory);
        string file = Path.Combine(ProductInfo.ScriptsDirectory, "change.lock");
        var deadline = DateTime.UtcNow.AddSeconds(5);
        while (true)
        {
            try { return new FileStream(file, FileMode.OpenOrCreate, FileAccess.ReadWrite, FileShare.None, 1, FileOptions.None); }
            catch (IOException) when (DateTime.UtcNow < deadline) { Thread.Sleep(200); }
            catch (IOException e) { throw new InvalidOperationException("Another change is being applied right now. Wait for it to finish, then try again.", e); }
        }
    }

    private static ApplyResult ApplyLocked(PreparedChange prepared, Action<string> progress)
    {
        var set = prepared.Set;
        string backupId = $"{DateTime.Now.ToString("yyyyMMdd-HHmmss", CultureInfo.InvariantCulture)}-{set.Id[..8]}";
        AdminFolders.Ensure(ProductInfo.BackupsDirectory);
        AdminFolders.Ensure(ProductInfo.ScriptsDirectory);
        AdminFolders.Ensure(ProductInfo.ChangesDirectory, usersRead: true);

        progress("Backing up the current firewall policy…");
        string backupFile = Path.Combine(ProductInfo.BackupsDirectory, backupId + ".wfw");
        var (backupExit, backupOutput) = Run(SystemTool("netsh.exe"), ["advfirewall", "export", backupFile], TimeSpan.FromMinutes(2));
        if (backupExit != 0 || !File.Exists(backupFile))
            throw new IOException($"The backup failed, so nothing was changed. netsh exit code {backupExit}: {backupOutput.Trim()}");

        // The user reviewed the change against the state read when the window opened. Read it again now: if a rule
        // this change touches, or a profile default, changed in the meantime, stop before changing anything.
        progress("Checking that nothing changed during the review…");
        var fresh = CimFirewallReader.ReadLocal().ToState();
        var stale = Staleness(set, prepared.Before, fresh);
        stale.AddRange(ChangeSetValidator.Validate(set, fresh, Environment.GetEnvironmentVariable));
        stale.AddRange(PendingRollbackConflicts(set, DateTime.UtcNow));
        stale.AddRange(OverdueRollbackConflicts(set, DateTime.UtcNow));
        if (stale.Count > 0)
            throw new InvalidOperationException("The firewall changed while the change was being reviewed, so nothing was changed. Close this window and review the change again.\n"
                + string.Join("\n", stale.Take(10)));

        // The undo plan comes from the state read just before the change.
        var undo = UndoPlanner.Plan(set, fresh, backupId);

        // Automatic rollback (prompt §8 step 6): registered before anything changes, and the change is refused
        // if it cannot be registered. It runs as SYSTEM after a restart, without network and without the app.
        string? rollbackTask = null;
        DateTime? rollbackDue = null;
        int exit;
        string output;
        bool scriptStarted = false;
        var temporary = set.Operations.Where(o => o.Kind is ChangeKind.CreateRule or ChangeKind.UpdateCreatedRule && o.Rule!.ExpiresUtc is not null).Select(o => o.Rule!).ToList();
        var registeredExpiry = new List<string>();
        try
        {
            if (set.RollbackMinutes > 0)
            {
                progress($"Registering the automatic rollback ({set.RollbackMinutes} minutes)…");
                rollbackTask = PowerShellWriter.RollbackTaskName(set.Id);
                // The task fires at registration + minutes unless re-armed: that is the conservative due time.
                rollbackDue = DateTime.UtcNow.AddMinutes(set.RollbackMinutes);
                var (rollExit, rollOutput) = RunScript(set.Id + "-rollback", PowerShellWriter.RegisterRollbackScript(rollbackTask, backupFile, set.RollbackMinutes), TimeSpan.FromMinutes(2));
                if (rollExit != 0 || !rollOutput.Contains("DONE", StringComparison.Ordinal))
                    throw new IOException($"The automatic rollback could not be registered, so nothing was changed. {rollOutput.Trim()}");
            }

            // A temporary rule never exists without the task that ends it.
            foreach (var rule in temporary)
            {
                progress("Registering the task that ends the temporary rule…");
                registeredExpiry.Add(rule.Id);
                // An update can fail or be rolled back: the task then still has to end the rule at its old time.
                var times = new List<DateTime> { rule.ExpiresUtc!.Value };
                if (RuleDraft.ExpiryFromDescription(fresh.Find(rule.RuleName)?.Description) is { } oldEnd) times.Add(oldEnd);
                if (RegisterExpiry(rule.Id, times) is { } failure)
                    throw new IOException($"The task that ends the temporary rule could not be registered, so nothing was changed. {failure}");
            }

            // Visible to the app and to other RuleHelper runs even if this process stops mid-change.
            SaveRecord(new ChangeRecord
            {
                Applied = set, Undo = undo, BackupId = backupId, AppliedUtc = DateTime.UtcNow, Status = ChangeStatus.Applying,
                AppliedBy = WindowsIdentity.GetCurrent().Name, RollbackTask = rollbackTask, RollbackDueUtc = rollbackDue,
            });

            progress("Applying the reviewed changes…");
            string scriptFile = Path.Combine(ProductInfo.ScriptsDirectory, set.Id + ".ps1");
            File.WriteAllText(scriptFile, prepared.Script, PowerShellWriter.FileEncoding);
            // From here on the firewall may have changed: every outcome, including a timeout, is read back and recorded,
            // so the undo plan and the backup stay available.
            scriptStarted = true;
            try
            {
                (exit, output) = Run(
                    SystemTool("WindowsPowerShell", "v1.0", "powershell.exe"),
                    ["-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-File", scriptFile], ScriptTimeout);
            }
            catch (Exception e) when (e is TimeoutException or IOException or System.ComponentModel.Win32Exception)
            {
                (exit, output) = (-1, e.Message);
            }
        }
        catch when (!scriptStarted && (rollbackTask is not null || registeredExpiry.Count > 0))
        {
            // Only for rules that do not exist. The task of an updated rule stays: it has the old time too, and ends
            // itself if the rule was permanent.
            foreach (var id in registeredExpiry.Where(id => fresh.Find($"{ProductInfo.Name}-{id}") is null))
            {
                try { RunScript(set.Id + "-expiry-cancel", PowerShellWriter.UnregisterExpiryScript(id), TimeSpan.FromMinutes(2)); }
                catch (Exception e) when (e is IOException or TimeoutException or System.ComponentModel.Win32Exception) { /* harmless: the task finds no rule and ends itself */ }
            }
            if (rollbackTask is null) throw;
            // Nothing was changed: do not leave a task behind that would import the backup later.
            try { RunScript(set.Id + "-cancel", PowerShellWriter.ConfirmRollbackScript(rollbackTask), TimeSpan.FromMinutes(2)); }
            catch (Exception e) when (e is IOException or TimeoutException or System.ComponentModel.Win32Exception) { /* reported by the rethrow below */ }
            throw;
        }

        bool rolledBackDuringChange = false;
        string? restoreFailure = null;
        if (rollbackTask is not null)
        {
            // The countdown starts when the change is done, so a slow change never shortens the time to check.
            try
            {
                var (rearmExit, rearmOutput) = RunScript(set.Id + "-rearm", PowerShellWriter.RearmRollbackScript(rollbackTask, backupFile, set.RollbackMinutes), TimeSpan.FromMinutes(2));
                if (rearmOutput.Contains("RAN", StringComparison.Ordinal))
                {
                    // The rollback fired while the change was still running: restore again so no half-applied change remains.
                    var (importExit, importOutput) = Run(SystemTool("netsh.exe"), ["advfirewall", "import", backupFile], TimeSpan.FromMinutes(2));
                    if (importExit == 0) rolledBackDuringChange = true;
                    else restoreFailure = $"The automatic rollback ran during the change, and restoring the backup again failed (netsh exit code {importExit}: {importOutput.Trim()}). The firewall may be partly changed: restore backup {backupId}.";
                }
                else if (rearmExit == 0 && rearmOutput.Contains("REARMED", StringComparison.Ordinal)) rollbackDue = DateTime.UtcNow.AddMinutes(set.RollbackMinutes);
                // Otherwise the task keeps its first trigger: the conservative due time stays.
            }
            catch (Exception e) when (e is IOException or TimeoutException or System.ComponentModel.Win32Exception or UnauthorizedAccessException)
            {
                // Keep the first trigger as the due time; the rollback is still pending until then.
            }
        }

        // Whatever the exit code: the import may have happened before the script stopped.
        string? expiryProblem = rolledBackDuringChange || set.Operations.Any(o => o.Kind == ChangeKind.RestoreBackup) ? ReconcileTemporaryRules() : null;

        progress("Reading the firewall back to verify…");
        IReadOnlyList<string> problems;
        ChangeStatus status;
        try
        {
            var after = CimFirewallReader.ReadLocal().ToState();
            problems = ChangeVerifier.Verify(set, after, Environment.GetEnvironmentVariable);
            status = rolledBackDuringChange ? ChangeStatus.RolledBack
                   : exit != 0 || !output.Contains("DONE", StringComparison.Ordinal) ? ChangeStatus.Failed
                   : problems.Count > 0 ? ChangeStatus.VerificationFailed : ChangeStatus.Verified;
        }
        catch (Exception e) when (e is System.Management.ManagementException or UnauthorizedAccessException or System.Runtime.InteropServices.COMException)
        {
            problems = [$"The firewall could not be read back: {e.Message}"];
            status = rolledBackDuringChange ? ChangeStatus.RolledBack : exit != 0 ? ChangeStatus.Failed : ChangeStatus.VerificationFailed;
        }
        if (rolledBackDuringChange) problems = [.. problems.Prepend("The automatic rollback ran before the change finished; the backup was restored.")];
        if (restoreFailure is not null) { problems = [.. problems.Prepend(restoreFailure)]; status = ChangeStatus.Failed; }
        if (expiryProblem is not null) problems = [.. problems, expiryProblem];
        if (exit != 0) problems = [.. problems.Prepend($"The script stopped with exit code {exit}.")];

        // Undoing a change that still waits for confirmation: its rollback task has nothing left to do.
        if (status == ChangeStatus.Verified && VerifiedUndoTarget(set)?.Applied.Id is { } undoneId)
        {
            try
            {
                var (cExit, cOutput) = RunScript(undoneId + "-confirm", PowerShellWriter.ConfirmRollbackScript(PowerShellWriter.RollbackTaskName(undoneId)), TimeSpan.FromMinutes(2));
                if (cExit != 0) problems = [.. problems, "The earlier change's rollback task could not be removed: " + cOutput.Trim()];
            }
            catch (Exception e) when (e is IOException or TimeoutException or System.ComponentModel.Win32Exception)
            {
                problems = [.. problems, "The earlier change's rollback task could not be removed: " + e.Message];
            }
        }

        var record = new ChangeRecord
        {
            Applied = set, Undo = undo, BackupId = backupId, AppliedUtc = DateTime.UtcNow,
            // A temporary rule that may stay for good needs attention, even though the change itself is in place.
            Status = expiryProblem is not null && status == ChangeStatus.Verified ? ChangeStatus.VerificationFailed : status,
            Problems = [.. problems], AppliedBy = WindowsIdentity.GetCurrent().Name,
            RollbackTask = rollbackTask, RollbackDueUtc = rollbackDue,
        };
        try
        {
            SaveRecord(record);
            if (status == ChangeStatus.Verified && set.UndoOf is { } undone && VerifiedUndoTarget(set) is not null) MarkUndone(undone, set.Id);
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException or InvalidDataException)
        {
            // The firewall was changed: reporting "not applied" here would be false. Show the result with this problem.
            record = record with
            {
                Status = status == ChangeStatus.Verified ? ChangeStatus.VerificationFailed : status,
                Problems = record.Problems.Add($"The change was made, but its record could not be completed: {e.Message}"),
            };
        }
        return new ApplyResult(record, output);
    }

    /// <summary>The user confirmed that everything works: remove the rollback task if it has not run yet.</summary>
    public static ChangeRecord ConfirmWorking(ChangeRecord snapshot)
    {
        ArgumentNullException.ThrowIfNull(snapshot);
        WriteGate.EnsureAllowed();
        using var _ = AcquireChangeLock();
        // The record on disk is the truth: the caller's copy may be older.
        var record = LoadRecord(snapshot.Applied.Id);
        if (record.Status == ChangeStatus.Applying) throw new InvalidOperationException("This change is still being applied (or was interrupted); it cannot be confirmed.");
        if (record.RollbackTask is null || record.RollbackConfirmedUtc is not null) return record;
        string expected = PowerShellWriter.RollbackTaskName(record.Applied.Id);
        if (!string.Equals(record.RollbackTask, expected, StringComparison.Ordinal)) throw new InvalidDataException("The rollback task name is not valid.");
        var (exit, output) = RunScript(record.Applied.Id + "-confirm", PowerShellWriter.ConfirmRollbackScript(expected), TimeSpan.FromMinutes(2));
        if (exit != 0) throw new IOException($"The rollback task could not be removed: {output.Trim()}");
        var updated = output.Contains("CONFIRMED", StringComparison.Ordinal) ? record with { RollbackConfirmedUtc = DateTime.UtcNow }
            : output.Contains("RAN", StringComparison.Ordinal) ? record with { Status = ChangeStatus.RolledBack }
            : record with { RollbackConfirmedUtc = DateTime.UtcNow, Problems = record.Problems.Add("The rollback task was not found when confirming.") };
        SaveRecord(updated);
        return updated;
    }

    /// <summary>Reads a change record by change set ID from the admin-written changes folder.</summary>
    public static ChangeRecord LoadRecord(string changeSetId)
    {
        if (!Core.Planning.RuleDraft.IsValidId(changeSetId)) throw new InvalidDataException("Not a change set ID.");
        return ChangeRecord.Parse(File.ReadAllText(Path.Combine(ProductInfo.ChangesDirectory, changeSetId + ".json")));
    }

    private static string WriteExpiryScript()
    {
        AdminFolders.Ensure(ProductInfo.ScriptsDirectory);
        string file = Path.Combine(ProductInfo.ScriptsDirectory, PowerShellWriter.ExpiryScriptFileName);
        File.WriteAllText(file, PowerShellWriter.ExpiryScript(), PowerShellWriter.FileEncoding);
        return file;
    }

    /// <summary>Registers the task that ends a temporary rule. Returns the problem, or null.</summary>
    private static string? RegisterExpiry(string ruleId, IReadOnlyCollection<DateTime> timesUtc)
    {
        var (exit, output) = RunScript(ruleId + "-expiry", PowerShellWriter.RegisterExpiryScript(ruleId, timesUtc, WriteExpiryScript()), TimeSpan.FromMinutes(2));
        return exit == 0 && output.Contains("DONE", StringComparison.Ordinal) ? null : output.Trim();
    }

    /// <summary>
    /// After a backup was imported: it can hold temporary rules whose time has passed, or whose task is gone.
    /// Removes the first and registers a task for each of the others. Returns a problem to report, or null.
    /// </summary>
    private static string? ReconcileTemporaryRules()
    {
        const string Problem = "Temporary rules in the restored backup may stay after their time; check them on the Firewall rules page. ";
        try
        {
            string file = WriteExpiryScript();
            var (exit, output) = Run(SystemTool("WindowsPowerShell", "v1.0", "powershell.exe"),
                ["-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-File", file], TimeSpan.FromMinutes(2));
            var failures = new List<string>();
            if (exit != 0) failures.Add(output.Trim());
            foreach (var rule in CimFirewallReader.ReadLocal().ToState().Rules)
                // The same test as the script's: a rule edited outside the app (no longer a valid draft) still has to end.
                if (FirewallState.IsCreatedByThisApp(rule) && RuleDraft.ExpiryFromDescription(rule.Description) is { } end
                    && RegisterExpiry(RuleDraft.IdFromDescription(rule.Description)!, [end]) is { } failure)
                    failures.Add($"{rule.DisplayName}: {failure}");
            return failures.Count == 0 ? null : Problem + string.Join(" ", failures);
        }
        catch (Exception e) when (e is IOException or TimeoutException or UnauthorizedAccessException or System.ComponentModel.Win32Exception
            or System.Management.ManagementException or System.Runtime.InteropServices.COMException)
        {
            return Problem + e.Message;
        }
    }

    /// <summary>Writes a generated script into the admin-only scripts folder and runs it with Windows PowerShell.</summary>
    private static (int ExitCode, string Output) RunScript(string name, string script, TimeSpan timeout)
    {
        AdminFolders.Ensure(ProductInfo.ScriptsDirectory);
        string file = Path.Combine(ProductInfo.ScriptsDirectory, name + ".ps1");
        File.WriteAllText(file, script, PowerShellWriter.FileEncoding);
        return Run(SystemTool("WindowsPowerShell", "v1.0", "powershell.exe"), ["-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-File", file], timeout);
    }

    /// <summary>Imports the backup taken before a failed change, and marks the record as rolled back.</summary>
    public static (int ExitCode, string Output) RestoreBackup(ChangeRecord snapshot)
    {
        ArgumentNullException.ThrowIfNull(snapshot);
        WriteGate.EnsureAllowed();
        using var _ = AcquireChangeLock();
        var record = LoadRecord(snapshot.Applied.Id);
        // A later change still waiting for confirmation would be silently overwritten by this import, and its own
        // rollback would then import an older state again: refuse until it is confirmed or has rolled back.
        var later = PendingRollbacks(DateTime.UtcNow).Where(r => r.Applied.Id != record.Applied.Id && r.AppliedUtc > record.AppliedUtc).ToList();
        if (later.Count > 0)
            throw new InvalidOperationException($"\"{later[0].Applied.Title}\" is waiting for confirmation. Confirm it or let it roll back before restoring an older backup.");
        if (!ChangeSetValidator.BackupIdPattern().IsMatch(record.BackupId)) throw new InvalidDataException("The backup ID is not valid.");
        string file = Path.Combine(ProductInfo.BackupsDirectory, record.BackupId + ".wfw");
        if (!File.Exists(file)) throw new FileNotFoundException("The backup file is missing.", file);
        var result = Run(SystemTool("netsh.exe"), ["advfirewall", "import", file], TimeSpan.FromMinutes(2));
        if (result.ExitCode == 0)
        {
            var restored = record with { Status = ChangeStatus.RolledBack };
            if (ReconcileTemporaryRules() is { } problem) { restored = restored with { Problems = restored.Problems.Add(problem) }; result.Output += Environment.NewLine + problem; }
            SaveRecord(restored);
            // The backup is back: the pending rollback task has nothing left to do.
            if (record.RollbackTask is not null)
                RunScript(record.Applied.Id + "-confirm", PowerShellWriter.ConfirmRollbackScript(PowerShellWriter.RollbackTaskName(record.Applied.Id)), TimeSpan.FromMinutes(2));
        }
        return result;
    }

    /// <summary>Written to a temporary file and moved into place, so a crash never leaves a half-written record.</summary>
    private static void SaveRecord(ChangeRecord record)
    {
        string file = Path.Combine(ProductInfo.ChangesDirectory, record.Applied.Id + ".json");
        string temp = file + ".tmp";
        File.WriteAllText(temp, record.ToJson(), new UTF8Encoding(false));
        // Users may read the records, and an open reader (the app refreshing its list) blocks the replacement for a moment.
        for (int attempt = 0; ; attempt++)
        {
            try { File.Move(temp, file, overwrite: true); return; }
            catch (Exception e) when (attempt < 15 && (e is IOException or UnauthorizedAccessException)) { Thread.Sleep(200); }
        }
    }

    /// <summary>
    /// Whether the rollback task for a change exists. RuleHelper runs as administrator and reads the task folder
    /// directly: an unreadable record (a standard user can hold it open) then blocks only when a rollback is really pending.
    /// </summary>
    private static bool RollbackTaskExists(string changeId) =>
        Core.Planning.RuleDraft.IsValidId(changeId)
        && File.Exists(Path.Combine(Environment.SystemDirectory, "Tasks", ProductInfo.Name, PowerShellWriter.RollbackTaskName(changeId)));

    private static bool RuleDraftIdOk(string id) => Core.Planning.RuleDraft.IsValidId(id);

    private static void MarkUndone(string undoneId, string byId)
    {
        if (!Core.Planning.RuleDraft.IsValidId(undoneId)) return;
        string file = Path.Combine(ProductInfo.ChangesDirectory, undoneId + ".json");
        if (!File.Exists(file)) return;
        var record = ChangeRecord.Parse(File.ReadAllText(file));
        SaveRecord(record with { UndoneBy = byId });
    }

    /// <summary>
    /// The elevated child does not inherit RuleHelper's environment, which a standard user can influence
    /// (HKCU\Environment). It gets an allowlist built from Windows APIs, not from environment values:
    /// no profiler, startup-hook or module-path variable can reach it.
    /// </summary>
    internal static void ScrubEnvironment(ProcessStartInfo psi)
    {
        string windows = Environment.GetFolderPath(Environment.SpecialFolder.Windows);
        string system = Environment.SystemDirectory;
        var clean = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase)
        {
            ["SystemRoot"] = windows,
            ["windir"] = windows,
            ["SystemDrive"] = Path.GetPathRoot(windows)!.TrimEnd('\\'),
            ["ComSpec"] = Path.Combine(system, "cmd.exe"),
            ["PATHEXT"] = ".COM;.EXE;.BAT;.CMD",
            ["Path"] = string.Join(';', system, windows, Path.Combine(system, "Wbem"), Path.Combine(system, "WindowsPowerShell", "v1.0")),
            ["PSModulePath"] = Path.Combine(system, "WindowsPowerShell", "v1.0", "Modules"),
            ["TEMP"] = Path.Combine(windows, "Temp"),
            ["TMP"] = Path.Combine(windows, "Temp"),
            ["ProgramData"] = Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData),
            ["ALLUSERSPROFILE"] = Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData),
            ["ProgramFiles"] = Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles),
            ["ProgramFiles(x86)"] = Environment.GetFolderPath(Environment.SpecialFolder.ProgramFilesX86),
            ["CommonProgramFiles"] = Environment.GetFolderPath(Environment.SpecialFolder.CommonProgramFiles),
            ["USERPROFILE"] = Environment.GetFolderPath(Environment.SpecialFolder.UserProfile),
            ["APPDATA"] = Environment.GetFolderPath(Environment.SpecialFolder.ApplicationData),
            ["LOCALAPPDATA"] = Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),
            ["COMPUTERNAME"] = Environment.MachineName,
            ["USERNAME"] = Environment.UserName,
            ["USERDOMAIN"] = Environment.UserDomainName,
            ["NUMBER_OF_PROCESSORS"] = Environment.ProcessorCount.ToString(CultureInfo.InvariantCulture),
            ["PROCESSOR_ARCHITECTURE"] = System.Runtime.InteropServices.RuntimeInformation.OSArchitecture switch
            {
                System.Runtime.InteropServices.Architecture.Arm64 => "ARM64",
                System.Runtime.InteropServices.Architecture.X86 => "x86",
                _ => "AMD64",
            },
            ["OS"] = "Windows_NT",
        };
        psi.Environment.Clear();
        foreach (var (key, value) in clean) if (!string.IsNullOrEmpty(value)) psi.Environment[key] = value;
    }

    /// <summary>
    /// Variables that make a .NET process load other code (profilers, startup hooks, another runtime). By the
    /// time RuleHelper's code runs such code may already be loaded, so this is a best-effort tripwire: it
    /// stops RuleHelper from going on in an environment someone prepared, and says so.
    /// </summary>
    public static IReadOnlyList<string> SuspiciousEnvironment()
    {
        // Every runtime-configuration prefix counts (DOTNET_GCPath, DOTNET_GCName and others also load code),
        // except a few names known only to affect the .NET command-line tools' output.
        string[] prefixes = ["COR_", "CORECLR_", "COMPLUS_", "DOTNET_"];
        string[] harmless = ["DOTNET_CLI_TELEMETRY_OPTOUT", "DOTNET_NOLOGO", "DOTNET_SKIP_FIRST_TIME_EXPERIENCE", "DOTNET_CLI_UI_LANGUAGE", "DOTNET_GENERATE_ASPNET_CERTIFICATE"];
        var found = new List<string>();
        foreach (System.Collections.DictionaryEntry e in Environment.GetEnvironmentVariables())
        {
            string key = (string)e.Key;
            if (prefixes.Any(p => key.StartsWith(p, StringComparison.OrdinalIgnoreCase)) && !harmless.Contains(key, StringComparer.OrdinalIgnoreCase))
                found.Add(key);
        }
        return found;
    }

    /// <summary>Starts a system tool by absolute path, never through PATH or the current directory (CWE-426).</summary>
    internal static (int ExitCode, string Output) Run(string exe, string[] arguments, TimeSpan timeout)
    {
        var psi = new ProcessStartInfo(exe)
        {
            UseShellExecute = false, CreateNoWindow = true, RedirectStandardOutput = true, RedirectStandardError = true,
            WorkingDirectory = Environment.SystemDirectory,
        };
        foreach (var a in arguments) psi.ArgumentList.Add(a);
        ScrubEnvironment(psi);
        using var process = Process.Start(psi) ?? throw new IOException($"{exe} could not be started.");
        var stdout = process.StandardOutput.ReadToEndAsync();
        var stderr = process.StandardError.ReadToEndAsync();
        if (!process.WaitForExit(timeout))
        {
            process.Kill(entireProcessTree: true);
            throw new TimeoutException($"{Path.GetFileName(exe)} did not finish within {timeout.TotalMinutes:0} minutes and was stopped.");
        }
        return (process.ExitCode, stdout.Result + (stderr.Result.Length > 0 ? Environment.NewLine + stderr.Result : ""));
    }
}
