using System.ComponentModel;
using System.Diagnostics;
using NetAuditor.Core;
using NetAuditor.Core.Changes;

namespace NetAuditor.App.Services;

/// <summary>How a request to RuleHelper ended, as far as the app can tell.</summary>
public enum HelperOutcome { Applied, AppliedWithProblems, NotApplied, Cancelled, Unavailable, Unknown }

public sealed record HelperResult(HelperOutcome Outcome, string Message);

/// <summary>
/// The app's only route to a firewall change: it writes the change set to a file and starts RuleHelper,
/// which asks Windows for administrator rights, re-validates, shows the exact script and applies only
/// when the user confirms there. The app itself never changes anything. It also reads the change
/// records RuleHelper keeps (administrators write them, users may read them).
/// </summary>
public sealed class ChangeService
{
    private const int MaxRecordBytes = 8 * 1024 * 1024;
    private readonly List<ChangeRecord> _synthetic = [];

    public static string HelperPath => Path.Combine(AppContext.BaseDirectory, "RuleHelper", ProductInfo.RuleHelperFileName);

    private static string PendingDirectory =>
        Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), ProductInfo.Name, "pending");

    /// <summary>True when changes can be handed to RuleHelper (it is installed next to the app, and the data is real).</summary>
    public static bool CanApply => !App.IsSynthetic && File.Exists(HelperPath);

    /// <summary>Why <see cref="CanApply"/> is false, in words for the user.</summary>
    public static string? WhyNot => App.IsSynthetic
        ? "This window shows synthetic data: changes are simulated and nothing is changed on this computer."
        : !File.Exists(HelperPath) ? $"RuleHelper is not installed next to the app ({HelperPath}). Export the change as a PowerShell script instead." : null;

    public async Task<HelperResult> ApplyAsync(ChangeSet set)
    {
        ArgumentNullException.ThrowIfNull(set);
        if (App.IsSynthetic)
        {
            _synthetic.Add(new ChangeRecord
            {
                Applied = set, Undo = UndoPlanner.Plan(set, new FirewallState([], []), $"{DateTime.Now:yyyyMMdd-HHmmss}-{set.Id[..8]}"),
                BackupId = $"{DateTime.Now:yyyyMMdd-HHmmss}-{set.Id[..8]}", AppliedUtc = DateTime.UtcNow, Status = ChangeStatus.Verified,
                RollbackTask = set.RollbackMinutes > 0 ? "(simulated)" : null,
                RollbackDueUtc = set.RollbackMinutes > 0 ? DateTime.UtcNow.AddMinutes(set.RollbackMinutes) : null,
                Problems = ["Synthetic data: nothing was changed on this computer."],
            });
            if (set.UndoOf is { } undone && _synthetic.FindIndex(r => r.Applied.Id == undone) is >= 0 and var i)
                _synthetic[i] = _synthetic[i] with { UndoneBy = set.Id };
            return new HelperResult(HelperOutcome.Applied, "Simulated (synthetic data): nothing was changed.");
        }
        if (!File.Exists(HelperPath)) return new HelperResult(HelperOutcome.Unavailable, WhyNot!);

        Directory.CreateDirectory(PendingDirectory);
        string file = Path.Combine(PendingDirectory, set.Id + ".json");
        await File.WriteAllTextAsync(file, ChangeSetJson.Write(set), new System.Text.UTF8Encoding(false));
        try
        {
            // ShellExecute with "runas" is the documented way to ask for elevation; this is the one place the app
            // uses UseShellExecute = true. The helper is started by absolute path from the app's own folder.
            var psi = new ProcessStartInfo(HelperPath)
            {
                UseShellExecute = true, Verb = "runas", Arguments = $"--change-set \"{file}\"",
                WorkingDirectory = Path.GetDirectoryName(HelperPath)!,
            };
            using var process = Process.Start(psi) ?? throw new Win32Exception("RuleHelper did not start.");
            await process.WaitForExitAsync();
            return process.ExitCode switch
            {
                0 => new HelperResult(HelperOutcome.Applied, "The change was applied and verified."),
                2 => new HelperResult(HelperOutcome.AppliedWithProblems, "The change was applied with problems. See the Changes page."),
                1 => new HelperResult(HelperOutcome.NotApplied, "Nothing was changed."),
                var code => new HelperResult(HelperOutcome.Unknown, $"RuleHelper ended unexpectedly (code {code}). It is not known whether the change was made: see the Changes page."),
            };
        }
        catch (Win32Exception e) when (e.NativeErrorCode == 1223) // ERROR_CANCELLED: the UAC prompt was declined
        {
            return new HelperResult(HelperOutcome.Cancelled, "Administrator permission was not given. Nothing was changed.");
        }
        catch (Win32Exception e)
        {
            return new HelperResult(HelperOutcome.Unavailable, $"RuleHelper could not be started: {e.Message}");
        }
        finally
        {
            try { File.Delete(file); }
            catch (Exception e) when (e is IOException or UnauthorizedAccessException) { } // a leftover pending file is harmless; it is overwritten by ID next time
        }
    }

    /// <summary>
    /// Asks RuleHelper to cancel the automatic rollback of a change the user says works. RuleHelper asks for
    /// administrator rights and confirms again in its own window.
    /// </summary>
    public async Task<HelperResult> ConfirmAsync(string changeId)
    {
        if (!NetAuditor.Core.Planning.RuleDraft.IsValidId(changeId)) throw new ArgumentException("Not a change ID.", nameof(changeId));
        if (App.IsSynthetic)
        {
            if (_synthetic.FindIndex(r => r.Applied.Id == changeId) is >= 0 and var i)
                _synthetic[i] = _synthetic[i] with { RollbackConfirmedUtc = DateTime.UtcNow };
            return new HelperResult(HelperOutcome.Applied, "Simulated (synthetic data): nothing was changed.");
        }
        if (!File.Exists(HelperPath)) return new HelperResult(HelperOutcome.Unavailable, WhyNot!);
        try
        {
            var psi = new ProcessStartInfo(HelperPath)
            {
                UseShellExecute = true, Verb = "runas", Arguments = "--confirm " + changeId,
                WorkingDirectory = Path.GetDirectoryName(HelperPath)!,
            };
            using var process = Process.Start(psi) ?? throw new Win32Exception("RuleHelper did not start.");
            await process.WaitForExitAsync();
            return process.ExitCode == 0
                ? new HelperResult(HelperOutcome.Applied, "The change is kept; its automatic rollback was cancelled.")
                : new HelperResult(HelperOutcome.NotApplied, "The rollback was not cancelled. See the Changes page.");
        }
        catch (Win32Exception e) when (e.NativeErrorCode == 1223)
        {
            return new HelperResult(HelperOutcome.Cancelled, "Administrator permission was not given. The rollback is still scheduled.");
        }
        catch (Win32Exception e)
        {
            return new HelperResult(HelperOutcome.Unavailable, $"RuleHelper could not be started: {e.Message}");
        }
    }

    /// <summary>Asks RuleHelper to turn auditing of blocked connections on, or to put the earlier audit policy back.</summary>
    public static async Task<HelperResult> SetAuditAsync(bool on)
    {
        if (App.IsSynthetic) return new HelperResult(HelperOutcome.Applied, "Simulated (synthetic data): nothing was changed.");
        if (!File.Exists(HelperPath)) return new HelperResult(HelperOutcome.Unavailable, $"RuleHelper is not installed next to the app ({HelperPath}).");
        try
        {
            var psi = new ProcessStartInfo(HelperPath) { UseShellExecute = true, Verb = "runas", Arguments = on ? "--audit on" : "--audit off", WorkingDirectory = Path.GetDirectoryName(HelperPath)! };
            using var process = Process.Start(psi) ?? throw new Win32Exception("RuleHelper did not start.");
            await process.WaitForExitAsync();
            return process.ExitCode == 0
                ? new HelperResult(HelperOutcome.Applied, on ? "Windows now records blocked connections. The collector notices within ten minutes." : "The audit policy was put back.")
                : new HelperResult(HelperOutcome.NotApplied, "The audit policy was not changed.");
        }
        catch (Win32Exception e) when (e.NativeErrorCode == 1223)
        {
            return new HelperResult(HelperOutcome.Cancelled, "Administrator permission was not given. Nothing was changed.");
        }
        catch (Win32Exception e)
        {
            return new HelperResult(HelperOutcome.Unavailable, $"RuleHelper could not be started: {e.Message}");
        }
    }

    /// <summary>Change records, newest first. Unreadable records are counted in <paramref name="unreadable"/>.</summary>
    public IReadOnlyList<ChangeRecord> Records(out int unreadable)
    {
        unreadable = 0;
        if (App.IsSynthetic) return [.. _synthetic.OrderByDescending(r => r.AppliedUtc)];
        var list = new List<ChangeRecord>();
        if (!Directory.Exists(ProductInfo.ChangesDirectory)) return list;
        foreach (var file in Directory.EnumerateFiles(ProductInfo.ChangesDirectory, "*.json"))
        {
            try
            {
                if (new FileInfo(file).Length > MaxRecordBytes) { unreadable++; continue; }
                list.Add(ChangeRecord.Parse(File.ReadAllText(file)));
            }
            catch (Exception e) when (e is IOException or UnauthorizedAccessException or InvalidDataException)
            {
                unreadable++;
            }
        }
        return [.. list.OrderByDescending(r => r.AppliedUtc)];
    }
}
