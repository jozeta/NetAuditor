using NetAuditor.Core;
using NetAuditor.Platform.Firewall;

namespace NetAuditor.RuleHelper;

/// <summary>
/// RuleHelper: one reviewed change set per run.
///   NetAuditor.RuleHelper.exe --change-set &lt;file&gt;
/// Exit codes: 0 applied and verified, 1 not applied (cancelled or refused), 2 applied with problems.
/// </summary>
internal static class Program
{
    [STAThread]
    private static int Main(string[] args)
    {
        ApplicationConfiguration.Initialize();
        if (ChangeApplier.SuspiciousEnvironment() is { Count: > 0 } suspicious)
            return Fail("RuleHelper will not run: this account's environment sets variables that make .NET programs load extra code ("
                        + string.Join(", ", suspicious) + "). Programs you did not intend could run with administrator rights. "
                        + "Remove these variables (System Properties, Environment Variables) and try again.");
        if (!CimFirewallReader.IsElevated())
            return Fail("RuleHelper must run as administrator. Start it from the app, which asks Windows for permission.");
        if (args.Length == 2 && args[0] == "--confirm")
            return Confirm(args[1]);
        if (args.Length == 2 && args[0] == "--audit" && args[1] is "on" or "off")
            return Audit(turnOn: args[1] == "on");
        if (args.Length != 2 || args[0] != "--change-set")
            return Fail("Usage: --change-set <file>, --confirm <change id> or --audit on|off. Start RuleHelper from the app.");

        Core.Changes.ChangeSet set;
        try { set = ChangeApplier.ReadChangeSet(args[1]); }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException or InvalidDataException or System.Text.DecoderFallbackException)
        {
            return Fail($"The change set could not be read: {e.Message}");
        }

        PreparedChange prepared;
        try { prepared = ChangeApplier.Prepare(set); }
        catch (Exception e) when (e is System.Management.ManagementException or UnauthorizedAccessException or System.Runtime.InteropServices.COMException)
        {
            return Fail($"The firewall configuration could not be read, so the change cannot be checked: {e.Message}");
        }

        using var form = new ReviewForm(prepared);
        Application.Run(form);
        return form.ExitCode;
    }

    /// <summary>Confirms a change with a pending automatic rollback, from the app's Changes page.</summary>
    private static int Confirm(string changeSetId)
    {
        Core.Changes.ChangeRecord record;
        try { record = ChangeApplier.LoadRecord(changeSetId); }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException or InvalidDataException) { return Fail($"The change record could not be read: {e.Message}"); }
        if (!record.RollbackPending(DateTime.UtcNow))
            return Fail("There is no pending automatic rollback for this change: it was confirmed already, or it has run.");
        var answer = MessageBox.Show(
            $"Keep \"{record.Applied.Title}\"?\n\nChoose Yes only if everything you need still works. Otherwise choose No: the previous configuration returns automatically at "
            + record.RollbackDueUtc!.Value.ToLocalTime().ToString("t", System.Globalization.CultureInfo.CurrentCulture) + ".",
            $"{ProductInfo.Name} RuleHelper", MessageBoxButtons.YesNo, MessageBoxIcon.Question, MessageBoxDefaultButton.Button2);
        if (answer != DialogResult.Yes) return 1;
        try
        {
            var updated = ChangeApplier.ConfirmWorking(record);
            if (updated.Status == Core.Changes.ChangeStatus.RolledBack) return Fail("Too late: the rollback had already run and the previous configuration is back.");
            return 0;
        }
        catch (Exception e) when (e is InvalidOperationException or IOException or UnauthorizedAccessException or TimeoutException or InvalidDataException)
        {
            return Fail("Could not confirm: " + e.Message + " The rollback is still scheduled.");
        }
    }

    /// <summary>Turns Windows' auditing of blocked connections on, or puts back what was there before.</summary>
    private static int Audit(bool turnOn)
    {
        string title = $"{ProductInfo.Name} RuleHelper";
        try
        {
            if (AuditPolicyChanger.WhyNot(turnOn) is { } why) return Fail(why);
            string text = turnOn
                ? "Let Windows record every blocked connection in the Security event log?\n\n"
                  + $"This turns on failure auditing for one subcategory, Filtering Platform Connection. {ProductInfo.Name} can then name the program and the rule for each block.\n\n"
                  + "The audit policy is backed up first, and you can put it back from the Coverage page. The Security log fills faster, so older events in it are overwritten sooner."
                : "Put the audit policy back as it was before?\n\nWindows then stops recording blocked connections, unless it already did so before.";
            if (MessageBox.Show(text, title, MessageBoxButtons.YesNo, MessageBoxIcon.Question, MessageBoxDefaultButton.Button2) != DialogResult.Yes) return 1;
            string result = turnOn ? AuditPolicyChanger.TurnOn() : AuditPolicyChanger.Restore();
            MessageBox.Show(result, title, MessageBoxButtons.OK, MessageBoxIcon.Information);
            return 0;
        }
        catch (Exception e) when (e is InvalidOperationException or IOException or UnauthorizedAccessException or TimeoutException or InvalidDataException
            or System.ComponentModel.Win32Exception or System.Management.ManagementException or System.Runtime.InteropServices.COMException or System.Text.Json.JsonException)
        {
            return Fail("The audit policy was not changed as intended: " + e.Message);
        }
    }

    private static int Fail(string message)
    {
        MessageBox.Show(message, $"{ProductInfo.Name} RuleHelper", MessageBoxButtons.OK, MessageBoxIcon.Error);
        return 1;
    }
}
