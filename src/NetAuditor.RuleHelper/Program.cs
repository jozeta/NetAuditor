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
        if (args.Length != 2 || args[0] != "--change-set")
            return Fail("Usage: --change-set <file>. Start RuleHelper from the app.");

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

    private static int Fail(string message)
    {
        MessageBox.Show(message, $"{ProductInfo.Name} RuleHelper", MessageBoxButtons.OK, MessageBoxIcon.Error);
        return 1;
    }
}
