using System.Globalization;
using System.Text;
using NetAuditor.Core;
using NetAuditor.Core.Changes;
using NetAuditor.Core.Firewall;

namespace NetAuditor.RuleHelper;

/// <summary>
/// Shows exactly what will change (plain language and the script that will run), and applies only when
/// the user presses Apply. After applying it shows the verification and offers to restore the backup.
/// </summary>
internal sealed class ReviewForm : Form
{
    private readonly PreparedChange _prepared;
    private readonly TextBox _changes = ReadOnlyBox(monospace: false);
    private readonly TextBox _script = ReadOnlyBox(monospace: true);
    private readonly Label _status = new() { AutoSize = false, Dock = DockStyle.Fill, TextAlign = ContentAlignment.MiddleLeft };
    private readonly Button _apply = new() { Text = "&Apply", AutoSize = true, Enabled = false };
    private readonly Button _restore = new() { Text = "&Restore backup", AutoSize = true, Visible = false };
    private readonly Button _close = new() { Text = "&Cancel", AutoSize = true, DialogResult = DialogResult.Cancel };
    private readonly Button _keep = new() { Text = "Everything &works: keep it", AutoSize = true, Visible = false };
    private readonly System.Windows.Forms.Timer _countdown = new() { Interval = 1000 };
    private ApplyResult? _result;
    private bool _applying;

    public int ExitCode { get; private set; } = 1;

    public ReviewForm(PreparedChange prepared)
    {
        _prepared = prepared;
        Text = $"{ProductInfo.Name} RuleHelper: review changes";
        AccessibleName = Text;
        Font = SystemFonts.MessageBoxFont;
        MinimumSize = new Size(760, 560);
        Size = new Size(980, 760);
        StartPosition = FormStartPosition.CenterScreen;
        CancelButton = _close;

        var heading = new Label
        {
            Text = ChangeDescriber.Visible(prepared.Set.Title), UseMnemonic = false, AutoSize = true, Font = new Font(Font.FontFamily, Font.Size * 1.4f, FontStyle.Bold), Padding = new Padding(0, 0, 0, 6),
        };
        var tabs = new TabControl { Dock = DockStyle.Fill };
        var summary = new TabPage("What will change") { Padding = new Padding(6) };
        summary.Controls.Add(_changes);
        var script = new TabPage("Exact script") { Padding = new Padding(6) };
        script.Controls.Add(_script);
        tabs.TabPages.Add(summary);
        tabs.TabPages.Add(script);
        _changes.AccessibleName = "Changes to review";
        _script.AccessibleName = "Script that will run";

        var buttons = new FlowLayoutPanel { FlowDirection = FlowDirection.RightToLeft, Dock = DockStyle.Fill, AutoSize = true };
        buttons.Controls.AddRange([_close, _apply, _restore, _keep]);
        var layout = new TableLayoutPanel { Dock = DockStyle.Fill, ColumnCount = 1, RowCount = 4, Padding = new Padding(12) };
        layout.RowStyles.Add(new RowStyle(SizeType.AutoSize));
        layout.RowStyles.Add(new RowStyle(SizeType.Percent, 100));
        layout.RowStyles.Add(new RowStyle(SizeType.Absolute, 48));
        layout.RowStyles.Add(new RowStyle(SizeType.AutoSize));
        layout.Controls.Add(heading, 0, 0);
        layout.Controls.Add(tabs, 0, 1);
        layout.Controls.Add(_status, 0, 2);
        layout.Controls.Add(buttons, 0, 3);
        Controls.Add(layout);

        _apply.Click += async (_, _) => await ApplyAsync();
        _restore.Click += (_, _) => Restore();
        _keep.Click += (_, _) => Keep();
        _countdown.Tick += (_, _) => ShowCountdown();
        FormClosing += (_, e) =>
        {
            // The title bar's X still works while the buttons are disabled. Closing now would end this process in the
            // middle of the change, before it is verified and recorded.
            if (_applying && e.CloseReason == CloseReason.UserClosing) { e.Cancel = true; return; }
            // Closing without confirming is safe: the rollback still runs. Say so, once.
            if (_result?.Record.RollbackPending(DateTime.UtcNow) == true && e.CloseReason == CloseReason.UserClosing
                && MessageBox.Show(this, "You have not confirmed that everything works, so the previous configuration returns automatically at "
                    + _result.Record.RollbackDueUtc!.Value.ToLocalTime().ToString("t", CultureInfo.CurrentCulture)
                    + ". You can still confirm from the app's Changes page until then. Close?", Text, MessageBoxButtons.YesNo, MessageBoxIcon.Information) != DialogResult.Yes)
                e.Cancel = true;
        };
        ShowReview();
    }

    private static TextBox ReadOnlyBox(bool monospace) => new()
    {
        Multiline = true, ReadOnly = true, ScrollBars = ScrollBars.Both, WordWrap = !monospace, Dock = DockStyle.Fill,
        Font = monospace ? new Font(FontFamily.GenericMonospace, 9.5f) : SystemFonts.MessageBoxFont,
    };

    private void ShowReview()
    {
        var sb = new StringBuilder();
        var p = _prepared;
        if (p.Violations.Count > 0)
        {
            sb.AppendLine("THESE CHANGES CANNOT BE APPLIED:");
            foreach (var v in p.Violations) sb.Append("  • ").AppendLine(v);
            sb.AppendLine();
        }
        sb.AppendLine("Changes, in the order they are applied:");
        int i = 0;
        foreach (var op in p.Set.Operations) sb.Append("  ").Append(++i).Append(". ").AppendLine(ChangeDescriber.Describe(op, p.Before));
        sb.AppendLine();
        sb.AppendLine("Before applying, RuleHelper saves a complete backup of the firewall policy. Every change can be undone from the app's Changes page.");
        if (p.Set.RollbackMinutes > 0)
            sb.AppendLine().AppendLine("AUTOMATIC ROLLBACK: before changing anything, RuleHelper registers a one-time task that restores the backup "
                + p.Set.RollbackMinutes.ToString(CultureInfo.CurrentCulture) + " minutes after the change, unless you confirm that everything still works. It also runs after a restart, without network, and if this window is closed.");
        if (ChangeApplier.VerifiedUndoTarget(p.Set) is { } target && target.RollbackPending(DateTime.UtcNow))
            sb.AppendLine().AppendLine("\"" + target.Applied.Title + "\" is still waiting for confirmation. Undoing it also cancels its automatic rollback.");
        if (SystemInformation.TerminalServerSession && p.Set.Operations.Any(CouldCutRemoteAccess))
            sb.AppendLine().AppendLine("WARNING: you are connected to this computer remotely. A block rule or default-deny setting can end the remote session with no way back in.");
        if (p.ReadProblems.Count > 0)
        {
            sb.AppendLine().AppendLine("Some firewall information could not be read; checks that depend on it may be incomplete:");
            foreach (var r in p.ReadProblems) sb.Append("  • ").AppendLine(r);
        }
        if (!WriteGate.Allowed)
            sb.AppendLine().AppendLine($"This is a development build: Apply is disabled unless {ProductInfo.AllowFirewallWritesVariable}=1 (test VM only).");
        _changes.Text = sb.ToString();
        _script.Text = p.Script.Length > 0 ? p.Script : "(no script: the change set was refused)";
        _apply.Enabled = p.CanApply && WriteGate.Allowed;
        _status.Text = p.CanApply ? "Review the changes and the script, then choose Apply." : "Nothing can be applied. Close this window and correct the change in the app.";
        if (_apply.Enabled) AcceptButton = null; // Enter must never apply by accident.
    }

    private static bool CouldCutRemoteAccess(ChangeOperation op) =>
        op.Kind == ChangeKind.SetDefaultAction && op.Action == DefaultAction.Block
        || op.Kind is ChangeKind.CreateRule or ChangeKind.UpdateCreatedRule && op.Rule!.Action == RuleAction.Block
        || op.Kind == ChangeKind.DisableRule || op.Kind == ChangeKind.RestoreBackup;

    private async Task ApplyAsync()
    {
        _apply.Enabled = false;
        _close.Enabled = false;
        _applying = true;
        UseWaitCursor = true;
        try
        {
            var progress = new Progress<string>(text => _status.Text = text);
            _result = await Task.Run(() => ChangeApplier.Apply(_prepared, ((IProgress<string>)progress).Report));
            ShowResult(_result);
        }
        catch (Exception e) when (e is InvalidOperationException or IOException or UnauthorizedAccessException or TimeoutException or InvalidDataException
            or System.ComponentModel.Win32Exception or System.Management.ManagementException or System.Runtime.InteropServices.COMException)
        {
            _status.Text = "Not applied: " + e.Message;
            _changes.AppendText(Environment.NewLine + "NOT APPLIED: " + e.Message + Environment.NewLine);
            ExitCode = 1;
        }
        finally
        {
            _applying = false;
            UseWaitCursor = false;
            _close.Enabled = true;
            _close.Text = "&Close";
        }
    }

    private void ShowResult(ApplyResult result)
    {
        var r = result.Record;
        var sb = new StringBuilder(_changes.Text).AppendLine();
        sb.AppendLine("RESULT: " + r.Status switch
        {
            ChangeStatus.Verified => "applied, and every change was read back as reviewed.",
            ChangeStatus.VerificationFailed => "applied, but reading back found differences:",
            ChangeStatus.Failed => "the script stopped with an error. Some changes may have been made:",
            _ => r.Status.ToString(),
        });
        foreach (var p in r.Problems) sb.Append("  • ").AppendLine(p);
        sb.Append("Backup: ").AppendLine(r.BackupId);
        sb.AppendLine().AppendLine("Script output:").AppendLine(result.Output.Trim());
        _changes.Text = sb.ToString();
        bool ok = r.Status == ChangeStatus.Verified;
        _status.Text = ok ? "Done. You can undo this change from the app's Changes page." : "Something did not work. You can restore the backup taken just before this change.";
        _restore.Visible = !ok;
        ExitCode = ok ? 0 : 2;
        if (r.RollbackTask is not null)
        {
            // Default-deny is on: the user checks that what they need still works, or it is undone automatically.
            _keep.Visible = ok;
            _restore.Visible = true;
            _restore.Text = "&Return now";
            _changes.AppendText(Environment.NewLine + "Check now that what you need still works: open a website, check e-mail, use the programs you rely on. "
                + "If you do nothing, the previous configuration returns automatically." + Environment.NewLine);
            _countdown.Start();
            ShowCountdown();
        }
    }

    private void ShowCountdown()
    {
        if (_result?.Record is not { } r || r.RollbackDueUtc is not { } due) return;
        if (!r.RollbackPending(DateTime.UtcNow))
        {
            _countdown.Stop();
            if (r.RollbackConfirmedUtc is null && r.Status != ChangeStatus.RolledBack)
                _status.Text = "The rollback time has passed: Windows is restoring the previous configuration.";
            return;
        }
        var left = due - DateTime.UtcNow;
        _status.Text = $"Automatic rollback in {(int)left.TotalMinutes}:{left.Seconds:00}. Confirm that everything works to keep the new configuration.";
    }

    private void Keep()
    {
        if (_result is null) return;
        try
        {
            var updated = ChangeApplier.ConfirmWorking(_result.Record);
            _result = _result with { Record = updated };
            _countdown.Stop();
            _keep.Enabled = false;
            if (updated.Status == ChangeStatus.RolledBack) ExitCode = 1; // the previous configuration is back
            _status.Text = updated.Status == ChangeStatus.RolledBack
                ? "Too late: the rollback had already run and the previous configuration is back."
                : "Kept. The automatic rollback was removed. You can still undo this change from the app's Changes page.";
        }
        catch (Exception e) when (e is InvalidOperationException or IOException or UnauthorizedAccessException or TimeoutException or InvalidDataException)
        {
            _status.Text = "Could not confirm: " + e.Message + " The rollback is still scheduled.";
        }
    }

    private void Restore()
    {
        if (_result is null) return;
        var answer = MessageBox.Show(this,
            $"Restore the whole firewall policy from backup {_result.Record.BackupId}? This replaces all local rules and settings with those saved just before this change.",
            Text, MessageBoxButtons.YesNo, MessageBoxIcon.Warning, MessageBoxDefaultButton.Button2);
        if (answer != DialogResult.Yes) return;
        try
        {
            var (exit, output) = ChangeApplier.RestoreBackup(_result.Record);
            _status.Text = exit == 0 ? "The backup was restored." : $"Restoring failed (netsh exit code {exit}).";
            _changes.AppendText(Environment.NewLine + "Restore: " + output.Trim() + Environment.NewLine);
            if (exit == 0)
            {
                _restore.Enabled = false;
                _keep.Enabled = false;
                _countdown.Stop();
                _result = _result with { Record = _result.Record with { Status = ChangeStatus.RolledBack } };
                ExitCode = 1; // nothing of the change remains
            }
        }
        catch (Exception e) when (e is InvalidOperationException or IOException or UnauthorizedAccessException or TimeoutException or InvalidDataException)
        {
            _status.Text = "Restoring failed: " + e.Message;
        }
    }
}
