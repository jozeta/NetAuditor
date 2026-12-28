using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;
using Microsoft.UI.Xaml.Navigation;
using NetAuditor.App.Services;
using NetAuditor.App.ViewModels;
using NetAuditor.Core.Changes;

namespace NetAuditor.App.Pages;

/// <summary>History of the changes RuleHelper made, with undo. Reads the records; changes nothing itself.</summary>
public sealed partial class ChangesPage : Page, IAppPage
{
    public ChangesPage() { InitializeComponent(); Localization.Localizer.Apply(Content); }

    protected override async void OnNavigatedTo(NavigationEventArgs e)
    {
        base.OnNavigatedTo(e);
        await App.Guard(RefreshAsync);
    }

    public void FocusSearch() => List.Focus(FocusState.Keyboard);

    public Task RefreshAsync()
    {
        var records = App.Changes.Records(out int unreadable);
        List.ItemsSource = records.Select(r => new ChangeItem(r)).ToList();
        CountText.Text = records.Count == 0 ? "No changes yet." : $"{Format.Count(records.Count)} change(s)" + (unreadable > 0 ? $"; {unreadable} record(s) could not be read" : "");
        if (ChangeService.WhyNot is { } why)
        {
            MessageBar.Severity = InfoBarSeverity.Informational;
            MessageBar.Message = why;
            MessageBar.IsOpen = true;
        }
        UndoButton.IsEnabled = false;
        ConfirmButton.IsEnabled = false;
        if (records.FirstOrDefault(r => r.RollbackPending(DateTime.UtcNow)) is { } pending)
        {
            MessageBar.Severity = InfoBarSeverity.Warning;
            MessageBar.Message = $"\"{pending.Applied.Title}\" returns to the previous configuration at {Format.Time(pending.RollbackDueUtc!.Value)} unless you confirm that it works. Select it and choose \"Confirm it works…\".";
            MessageBar.IsOpen = true;
        }
        return Task.CompletedTask;
    }

    private async void OnRefreshClick(object sender, RoutedEventArgs e) => await App.Guard(RefreshAsync);

    private async void OnConfirmClick(object sender, RoutedEventArgs e) => await App.Guard(async () =>
    {
        if (List.SelectedItem is not ChangeItem item) return;
        var result = await App.Changes.ConfirmAsync(item.Record.Applied.Id);
        MainWindow.Instance?.SetStatus(result.Message);
        await RefreshAsync();
    });

    private void OnSelectionChanged(object sender, SelectionChangedEventArgs e)
    {
        if (List.SelectedItem is not ChangeItem item) { UndoButton.IsEnabled = ConfirmButton.IsEnabled = false; return; }
        UndoButton.IsEnabled = item.CanUndo;
        ConfirmButton.IsEnabled = item.Record.RollbackPending(DateTime.UtcNow);
        var model = Explainer.Change(item.Record);
        // A rule this app created can be opened in the builder again while it still exists.
        if (item.Record.UndoneBy is null && item.Record.Status != ChangeStatus.RolledBack
            && item.Record.Applied.Operations is [{ Kind: ChangeKind.CreateRule or ChangeKind.UpdateCreatedRule, Rule: { } rule }])
            model = model.WithActions(new DetailAction("Edit this rule in the rule builder…", () => _ = App.Guard(() => EditAsync(rule))));
        App.Details.Show(model);
    }

    /// <summary>
    /// Opens the rule as it is now: it must still exist, and its current enabled state is kept
    /// (the record holds the state at the time of the change).
    /// </summary>
    private async Task EditAsync(NetAuditor.Core.Planning.RuleDraft recorded)
    {
        var rules = await App.Data.RulesAsync(CancellationToken.None);
        var live = rules.FirstOrDefault(r => string.Equals(r.Id, recorded.RuleName, StringComparison.Ordinal));
        if (live is null)
        {
            MessageBar.Severity = InfoBarSeverity.Warning;
            MessageBar.Message = "This rule no longer exists in the firewall, so it cannot be edited. Create a new rule instead.";
            MessageBar.IsOpen = true;
            return;
        }
        // A rule changed outside the app since it was recorded is not reopened from the record: applying would
        // silently put back the older definition.
        var differences = recorded.DifferencesFrom(live);
        if (differences.Count > 0)
        {
            MessageBar.Severity = InfoBarSeverity.Warning;
            MessageBar.Message = "This rule was changed outside the app since it was recorded, so it is not opened for editing ("
                + string.Join("; ", differences.Take(3)) + "). Review it on the Firewall rules page.";
            MessageBar.IsOpen = true;
            return;
        }
        MainWindow.Instance?.Navigate("builder", recorded with { Enabled = live.Enabled });
    }

    private async void OnUndoClick(object sender, RoutedEventArgs e) => await App.Guard(UndoAsync);

    private async Task UndoAsync()
    {
        if (List.SelectedItem is not ChangeItem { CanUndo: true } item) return;
        UndoButton.IsEnabled = false;
        var result = await App.Changes.ApplyAsync(item.Record.Undo! with { Id = NetAuditor.Core.Planning.RuleDraft.NewId(), CreatedUtc = DateTime.UtcNow });
        MessageBar.Severity = result.Outcome switch
        {
            HelperOutcome.Applied => InfoBarSeverity.Success,
            HelperOutcome.AppliedWithProblems => InfoBarSeverity.Warning,
            HelperOutcome.Cancelled or HelperOutcome.NotApplied => InfoBarSeverity.Informational,
            _ => InfoBarSeverity.Error,
        };
        MessageBar.Message = result.Message;
        MessageBar.IsOpen = true;
        await RefreshAsync();
    }
}
