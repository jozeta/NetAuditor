using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;
using NetAuditor.App.Services;
using NetAuditor.App.ViewModels;
using NetAuditor.Core.Changes;
using NetAuditor.Core.Pipe;

namespace NetAuditor.App.Pages;

public sealed partial class RulesPage : Page, IAppPage
{
    private List<RuleItem> _all = [];
    private bool _loaded;
    private int _selectionVersion;

    public RulesPage()
    {
        InitializeComponent();
        Localization.Localizer.Apply(Content);
        Loaded += async (_, _) => { if (!_loaded) { _loaded = true; await App.Guard(RefreshAsync); } };
    }

    public void FocusSearch() => SearchBox.Focus(FocusState.Keyboard);

    private int _load;

    protected override void OnNavigatedFrom(Microsoft.UI.Xaml.Navigation.NavigationEventArgs e)
    {
        base.OnNavigatedFrom(e);
        // What is still loading must not write to the details pane of the next page.
        _selectionVersion++;
        _load++;
        _left = true;
    }

    private bool _left;

    protected override void OnNavigatedTo(Microsoft.UI.Xaml.Navigation.NavigationEventArgs e)
    {
        base.OnNavigatedTo(e);
        // Another page asked for one rule: show it whatever the filters were.
        if (e.Parameter is string name)
        {
            EnabledOnly.IsChecked = false;
            SearchBox.Text = name;
        }
    }

    public async Task RefreshAsync()
    {
        int version = ++_load;
        Busy.IsActive = true;
        ErrorBar.IsOpen = false;
        try
        {
            var rows = await App.Data.RulesAsync(CancellationToken.None);
            if (version != _load) return;
            _all = [.. rows.Select(r => new RuleItem(r)).OrderBy(r => r.Name, StringComparer.CurrentCultureIgnoreCase)];
            ApplyFilter();
        }
        catch (DataUnavailableException ex)
        {
            if (version != _load) return;
            ErrorBar.Message = ex.Message;
            ErrorBar.IsOpen = true;
        }
        finally { Busy.IsActive = false; }
    }

    private void ApplyFilter()
    {
        string text = SearchBox.Text.Trim();
        // Tag="" in XAML arrives as null: read it null-safely.
        string tag = (TagBox.SelectedItem as ComboBoxItem)?.Tag as string ?? "";
        string direction = (DirectionBox.SelectedItem as ComboBoxItem)?.Tag as string ?? "";
        bool enabledOnly = EnabledOnly.IsChecked == true;
        var shown = _all.Where(r =>
            (!enabledOnly || r.Row.Enabled)
            && (direction.Length == 0 || r.Row.Direction == direction)
            && (tag.Length == 0 || r.Row.Tags.Contains(tag))
            && (text.Length == 0 || Contains(r.Row.DisplayName, text) || Contains(r.Row.Program, text) || Contains(r.Row.Service, text) || Contains(r.Row.Group, text)))
            .ToList();
        List.ItemsSource = shown;
        CountText.Text = $"Showing {Format.Count(shown.Count)} of {Format.Count(_all.Count)} rules";
    }

    /// <summary>
    /// Changes the product may offer for a rule: disable or enable a local rule, remove a rule this app created.
    /// Each goes to RuleHelper, which re-checks it and shows it before anything changes.
    /// </summary>
    private DetailsModel WithRuleActions(DetailsModel model, RuleRow rule)
    {
        if (rule.Origin != "Local") return model;
        var actions = new List<DetailAction>
        {
            rule.Enabled
                ? new DetailAction("Disable this rule…", () => _ = App.Guard(() => ApplyAsync(ChangeOperation.Disable(rule.Id), $"Disable rule: {rule.DisplayName}")),
                    "RuleHelper shows the change and asks for administrator permission. Undo is on the Changes page.")
                : new DetailAction("Enable this rule…", () => _ = App.Guard(() => ApplyAsync(ChangeOperation.Enable(rule.Id), $"Enable rule: {rule.DisplayName}")),
                    "RuleHelper shows the change and asks for administrator permission. Undo is on the Changes page."),
        };
        if (IsCreatedByThisApp(rule))
            actions.Add(new DetailAction("Remove this rule…", () => _ = App.Guard(() => ApplyAsync(ChangeOperation.Remove(rule.Id), $"Remove rule: {rule.DisplayName}")),
                "Only rules this app created can be removed. RuleHelper checks that again before removing it."));
        return model.WithActions([.. actions]);
    }

    private static bool IsCreatedByThisApp(RuleRow rule) =>
        rule.Group == NetAuditor.Core.ProductInfo.FirewallRuleGroup && rule.Id.StartsWith(NetAuditor.Core.ProductInfo.Name + "-", StringComparison.Ordinal)
        && NetAuditor.Core.Planning.RuleDraft.IsValidId(rule.Id[(NetAuditor.Core.ProductInfo.Name.Length + 1)..]);

    private async Task ApplyAsync(ChangeOperation operation, string title)
    {
        var set = new ChangeSet { Id = NetAuditor.Core.Planning.RuleDraft.NewId(), Title = title, CreatedUtc = DateTime.UtcNow, Operations = [operation] };
        var result = await App.Changes.ApplyAsync(set);
        MainWindow.Instance?.SetStatus(result.Message);
        if (result.Outcome is not (HelperOutcome.Applied or HelperOutcome.AppliedWithProblems) || App.IsSynthetic) return;
        // The collector reads the rules again within a minute or so. Until then the list would still offer the old action.
        var changed = DateTime.UtcNow;
        MainWindow.Instance?.SetStatus(result.Message + " The list is updated when the collector has read the rules again.");
        for (int i = 0; i < 18 && !_left; i++)
        {
            await Task.Delay(TimeSpan.FromSeconds(5));
            try { if (_left || (await App.Data.ExposureAsync(CancellationToken.None)).RulesReadUtc is not { } read || read < changed) continue; }
            catch (DataUnavailableException) { return; } // the collector stopped; a refresh reports that
            await RefreshAsync();
            return;
        }
    }

    private static bool Contains(string? value, string text) => value?.Contains(text, StringComparison.OrdinalIgnoreCase) == true;

    private void OnFilterChanged(object sender, RoutedEventArgs e) { if (_loaded) ApplyFilter(); }

    private async void OnSelectionChanged(object sender, SelectionChangedEventArgs e) => await App.Guard(ShowSelectedAsync);

    private async Task ShowSelectedAsync()
    {
        if (List.SelectedItem is not RuleItem item) return;
        int version = ++_selectionVersion;
        App.Details.Show(WithRuleActions(Explainer.Rule(item.Row, null, null), item.Row));
        ShowUsagePanel(item.Row);
        try
        {
            var apps = await App.Data.RuleAppsAsync(item.Row.Id, CancellationToken.None);
            var traffic = await App.Data.RuleTrafficAsync(item.Row.Id, null, CancellationToken.None);
            var usage = await App.Data.RuleUsageAsync(item.Row.Id, CancellationToken.None) is [var first, ..] ? first : null;
            if (version != _selectionVersion) return;
            App.Details.Show(WithRuleActions(Explainer.Rule(item.Row, traffic, usage), item.Row));
            FillUsagePanel(item.Row, apps, traffic);
        }
        catch (DataUnavailableException ex)
        {
            if (version != _selectionVersion) return;
            UsageSummary.Text = $"Usage could not be read: {ex.Message}";
            MainWindow.Instance?.SetStatus($"Rule usage could not be read: {ex.Message}");
        }
        finally
        {
            if (version == _selectionVersion) UsageBusy.IsActive = false;
        }
    }

    private RuleRow? _usageRule;
    private bool _fillingUsage;

    private void ShowUsagePanel(RuleRow rule)
    {
        _usageRule = rule;
        UsagePanel.Visibility = Visibility.Visible;
        UsageTitle.Text = $"Used by: {rule.DisplayName}";
        UsageSummary.Text = "Loading…";
        UsageBusy.IsActive = true;
        _fillingUsage = true;
        UsageApps.ItemsSource = null;
        UsageTraffic.ItemsSource = null;
        _fillingUsage = false;
    }

    private void FillUsagePanel(RuleRow rule, IReadOnlyList<RuleAppRow> apps, IReadOnlyList<RuleTrafficRow> traffic)
    {
        long total = apps.Sum(a => a.Connections);
        // Windows does not say which rule allowed a connection: the credit is the collector's evaluation.
        string basis = " Evaluated by matching each observed connection against the rules: sole = only this rule matched, shared = other rules matched too, possible = a condition could not be decided.";
        if (apps.Count == 0)
        {
            UsageSummary.Text = (rule.Enabled ? "No observed connection matched this rule in the last 30 days." : "This rule is disabled, so no connection can use it.") +
                (rule.Action == "Block" ? " Connections a block rule stops are listed on the Blocked page, not here." : "") + basis;
            return;
        }
        UsageSummary.Text = $"{Format.Count(total)} connections from {Format.Count(apps.Count)} {(apps.Count == 1 ? "program" : "programs")} in the last 30 days." +
            (traffic.Count < total ? $" The connection list shows the newest {Format.Count(traffic.Count)}; select a program to see its connections." : "") + basis;
        _fillingUsage = true;
        UsageApps.ItemsSource = new List<RuleAppItem>([RuleAppItem.All(apps), .. apps.Select(a => new RuleAppItem(a))]);
        UsageApps.SelectedIndex = 0;
        UsageTraffic.ItemsSource = traffic.Select(t => new RuleTrafficItem(t)).ToList();
        _fillingUsage = false;
    }

    private async void OnUsageAppChanged(object sender, SelectionChangedEventArgs e)
    {
        if (_fillingUsage || _usageRule is not { } rule || UsageApps.SelectedItem is not RuleAppItem app) return;
        int version = _selectionVersion;
        await App.Guard(async () =>
        {
            UsageBusy.IsActive = true;
            try
            {
                var traffic = await App.Data.RuleTrafficAsync(rule.Id, app.Row, CancellationToken.None);
                if (version == _selectionVersion) UsageTraffic.ItemsSource = traffic.Select(t => new RuleTrafficItem(t)).ToList();
            }
            catch (DataUnavailableException ex)
            {
                MainWindow.Instance?.SetStatus($"Rule traffic could not be read: {ex.Message}");
            }
            finally { UsageBusy.IsActive = false; }
        });
    }

    private void OnUsageTrafficChanged(object sender, SelectionChangedEventArgs e)
    {
        if (UsageTraffic.SelectedItem is RuleTrafficItem t && _usageRule is { } rule)
            App.Details.Show(Explainer.RuleConnection(t.Row, rule));
    }

    private void OnCloseUsage(object sender, RoutedEventArgs e)
    {
        UsagePanel.Visibility = Visibility.Collapsed;
        _usageRule = null;
    }
}
