using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;
using NetAuditor.App.Services;
using NetAuditor.App.ViewModels;

namespace NetAuditor.App.Pages;

public sealed partial class CoveragePage : Page, IAppPage
{
    private bool _loaded;

    public CoveragePage()
    {
        InitializeComponent();
        Localization.Localizer.Apply(Content);
        Loaded += async (_, _) => { if (!_loaded) { _loaded = true; await App.Guard(RefreshAsync); } };
    }

    public void FocusSearch() => Sources.Focus(FocusState.Keyboard);

    public async Task RefreshAsync()
    {
        ErrorBar.IsOpen = false;
        try
        {
            var c = await App.Data.CoverageAsync(CancellationToken.None);
            var status = await App.Data.StatusAsync(CancellationToken.None);
            SummaryText.Text = $"Observing since {Format.Time(c.ObservationStartUtc)} · collector running for {c.CollectorUptime.TotalHours:0.#} hours in total · " +
                $"{Format.Count(status.FlowsStored)} connections stored · source: {App.Data.SourceName}\n" +
                $"Knowledge file: {App.Knowledge.Source}{(App.Knowledge.Problem is { } p ? $" (problem: {p})" : "")}";
            Sources.ItemsSource = c.Sources.Select(s => new SourceItem(s)).OrderBy(s => s.State is "OK" or "Running" ? 1 : 0).ToList();
            BlindSpots.ItemsSource = c.KnownBlindSpots.Select(b => new TextItem("• " + b)).ToList();
        }
        catch (DataUnavailableException ex)
        {
            ErrorBar.Message = ex.Message;
            ErrorBar.IsOpen = true;
        }
    }

    private async void OnRefreshClick(object sender, RoutedEventArgs e) => await App.Guard(RefreshAsync);

    private async void OnAuditOnClick(object sender, RoutedEventArgs e) => await App.Guard(() => SetAuditAsync(true));
    private async void OnAuditOffClick(object sender, RoutedEventArgs e) => await App.Guard(() => SetAuditAsync(false));

    private async Task SetAuditAsync(bool on)
    {
        var result = await ChangeService.SetAuditAsync(on);
        AuditResult.Severity = result.Outcome switch { HelperOutcome.Applied => InfoBarSeverity.Success, HelperOutcome.Unavailable => InfoBarSeverity.Error, _ => InfoBarSeverity.Informational };
        AuditResult.Message = result.Message;
        AuditResult.IsOpen = true;
    }

    private void OnSelectionChanged(object sender, SelectionChangedEventArgs e)
    {
        if (Sources.SelectedItem is SourceItem s) App.Details.Show(Explainer.Source(s.Row));
    }
}
