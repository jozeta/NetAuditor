using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;
using NetAuditor.App.Services;
using NetAuditor.App.ViewModels;

namespace NetAuditor.App.Pages;

public sealed partial class ExposurePage : Page, IAppPage
{
    private List<ExposureViewItem> _all = [];
    private bool _loaded;

    public ExposurePage()
    {
        InitializeComponent();
        Localization.Localizer.Apply(Content);
        Loaded += async (_, _) => { if (!_loaded) { _loaded = true; await App.Guard(RefreshAsync); } };
    }

    public void FocusSearch() => List.Focus(FocusState.Keyboard);

    public async Task RefreshAsync()
    {
        ErrorBar.IsOpen = false;
        try
        {
            var info = await App.Data.ExposureAsync(CancellationToken.None);
            _all = [.. info.Rows.Select(r => new ExposureViewItem(r)).OrderBy(r => r.Decision == "Reachable" ? 0 : r.Decision == "Not known" ? 1 : 2).ThenBy(r => r.Row.Port)];
            InfoText.Text = $"Active profiles: {info.ActiveProfiles} · rules read {Format.TimeOrNever(info.RulesReadUtc)} · sockets read {Format.TimeOrNever(info.ListenersReadUtc)}";
            ApplyFilter();
        }
        catch (DataUnavailableException ex)
        {
            ErrorBar.Message = ex.Message;
            ErrorBar.IsOpen = true;
        }
    }

    private void ApplyFilter() =>
        List.ItemsSource = ReachableOnly.IsChecked == true ? _all.Where(r => r.Decision != "Blocked").ToList() : _all;

    private void OnFilterChanged(object sender, RoutedEventArgs e) { if (_loaded) ApplyFilter(); }
    private async void OnRefreshClick(object sender, RoutedEventArgs e) => await App.Guard(RefreshAsync);

    private void OnSelectionChanged(object sender, SelectionChangedEventArgs e)
    {
        if (List.SelectedItem is ExposureViewItem x) App.Details.Show(Explainer.Exposure(x.Row));
    }
}
