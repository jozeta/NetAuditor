using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;
using NetAuditor.App.Services;
using NetAuditor.App.ViewModels;

namespace NetAuditor.App.Pages;

public sealed partial class RulesPage : Page, IAppPage
{
    private List<RuleItem> _all = [];
    private bool _loaded;
    private int _selectionVersion;

    public RulesPage()
    {
        InitializeComponent();
        Loaded += async (_, _) => { if (!_loaded) { _loaded = true; await App.Guard(RefreshAsync); } };
    }

    public void FocusSearch() => SearchBox.Focus(FocusState.Keyboard);

    public async Task RefreshAsync()
    {
        Busy.IsActive = true;
        ErrorBar.IsOpen = false;
        try
        {
            var rows = await App.Data.RulesAsync(CancellationToken.None);
            _all = [.. rows.Select(r => new RuleItem(r)).OrderBy(r => r.Name, StringComparer.CurrentCultureIgnoreCase)];
            ApplyFilter();
        }
        catch (DataUnavailableException ex)
        {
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

    private static bool Contains(string? value, string text) => value?.Contains(text, StringComparison.OrdinalIgnoreCase) == true;

    private void OnFilterChanged(object sender, RoutedEventArgs e) { if (_loaded) ApplyFilter(); }

    private async void OnSelectionChanged(object sender, SelectionChangedEventArgs e) => await App.Guard(ShowSelectedAsync);

    private async Task ShowSelectedAsync()
    {
        if (List.SelectedItem is not RuleItem item) return;
        int version = ++_selectionVersion;
        App.Details.Show(Explainer.Rule(item.Row, null, null));
        try
        {
            var traffic = await App.Data.RuleTrafficAsync(item.Row.Id, CancellationToken.None);
            var usage = await App.Data.RuleUsageAsync(item.Row.Id, CancellationToken.None) is [var first, ..] ? first : null;
            if (version == _selectionVersion) App.Details.Show(Explainer.Rule(item.Row, traffic, usage));
        }
        catch (DataUnavailableException ex)
        {
            MainWindow.Instance?.SetStatus($"Rule usage could not be read: {ex.Message}");
        }
    }
}
