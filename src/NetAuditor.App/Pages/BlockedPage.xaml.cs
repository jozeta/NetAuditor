using System.Globalization;
using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;
using NetAuditor.App.Services;
using NetAuditor.App.ViewModels;

namespace NetAuditor.App.Pages;

public sealed partial class BlockedPage : Page, IAppPage
{
    private List<BlockedItem> _all = [];
    private bool _loaded;

    public BlockedPage()
    {
        InitializeComponent();
        Loaded += async (_, _) => { if (!_loaded) { _loaded = true; await App.Guard(RefreshAsync); } };
    }

    public void FocusSearch() => SearchBox.Focus(FocusState.Keyboard);

    public async Task RefreshAsync()
    {
        ErrorBar.IsOpen = false;
        try
        {
            var hours = int.Parse((string)((ComboBoxItem)RangeBox.SelectedItem).Tag, CultureInfo.InvariantCulture);
            _all = [.. (await App.Data.BlockedAsync(TimeSpan.FromHours(hours), CancellationToken.None)).Select(b => new BlockedItem(b))];
            ApplyFilter();
        }
        catch (DataUnavailableException ex)
        {
            ErrorBar.Message = ex.Message;
            ErrorBar.IsOpen = true;
        }
    }

    private void ApplyFilter()
    {
        string text = SearchBox.Text.Trim();
        List.ItemsSource = text.Length == 0 ? _all : _all.Where(b =>
            b.Remote.Contains(text, StringComparison.OrdinalIgnoreCase) || b.Local.Contains(text, StringComparison.OrdinalIgnoreCase)
            || (b.Row.AppPath?.Contains(text, StringComparison.OrdinalIgnoreCase) ?? false) || b.Filter.Contains(text, StringComparison.OrdinalIgnoreCase)).ToList();
    }

    private void OnFilterChanged(object sender, TextChangedEventArgs e) { if (_loaded) ApplyFilter(); }
    private async void OnRangeChanged(object sender, SelectionChangedEventArgs e) { if (_loaded) await App.Guard(RefreshAsync); }
    private async void OnRefreshClick(object sender, RoutedEventArgs e) => await App.Guard(RefreshAsync);

    private void OnSelectionChanged(object sender, SelectionChangedEventArgs e)
    {
        if (List.SelectedItem is BlockedItem b) App.Details.Show(Explainer.Blocked(b.Row));
    }
}
