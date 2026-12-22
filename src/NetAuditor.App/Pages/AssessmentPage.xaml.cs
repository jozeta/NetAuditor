using System.Globalization;
using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;
using NetAuditor.App.Services;
using NetAuditor.App.ViewModels;

namespace NetAuditor.App.Pages;

public sealed partial class AssessmentPage : Page, IAppPage
{
    private static readonly string[] SeverityOrder = ["Informational", "Low", "Medium", "High", "Critical"];
    private List<FindingItem> _all = [];
    private bool _loaded;

    public AssessmentPage()
    {
        InitializeComponent();
        Loaded += async (_, _) => { if (!_loaded) { _loaded = true; await App.Guard(RefreshAsync); } };
    }

    public void FocusSearch() => SeverityBox.Focus(FocusState.Keyboard);

    public async Task RefreshAsync()
    {
        ErrorBar.IsOpen = false;
        try
        {
            var a = await App.Data.AssessmentAsync(CancellationToken.None);
            ScoreText.Text = $"{a.Score} / 100";
            CalculationText.Text = string.Join("\n", a.ScoreCalculation) + $"\nManagement: {a.Management}. Rules read {Format.Time(a.RulesReadUtc)}.";
            IncompleteBar.IsOpen = a.Incomplete;
            if (a.Incomplete) IncompleteBar.Message = "Some input could not be read or a check failed. A missing finding is not a pass.\n" + string.Join("\n", a.CheckErrors.Concat(a.SourceProblems));
            _all = [.. a.Findings.Select(f => new FindingItem(f))];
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
        int min = int.Parse((string)((ComboBoxItem)SeverityBox.SelectedItem).Tag, CultureInfo.InvariantCulture);
        var shown = _all.Where(f => Array.IndexOf(SeverityOrder, f.Severity) >= min).ToList();
        List.ItemsSource = shown;
        CountText.Text = $"{Format.Count(shown.Count)} of {Format.Count(_all.Count)} findings. Select one for its evidence and suggested fix.";
    }

    private void OnFilterChanged(object sender, SelectionChangedEventArgs e) { if (_loaded) ApplyFilter(); }
    private async void OnRefreshClick(object sender, RoutedEventArgs e) => await App.Guard(RefreshAsync);

    private void OnSelectionChanged(object sender, SelectionChangedEventArgs e)
    {
        if (List.SelectedItem is FindingItem f) App.Details.Show(Explainer.Finding(f.Row));
    }
}
