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
        Localization.Localizer.Apply(Content);
        Loaded += async (_, _) => { if (!_loaded) { _loaded = true; await App.Guard(RefreshAsync); } };
    }

    public void FocusSearch() => SeverityBox.Focus(FocusState.Keyboard);

    public async Task RefreshAsync()
    {
        ErrorBar.IsOpen = false;
        try
        {
            int load = ++_load;
            var a = await App.Data.AssessmentAsync(complete: false, CancellationToken.None);
            if (load != _load) return; // a newer refresh is on its way
            Show(a);
            if (!a.FileChecksPending) return;
            a = await App.Data.AssessmentAsync(complete: true, CancellationToken.None);
            if (load == _load) Show(a);
        }
        catch (DataUnavailableException ex)
        {
            PendingBar.IsOpen = false;
            ErrorBar.Message = ex.Message;
            ErrorBar.IsOpen = true;
        }
    }

    private int _load;

    private void Show(NetAuditor.Core.Pipe.AssessmentInfo a)
    {
        PendingBar.IsOpen = a.FileChecksPending;
        Score.SetScore(a.Score, a.Incomplete || a.FileChecksPending);
        int Count(string sev) => a.Findings.Count(f => f.Severity == sev);
        SeverityDonut.SetData([
            new Controls.ChartSlice("Critical", Count("Critical"), "StatusCritical", "\uEA39"),
            new Controls.ChartSlice("High", Count("High"), "StatusSerious", "\uE7BA"),
            new Controls.ChartSlice("Medium", Count("Medium"), "StatusWarning", "\uE7BA"),
            new Controls.ChartSlice("Low and info", Count("Low") + Count("Informational"), "StatusNeutral", "\uE946"),
        ], a.Findings.Count.ToString(CultureInfo.CurrentCulture), a.Findings.Count == 1 ? "finding" : "findings", "Findings by severity");
        CalculationText.Text = string.Join("\n", a.ScoreCalculation) + $"\nManagement: {a.Management}. Rules read {Format.Time(a.RulesReadUtc)}.";
        IncompleteBar.IsOpen = a.Incomplete;
        if (a.Incomplete) IncompleteBar.Message = "Some input could not be read or a check failed. A missing finding is not a pass.\n" + string.Join("\n", a.CheckErrors.Concat(a.SourceProblems));
        _all = [.. a.Findings.Select(f => new FindingItem(f))];
        ApplyFilter();
    }

    private void ApplyFilter()
    {
        int min = int.Parse((string)((ComboBoxItem)SeverityBox.SelectedItem).Tag, CultureInfo.InvariantCulture);
        var shown = _all.Where(f => Array.IndexOf(SeverityOrder, f.Severity) >= min).ToList();
        List.ItemsSource = shown;
        CountText.Text = $"{Format.Count(shown.Count)} of {Format.Count(_all.Count)} findings. Select one for its evidence and suggested fix.";
    }

    /// <summary>Asks what to redact and which formats to write, then where; writes a new folder there.</summary>
    private async void OnExportClick(object sender, RoutedEventArgs e) => await App.Guard(async () =>
    {
        var users = new CheckBox { Content = "User names, account names and SIDs", IsChecked = true };
        var host = new CheckBox { Content = "The computer name", IsChecked = true };
        var addresses = new CheckBox { Content = "Internal addresses (replaced by consistent pseudonyms)", IsChecked = true };
        var html = new CheckBox { Content = "HTML report (self-contained, for reading and printing)", IsChecked = true };
        var csv = new CheckBox { Content = "CSV tables (findings, rules, profiles, exposure, inventory)", IsChecked = true };
        var json = new CheckBox { Content = "JSON (all report data)", IsChecked = true };
        var panel = new StackPanel { Spacing = 4 };
        panel.Children.Add(new TextBlock { Text = "The report is written to files on this computer; nothing is sent anywhere.", TextWrapping = TextWrapping.Wrap, Margin = new Thickness(0, 0, 0, 8) });
        panel.Children.Add(new TextBlock { Text = "Redact", Style = (Style)Application.Current.Resources["BodyStrongTextBlockStyle"] });
        panel.Children.Add(users);
        panel.Children.Add(host);
        panel.Children.Add(addresses);
        panel.Children.Add(new TextBlock { Text = "Formats", Style = (Style)Application.Current.Resources["BodyStrongTextBlockStyle"], Margin = new Thickness(0, 8, 0, 0) });
        panel.Children.Add(html);
        panel.Children.Add(csv);
        panel.Children.Add(json);
        var dialog = new ContentDialog
        {
            Title = "Export audit report", Content = panel, PrimaryButtonText = "Choose folder…", CloseButtonText = "Cancel",
            DefaultButton = ContentDialogButton.Primary, XamlRoot = XamlRoot,
        };
        if (await dialog.ShowAsync() != ContentDialogResult.Primary) return;
        var formats = new HashSet<string>(StringComparer.Ordinal);
        if (html.IsChecked == true) formats.Add("html");
        if (csv.IsChecked == true) formats.Add("csv");
        if (json.IsChecked == true) formats.Add("json");
        if (formats.Count == 0) { ShowExport(InfoBarSeverity.Warning, "Nothing was exported: choose at least one format."); return; }

        var folder = await Pickers.FolderAsync();
        if (folder is null) return;
        try
        {
            var redaction = new NetAuditor.Core.Reports.RedactionOptions(users.IsChecked == true, host.IsChecked == true, addresses.IsChecked == true);
            var (dir, report) = await ReportExporter.ExportAsync(folder, redaction, formats, CancellationToken.None);
            ShowExport(InfoBarSeverity.Success, $"Report saved to {dir}. Overall risk {report.Summary.OverallRisk}, {report.Findings.Count} findings. {report.Scope.Redaction}");
        }
        catch (Exception ex) when (ex is DataUnavailableException or IOException or UnauthorizedAccessException)
        {
            ShowExport(InfoBarSeverity.Error, $"The report could not be exported: {ex.Message}");
        }
    });

    private void ShowExport(InfoBarSeverity severity, string message)
    {
        ExportBar.Severity = severity;
        ExportBar.Title = severity == InfoBarSeverity.Success ? "Report exported" : "Export report";
        ExportBar.Message = message;
        ExportBar.IsOpen = true;
    }

    private void OnFilterChanged(object sender, SelectionChangedEventArgs e) { if (_loaded) ApplyFilter(); }
    private async void OnRefreshClick(object sender, RoutedEventArgs e) => await App.Guard(RefreshAsync);

    private void OnSelectionChanged(object sender, SelectionChangedEventArgs e)
    {
        if (List.SelectedItem is FindingItem f) App.Details.Show(Explainer.Finding(f.Row));
    }
}
