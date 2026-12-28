using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;
using NetAuditor.App.Services;
using NetAuditor.App.ViewModels;
using NetAuditor.Core.Reports;

namespace NetAuditor.App.Pages;

/// <summary>Shows the differences between two exported reports. Reads the two files the user picks and nothing else.</summary>
public sealed partial class ComparePage : Page, IAppPage
{
    private AuditReport? _first, _second;
    private ReportComparison? _result;

    public ComparePage() { InitializeComponent(); Localization.Localizer.Apply(Content); }

    public Task RefreshAsync() => Task.CompletedTask;
    public void FocusSearch() => FirstButton.Focus(FocusState.Keyboard);

    private async void OnFirstClick(object sender, RoutedEventArgs e) => await App.Guard(async () => { if (await PickAsync(FirstText) is { } r) { _first = r; Compare(); } });
    private async void OnSecondClick(object sender, RoutedEventArgs e) => await App.Guard(async () => { if (await PickAsync(SecondText) is { } r) { _second = r; Compare(); } });

    private async Task<AuditReport?> PickAsync(TextBlock label)
    {
        if (await Pickers.OpenFileAsync(".json") is not { } path) return null;
        MessageBar.IsOpen = false;
        try
        {
            var report = await Task.Run(() => JsonReportReader.Load(path));
            label.Text = $"{report.Scope.Computer}, {Format.Time(report.Scope.GeneratedUtc)} ({path})";
            return report;
        }
        catch (Exception ex) when (ex is InvalidDataException or IOException or UnauthorizedAccessException)
        {
            MessageBar.Severity = InfoBarSeverity.Error;
            MessageBar.Message = ex.Message;
            MessageBar.IsOpen = true;
            return null;
        }
    }

    private void Compare()
    {
        if (_first is null || _second is null) return;
        _result = ReportComparer.Compare(_first, _second);
        int change = _result.NewScore - _result.OldScore;
        SummaryText.Text = $"Score {_result.OldScore} → {_result.NewScore} ({(change > 0 ? "+" : "")}{change}). "
            + (_result.Differences.Count == 0 ? "No differences." : string.Join(", ", _result.Differences.GroupBy(d => d.Area).Select(g => $"{g.Key.ToLowerInvariant()}: {Format.Count(g.Count())}")) + ".");
        MessageBar.Severity = InfoBarSeverity.Informational;
        MessageBar.Message = string.Join("\n", _result.Notes);
        MessageBar.IsOpen = _result.Notes.Count > 0;
        ShowList();
    }

    private void OnAreaChanged(object sender, SelectionChangedEventArgs e) => ShowList();

    private void ShowList()
    {
        if (_result is null) return;
        string area = (AreaBox.SelectedItem as ComboBoxItem)?.Tag as string ?? "All";
        List.ItemsSource = _result.Differences.Where(d => area == "All" || d.Area == area)
            .Select(d => new ReviewItem(d.Subject, $"{d.Area}. {d.Detail}",
                d.Kind switch { DifferenceKind.Added => "Only in the second", DifferenceKind.Removed => "Only in the first", _ => "Changed" },
                d.Kind == DifferenceKind.Changed ? "StatusWarning" : "StatusNeutral")).ToList();
    }
}
