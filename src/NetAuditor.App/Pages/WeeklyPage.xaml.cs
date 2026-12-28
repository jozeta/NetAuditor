using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;
using NetAuditor.App.Services;
using NetAuditor.App.ViewModels;
using NetAuditor.Core.Review;

namespace NetAuditor.App.Pages;

/// <summary>One week on one page: new programs and destinations, changed files, rule changes and rules that went quiet.</summary>
public sealed partial class WeeklyPage : Page, IAppPage
{
    private const int MaxShown = 50;

    public WeeklyPage()
    {
        InitializeComponent();
        Localization.Localizer.Apply(Content);
        Loaded += async (_, _) => await App.Guard(RefreshAsync);
    }

    public void FocusSearch() => HeadlineText.Focus(FocusState.Keyboard);

    public static async Task<WeeklySummary> LoadAsync(CancellationToken ct)
    {
        var now = DateTime.UtcNow;
        var data = App.Data;
        var news = data.NewSinceAsync(now.AddDays(-7), ct);
        var changes = data.RuleChangesAsync(TimeSpan.FromDays(7), ct);
        var files = data.ProgramChangesAsync(TimeSpan.FromDays(7), ct);
        var rules = data.RulesAsync(ct);
        var coverage = data.CoverageAsync(ct);
        await Task.WhenAll(news, changes, files, rules, coverage);
        return WeeklySummaryBuilder.Build(now, await news, await changes, await files, await rules, (await coverage).ObservationStartUtc);
    }

    public async Task RefreshAsync()
    {
        ErrorBar.IsOpen = false;
        Busy.Visibility = Visibility.Visible;
        try
        {
            var s = await LoadAsync(CancellationToken.None);
            HeadlineText.Text = s.Headline;
            LimitsBar.Message = string.Join("\n", s.Limitations);
            LimitsBar.IsOpen = s.Limitations.Count > 0;
            Fill(FilesList, FilesEmpty, s.ProgramChanges, c => new ReviewItem(Format.FileName(c.Program),
                $"{c.Program}\n{c.Explanation}\nSeen {Format.Time(c.SeenUtc)}. Allowed by: {string.Join(", ", c.Rules.Take(5))}{(c.Rules.Count > 5 ? " …" : "")}. Check the file before you trust it.",
                c.Kind switch { ProgramChangeKind.SignatureLost => "Signature lost", ProgramChangeKind.PublisherChanged => "New publisher", _ => "Unsigned, replaced" },
                c.Kind == ProgramChangeKind.UnsignedReplaced ? "StatusWarning" : "StatusCritical"));
            Fill(RulesList, RulesEmpty, s.RuleChanges, c => new ReviewItem(c.DisplayName,
                $"{Format.Time(c.DetectedUtc)}{(c.Description.Length > 0 ? " · " + c.Description : "")}\n{(c.ResponsibleApplication is { } app ? $"Made by {app}{(c.ResponsibleUser is { } u ? $" ({u})" : "")}" : "Windows did not log who made it")}",
                c.Kind, c.Kind == "Removed" ? "StatusNeutral" : "StatusWarning"));
            Fill(ProgramsList, ProgramsEmpty, s.NewPrograms, a => new ReviewItem((a.PathUnverified ? "[unverified] " : "") + Format.FileName(a.Name),
                $"{a.Name}\nFirst seen {Format.Time(a.FirstSeenUtc)} · {Format.Count(a.Flows)} connections"));
            Fill(DestinationsList, DestinationsEmpty, s.NewDestinations, a => new ReviewItem(a.Name, $"First seen {Format.Time(a.FirstSeenUtc)} · {Format.Count(a.Flows)} connections"));
            Fill(QuietList, QuietEmpty, s.QuietRules, q => new ReviewItem(q.DisplayName, $"Last used {Format.Time(q.LastUseUtc)}, more than {WeeklySummaryBuilder.QuietDays} days ago. See Clean up rules."));
        }
        catch (DataUnavailableException ex)
        {
            ErrorBar.Message = ex.Message;
            ErrorBar.IsOpen = true;
        }
        finally { Busy.Visibility = Visibility.Collapsed; }
    }

    private static void Fill<T>(ItemsControl list, TextBlock empty, List<T> items, Func<T, ReviewItem> map)
    {
        var shown = items.Take(MaxShown).Select(map).ToList();
        if (items.Count > MaxShown) shown.Add(new ReviewItem($"{Format.Count(items.Count - MaxShown)} more are not shown", ""));
        list.ItemsSource = shown;
        empty.Visibility = items.Count == 0 ? Visibility.Visible : Visibility.Collapsed;
    }

    private async void OnRefreshClick(object sender, RoutedEventArgs e) => await App.Guard(RefreshAsync);
}
