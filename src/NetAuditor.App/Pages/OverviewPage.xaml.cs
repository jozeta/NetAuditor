using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;
using NetAuditor.App.Services;
using NetAuditor.App.ViewModels;
using NetAuditor.Core.Views;

namespace NetAuditor.App.Pages;

/// <summary>Active profile and firewall state, management, score and top findings, top talkers, what is new, and highlights.</summary>
public sealed partial class OverviewPage : Page, IAppPage
{
    private bool _loaded;

    public OverviewPage()
    {
        InitializeComponent();
        SyntheticBar.IsOpen = App.IsSynthetic;
        Loaded += async (_, _) => { if (!_loaded) { _loaded = true; await App.Guard(RefreshAsync); } };
    }

    public void FocusSearch() => MainWindow.Instance?.Navigate("connections");

    public async Task RefreshAsync()
    {
        var problems = new List<string>();
        await Try(LoadAssessmentAsync, problems);
        await Try(LoadTalkersAsync, problems);
        await Try(LoadNewAndHighlightsAsync, problems);
        ErrorBar.Message = string.Join("\n", problems.Distinct());
        ErrorBar.IsOpen = problems.Count > 0;
    }

    private static async Task Try(Func<Task> load, List<string> problems)
    {
        try { await load(); }
        catch (DataUnavailableException ex) { problems.Add(ex.Message); }
    }

    private async Task LoadAssessmentAsync()
    {
        var a = await App.Data.AssessmentAsync(CancellationToken.None);
        FirewallText.Text = string.Join("\n", a.Profiles.Select(p =>
            $"{p.Profile}{(p.Active ? " (active)" : "")}: firewall {(p.Enabled == "True" ? "on" : p.Enabled == "False" ? "OFF" : p.Enabled)}, " +
            $"inbound {p.DefaultInbound}, outbound {p.DefaultOutbound}")) + $"\n\nRead {Format.Time(a.RulesReadUtc)}.";
        ManagementText.Text = a.Management + "\n\n" + string.Join("\n", a.ManagementEvidence.Take(4).Select(e => "• " + e));
        ScoreText.Text = $"{a.Score} / 100{(a.Incomplete ? " (incomplete)" : "")}";
        TopFindings.ItemsSource = a.Findings.Take(4).Select(f => new TextItem($"{f.Severity}: {f.Title}", f.CheckId)).ToList();
    }

    private async Task LoadTalkersAsync()
    {
        var top = await App.Data.TopAsync("app", TimeSpan.FromHours(24), 6, CancellationToken.None);
        // The collector marks event-only paths with "[unverified] "; the marker is kept on display.
        const string Unverified = "[unverified] ";
        TopTalkers.ItemsSource = top.Select(t => new TextItem(t.Key.StartsWith(Unverified, StringComparison.Ordinal)
                ? Format.FileName(t.Key[Unverified.Length..]) + " [unverified]" : Format.FileName(t.Key),
            $"{Format.Bytes(t.BytesSent + t.BytesReceived)} · {Format.Count(t.Flows)} connections")).ToList();
    }

    private async Task LoadNewAndHighlightsAsync()
    {
        var news = await App.Data.NewSinceAsync(App.PreviousVisitUtc, CancellationToken.None);
        NewHeading.Text = $"New since {Format.Time(App.PreviousVisitUtc)}";
        var items = news.Applications.Take(5).Select(a => new TextItem(Format.FileName(a.Name) + (a.PathUnverified ? " [unverified path]" : ""), $"program · first seen {Format.Time(a.FirstSeenUtc)}"))
            .Concat(news.Destinations.Take(5).Select(d => new TextItem(d.Name, $"destination · first seen {Format.Time(d.FirstSeenUtc)}"))).ToList();
        if (news.Truncated) items.Add(new TextItem("The list is incomplete: more new items exist than could be loaded, so new-destination highlights may be missing."));
        NewItems.ItemsSource = items.Count > 0 ? items : [new TextItem("Nothing new.")];

        // Highlights over the last 24 hours, one entry per program and kind.
        var rows = await App.Data.ConnectionsAsync(TimeSpan.FromHours(24), 20_000, null, CancellationToken.None);
        var newAddresses = Explainer.AddressSet(news);
        var highlights = await Task.Run(() =>
        {
            var items2 = rows.Select(r => new ConnectionItem(r)).ToList();
            return items2.GroupBy(i => (i.Row.ProcessPath ?? "", i.Row.PathUnverified))
                .SelectMany(g => ReviewHighlighter.Find(Explainer.Activity(g.First(), g, newAddresses))
                    .Select(h => new TextItem($"{Format.FileName(g.Key.Item1)}{(g.Key.Item2 ? " [unverified]" : "")}: {h.Title}", h.Evidence)))
                .Take(30).ToList();
        });
        Highlights.ItemsSource = highlights.Count > 0 ? highlights : [new TextItem("Nothing stands out in the last 24 hours.")];
    }

    private void OnHighlightClick(object sender, ItemClickEventArgs e)
    {
        if (e.ClickedItem is TextItem t && t.Text.Split(':')[0].Replace(" [unverified]", "", StringComparison.Ordinal) is { Length: > 0 } app && t.Secondary is not null)
            MainWindow.Instance?.Navigate("connections", app.Contains(' ', StringComparison.Ordinal) ? $"app:\"{app}\"" : $"app:{app}");
    }

    private void OnOpenAssessment(object sender, RoutedEventArgs e) => MainWindow.Instance?.Navigate("assessment");
    private async void OnRefreshClick(object sender, RoutedEventArgs e) => await App.Guard(RefreshAsync);
}
