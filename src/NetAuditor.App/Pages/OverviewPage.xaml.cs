using System.Globalization;
using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Automation;
using Microsoft.UI.Xaml.Controls;
using Microsoft.UI.Xaml.Media;
using NetAuditor.App.Controls;
using NetAuditor.App.Services;
using NetAuditor.App.ViewModels;
using NetAuditor.Core.Pipe;
using NetAuditor.Core.Views;

namespace NetAuditor.App.Pages;

/// <summary>
/// The dashboard: assessment score and default-deny state per profile, key figures for the last 24 hours,
/// traffic over time, findings by severity, top programs and destinations, management, what is new and highlights.
/// </summary>
public sealed partial class OverviewPage : Page, IAppPage
{
    // The collector marks event-only paths with "[unverified] "; the marker is kept on display.
    private const string Unverified = "[unverified] ";
    private static readonly string[] SeverityOrder = ["Critical", "High", "Medium", "Low", "Informational"];
    private static readonly SolidColorBrush White = new(Microsoft.UI.Colors.White);
    private bool _loaded;

    public OverviewPage()
    {
        InitializeComponent();
        Localization.Localizer.Apply(Content);
        SyntheticBar.IsOpen = App.IsSynthetic;
        Loaded += async (_, _) => { if (!_loaded) { _loaded = true; await App.Guard(RefreshAsync); } };
        TopTalkers.ItemClicked += (_, item) => OpenProgram(item.Tag as string);
        TopHosts.ItemClicked += (_, item) => { if (item.Tag is string h) MainWindow.Instance?.Navigate("connections", Query("host", h)); };
        SizeChanged += (_, e) => Reflow(e.NewSize.Width);
    }

    public void FocusSearch() => MainWindow.Instance?.Navigate("connections");

    public async Task RefreshAsync()
    {
        var problems = new List<string>();
        await Task.WhenAll(
            Try(LoadAssessmentAsync, problems),
            Try(LoadTrafficAsync, problems),
            Try(LoadTopAsync, problems),
            Try(LoadBlockedAsync, problems));
        await Try(LoadNewAndHighlightsAsync, problems);
        ErrorBar.Message = string.Join("\n", problems.Distinct());
        ErrorBar.IsOpen = problems.Count > 0;
    }

    private static async Task Try(Func<Task> load, List<string> problems)
    {
        try { await load(); }
        catch (DataUnavailableException ex) { problems.Add(ex.Message); }
    }

    /// <summary>Narrow windows stack the key figures two by two.</summary>
    private void Reflow(double width)
    {
        bool narrow = width < 760;
        var star = new GridLength(1, GridUnitType.Star);
        KpiGrid.ColumnDefinitions[2].Width = narrow ? new GridLength(0) : star;
        KpiGrid.ColumnDefinitions[3].Width = narrow ? new GridLength(0) : star;
        KpiGrid.ColumnSpacing = 16;
        KpiGrid.RowSpacing = narrow ? 16 : 0;
        KpiGrid.RowDefinitions.Clear();
        KpiGrid.RowDefinitions.Add(new RowDefinition());
        if (narrow) KpiGrid.RowDefinitions.Add(new RowDefinition());
        for (int i = 0; i < KpiGrid.Children.Count; i++)
        {
            var child = (FrameworkElement)KpiGrid.Children[i];
            Grid.SetColumn(child, narrow ? i % 2 : i);
            Grid.SetRow(child, narrow ? i / 2 : 0);
        }
    }

    private async Task LoadAssessmentAsync()
    {
        var a = await App.Data.AssessmentAsync(complete: false, CancellationToken.None);
        ShowAssessment(a);
        if (a.FileChecksPending) _ = App.Guard(CompleteAssessmentAsync);
    }

    private bool _completing;

    /// <summary>Waits for the file checks without holding up the rest of the page.</summary>
    private async Task CompleteAssessmentAsync()
    {
        if (_completing) return;
        _completing = true;
        try { ShowAssessment(await App.Data.AssessmentAsync(complete: true, CancellationToken.None)); }
        catch (DataUnavailableException) { HeroDetail.Text += " The program files could not be checked; refresh to try again."; }
        finally { _completing = false; }
    }

    private void ShowAssessment(AssessmentInfo a)
    {
        Score.SetScore(a.Score, a.Incomplete || a.FileChecksPending);
        var (rating, _) = ScoreRing.Rate(a.Score);
        int serious = a.Findings.Count(f => f.Severity is "Critical" or "High");
        HeroTitle.Text = $"{rating} · {a.Score} of 100{(a.FileChecksPending ? " (checking program files…)" : a.Incomplete ? " (incomplete)" : "")}";
        HeroDetail.Text = (serious > 0 ? $"{serious} high or critical finding{(serious == 1 ? "" : "s")} to address. " : "No high or critical findings. ")
                          + DefaultDenySummary(a.Profiles);

        ProfileList.Items.Clear();
        foreach (var p in a.Profiles) ProfileList.Items.Add(ProfileTile(p));

        int Count(string s) => a.Findings.Count(f => f.Severity == s);
        SeverityDonut.SetData([
            new ChartSlice("Critical", Count("Critical"), "StatusCritical", "\uEA39"),
            new ChartSlice("High", Count("High"), "StatusSerious", "\uE7BA"),
            new ChartSlice("Medium", Count("Medium"), "StatusWarning", "\uE7BA"),
            new ChartSlice("Low and info", a.Findings.Count(f => !SeverityOrder.Take(3).Contains(f.Severity)), "StatusNeutral", "\uE946"),
        ], a.Findings.Count.ToString(CultureInfo.CurrentCulture), a.Findings.Count == 1 ? "finding" : "findings", "Findings by severity");

        TopFindings.Items.Clear();
        foreach (var f in a.Findings.Take(3)) TopFindings.Items.Add(UiKit.FindingRow(this, f.Severity, f.Title));

        ManagementText.Text = a.Management;
        ManagementEvidence.Items.Clear();
        foreach (var e in a.ManagementEvidence.Take(4)) ManagementEvidence.Items.Add(UiKit.Note("• " + e));
        RulesReadText.Text = $"Firewall read {Format.Time(a.RulesReadUtc)}.";
    }

    private static string DefaultDenySummary(IReadOnlyList<ProfileStateRow> profiles)
    {
        if (profiles.Count == 0) return "";
        int outBlock = profiles.Count(p => p.DefaultOutbound == "Block"), inBlock = profiles.Count(p => p.DefaultInbound == "Block");
        if (outBlock == profiles.Count && inBlock == profiles.Count) return "Every profile blocks by default in both directions.";
        return $"Default-deny: inbound in {inBlock} of {profiles.Count} profiles, outbound in {outBlock} of {profiles.Count}.";
    }

    /// <summary>A profile on the hero band: name, firewall on/off, and the two default actions with icons.</summary>
    private static Border ProfileTile(ProfileStateRow p)
    {
        bool on = p.Enabled == "True";
        var grid = new Grid { ColumnSpacing = 14, MinWidth = 290 };
        grid.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
        grid.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(86) });
        grid.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(92) });
        var name = new StackPanel { Orientation = Orientation.Horizontal, Spacing = 6 };
        name.Children.Add(new TextBlock { Text = p.Profile, Foreground = White, FontWeight = Microsoft.UI.Text.FontWeights.SemiBold });
        if (p.Active)
            name.Children.Add(new Border
            {
                Background = new SolidColorBrush(Windows.UI.Color.FromArgb(0x40, 255, 255, 255)), CornerRadius = new CornerRadius(8), Padding = new Thickness(6, 0, 6, 1),
                VerticalAlignment = VerticalAlignment.Center, Child = new TextBlock { Text = "active", FontSize = 11, Foreground = White },
            });
        if (!on) name.Children.Add(new TextBlock { Text = p.Enabled == "False" ? "· firewall OFF" : $"· {p.Enabled}", Foreground = White, FontWeight = Microsoft.UI.Text.FontWeights.SemiBold });
        grid.Children.Add(name);
        grid.Children.Add(Direction("In", p.DefaultInbound, 1));
        grid.Children.Add(Direction("Out", p.DefaultOutbound, 2));
        var tile = new Border { Background = new SolidColorBrush(Windows.UI.Color.FromArgb(0x26, 255, 255, 255)), CornerRadius = new CornerRadius(8), Padding = new Thickness(12, 7, 12, 7), Child = grid };
        AutomationProperties.SetName(tile, $"{p.Profile}{(p.Active ? ", active" : "")}: firewall {(on ? "on" : "off")}, inbound default {p.DefaultInbound}, outbound default {p.DefaultOutbound}");
        return tile;

        static FrameworkElement Direction(string label, string action, int column)
        {
            bool block = action == "Block";
            var panel = new StackPanel { Orientation = Orientation.Horizontal, Spacing = 5 };
            // A check for the default-deny goal reached, a warning when the default still allows.
            panel.Children.Add(new FontIcon { Glyph = block ? "\uE73E" : "\uE7BA", FontSize = 12, Foreground = White });
            panel.Children.Add(new TextBlock { Text = $"{label}: {action}", Foreground = White, FontSize = 13 });
            Grid.SetColumn(panel, column);
            return panel;
        }
    }

    private int _trafficLoad;

    private async Task LoadTrafficAsync()
    {
        int version = ++_trafficLoad;
        bool week = TrafficRange.SelectedIndex == 1;
        var span = week ? TimeSpan.FromDays(7) : TimeSpan.FromHours(24);
        var points = await App.Data.TrafficAsync(span, CancellationToken.None);
        if (version != _trafficLoad) return; // the other range was chosen meanwhile

        // One slot per hour, including hours with no traffic, so quiet hours show as zero rather than being skipped.
        var byHour = new Dictionary<DateTime, TrafficPoint>();
        foreach (var p in points) byHour[p.HourUtc] = p;
        var now = DateTime.UtcNow;
        var end = new DateTime(now.Ticks / TimeSpan.TicksPerHour * TimeSpan.TicksPerHour, DateTimeKind.Utc);
        if (points.Count > 0 && points.Max(p => p.HourUtc) is var last && last > end) end = last; // synthetic data may run ahead of the clock
        int hours = (int)span.TotalHours;
        var times = new List<DateTime>(hours);
        var sent = new List<double>(hours);
        var received = new List<double>(hours);
        var flows = new List<double>(hours);
        for (int i = hours - 1; i >= 0; i--)
        {
            var h = end.AddHours(-i);
            byHour.TryGetValue(h, out var p);
            times.Add(h.ToLocalTime());
            sent.Add(p?.BytesSent ?? 0);
            received.Add(p?.BytesReceived ?? 0);
            flows.Add(p?.Flows ?? 0);
        }
        TrafficChart.SetData(times, [new ChartSeries("Received", "Series1Brush", received), new ChartSeries("Sent", "Series2Brush", sent)],
            "Network traffic per hour", v => Format.Bytes((long)v),
            t => week ? t.ToString("ddd HH:mm", CultureInfo.CurrentCulture) : t.ToString("t", CultureInfo.CurrentCulture));
        TrafficSubtitle.Text = week ? "Bytes per hour, last 7 days" : "Bytes per hour, last 24 hours";

        if (!week)
        {
            KpiConnections.Text = Format.Count((long)flows.Sum());
            SparkConnections.SetData(flows);
            KpiBytes.Text = Format.Bytes((long)(sent.Sum() + received.Sum()));
            SparkBytes.SetData([.. sent.Zip(received, (s, r) => s + r)]);
            AutomationProperties.SetName(KpiConnections, $"Connections in the last 24 hours: {KpiConnections.Text}");
            AutomationProperties.SetName(KpiBytes, $"Data transferred in the last 24 hours: {KpiBytes.Text}");
        }
    }

    private async Task LoadTopAsync()
    {
        var day = TimeSpan.FromHours(24);
        var apps = await App.Data.TopAsync("app", day, 500, CancellationToken.None);
        KpiPrograms.Text = Format.Count(apps.Count);
        KpiProgramsDetail.Text = apps.Count > 0 ? $"Busiest: {Display(apps[0].Key)}" : "No traffic recorded.";
        TopTalkers.SetData([.. apps.Take(6).Select(t => new RankItem(Display(t.Key), $"{Format.Count(t.Flows)} connections",
            t.BytesSent + t.BytesReceived, Format.Bytes(t.BytesSent + t.BytesReceived), t.Key))], "Top programs by data transferred");

        var hosts = await App.Data.TopAsync("host", day, 6, CancellationToken.None);
        TopHosts.SetData([.. hosts.Select(t => new RankItem(t.Key, $"{Format.Count(t.Flows)} connections",
            t.BytesSent + t.BytesReceived, Format.Bytes(t.BytesSent + t.BytesReceived), t.Key))], "Top destinations by data transferred");
    }

    private async Task LoadBlockedAsync()
    {
        var blocked = await App.Data.BlockedAsync(TimeSpan.FromHours(24), CancellationToken.None);
        KpiBlocked.Text = Format.Count(blocked.Count);
        AutomationProperties.SetName(KpiBlocked, $"Blocked attempts in the last 24 hours: {KpiBlocked.Text}");
    }

    private static string Display(string key) => key.StartsWith(Unverified, StringComparison.Ordinal)
        ? Format.FileName(key[Unverified.Length..]) + " [unverified]" : Format.FileName(key);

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

    private static void OpenProgram(string? key)
    {
        if (key is null) return;
        string name = Format.FileName(key.StartsWith(Unverified, StringComparison.Ordinal) ? key[Unverified.Length..] : key);
        MainWindow.Instance?.Navigate("connections", Query("app", name));
    }

    private static string Query(string field, string value) => value.Contains(' ', StringComparison.Ordinal) ? $"{field}:\"{value}\"" : $"{field}:{value}";

    private void OnHighlightClick(object sender, ItemClickEventArgs e)
    {
        if (e.ClickedItem is TextItem t && t.Text.Split(':')[0].Replace(" [unverified]", "", StringComparison.Ordinal) is { Length: > 0 } app && t.Secondary is not null)
            MainWindow.Instance?.Navigate("connections", Query("app", app));
    }

    private async void OnTrafficRangeChanged(object sender, SelectionChangedEventArgs e)
    {
        if (_loaded) await App.Guard(LoadTrafficAsync);
    }

    private void OnOpenAssessment(object sender, RoutedEventArgs e) => MainWindow.Instance?.Navigate("assessment");
    private void OnOpenBlocked(object sender, RoutedEventArgs e) => MainWindow.Instance?.Navigate("blocked");
    private async void OnRefreshClick(object sender, RoutedEventArgs e) => await App.Guard(RefreshAsync);
}
