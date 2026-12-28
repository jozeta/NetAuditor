using System.Collections.Immutable;
using System.Diagnostics;
using System.Globalization;
using Microsoft.UI.Dispatching;
using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;
using Microsoft.UI.Xaml.Navigation;
using NetAuditor.App.Services;
using NetAuditor.App.ViewModels;
using NetAuditor.Core.Views;

namespace NetAuditor.App.Pages;

/// <summary>
/// The connection history: search language, grouping, sorting and a traffic chart. Filtering runs off
/// the UI thread on precomputed facts, so the list stays responsive at 50,000 rows.
/// </summary>
public sealed partial class ConnectionsPage : Page, IAppPage
{
    private readonly DispatcherQueueTimer _debounce;
    private List<ConnectionItem> _all = [];
    // Keyed by path and whether it is verified: a forged (event-only) path never merges with a real one.
    private Dictionary<string, List<ConnectionItem>> _byProgram = new(StringComparer.OrdinalIgnoreCase);
    private bool _newTruncated;

    private static string ProgramKey(ConnectionItem i) => (i.Row.PathUnverified ? "[unverified] " : "") + (i.Row.ProcessPath ?? "");
    private ImmutableHashSet<string> _newAddresses = [];
    private bool _loaded;
    private int _filterVersion;

    public ConnectionsPage()
    {
        InitializeComponent();
        Localization.Localizer.Apply(Content);
        _debounce = DispatcherQueue.CreateTimer();
        _debounce.Interval = TimeSpan.FromMilliseconds(250);
        _debounce.IsRepeating = false;
        _debounce.Tick += (_, _) => _ = App.Guard(ApplyFilterAsync);
        Loaded += async (_, _) => { if (!_loaded) { _loaded = true; await App.Guard(() => LoadAsync(force: false)); } };
    }

    /// <summary>
    /// What the rule builder starts from. Only a verified program path is offered: a path known only from an
    /// event could be forged, and a rule for it might allow a different program.
    /// </summary>
    private static NetAuditor.Core.Planning.ScopeSubject? RuleSubject(ConnectionItem item)
    {
        var r = item.Row;
        // Fail closed: without a verified program (or a service) the rule would apply to every program.
        if (r.PathUnverified || string.IsNullOrEmpty(r.ProcessPath) || r.Direction is not ("Inbound" or "Outbound")) return null;
        var f = item.Facts;
        return new NetAuditor.Core.Planning.ScopeSubject
        {
            Direction = r.Direction == "Inbound" ? NetAuditor.Core.Firewall.RuleDirection.Inbound : NetAuditor.Core.Firewall.RuleDirection.Outbound,
            Program = r.ProcessPath, Service = string.IsNullOrEmpty(r.Service) ? null : r.Service.Split(',')[0].Trim(),
            Protocol = r.Protocol.Equals("Udp", StringComparison.OrdinalIgnoreCase) ? "UDP" : "TCP",
            RemoteAddress = f.RemoteAddress, RemotePort = f.RemotePort, LocalPort = f.LocalPort, Hostname = r.Hostname, Organisation = f.Organisation,
        };
    }

    /// <summary>Last filter timing, for validation: "filtered N of M in X ms".</summary>
    public string LastTiming { get; private set; } = "";

    protected override void OnNavigatedTo(NavigationEventArgs e)
    {
        base.OnNavigatedTo(e);
        // The Map shares the search text and time range: pick up what was set there.
        _syncing = true;
        RangeBox.SelectedIndex = Math.Max(0, RangeBox.Items.Cast<ComboBoxItem>().ToList().FindIndex(i => (string)i.Tag == App.Connections.RangeHours.ToString(CultureInfo.InvariantCulture)));
        _syncing = false;
        if (e.Parameter is string query) SetQuery(query);
        else if (QueryBox.Text != App.Connections.Query) SetQuery(App.Connections.Query);
        if (_loaded) _ = App.Guard(() => LoadAsync(force: false));
    }

    private bool _syncing;
    private ConnectionCache.Snapshot? _snapshot;

    public void SetQuery(string query)
    {
        QueryBox.Text = query;
        _ = App.Guard(ApplyFilterAsync);
    }

    public void FocusSearch() => QueryBox.Focus(FocusState.Keyboard);

    private TimeSpan Range => TimeSpan.FromHours(int.Parse((string)((ComboBoxItem)RangeBox.SelectedItem).Tag, CultureInfo.InvariantCulture));

    public Task RefreshAsync() => LoadAsync(force: true);

    private int _load;

    private async Task LoadAsync(bool force)
    {
        int version = ++_load;
        Busy.IsActive = true;
        ErrorBar.IsOpen = false;
        var watch = Stopwatch.StartNew();
        try
        {
            var progress = new Progress<int>(n => CountText.Text = $"Loading… {Format.Count(n)} connections");
            var snapshot = await App.Connections.GetAsync(force, progress);
            if (version != _load) return;
            var traffic = await App.Data.TrafficAsync(Range, CancellationToken.None);
            // The new-destination set only feeds highlights: if it cannot be read, the list still
            // loads and the check is reported as incomplete.
            NetAuditor.Core.Pipe.NewSinceInfo? news;
            try { news = await App.Data.NewSinceAsync(App.PreviousVisitUtc, CancellationToken.None); }
            catch (DataUnavailableException ex)
            {
                news = null;
                MainWindow.Instance?.SetStatus($"New destinations could not be read ({ex.Message}); the new-destination check is incomplete.");
            }
            var (all, byProgram) = await Task.Run(() =>
            {
                var items = snapshot.Items.ToList();
                var byProgram = items.GroupBy(ProgramKey, StringComparer.OrdinalIgnoreCase).ToDictionary(g => g.Key, g => g.ToList(), StringComparer.OrdinalIgnoreCase);
                return (items, byProgram);
            });
            if (version != _load) return; // another range or a refresh was chosen meanwhile
            (_snapshot, _all, _byProgram) = (snapshot, all, byProgram);
            _newAddresses = Explainer.AddressSet(news);
            _newTruncated = news?.Truncated ?? true;
            Chart.SetData([.. traffic.Select(t => (t.HourUtc.ToLocalTime(), (double)(t.BytesSent + t.BytesReceived)))], "Traffic per hour",
                v => Format.Bytes((long)v), d => d.ToString("g", CultureInfo.CurrentCulture));
            ChartLabel.Text = "Traffic per hour (bytes counted in the hour they were seen)";
            MainWindow.Instance?.SetStatus($"Loaded {Format.Count(_all.Count)} connections from the {App.Data.SourceName} in {watch.ElapsedMilliseconds} ms" +
                (snapshot.AtLimit ? $" (limit {Format.Count(App.Settings.MaxConnections)}; change it in Settings)" : "") + ".");
            await ApplyFilterAsync();
        }
        catch (DataUnavailableException ex)
        {
            if (version != _load) return;
            ErrorBar.Message = ex.Message;
            ErrorBar.IsOpen = true;
            CountText.Text = "";
        }
        finally { Busy.IsActive = false; }
    }

    private async Task ApplyFilterAsync()
    {
        // A newer search supersedes this one: its result is dropped (see the version check).
        int version = ++_filterVersion;
        var query = ConnectionQuery.Parse(QueryBox.Text);
        QueryErrors.Text = string.Join("  ", query.Errors);
        QueryErrors.Visibility = query.Errors.Count > 0 ? Visibility.Visible : Visibility.Collapsed;
        string sort = (string)((ComboBoxItem)SortBox.SelectedItem).Tag;
        string group = (string)((ComboBoxItem)GroupBox.SelectedItem).Tag;
        var all = _all;
        var watch = Stopwatch.StartNew();
        try
        {
            var (shown, groups) = await Task.Run(() =>
            {
                var filtered = query.IsEmpty ? [.. all] : all.Where(i => query.Matches(i.Facts)).ToList();
                if (version != _filterVersion) return (filtered, null);
                Comparison<ConnectionItem> order = sort switch
                {
                    "bytes" => (a, b) => b.TotalBytes.CompareTo(a.TotalBytes),
                    "app" => (a, b) => string.Compare(a.App, b.App, StringComparison.OrdinalIgnoreCase),
                    "host" => (a, b) => string.Compare(a.Host.Length > 0 ? a.Host : a.Remote, b.Host.Length > 0 ? b.Host : b.Remote, StringComparison.OrdinalIgnoreCase),
                    _ => (a, b) => b.Row.LastSeenUtc.CompareTo(a.Row.LastSeenUtc),
                };
                filtered.Sort(order);
                return (filtered, group == "none" ? null : Group(filtered, group));
            });
            if (version != _filterVersion) return;
            long filterMs = watch.ElapsedMilliseconds;
            if (groups is null)
            {
                List.ItemsSource = shown;
                Groups.Visibility = Visibility.Collapsed;
                ListArea.Visibility = Visibility.Visible;
            }
            else
            {
                Groups.ItemsSource = groups;
                Groups.Visibility = Visibility.Visible;
                ListArea.Visibility = Visibility.Collapsed;
            }
            LastTiming = $"filtered {shown.Count} of {all.Count} in {filterMs} ms";
            CountText.Text = $"Showing {Format.Count(shown.Count)} of {Format.Count(all.Count)} connections" +
                (groups is null ? "" : $" in {Format.Count(groups.Count)} groups") + $" · {LastTiming}";
        }
        catch (OperationCanceledException)
        {
            // A newer search replaced this one.
        }
    }

    private static List<ConnectionGroup> Group(List<ConnectionItem> items, string by)
    {
        static string Quote(string v) => v.Contains(' ', StringComparison.Ordinal) ? $"\"{v}\"" : v;
        return [.. items.GroupBy(i => by switch
            {
                "app" => ProgramKey(i),
                "service" => i.Facts.Service ?? "",
                "host" => i.Row.Hostname ?? "",
                "country" => i.Location is { CountryCode: { } code } l ? $"{l.CountryName ?? code}\u001f{code}" : "",
                "org" => i.Facts.Organisation ?? "",
                _ => "",
            }, StringComparer.OrdinalIgnoreCase)
            .Select(g =>
            {
                // Country groups carry "name\u001fcode": the name is shown, the code is searched.
                string key = g.Key.Length == 0 ? "Not known" : g.Key.Split('\u001f')[0];
                string term = g.Key.Length == 0 ? $"{by}:unknown"
                    : by == "country" ? $"country:{g.Key.Split('\u001f')[^1]}"
                    : by == "app" ? $"app:{Quote(Path.GetFileName(g.Key.Replace("[unverified] ", "", StringComparison.Ordinal)))}" : $"{by}:{Quote(g.Key)}";
                return new ConnectionGroup(key, term, g.Count(), g.Sum(i => i.TotalBytes), g.Select(i => i.Row.ProcessPath).Distinct(StringComparer.OrdinalIgnoreCase).Count());
            })
            .OrderByDescending(g => g.Bytes)];
    }

    private void OnSelectionChanged(object sender, SelectionChangedEventArgs e)
    {
        if (List.SelectedItem is not ConnectionItem item) return;
        var same = _byProgram.GetValueOrDefault(ProgramKey(item)) ?? [item];
        var model = Explainer.Connection(item, App.Knowledge.Knowledge, same, _newAddresses, _newTruncated);
        if (RuleSubject(item) is { } subject)
            model = model.WithActions(new DetailAction("Create a rule from this connection…", () => MainWindow.Instance?.Navigate("builder", subject),
                "Opens the rule builder with scopes from narrow to broad. Nothing changes until you apply it in RuleHelper."));
        App.Details.Show(model);
    }

    private void OnGroupClick(object sender, ItemClickEventArgs e)
    {
        if (e.ClickedItem is not ConnectionGroup g) return;
        GroupBox.SelectedIndex = 0;
        QueryBox.Text = (QueryBox.Text.Trim() + " " + g.FilterTerm).Trim();
        _ = App.Guard(ApplyFilterAsync);
    }

    private void OnQueryChanged(object sender, TextChangedEventArgs e)
    {
        App.Connections.Query = QueryBox.Text;
        _debounce.Stop();
        _debounce.Start();
    }

    private void OnSortChanged(object sender, SelectionChangedEventArgs e) { if (_loaded) _ = App.Guard(ApplyFilterAsync); }
    private void OnGroupChanged(object sender, SelectionChangedEventArgs e) { if (_loaded) _ = App.Guard(ApplyFilterAsync); }
    private async void OnRangeChanged(object sender, SelectionChangedEventArgs e)
    {
        if (_syncing) return;
        App.Connections.RangeHours = int.Parse((string)((ComboBoxItem)RangeBox.SelectedItem).Tag, CultureInfo.InvariantCulture);
        if (_loaded) await App.Guard(() => LoadAsync(force: false));
    }
    private async void OnRefreshClick(object sender, RoutedEventArgs e) => await App.Guard(RefreshAsync);
}
