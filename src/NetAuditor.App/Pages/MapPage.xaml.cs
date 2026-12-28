using System.Globalization;
using Microsoft.UI.Dispatching;
using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;
using Microsoft.UI.Xaml.Media;
using Microsoft.UI.Xaml.Navigation;
using Microsoft.UI.Xaml.Shapes;
using NetAuditor.App.Services;
using NetAuditor.App.ViewModels;
using NetAuditor.Core.Geo;
using NetAuditor.Core.Views;
using Path = Microsoft.UI.Xaml.Shapes.Path;

namespace NetAuditor.App.Pages;

/// <summary>A country in the list beside the map (the keyboard and screen-reader route to the same facts).</summary>
public sealed record CountryRow(string Code, string Name, int Connections, int Programs, long Bytes)
{
    public string Summary => $"{Format.Count(Connections)} connections · {Programs} {(Programs == 1 ? "program" : "programs")} · {Format.Bytes(Bytes)}";
    public string AccessibleName => $"{Name}: {Summary}";
}

/// <summary>
/// World map of where connections went, drawn natively from Natural Earth outlines (no tiles, no internet).
/// Uses the same search and time range as the Connections list. Locations are estimates from the
/// imported database; the page says so and credits the source.
/// </summary>
public sealed partial class MapPage : Page, IAppPage
{
    private const double CanvasWidth = 1800, CanvasHeight = 900;
    /// <summary>Zoom from which the 1:50m outlines replace the 1:110m ones.</summary>
    private const double DetailZoom = 2.5;
    /// <summary>At most this many markers are drawn; the rest are counted in the summary.</summary>
    private const int MaxMarkers = 400;

    private readonly DispatcherQueueTimer _debounce;
    private IReadOnlyList<ConnectionItem> _all = [];
    private Dictionary<string, List<ConnectionItem>> _byCountry = new(StringComparer.OrdinalIgnoreCase);
    private List<MapItem<List<ConnectionItem>>> _points = [];
    private readonly Dictionary<string, List<Path>> _countryPaths = new(StringComparer.OrdinalIgnoreCase);
    private readonly List<Path> _allPaths = [];
    private bool _detailed;
    private bool _loaded;
    private bool _syncing;
    private bool _fitted;
    private int _filterVersion;
    private double _renderedZoom = -1;
    private string? _selectedCountry;
    private ConnectionCache.Snapshot? _snapshot;

    public MapPage()
    {
        InitializeComponent();
        Localization.Localizer.Apply(Content);
        _debounce = DispatcherQueue.CreateTimer();
        _debounce.Interval = TimeSpan.FromMilliseconds(250);
        _debounce.IsRepeating = false;
        _debounce.Tick += (_, _) => _ = App.Guard(ApplyFilterAsync);
        Loaded += async (_, _) =>
        {
            if (_loaded) return;
            _loaded = true;
            await App.Guard(async () =>
            {
                DrawCountries(MapData.Overview);
                await LoadAsync(force: false);
            });
        };
        Viewer.SizeChanged += (_, _) => FitWorld();
        ActualThemeChanged += (_, _) => { DrawCountries(_detailed ? MapData.Detail : MapData.Overview); UpdateCountryFill(); RenderMarkers(force: true); };
    }

    protected override void OnNavigatedTo(NavigationEventArgs e)
    {
        base.OnNavigatedTo(e);
        _syncing = true;
        RangeBox.SelectedIndex = Math.Max(0, RangeBox.Items.Cast<ComboBoxItem>().ToList()
            .FindIndex(i => (string)i.Tag == App.Connections.RangeHours.ToString(CultureInfo.InvariantCulture)));
        if (QueryBox.Text != App.Connections.Query) QueryBox.Text = App.Connections.Query;
        _syncing = false;
        if (_loaded) _ = App.Guard(() => LoadAsync(force: false));
    }

    public void FocusSearch() => QueryBox.Focus(FocusState.Keyboard);

    public Task RefreshAsync() => LoadAsync(force: true);

    private int _load;

    private async Task LoadAsync(bool force)
    {
        int version = ++_load;
        Busy.IsActive = true;
        ErrorBar.IsOpen = false;
        try
        {
            var snapshot = await App.Connections.GetAsync(force, null);
            if (version != _load) return;
            if (!force && ReferenceEquals(snapshot, _snapshot)) { await ApplyFilterAsync(); return; }
            _snapshot = snapshot;
            _all = snapshot.Items;
            await ApplyFilterAsync();
        }
        catch (DataUnavailableException ex)
        {
            if (version != _load) return;
            ErrorBar.Message = ex.Message;
            ErrorBar.IsOpen = true;
        }
        finally { Busy.IsActive = false; }
    }

    private sealed record FilterResult(
        int Shown, Dictionary<string, List<ConnectionItem>> ByCountry, List<MapItem<List<ConnectionItem>>> Points,
        int Located, int NotPublic, int NotInDatabase, List<CountryRow> Countries);

    private async Task ApplyFilterAsync()
    {
        int version = ++_filterVersion;
        var query = ConnectionQuery.Parse(QueryBox.Text);
        QueryErrors.Text = string.Join("  ", query.Errors);
        QueryErrors.Visibility = query.Errors.Count > 0 ? Visibility.Visible : Visibility.Collapsed;
        var all = _all;
        var result = await Task.Run(() =>
        {
            var shown = query.IsEmpty ? all : all.Where(i => query.Matches(i.Facts)).ToList();
            int notPublic = 0, notInDatabase = 0;
            var located = new List<ConnectionItem>();
            foreach (var i in shown)
            {
                if (i.Location is { CountryCode: not null } or { Point: not null }) located.Add(i);
                else if (i.Facts.RemoteAddress is { } a && LocationInfo.ScopeOf(a) == AddressScope.Public) notInDatabase++;
                else notPublic++;
            }
            var byCountry = located.Where(i => i.Location!.CountryCode is not null)
                .GroupBy(i => i.Location!.CountryCode!, StringComparer.OrdinalIgnoreCase)
                .ToDictionary(g => g.Key, g => g.ToList(), StringComparer.OrdinalIgnoreCase);
            // One point per place: the city's coordinates when known, otherwise the country's label point.
            var points = located
                .Select(i => (Item: i, Point: i.Location!.Point ?? MapData.Overview.Find(i.Location.CountryCode)?.Label))
                .Where(x => x.Point is not null)
                .GroupBy(x => (Math.Round(x.Point!.Value.Longitude, 2), Math.Round(x.Point.Value.Latitude, 2)))
                .Select(g => new MapItem<List<ConnectionItem>>(
                    MapProjection.Project(new GeoPoint(g.Key.Item1, g.Key.Item2), CanvasWidth, CanvasHeight), [.. g.Select(x => x.Item)], g.Count()))
                .ToList();
            var countries = byCountry.Select(kv => new CountryRow(kv.Key, CountryName(kv.Key, kv.Value), kv.Value.Count,
                    kv.Value.Select(i => i.Row.ProcessPath).Distinct(StringComparer.OrdinalIgnoreCase).Count(), kv.Value.Sum(i => i.TotalBytes)))
                .OrderByDescending(c => c.Connections).ToList();
            return new FilterResult(shown.Count, byCountry, points, located.Count, notPublic, notInDatabase, countries);
        });
        if (version != _filterVersion) return;

        _byCountry = result.ByCountry;
        _points = result.Points;
        _syncing = true;
        CountryList.ItemsSource = result.Countries;
        if (_selectedCountry is not null) CountryList.SelectedItem = result.Countries.FirstOrDefault(c => c.Code == _selectedCountry);
        _syncing = false;
        OpenInList.IsEnabled = CountryList.SelectedItem is not null;
        UpdateCountryFill();
        RenderMarkers(force: true);

        var home = MapData.Home();
        SummaryText.Text = $"{Format.Count(result.Shown)} of {Format.Count(all.Count)} connections match; {Format.Count(result.Located)} have a location, " +
            $"in {result.Countries.Count} {(result.Countries.Count == 1 ? "country" : "countries")}. " +
            $"Without a location: {Format.Count(result.NotPublic)} to this computer, the local network or multicast; " +
            $"{Format.Count(result.NotInDatabase)} public {(App.Locations.HasData ? "addresses not in the location database" : "addresses (no location database imported; see Settings)")}.";
        BasisText.Text = (App.Locations.IsSynthetic ? "Locations are made up (synthetic data). " : App.Locations.HasData ? $"Locations are estimates from {App.Locations.Description}, not observations. " : "") +
            "They are approximate; CDN, cloud and anycast addresses may appear in the wrong country. " +
            $"Lines start at {(home.Country is { } c ? c.Name : "no country")} ({home.Basis}). Map outlines: {MapData.Overview.Source}";
        Attribution.Visibility = App.Locations.RequiresAttribution ? Visibility.Visible : Visibility.Collapsed;
        MapCanvas.SetValue(Microsoft.UI.Xaml.Automation.AutomationProperties.NameProperty,
            $"World map: {result.Countries.Count} countries with connections" +
            (result.Countries.Count > 0 ? "; most connections: " + string.Join(", ", result.Countries.Take(3).Select(c => $"{c.Name} {Format.Count(c.Connections)}")) : ""));
    }

    private static string CountryName(string code, List<ConnectionItem> items) =>
        MapData.Overview.Find(code)?.Name ?? items.Select(i => i.Location?.CountryName).FirstOrDefault(n => n is not null) ?? code;

    // ---- Drawing ---------------------------------------------------------------------------------

    private Brush ThemeBrush(string key) =>
        Resources.TryGetValue(key, out var local) ? (Brush)local : (Brush)Application.Current.Resources[key];

    private void DrawCountries(WorldMap map)
    {
        CountryLayer.Children.Clear();
        _countryPaths.Clear();
        _allPaths.Clear();
        var land = ThemeBrush("ControlFillColorDefaultBrush");
        var border = ThemeBrush("ControlStrongStrokeColorDefaultBrush");
        double zoom = Math.Max(Viewer.ZoomFactor, 0.1);
        foreach (var country in map.Countries)
        {
            var geometry = new PathGeometry();
            foreach (var ring in country.Rings)
            {
                var start = MapProjection.Project(ring[0], CanvasWidth, CanvasHeight);
                var figure = new PathFigure { StartPoint = new Windows.Foundation.Point(start.X, start.Y), IsClosed = true, IsFilled = true };
                var segment = new PolyLineSegment();
                for (int i = 1; i < ring.Length; i++)
                {
                    var p = MapProjection.Project(ring[i], CanvasWidth, CanvasHeight);
                    segment.Points.Add(new Windows.Foundation.Point(p.X, p.Y));
                }
                figure.Segments.Add(segment);
                geometry.Figures.Add(figure);
            }
            var path = new Path { Data = geometry, Fill = land, Stroke = border, StrokeThickness = 0.6 / zoom, Tag = country };
            path.Tapped += (_, _) => SelectCountry(country.Code);
            ToolTipService.SetToolTip(path, country.Name);
            CountryLayer.Children.Add(path);
            _allPaths.Add(path);
            if (country.Code.Length > 0)
            {
                if (!_countryPaths.TryGetValue(country.Code, out var list)) _countryPaths[country.Code] = list = [];
                list.Add(path);
            }
        }
        _detailed = ReferenceEquals(map, MapData.Detail);
    }

    /// <summary>
    /// Countries with connections are filled with the accent colour, stronger for more connections (log scale).
    /// While a country is selected it is drawn at full strength with a thick outline in the text colour, on top of
    /// its neighbours, and the other countries fade back, so the selection is clear at a glance.
    /// </summary>
    private void UpdateCountryFill()
    {
        var land = ThemeBrush("ControlFillColorDefaultBrush");
        var used = ThemeBrush("AccentFillColorDefaultBrush");
        var selectedOutline = ThemeBrush("TextFillColorPrimaryBrush");
        var border = ThemeBrush("ControlStrongStrokeColorDefaultBrush");
        bool anySelected = _selectedCountry is not null;
        int max = _byCountry.Count == 0 ? 1 : _byCountry.Values.Max(v => v.Count);
        foreach (var path in _allPaths)
        {
            var country = (MapCountry)path.Tag;
            int count = _byCountry.TryGetValue(country.Code, out var items) ? items.Count : 0;
            bool selected = country.Code == _selectedCountry;
            double strength = count > 0 ? 0.35 + (0.6 * Math.Log(1 + count) / Math.Log(1 + max)) : 1;
            path.Fill = count > 0 || selected ? used : land;
            path.Opacity = selected ? 1 : anySelected ? strength * 0.3 : strength;
            path.Stroke = selected ? selectedOutline : border;
            ToolTipService.SetToolTip(path, count > 0 ? $"{country.Name}: {Format.Count(count)} connections" : country.Name);
        }
        // Draw the selected country last, so its outline is not covered by the borders of its neighbours.
        if (_selectedCountry is not null && _countryPaths.TryGetValue(_selectedCountry, out var chosen))
            foreach (var path in chosen)
            {
                CountryLayer.Children.Remove(path);
                CountryLayer.Children.Add(path);
            }
    }

    /// <summary>Markers and lines keep their size on screen: they are redrawn for each zoom level, and nearby places are clustered.</summary>
    private void RenderMarkers(bool force)
    {
        double zoom = Math.Max(Viewer.ZoomFactor, 0.05);
        if (!force && Math.Abs(zoom - _renderedZoom) < 0.01) return;
        _renderedZoom = zoom;
        LineLayer.Children.Clear();
        MarkerLayer.Children.Clear();
        foreach (var path in _allPaths) path.StrokeThickness = (((MapCountry)path.Tag).Code == _selectedCountry ? 2.5 : 0.6) / zoom;

        var clusters = MapClusterer.Cluster(_points, 40 / zoom).OrderByDescending(c => c.Weight).Take(MaxMarkers).ToList();
        var accent = ThemeBrush("AccentFillColorDefaultBrush");
        var onAccent = ThemeBrush("TextOnAccentFillColorPrimaryBrush");
        var outline = ThemeBrush("ControlStrongStrokeColorDefaultBrush");
        var selectedOutline = ThemeBrush("TextFillColorPrimaryBrush");
        // While a country is selected, its markers and lines are emphasised and drawn on top; the rest fade back.
        var onTop = new List<UIElement>();
        var home = MapData.Home().Country is { } h ? MapProjection.Project(h.Label, CanvasWidth, CanvasHeight) : (ScreenPoint?)null;

        foreach (var cluster in clusters)
        {
            var c = cluster.Centre;
            var items = cluster.Members.SelectMany(m => m.Value).ToList();
            bool chosen = _selectedCountry is not null && items.Any(i => string.Equals(i.Location?.CountryCode, _selectedCountry, StringComparison.OrdinalIgnoreCase));
            bool faded = _selectedCountry is not null && !chosen;
            if (home is { } start && Distance(start, c) > 4 / zoom)
            {
                // A gentle arc from home to the place, so lines to the same direction stay apart.
                var mid = new ScreenPoint((start.X + c.X) / 2, (start.Y + c.Y) / 2);
                double dx = c.X - start.X, dy = c.Y - start.Y;
                // Control point: off the midpoint, perpendicular to the line, always bulging upwards on screen.
                double side = dx >= 0 ? 1 : -1;
                var control = new Windows.Foundation.Point(mid.X + (dy * 0.15 * side), mid.Y - (Math.Abs(dx) * 0.15));
                var figure = new PathFigure { StartPoint = new Windows.Foundation.Point(start.X, start.Y) };
                figure.Segments.Add(new QuadraticBezierSegment { Point1 = control, Point2 = new Windows.Foundation.Point(c.X, c.Y) });
                var geometry = new PathGeometry();
                geometry.Figures.Add(figure);
                LineLayer.Children.Add(new Path { Data = geometry, Stroke = accent, StrokeThickness = (chosen ? 2.4 : 1.2) / zoom, Opacity = chosen ? 1 : faded ? 0.12 : 0.5 });
            }

            int connections = cluster.Members.Sum(m => m.Value.Count);
            double radius = (6 + (1.6 * Math.Log2(1 + connections))) / zoom; // 1 → 8 px, 1,000 → 22 px on screen
            var dot = new Ellipse
            {
                Width = radius * 2, Height = radius * 2, Fill = accent, Stroke = chosen ? selectedOutline : outline,
                StrokeThickness = (chosen ? 3 : 1) / zoom, Opacity = faded ? 0.3 : 1,
            };
            var label = new TextBlock
            {
                Text = Format.Count(connections), Foreground = onAccent, FontSize = 10 / zoom, Width = radius * 2,
                TextAlignment = TextAlignment.Center, IsHitTestVisible = false, Opacity = faded ? 0.5 : 1,
            };
            Canvas.SetLeft(dot, c.X - radius);
            Canvas.SetTop(dot, c.Y - radius);
            Canvas.SetLeft(label, c.X - radius);
            Canvas.SetTop(label, c.Y - (7 / zoom));
            string places = string.Join(", ", items.Select(i => i.Location?.City ?? i.Location?.CountryName).Where(n => n is not null).Distinct().Take(4));
            ToolTipService.SetToolTip(dot, $"{places}: {Format.Count(connections)} connections");
            dot.Tapped += (_, _) => App.Details.Show(Explainer.MapPlace(places.Length > 0 ? places : "Places", items, App.Locations, app => OpenApp(app, null)));
            if (chosen) { onTop.Add(dot); onTop.Add(label); }
            else { MarkerLayer.Children.Add(dot); MarkerLayer.Children.Add(label); }
        }
        foreach (var element in onTop) MarkerLayer.Children.Add(element);
    }

    private static double Distance(ScreenPoint a, ScreenPoint b) => Math.Sqrt(((a.X - b.X) * (a.X - b.X)) + ((a.Y - b.Y) * (a.Y - b.Y)));

    private void FitWorld()
    {
        if (Viewer.ViewportWidth <= 0) return;
        float fit = (float)Math.Min(Viewer.ViewportWidth / CanvasWidth, Viewer.ViewportHeight / CanvasHeight);
        Viewer.MinZoomFactor = Math.Min(1f, fit);
        if (!_fitted || Viewer.ZoomFactor < Viewer.MinZoomFactor)
        {
            _fitted = true;
            Viewer.ChangeView(0, 0, Viewer.MinZoomFactor, disableAnimation: true);
        }
    }

    private void OnViewChanged(object? sender, ScrollViewerViewChangedEventArgs e)
    {
        if (e.IsIntermediate) return;
        bool wantDetail = Viewer.ZoomFactor >= DetailZoom;
        if (wantDetail != _detailed)
        {
            DrawCountries(wantDetail ? MapData.Detail : MapData.Overview);
            UpdateCountryFill();
        }
        RenderMarkers(force: false);
    }

    private void Zoom(double factor)
    {
        float target = (float)Math.Clamp(Viewer.ZoomFactor * factor, Viewer.MinZoomFactor, Viewer.MaxZoomFactor);
        double ratio = target / Viewer.ZoomFactor;
        // Keep the centre of the view where it is.
        double cx = ((Viewer.HorizontalOffset + (Viewer.ViewportWidth / 2)) * ratio) - (Viewer.ViewportWidth / 2);
        double cy = ((Viewer.VerticalOffset + (Viewer.ViewportHeight / 2)) * ratio) - (Viewer.ViewportHeight / 2);
        Viewer.ChangeView(Math.Max(0, cx), Math.Max(0, cy), target);
    }

    private void OnZoomIn(object sender, RoutedEventArgs e) => Zoom(1.6);
    private void OnZoomOut(object sender, RoutedEventArgs e) => Zoom(1 / 1.6);

    // ---- Selection --------------------------------------------------------------------------------

    private void SelectCountry(string code)
    {
        if (code.Length == 0) return;
        if (CountryList.ItemsSource is List<CountryRow> rows && rows.FirstOrDefault(r => r.Code == code) is { } row)
            CountryList.SelectedItem = row; // shows the details through OnCountrySelected
        else
        {
            _selectedCountry = code;
            CountryList.SelectedItem = null;
            var name = MapData.Overview.Find(code)?.Name ?? code;
            App.Details.Show(Explainer.MapPlace(name, [], App.Locations));
            UpdateCountryFill();
            RenderMarkers(force: true);
        }
    }

    private void OnCountrySelected(object sender, SelectionChangedEventArgs e)
    {
        OpenInList.IsEnabled = CountryList.SelectedItem is CountryRow;
        if (_syncing || CountryList.SelectedItem is not CountryRow row) return;
        _selectedCountry = row.Code;
        App.Details.Show(Explainer.MapPlace(row.Name, _byCountry.GetValueOrDefault(row.Code) ?? [], App.Locations, app => OpenApp(app, row.Code)));
        UpdateCountryFill();
        RenderMarkers(force: true);
    }

    /// <summary>Opens Connections with the map's search, narrowed to one app and, when given, one country.</summary>
    private void OpenApp(string app, string? country)
    {
        string appTerm = app.Contains(' ', StringComparison.Ordinal) ? $"app:\"{app.Replace("\"", "", StringComparison.Ordinal)}\"" : $"app:{app}";
        string query = string.Join(' ', new[] { QueryBox.Text.Trim(), country is null ? "" : "country:" + country, appTerm }.Where(t => t.Length > 0));
        App.Connections.Query = query;
        MainWindow.Instance?.Navigate("connections", query);
    }

    private void OnOpenInList(object sender, RoutedEventArgs e)
    {
        if (CountryList.SelectedItem is not CountryRow row) return;
        string query = (QueryBox.Text.Trim() + " country:" + row.Code).Trim();
        App.Connections.Query = query;
        MainWindow.Instance?.Navigate("connections", query);
    }

    private void OnQueryChanged(object sender, TextChangedEventArgs e)
    {
        if (_syncing) return;
        App.Connections.Query = QueryBox.Text;
        _debounce.Stop();
        _debounce.Start();
    }

    private async void OnRangeChanged(object sender, SelectionChangedEventArgs e)
    {
        if (_syncing || RangeBox.SelectedItem is not ComboBoxItem item) return;
        App.Connections.RangeHours = int.Parse((string)item.Tag, CultureInfo.InvariantCulture);
        if (_loaded) await App.Guard(() => LoadAsync(force: false));
    }

    private async void OnRefreshClick(object sender, RoutedEventArgs e) => await App.Guard(RefreshAsync);
}
