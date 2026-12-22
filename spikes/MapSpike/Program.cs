// THROWAWAY Phase 0 spike: can WinUI 3 draw a usable offline world map natively from
// Natural Earth GeoJSON (XAML Paths, equirectangular projection), with hit-testing,
// connection arcs and screen-reader names? Measures load + first render time.
using System.Diagnostics;
using System.Text.Json;
using Microsoft.UI;
using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Automation;
using Microsoft.UI.Xaml.Controls;
using Microsoft.UI.Xaml.Media;
using Microsoft.UI.Xaml.Shapes;
using Windows.Foundation;

public static class Program
{
    [STAThread]
    public static void Main()
    {
        WinRT.ComWrappersSupport.InitializeComWrappers();
        Application.Start(initParams =>
        {
            var ctx = new Microsoft.UI.Dispatching.DispatcherQueueSynchronizationContext(
                Microsoft.UI.Dispatching.DispatcherQueue.GetForCurrentThread());
            SynchronizationContext.SetSynchronizationContext(ctx);
            _ = new MapApp();
        });
    }
}

public sealed class MapApp : Application
{
    const double W = 1200, H = 600;
    Window? _window;

    protected override void OnLaunched(LaunchActivatedEventArgs args)
    {
        var sw = Stopwatch.StartNew();
        var canvas = new Canvas { Width = W, Height = H, Background = new SolidColorBrush(Colors.AliceBlue) };
        var status = new TextBlock { Margin = new Thickness(8), FontSize = 14 };

        int countries = 0, rings = 0, points = 0;
        var path = System.IO.Path.Combine(AppContext.BaseDirectory, "ne_110m_admin_0_countries.geojson");
        using var doc = JsonDocument.Parse(File.ReadAllText(path));
        foreach (var feature in doc.RootElement.GetProperty("features").EnumerateArray())
        {
            string name = feature.GetProperty("properties").GetProperty("NAME").GetString() ?? "?";
            var geom = feature.GetProperty("geometry");
            var polygons = geom.GetProperty("type").GetString() == "Polygon"
                ? new[] { geom.GetProperty("coordinates") }
                : geom.GetProperty("coordinates").EnumerateArray().ToArray();

            var pg = new PathGeometry();
            foreach (var polygon in polygons)
                foreach (var ring in polygon.EnumerateArray())
                {
                    var figure = new PathFigure { IsClosed = true, IsFilled = true };
                    var seg = new PolyLineSegment();
                    bool first = true;
                    foreach (var pt in ring.EnumerateArray())
                    {
                        var p = Project(pt[0].GetDouble(), pt[1].GetDouble());
                        if (first) { figure.StartPoint = p; first = false; } else seg.Points.Add(p);
                        points++;
                    }
                    figure.Segments.Add(seg);
                    pg.Figures.Add(figure);
                    rings++;
                }

            var shape = new Microsoft.UI.Xaml.Shapes.Path
            {
                Data = pg,
                Fill = new SolidColorBrush(Colors.LightGray),
                Stroke = new SolidColorBrush(Colors.DimGray),
                StrokeThickness = 0.5,
            };
            AutomationProperties.SetName(shape, name); // screen readers get the country name
            shape.PointerEntered += (_, _) => { shape.Fill = new SolidColorBrush(Colors.SteelBlue); status.Text = name; };
            shape.PointerExited += (_, _) => shape.Fill = new SolidColorBrush(Colors.LightGray);
            canvas.Children.Add(shape);
            countries++;
        }

        // Example connection arcs from an approximate "home" location (Stockholm) to a few destinations.
        var home = (18.07, 59.33);
        foreach (var (lon, lat) in new[] { (-122.3, 47.6), (-77.0, 38.9), (139.7, 35.7), (8.7, 50.1), (-46.6, -23.5) })
            canvas.Children.Add(Arc(home, (lon, lat)));

        var root = new Grid();
        root.RowDefinitions.Add(new RowDefinition { Height = GridLength.Auto });
        root.RowDefinitions.Add(new RowDefinition());
        var viewbox = new Viewbox { Child = canvas, Stretch = Stretch.Uniform };
        Grid.SetRow(viewbox, 1);
        root.Children.Add(status);
        root.Children.Add(viewbox);

        _window = new Window { Content = root, Title = "MapSpike" };
        _window.AppWindow.Resize(new Windows.Graphics.SizeInt32(1280, 720));
        long built = sw.ElapsedMilliseconds;
        root.Loaded += (_, _) =>
        {
            status.Text = $"{countries} countries, {rings} rings, {points} points. Tree built in {built} ms, first layout at {sw.ElapsedMilliseconds} ms. Hover a country.";
            File.WriteAllText(System.IO.Path.Combine(AppContext.BaseDirectory, "mapspike-timing.txt"), status.Text);
        };
        _window.Activate();
    }

    static Point Project(double lon, double lat) => new((lon + 180) / 360 * W, (90 - lat) / 180 * H);

    // Quadratic Bezier "great-circle-ish" arc for display only.
    static Microsoft.UI.Xaml.Shapes.Path Arc((double lon, double lat) a, (double lon, double lat) b)
    {
        var p0 = Project(a.lon, a.lat); var p2 = Project(b.lon, b.lat);
        var mid = new Point((p0.X + p2.X) / 2, Math.Min(p0.Y, p2.Y) - Math.Abs(p2.X - p0.X) * 0.15);
        var fig = new PathFigure { StartPoint = p0 };
        fig.Segments.Add(new QuadraticBezierSegment { Point1 = mid, Point2 = p2 });
        var g = new PathGeometry(); g.Figures.Add(fig);
        var arc = new Microsoft.UI.Xaml.Shapes.Path { Data = g, Stroke = new SolidColorBrush(Colors.OrangeRed), StrokeThickness = 1.5 };
        AutomationProperties.SetName(arc, $"Connection to {b.lat:F1}, {b.lon:F1}");
        return arc;
    }
}
