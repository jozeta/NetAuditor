using System.Globalization;
using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Automation;
using Microsoft.UI.Xaml.Controls;
using Microsoft.UI.Xaml.Input;
using Microsoft.UI.Xaml.Media;
using Microsoft.UI.Xaml.Shapes;
using Windows.Foundation;

namespace NetAuditor.App.Controls;

/// <summary>One named line of an <see cref="AreaChart"/>; <see cref="ColorKey"/> is a theme brush (Series1…).</summary>
public sealed record ChartSeries(string Name, string ColorKey, IReadOnlyList<double> Values);

/// <summary>
/// A time-series chart drawn natively: one shared y-axis (never two), recessive grid, 2px lines, a soft
/// fill under the first series, a legend for two or more series, and a crosshair with a readout on hover.
/// The accessible name carries the same facts as text.
/// </summary>
public sealed partial class AreaChart : Grid
{
    private const double LeftAxis = 52, BottomAxis = 22, TopPad = 8, RightPad = 8;
    private readonly Canvas _plot = new() { Background = new SolidColorBrush(Microsoft.UI.Colors.Transparent) };
    private readonly StackPanel _legend = new() { Orientation = Orientation.Horizontal, Spacing = 16, Margin = new Thickness(LeftAxis, 0, 0, 6) };
    private readonly Line _crosshair = new() { StrokeThickness = 1, Visibility = Visibility.Collapsed, IsHitTestVisible = false };
    private readonly Border _tooltip = new() { CornerRadius = new CornerRadius(6), Padding = new Thickness(10, 6, 10, 6), Visibility = Visibility.Collapsed, IsHitTestVisible = false };
    private readonly TextBlock _tooltipText = new() { FontSize = 12 };
    private readonly List<Ellipse> _dots = [];
    private IReadOnlyList<DateTime> _times = [];
    private IReadOnlyList<ChartSeries> _series = [];
    private Func<double, string> _format = v => v.ToString("N0", CultureInfo.CurrentCulture);
    private Func<DateTime, string> _formatTime = t => t.ToString("t", CultureInfo.CurrentCulture);
    private double _max;

    /// <summary>Round the axis to powers of 1024 (for bytes shown as KB, MB, GB) instead of powers of ten.</summary>
    public bool BinaryScale { get; set; }

    public AreaChart()
    {
        RowDefinitions.Add(new RowDefinition { Height = GridLength.Auto });
        RowDefinitions.Add(new RowDefinition { Height = new GridLength(1, GridUnitType.Star) });
        Children.Add(_legend);
        SetRow(_plot, 1);
        Children.Add(_plot);
        _tooltip.Child = _tooltipText;
        SizeChanged += (_, _) => Draw();
        ActualThemeChanged += (_, _) => Draw();
        Loaded += (_, _) => Draw();
        _plot.PointerMoved += OnPointerMoved;
        _plot.PointerExited += (_, _) => HideHover();
        AutomationProperties.SetName(this, "Chart: no data");
    }

    public void SetData(IReadOnlyList<DateTime> times, IReadOnlyList<ChartSeries> series, string label, Func<double, string> format, Func<DateTime, string> formatTime)
    {
        ArgumentNullException.ThrowIfNull(times);
        ArgumentNullException.ThrowIfNull(series);
        _times = times;
        _series = series;
        _format = format;
        _formatTime = formatTime;
        string summary = times.Count == 0 ? "no data" : string.Join("; ", series.Select(s =>
        {
            int peak = s.Values.Count == 0 ? 0 : s.Values.ToList().IndexOf(s.Values.Max());
            return $"{s.Name}: total {format(s.Values.Sum())}, peak {format(s.Values.Count == 0 ? 0 : s.Values[peak])} at {formatTime(times[Math.Min(peak, times.Count - 1)])}";
        }));
        AutomationProperties.SetName(this, times.Count == 0 ? $"{label}: no data" : $"{label}, {formatTime(times[0])} to {formatTime(times[^1])}: {summary}.");
        Draw();
    }

    private double PlotWidth => Math.Max(0, _plot.ActualWidth - LeftAxis - RightPad);
    private double PlotHeight => Math.Max(0, _plot.ActualHeight - BottomAxis - TopPad);
    private double X(int i) => LeftAxis + (_times.Count <= 1 ? PlotWidth / 2 : i * PlotWidth / (_times.Count - 1));
    private double Y(double v) => TopPad + PlotHeight - (_max <= 0 ? 0 : v / _max * PlotHeight);

    private void Draw()
    {
        _plot.Children.Clear();
        _dots.Clear();
        _legend.Children.Clear();
        if (_times.Count == 0 || PlotWidth <= 0 || PlotHeight <= 0) return;

        var secondary = ChartTheme.SecondaryText(this);
        var grid = ChartTheme.Brush(this, "ChartGridBrush");
        var axis = ChartTheme.Brush(this, "ChartAxisBrush");

        // A "nice" maximum so the grid lines fall on round values.
        double raw = _series.SelectMany(s => s.Values).DefaultIfEmpty(0).Max();
        _max = BinaryScale ? NiceBinaryCeiling(raw <= 0 ? 1 : raw) : NiceCeiling(raw <= 0 ? 1 : raw);
        for (int g = 0; g <= 4; g++)
        {
            double v = _max * g / 4, y = Y(v);
            _plot.Children.Add(new Line { X1 = LeftAxis, X2 = LeftAxis + PlotWidth, Y1 = y, Y2 = y, Stroke = g == 0 ? axis : grid, StrokeThickness = 1 });
            var label = new TextBlock { Text = _format(v), FontSize = 11, Foreground = secondary, Width = LeftAxis - 8, TextAlignment = TextAlignment.Right };
            Canvas.SetLeft(label, 0);
            Canvas.SetTop(label, y - 8);
            _plot.Children.Add(label);
        }
        foreach (int i in TickIndexes())
        {
            var label = new TextBlock { Text = _formatTime(_times[i]), FontSize = 11, Foreground = secondary };
            label.Measure(new Size(200, 40));
            Canvas.SetLeft(label, Math.Clamp(X(i) - label.DesiredSize.Width / 2, LeftAxis, LeftAxis + PlotWidth - label.DesiredSize.Width));
            Canvas.SetTop(label, TopPad + PlotHeight + 4);
            _plot.Children.Add(label);
        }

        for (int s = 0; s < _series.Count; s++)
        {
            var series = _series[s];
            var color = ChartTheme.Color(this, series.ColorKey);
            var points = new PointCollection();
            for (int i = 0; i < _times.Count && i < series.Values.Count; i++) points.Add(new Point(X(i), Y(series.Values[i])));
            if (s == 0 && points.Count > 1 && !ChartTheme.HighContrast)
            {
                // Soft fill under the first series only, fading to the baseline.
                var area = new PointCollection { new Point(points[0].X, Y(0)) };
                foreach (var p in points) area.Add(p);
                area.Add(new Point(points[^1].X, Y(0)));
                var fill = new LinearGradientBrush { StartPoint = new Point(0, 0), EndPoint = new Point(0, 1) };
                fill.GradientStops.Add(new GradientStop { Color = ChartTheme.WithAlpha(color, 90), Offset = 0 });
                fill.GradientStops.Add(new GradientStop { Color = ChartTheme.WithAlpha(color, 0), Offset = 1 });
                _plot.Children.Add(new Polygon { Points = area, Fill = fill, IsHitTestVisible = false });
            }
            _plot.Children.Add(new Polyline
            {
                Points = points, Stroke = new SolidColorBrush(color), StrokeThickness = 2,
                StrokeLineJoin = PenLineJoin.Round, StrokeStartLineCap = PenLineCap.Round, StrokeEndLineCap = PenLineCap.Round, IsHitTestVisible = false,
            });
            var dot = new Ellipse { Width = 9, Height = 9, Fill = new SolidColorBrush(color), Stroke = ChartTheme.Brush(this, "ChartSurfaceBrush"), StrokeThickness = 2, Visibility = Visibility.Collapsed, IsHitTestVisible = false };
            _dots.Add(dot);

            if (_series.Count > 1)
            {
                var item = new StackPanel { Orientation = Orientation.Horizontal, Spacing = 6 };
                item.Children.Add(new Rectangle { Width = 14, Height = 3, RadiusX = 1.5, RadiusY = 1.5, Fill = new SolidColorBrush(color), VerticalAlignment = VerticalAlignment.Center });
                item.Children.Add(new TextBlock { Text = series.Name, FontSize = 12, Foreground = secondary });
                _legend.Children.Add(item);
            }
        }
        _legend.Visibility = _series.Count > 1 ? Visibility.Visible : Visibility.Collapsed;

        _crosshair.Stroke = axis;
        _tooltip.Background = ChartTheme.Brush(this, "ChartTooltipBrush");
        _tooltipText.Foreground = ChartTheme.Brush(this, "ChartTooltipTextBrush");
        _plot.Children.Add(_crosshair);
        foreach (var d in _dots) _plot.Children.Add(d);
        _plot.Children.Add(_tooltip);
    }

    private IEnumerable<int> TickIndexes()
    {
        int n = _times.Count;
        if (n == 1) { yield return 0; yield break; }
        int ticks = Math.Clamp((int)(PlotWidth / 110), 2, 7);
        var seen = new HashSet<int>();
        for (int t = 0; t < ticks; t++)
        {
            int i = (int)Math.Round(t * (n - 1) / (double)(ticks - 1));
            if (seen.Add(i)) yield return i;
        }
    }

    private void OnPointerMoved(object sender, PointerRoutedEventArgs e)
    {
        if (_times.Count == 0 || PlotWidth <= 0) return;
        double x = e.GetCurrentPoint(_plot).Position.X;
        int i = _times.Count == 1 ? 0 : (int)Math.Round((x - LeftAxis) / PlotWidth * (_times.Count - 1));
        if (i < 0 || i >= _times.Count) { HideHover(); return; }
        double px = X(i);
        _crosshair.X1 = _crosshair.X2 = px;
        _crosshair.Y1 = TopPad;
        _crosshair.Y2 = TopPad + PlotHeight;
        _crosshair.Visibility = Visibility.Visible;
        var lines = new List<string> { _formatTime(_times[i]) };
        for (int s = 0; s < _series.Count; s++)
        {
            if (i >= _series[s].Values.Count) continue;
            double v = _series[s].Values[i];
            Canvas.SetLeft(_dots[s], px - 4.5);
            Canvas.SetTop(_dots[s], Y(v) - 4.5);
            _dots[s].Visibility = Visibility.Visible;
            lines.Add($"{_series[s].Name}: {_format(v)}");
        }
        _tooltipText.Text = string.Join("\n", lines);
        _tooltip.Visibility = Visibility.Visible;
        _tooltip.Measure(new Size(400, 200));
        double w = _tooltip.DesiredSize.Width;
        Canvas.SetLeft(_tooltip, px + 12 + w > LeftAxis + PlotWidth ? px - 12 - w : px + 12);
        Canvas.SetTop(_tooltip, TopPad);
    }

    private void HideHover()
    {
        _crosshair.Visibility = Visibility.Collapsed;
        _tooltip.Visibility = Visibility.Collapsed;
        foreach (var d in _dots) d.Visibility = Visibility.Collapsed;
    }

    /// <summary>A nice ceiling in the largest 1024-based unit below the value (so the axis reads 1 GB, 2 GB …).</summary>
    internal static double NiceBinaryCeiling(double value)
    {
        double unit = Math.Pow(1024, Math.Max(0, Math.Floor(Math.Log(value, 1024))));
        return NiceCeiling(value / unit) * unit;
    }

    /// <summary>1, 2, 2.5 or 5 times a power of ten, at or above the value.</summary>
    internal static double NiceCeiling(double value)
    {
        double power = Math.Pow(10, Math.Floor(Math.Log10(value)));
        foreach (double m in new[] { 1, 2, 2.5, 5, 10 })
            if (m * power >= value) return m * power;
        return 10 * power;
    }
}
