using System.Globalization;
using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Automation;
using Microsoft.UI.Xaml.Controls;
using Microsoft.UI.Xaml.Media;
using Microsoft.UI.Xaml.Shapes;
using Windows.Foundation;

namespace NetAuditor.App.Controls;

/// <summary>One part of a <see cref="DonutChart"/>. <see cref="ColorKey"/> is a theme brush; <see cref="Glyph"/> optional.</summary>
public sealed record ChartSlice(string Label, double Value, string ColorKey, string? Glyph = null);

/// <summary>
/// A part-to-whole ring with the total in the middle and a legend beside it (label, share and value, so
/// identity never depends on colour alone). Segments are separated by a small surface gap; each has a tooltip.
/// </summary>
public sealed partial class DonutChart : Grid
{
    private readonly Canvas _ring = new();
    private readonly StackPanel _center = new() { HorizontalAlignment = HorizontalAlignment.Center, VerticalAlignment = VerticalAlignment.Center, IsHitTestVisible = false };
    private readonly TextBlock _centerValue = new() { FontSize = 24, FontWeight = Microsoft.UI.Text.FontWeights.SemiBold, HorizontalAlignment = HorizontalAlignment.Center };
    private readonly TextBlock _centerLabel = new() { FontSize = 11, HorizontalAlignment = HorizontalAlignment.Center };
    private readonly StackPanel _legend = new() { Spacing = 6, VerticalAlignment = VerticalAlignment.Center, Margin = new Thickness(18, 0, 0, 0) };
    private IReadOnlyList<ChartSlice> _slices = [];

    public double RingSize { get; set; } = 132;
    public double Thickness { get; set; } = 16;

    public DonutChart()
    {
        ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });
        ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
        var holder = new Grid();
        holder.Children.Add(_ring);
        _center.Children.Add(_centerValue);
        _center.Children.Add(_centerLabel);
        holder.Children.Add(_center);
        Children.Add(holder);
        SetColumn(_legend, 1);
        Children.Add(_legend);
        ActualThemeChanged += (_, _) => Draw();
        Loaded += (_, _) => Draw();
    }

    public void SetData(IReadOnlyList<ChartSlice> slices, string centerValue, string centerLabel, string accessibleLabel)
    {
        _slices = slices;
        _centerValue.Text = centerValue;
        _centerLabel.Text = centerLabel;
        double total = slices.Sum(s => s.Value);
        AutomationProperties.SetName(this, $"{accessibleLabel}: " + (total <= 0 ? "none" :
            string.Join(", ", slices.Select(s => $"{s.Label} {s.Value.ToString("N0", CultureInfo.CurrentCulture)}"))));
        Draw();
    }

    private void Draw()
    {
        _ring.Children.Clear();
        _legend.Children.Clear();
        _ring.Width = _ring.Height = RingSize;
        var secondary = ChartTheme.SecondaryText(this);
        _centerLabel.Foreground = secondary;
        double total = _slices.Sum(s => s.Value);
        double r = RingSize / 2, inner = r - Thickness;
        var center = new Point(r, r);

        // Track: the full ring, recessive.
        _ring.Children.Add(new Ellipse { Width = RingSize - Thickness, Height = RingSize - Thickness, Stroke = ChartTheme.Brush(this, "ChartTrackBrush"), StrokeThickness = Thickness,
            Margin = new Thickness(Thickness / 2) });

        if (total > 0)
        {
            double start = -90;
            var visible = _slices.Where(s => s.Value > 0).ToList();
            double gap = visible.Count > 1 ? 1.6 : 0; // degrees of surface between segments
            foreach (var s in visible)
            {
                double sweep = s.Value / total * 360;
                double drawn = Math.Max(0.6, sweep - gap);
                var path = new Microsoft.UI.Xaml.Shapes.Path { Fill = ChartTheme.Brush(this, s.ColorKey + "Brush"), Data = Segment(center, r, inner, start + gap / 2, drawn) };
                ToolTipService.SetToolTip(path, $"{s.Label}: {s.Value.ToString("N0", CultureInfo.CurrentCulture)} ({s.Value / total:P0})");
                _ring.Children.Add(path);
                start += sweep;
            }
        }

        foreach (var s in _slices)
        {
            var row = new Grid { ColumnSpacing = 8 };
            row.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });
            row.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
            row.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });
            UIElement swatch = s.Glyph is { } g
                ? new FontIcon { Glyph = g, FontSize = 13, Foreground = ChartTheme.Brush(this, s.ColorKey + "Brush") }
                : new Rectangle { Width = 10, Height = 10, RadiusX = 3, RadiusY = 3, Fill = ChartTheme.Brush(this, s.ColorKey + "Brush"), VerticalAlignment = VerticalAlignment.Center };
            row.Children.Add(swatch);
            var label = new TextBlock { Text = s.Label, FontSize = 13 };
            SetColumn(label, 1);
            row.Children.Add(label);
            var value = new TextBlock { Text = s.Value.ToString("N0", CultureInfo.CurrentCulture), FontSize = 13, FontWeight = Microsoft.UI.Text.FontWeights.SemiBold };
            SetColumn(value, 2);
            row.Children.Add(value);
            _legend.Children.Add(row);
        }
    }

    /// <summary>A ring segment from <paramref name="startDeg"/> sweeping <paramref name="sweepDeg"/> degrees.</summary>
    private static PathGeometry Segment(Point c, double outer, double inner, double startDeg, double sweepDeg)
    {
        if (sweepDeg >= 359.9) sweepDeg = 359.9;
        Point P(double radius, double deg) => new(c.X + radius * Math.Cos(deg * Math.PI / 180), c.Y + radius * Math.Sin(deg * Math.PI / 180));
        bool large = sweepDeg > 180;
        var figure = new PathFigure { StartPoint = P(outer, startDeg), IsClosed = true };
        figure.Segments.Add(new ArcSegment { Point = P(outer, startDeg + sweepDeg), Size = new Size(outer, outer), IsLargeArc = large, SweepDirection = SweepDirection.Clockwise });
        figure.Segments.Add(new LineSegment { Point = P(inner, startDeg + sweepDeg) });
        figure.Segments.Add(new ArcSegment { Point = P(inner, startDeg), Size = new Size(inner, inner), IsLargeArc = large, SweepDirection = SweepDirection.Counterclockwise });
        var geometry = new PathGeometry();
        geometry.Figures.Add(figure);
        return geometry;
    }
}
