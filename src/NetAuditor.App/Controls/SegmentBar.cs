using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Automation;
using Microsoft.UI.Xaml.Controls;
using Microsoft.UI.Xaml.Shapes;

namespace NetAuditor.App.Controls;

/// <summary>One part of a <see cref="SegmentBar"/>: a value, its colour key (without "Brush") and its name for the tooltip.</summary>
public sealed record BarSegment(double Value, string ColorKey, string Name);

/// <summary>
/// A thin horizontal bar split into parts (e.g. allowed, blocked, not known), with a 2 px surface gap between parts
/// and rounded ends. Each part has a tooltip; the accessible name lists every part, so colour is never the only cue.
/// With <see cref="FullScale"/> set, the bar's length is the total relative to that scale (bars that compare sizes).
/// </summary>
public sealed partial class SegmentBar : Grid
{
    private readonly StackPanel _row = new() { Orientation = Orientation.Horizontal, Spacing = 2 };
    private IReadOnlyList<BarSegment> _segments = [];

    /// <summary>Total that fills the whole width; 0 means each bar fills the width (shares only).</summary>
    public double FullScale { get; set; }

    public SegmentBar()
    {
        Height = 10;
        Children.Add(new Border { CornerRadius = new CornerRadius(4), Background = ChartTheme.Brush(this, "ChartTrackBrush") });
        Children.Add(_row);
        SizeChanged += (s, e) => { if (Math.Abs(e.NewSize.Width - e.PreviousSize.Width) > 1) Draw(); };
        ActualThemeChanged += (_, _) => Draw();
        Loaded += (_, _) => Draw();
    }

    public void SetData(IReadOnlyList<BarSegment> segments, string accessibleLabel)
    {
        _segments = segments;
        double total = segments.Sum(s => s.Value);
        AutomationProperties.SetName(this, $"{accessibleLabel}: " + string.Join(", ", segments.Where(s => s.Value > 0)
            .Select(s => $"{s.Name} {s.Value.ToString("N0", System.Globalization.CultureInfo.CurrentCulture)} ({(total > 0 ? s.Value / total : 0):P0})")));
        Draw();
    }

    private void Draw()
    {
        _row.Children.Clear();
        if (Children[0] is Border track) track.Background = ChartTheme.Brush(this, "ChartTrackBrush");
        double width = ActualWidth;
        var parts = _segments.Where(s => s.Value > 0).ToList();
        double total = parts.Sum(s => s.Value);
        if (width <= 0 || total <= 0) return;
        double length = FullScale > 0 ? width * Math.Min(1, total / FullScale) : width;
        double usable = Math.Max(0, length - (2 * (parts.Count - 1)));
        for (int i = 0; i < parts.Count; i++)
        {
            var s = parts[i];
            double w = Math.Max(2, usable * s.Value / total);
            var rect = new Rectangle
            {
                Width = w, Height = ActualHeight > 0 ? ActualHeight : Height, Fill = ChartTheme.Brush(this, s.ColorKey + "Brush"),
                RadiusX = i == 0 || i == parts.Count - 1 ? 3 : 0, RadiusY = i == 0 || i == parts.Count - 1 ? 3 : 0,
            };
            ToolTipService.SetToolTip(rect, $"{s.Name}: {s.Value.ToString("N0", System.Globalization.CultureInfo.CurrentCulture)} ({s.Value / total:P0})");
            _row.Children.Add(rect);
        }
    }
}
