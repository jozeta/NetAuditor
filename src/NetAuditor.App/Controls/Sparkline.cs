using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Automation;
using Microsoft.UI.Xaml.Controls;
using Microsoft.UI.Xaml.Media;
using Microsoft.UI.Xaml.Shapes;
using Windows.Foundation;

namespace NetAuditor.App.Controls;

/// <summary>A small trend line under a key figure: shape only, no axes. The figure itself carries the value.</summary>
public sealed partial class Sparkline : Grid
{
    private readonly Canvas _canvas = new();
    private IReadOnlyList<double> _values = [];

    public string ColorKey { get; set; } = "Series1";

    public Sparkline()
    {
        Children.Add(_canvas);
        SizeChanged += (_, _) => Draw();
        ActualThemeChanged += (_, _) => Draw();
        Loaded += (_, _) => Draw();
        AutomationProperties.SetAccessibilityView(this, Microsoft.UI.Xaml.Automation.Peers.AccessibilityView.Raw);
    }

    public void SetData(IReadOnlyList<double> values)
    {
        _values = values;
        Draw();
    }

    private void Draw()
    {
        _canvas.Children.Clear();
        double w = ActualWidth, h = ActualHeight;
        if (_values.Count < 2 || w <= 0 || h <= 0) return;
        double max = _values.Max(), min = 0;
        double range = max - min <= 0 ? 1 : max - min;
        var color = ChartTheme.Color(this, ColorKey + "Brush");
        var line = new PointCollection();
        for (int i = 0; i < _values.Count; i++) line.Add(new Point(i * w / (_values.Count - 1), 2 + (h - 4) * (1 - (_values[i] - min) / range)));
        if (!ChartTheme.HighContrast)
        {
            var area = new PointCollection { new Point(0, h) };
            foreach (var p in line) area.Add(p);
            area.Add(new Point(w, h));
            var fill = new LinearGradientBrush { StartPoint = new Point(0, 0), EndPoint = new Point(0, 1) };
            fill.GradientStops.Add(new GradientStop { Color = ChartTheme.WithAlpha(color, 70), Offset = 0 });
            fill.GradientStops.Add(new GradientStop { Color = ChartTheme.WithAlpha(color, 0), Offset = 1 });
            _canvas.Children.Add(new Polygon { Points = area, Fill = fill });
        }
        _canvas.Children.Add(new Polyline { Points = line, Stroke = new SolidColorBrush(color), StrokeThickness = 2, StrokeLineJoin = PenLineJoin.Round });
    }
}
