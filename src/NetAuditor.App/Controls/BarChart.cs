using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Automation;
using Microsoft.UI.Xaml.Controls;
using Microsoft.UI.Xaml.Media;
using Microsoft.UI.Xaml.Shapes;

namespace NetAuditor.App.Controls;

/// <summary>
/// A simple bar chart drawn natively (no chart library). Bars use theme brushes, so light, dark and
/// high-contrast themes work; the chart's accessible name carries the same information as text.
/// </summary>
public sealed partial class BarChart : Grid
{
    private readonly Canvas _canvas = new();
    private IReadOnlyList<(DateTime At, double Value)> _data = [];

    public BarChart()
    {
        Children.Add(_canvas);
        SizeChanged += (_, _) => Draw();
        ActualThemeChanged += (_, _) => Draw();
        AutomationProperties.SetName(this, "Chart: no data");
    }

    /// <summary>Sets the data and a text summary for screen readers (peak, total, range).</summary>
    public void SetData(IReadOnlyList<(DateTime At, double Value)> data, string label, Func<double, string> formatValue, Func<DateTime, string> formatTime)
    {
        ArgumentNullException.ThrowIfNull(data);
        ArgumentNullException.ThrowIfNull(formatValue);
        ArgumentNullException.ThrowIfNull(formatTime);
        _data = data;
        if (data.Count == 0)
        {
            AutomationProperties.SetName(this, $"{label}: no data");
        }
        else
        {
            var peak = data.MaxBy(d => d.Value);
            AutomationProperties.SetName(this, $"{label}: {data.Count} points from {formatTime(data[0].At)} to {formatTime(data[^1].At)}; " +
                $"total {formatValue(data.Sum(d => d.Value))}; peak {formatValue(peak.Value)} at {formatTime(peak.At)}.");
        }
        Draw();
    }

    private void Draw()
    {
        _canvas.Children.Clear();
        double width = ActualWidth, height = ActualHeight;
        if (_data.Count == 0 || width <= 0 || height <= 0) return;
        double max = _data.Max(d => d.Value);
        if (max <= 0) return;
        double slot = width / _data.Count;
        double barWidth = Math.Max(1, slot - (slot > 4 ? 1 : 0));
        var brush = (Brush)Application.Current.Resources["AccentFillColorDefaultBrush"];
        for (int i = 0; i < _data.Count; i++)
        {
            double h = Math.Max(1, _data[i].Value / max * (height - 2));
            var bar = new Rectangle { Width = barWidth, Height = h, Fill = brush };
            Canvas.SetLeft(bar, i * slot);
            Canvas.SetTop(bar, height - h);
            _canvas.Children.Add(bar);
        }
    }
}
