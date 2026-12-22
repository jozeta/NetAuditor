using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Automation;
using Microsoft.UI.Xaml.Controls;
using Microsoft.UI.Xaml.Input;
using Microsoft.UI.Xaml.Media;
using Microsoft.UI.Xaml.Shapes;
using Windows.Foundation;

namespace NetAuditor.App.Controls;

/// <summary>
/// A compact time-bucket bar chart drawn natively (no chart library): rounded bars in the first series colour on
/// a recessive baseline, the peak value as a label, and a tooltip with the bucket's time and value on hover.
/// The chart's accessible name carries the same information as text.
/// </summary>
public sealed partial class BarChart : Grid
{
    private readonly Canvas _canvas = new() { Background = new SolidColorBrush(Microsoft.UI.Colors.Transparent) };
    private readonly Border _tooltip = new() { CornerRadius = new CornerRadius(6), Padding = new Thickness(8, 4, 8, 5), Visibility = Visibility.Collapsed, IsHitTestVisible = false };
    private readonly TextBlock _tooltipText = new() { FontSize = 12 };
    private readonly List<Rectangle> _bars = [];
    private IReadOnlyList<(DateTime At, double Value)> _data = [];
    private Func<double, string> _formatValue = v => v.ToString(System.Globalization.CultureInfo.CurrentCulture);
    private Func<DateTime, string> _formatTime = t => t.ToString(System.Globalization.CultureInfo.CurrentCulture);
    private int _hover = -1;

    public BarChart()
    {
        Children.Add(_canvas);
        _tooltip.Child = _tooltipText;
        SizeChanged += (_, _) => Draw();
        ActualThemeChanged += (_, _) => Draw();
        Loaded += (_, _) => Draw();
        _canvas.PointerMoved += OnPointerMoved;
        _canvas.PointerExited += (_, _) => SetHover(-1);
        AutomationProperties.SetName(this, "Chart: no data");
    }

    /// <summary>Sets the data and a text summary for screen readers (peak, total, range).</summary>
    public void SetData(IReadOnlyList<(DateTime At, double Value)> data, string label, Func<double, string> formatValue, Func<DateTime, string> formatTime)
    {
        ArgumentNullException.ThrowIfNull(data);
        ArgumentNullException.ThrowIfNull(formatValue);
        ArgumentNullException.ThrowIfNull(formatTime);
        _data = data;
        _formatValue = formatValue;
        _formatTime = formatTime;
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

    private const double TopPad = 16;

    private void Draw()
    {
        _canvas.Children.Clear();
        _bars.Clear();
        _hover = -1;
        double width = ActualWidth, height = ActualHeight;
        if (_data.Count == 0 || width <= 0 || height <= TopPad) return;
        double max = _data.Max(d => d.Value);
        if (max <= 0) return;
        double plot = height - TopPad - 1;
        double slot = width / _data.Count;
        double gap = slot >= 6 ? 2 : slot >= 3 ? 1 : 0;
        double barWidth = Math.Max(1, slot - gap);
        double radius = Math.Min(3, barWidth / 2);
        var fill = ChartTheme.Brush(this, "Series1Brush");

        _canvas.Children.Add(new Line { X1 = 0, X2 = width, Y1 = height - 0.5, Y2 = height - 0.5, Stroke = ChartTheme.Brush(this, "ChartAxisBrush"), StrokeThickness = 1 });
        _canvas.Children.Add(new Line { X1 = 0, X2 = width, Y1 = TopPad, Y2 = TopPad, Stroke = ChartTheme.Brush(this, "ChartGridBrush"), StrokeThickness = 1, StrokeDashArray = [3, 3] });
        var peakLabel = new TextBlock { Text = "peak " + _formatValue(max), FontSize = 11, Foreground = ChartTheme.SecondaryText(this) };
        Canvas.SetLeft(peakLabel, 0);
        Canvas.SetTop(peakLabel, 0);
        _canvas.Children.Add(peakLabel);

        for (int i = 0; i < _data.Count; i++)
        {
            double h = Math.Max(_data[i].Value > 0 ? 2 : 0, _data[i].Value / max * plot);
            // The bar extends below the baseline by its radius so only the top corners look rounded.
            var bar = new Rectangle { Width = barWidth, Height = h + radius, Fill = fill, RadiusX = radius, RadiusY = radius, IsHitTestVisible = false };
            Canvas.SetLeft(bar, i * slot + gap / 2);
            Canvas.SetTop(bar, height - 1 - h);
            _bars.Add(bar);
            _canvas.Children.Add(bar);
        }
        _canvas.Clip = new RectangleGeometry { Rect = new Rect(0, 0, width, height) };
        _tooltip.Background = ChartTheme.Brush(this, "ChartTooltipBrush");
        _tooltipText.Foreground = ChartTheme.Brush(this, "ChartTooltipTextBrush");
        _canvas.Children.Add(_tooltip);
    }

    private void OnPointerMoved(object sender, PointerRoutedEventArgs e)
    {
        if (_data.Count == 0 || ActualWidth <= 0) return;
        double x = e.GetCurrentPoint(_canvas).Position.X;
        SetHover(Math.Clamp((int)(x / (ActualWidth / _data.Count)), 0, _data.Count - 1));
    }

    private void SetHover(int index)
    {
        if (index == _hover) return;
        if (_hover >= 0 && _hover < _bars.Count) _bars[_hover].Opacity = 1;
        _hover = index;
        if (index < 0 || index >= _bars.Count)
        {
            foreach (var b in _bars) b.Opacity = 1;
            _tooltip.Visibility = Visibility.Collapsed;
            return;
        }
        // Dim the others so the hovered bucket stands out.
        for (int i = 0; i < _bars.Count; i++) _bars[i].Opacity = i == index ? 1 : 0.45;
        _tooltipText.Text = $"{_formatTime(_data[index].At)}\n{_formatValue(_data[index].Value)}";
        _tooltip.Visibility = Visibility.Visible;
        _tooltip.Measure(new Size(300, 100));
        double slot = ActualWidth / _data.Count, w = _tooltip.DesiredSize.Width;
        double x = index * slot + slot / 2;
        Canvas.SetLeft(_tooltip, x + 10 + w > ActualWidth ? x - 10 - w : x + 10);
        Canvas.SetTop(_tooltip, 0);
    }
}
