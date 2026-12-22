using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Automation;
using Microsoft.UI.Xaml.Controls;
using Microsoft.UI.Xaml.Media;
using Microsoft.UI.Xaml.Shapes;
using Windows.Foundation;

namespace NetAuditor.App.Controls;

/// <summary>
/// The assessment score as a ring (0–100) with the number in the middle and a rating word below it, so the
/// status colour is never the only signal.
/// </summary>
public sealed partial class ScoreRing : Grid
{
    private readonly Canvas _canvas = new();
    private readonly TextBlock _value = new() { FontSize = 30, FontWeight = Microsoft.UI.Text.FontWeights.SemiBold, HorizontalAlignment = HorizontalAlignment.Center };
    private readonly TextBlock _rating = new() { FontSize = 12, FontWeight = Microsoft.UI.Text.FontWeights.SemiBold, HorizontalAlignment = HorizontalAlignment.Center };
    private int _score = -1;

    public double RingSize { get; set; } = 120;

    public ScoreRing()
    {
        Children.Add(_canvas);
        var center = new StackPanel { HorizontalAlignment = HorizontalAlignment.Center, VerticalAlignment = VerticalAlignment.Center };
        center.Children.Add(_value);
        center.Children.Add(_rating);
        Children.Add(center);
        ActualThemeChanged += (_, _) => Draw();
        Loaded += (_, _) => Draw();
    }

    public static (string Rating, string ColorKey) Rate(int score) => score switch
    {
        >= 85 => ("Good", "StatusGood"),
        >= 65 => ("Fair", "StatusWarning"),
        >= 40 => ("Weak", "StatusSerious"),
        _ => ("Poor", "StatusCritical"),
    };

    public void SetScore(int score, bool incomplete)
    {
        _score = Math.Clamp(score, 0, 100);
        _value.Text = _score.ToString(System.Globalization.CultureInfo.CurrentCulture);
        var (rating, _) = Rate(_score);
        _rating.Text = incomplete ? rating + " · incomplete" : rating;
        AutomationProperties.SetName(this, $"Score {_score} of 100, {_rating.Text}");
        Draw();
    }

    private void Draw()
    {
        _canvas.Children.Clear();
        Width = Height = _canvas.Width = _canvas.Height = RingSize;
        // The ring may sit on a surface with its own RequestedTheme, so the inks follow this element's theme.
        bool dark = ActualTheme == ElementTheme.Dark;
        _value.Foreground = new SolidColorBrush(dark ? Windows.UI.Color.FromArgb(255, 0xEF, 0xEF, 0xEF) : Windows.UI.Color.FromArgb(255, 0x19, 0x19, 0x19));
        _rating.Foreground = new SolidColorBrush(dark ? Windows.UI.Color.FromArgb(255, 0x9C, 0x9C, 0x9C) : Windows.UI.Color.FromArgb(255, 0x55, 0x55, 0x55));
        const double thickness = 10;
        double r = (RingSize - thickness) / 2;
        var c = new Point(RingSize / 2, RingSize / 2);
        _canvas.Children.Add(new Ellipse { Width = RingSize - thickness, Height = RingSize - thickness, Margin = new Thickness(thickness / 2),
            Stroke = ChartTheme.Brush(this, "ChartTrackBrush"), StrokeThickness = thickness });
        if (_score <= 0) return;
        double sweep = Math.Min(359.9, _score / 100.0 * 360);
        Point P(double deg) => new(c.X + r * Math.Cos((deg - 90) * Math.PI / 180), c.Y + r * Math.Sin((deg - 90) * Math.PI / 180));
        var figure = new PathFigure { StartPoint = P(0) };
        figure.Segments.Add(new ArcSegment { Point = P(sweep), Size = new Size(r, r), IsLargeArc = sweep > 180, SweepDirection = SweepDirection.Clockwise });
        var geometry = new PathGeometry();
        geometry.Figures.Add(figure);
        _canvas.Children.Add(new Microsoft.UI.Xaml.Shapes.Path
        {
            Data = geometry, Stroke = ChartTheme.Brush(this, Rate(_score).ColorKey + "Brush"), StrokeThickness = thickness,
            StrokeStartLineCap = PenLineCap.Round, StrokeEndLineCap = PenLineCap.Round,
        });
    }
}
