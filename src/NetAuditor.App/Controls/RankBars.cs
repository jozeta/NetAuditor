using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Automation;
using Microsoft.UI.Xaml.Controls;
using Microsoft.UI.Xaml.Media;
using Microsoft.UI.Xaml.Shapes;

namespace NetAuditor.App.Controls;

/// <summary>One row of <see cref="RankBars"/>: a label, an optional second line, the value and its text.</summary>
public sealed record RankItem(string Label, string? Detail, double Value, string ValueText, object? Tag = null);

/// <summary>
/// A ranked list with thin horizontal bars (magnitude), labels and values as text beside each bar. Rows can be
/// clicked. One series: one colour, no legend.
/// </summary>
public sealed partial class RankBars : StackPanel
{
    private IReadOnlyList<RankItem> _items = [];

    public event EventHandler<RankItem>? ItemClicked;

    public string ColorKey { get; set; } = "Series1";

    public RankBars()
    {
        Spacing = 10;
        ActualThemeChanged += (_, _) => Draw();
        Loaded += (_, _) => Draw();
        SizeChanged += (s, e) => { if (Math.Abs(e.NewSize.Width - e.PreviousSize.Width) > 1) Draw(); };
    }

    public void SetData(IReadOnlyList<RankItem> items, string accessibleLabel)
    {
        _items = items;
        AutomationProperties.SetName(this, $"{accessibleLabel}: " + string.Join(", ", items.Select(i => $"{i.Label} {i.ValueText}")));
        Draw();
    }

    private void Draw()
    {
        Children.Clear();
        double max = _items.Count == 0 ? 0 : _items.Max(i => i.Value);
        var secondary = ChartTheme.SecondaryText(this);
        var fill = ChartTheme.Brush(this, ColorKey + "Brush");
        var track = ChartTheme.Brush(this, "ChartTrackBrush");
        double width = Math.Max(0, ActualWidth);
        foreach (var item in _items)
        {
            var row = new Grid { RowSpacing = 4, Background = new SolidColorBrush(Microsoft.UI.Colors.Transparent) };
            row.RowDefinitions.Add(new RowDefinition { Height = GridLength.Auto });
            row.RowDefinitions.Add(new RowDefinition { Height = GridLength.Auto });
            row.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
            row.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });
            var text = new StackPanel();
            text.Children.Add(new TextBlock { Text = item.Label, FontSize = 13, TextTrimming = TextTrimming.CharacterEllipsis });
            if (item.Detail is { Length: > 0 } d) text.Children.Add(new TextBlock { Text = d, FontSize = 11, Foreground = secondary, TextTrimming = TextTrimming.CharacterEllipsis });
            row.Children.Add(text);
            var value = new TextBlock { Text = item.ValueText, FontSize = 13, FontWeight = Microsoft.UI.Text.FontWeights.SemiBold, Margin = new Thickness(12, 0, 0, 0), VerticalAlignment = VerticalAlignment.Top };
            Grid.SetColumn(value, 1);
            row.Children.Add(value);

            var bar = new Grid { Height = 6 };
            bar.Children.Add(new Rectangle { Fill = track, RadiusX = 3, RadiusY = 3 });
            double share = max <= 0 ? 0 : item.Value / max;
            bar.Children.Add(new Rectangle { Fill = fill, RadiusX = 3, RadiusY = 3, HorizontalAlignment = HorizontalAlignment.Left, Width = Math.Max(6, share * width) });
            Grid.SetRow(bar, 1);
            Grid.SetColumnSpan(bar, 2);
            row.Children.Add(bar);

            if (ItemClicked is not null)
            {
                var button = new Button
                {
                    Content = row, Padding = new Thickness(6, 4, 6, 6), Margin = new Thickness(-6, 0, -6, 0), HorizontalAlignment = HorizontalAlignment.Stretch,
                    HorizontalContentAlignment = HorizontalAlignment.Stretch, Background = new SolidColorBrush(Microsoft.UI.Colors.Transparent), BorderThickness = new Thickness(0),
                };
                AutomationProperties.SetName(button, $"{item.Label}, {item.ValueText}");
                button.Click += (_, _) => ItemClicked?.Invoke(this, item);
                Children.Add(button);
            }
            else Children.Add(row);
        }
    }
}
