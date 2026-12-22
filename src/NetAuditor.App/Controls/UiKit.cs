using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Automation;
using Microsoft.UI.Xaml.Controls;

namespace NetAuditor.App.Controls;

/// <summary>Small building blocks used across pages: status pills and severity rows. Colour always comes with an icon and words.</summary>
public static class UiKit
{
    /// <summary>A rounded label in a status colour, e.g. ("Block", "StatusGood", check glyph).</summary>
    public static Border Pill(FrameworkElement owner, string text, string statusKey, string? glyph = null)
    {
        var content = new StackPanel { Orientation = Orientation.Horizontal, Spacing = 5 };
        var fg = ChartTheme.Brush(owner, statusKey + "TextBrush");
        if (glyph is not null) content.Children.Add(new FontIcon { Glyph = glyph, FontSize = 11, Foreground = fg });
        content.Children.Add(new TextBlock { Text = text, FontSize = 12, FontWeight = Microsoft.UI.Text.FontWeights.SemiBold, Foreground = fg });
        var pill = new Border
        {
            Background = ChartTheme.Brush(owner, statusKey + "SubtleBrush"), CornerRadius = new CornerRadius(11), Padding = new Thickness(8, 2, 10, 3),
            HorizontalAlignment = HorizontalAlignment.Left, VerticalAlignment = VerticalAlignment.Center, Child = content,
        };
        AutomationProperties.SetName(pill, text);
        return pill;
    }

    public static string SeverityStatus(string severity) => severity switch
    {
        "Critical" => "StatusCritical",
        "High" => "StatusSerious",
        "Medium" => "StatusWarning",
        _ => "StatusNeutral",
    };

    /// <summary>A finding as a row: severity pill, then the title.</summary>
    public static FrameworkElement FindingRow(FrameworkElement owner, string severity, string title)
    {
        var row = new Grid { ColumnSpacing = 10, Margin = new Thickness(0, 0, 0, 8) };
        row.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(78) });
        row.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
        // A live control, so the pill follows later theme changes.
        row.Children.Add(new StatusPill { Text = severity, Status = severity, VerticalAlignment = VerticalAlignment.Top });
        var text = new TextBlock { Text = title, TextWrapping = TextWrapping.Wrap, FontSize = 13 };
        Grid.SetColumn(text, 1);
        row.Children.Add(text);
        AutomationProperties.SetName(row, $"{severity}: {title}");
        return row;
    }

    /// <summary>A bullet line in secondary text.</summary>
    public static TextBlock Note(string text) => new()
    {
        // The style's {ThemeResource} foreground follows theme changes; a brush set in code would not.
        Text = text, Margin = new Thickness(0, 0, 0, 4), Style = (Style)Application.Current.Resources["KpiLabelStyle"],
    };
}
