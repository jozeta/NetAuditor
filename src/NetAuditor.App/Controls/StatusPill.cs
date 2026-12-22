using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;

namespace NetAuditor.App.Controls;

/// <summary>
/// A rounded status label for list templates: set <see cref="Text"/> and <see cref="Status"/> (a status key such
/// as "StatusCritical", or a severity name). Redraws when the theme changes; colour always comes with an icon and words.
/// </summary>
public sealed partial class StatusPill : ContentControl
{
    public static readonly DependencyProperty TextProperty = DependencyProperty.Register(nameof(Text), typeof(string), typeof(StatusPill),
        new PropertyMetadata("", (d, _) => ((StatusPill)d).Draw()));
    public static readonly DependencyProperty StatusProperty = DependencyProperty.Register(nameof(Status), typeof(string), typeof(StatusPill),
        new PropertyMetadata("", (d, _) => ((StatusPill)d).Draw()));
    public static readonly DependencyProperty GlyphProperty = DependencyProperty.Register(nameof(Glyph), typeof(string), typeof(StatusPill),
        new PropertyMetadata(null, (d, _) => ((StatusPill)d).Draw()));

    public string Text { get => (string)GetValue(TextProperty); set => SetValue(TextProperty, value); }
    /// <summary>"StatusGood", "StatusWarning", "StatusSerious", "StatusCritical", "StatusNeutral", "Accent", or a severity name.</summary>
    public string Status { get => (string)GetValue(StatusProperty); set => SetValue(StatusProperty, value); }
    public string? Glyph { get => (string?)GetValue(GlyphProperty); set => SetValue(GlyphProperty, value); }

    public StatusPill()
    {
        IsTabStop = false;
        VerticalAlignment = VerticalAlignment.Top;
        ActualThemeChanged += (_, _) => Draw();
        // Cached pages leave the tree; a theme change made meanwhile is only seen when they come back.
        Loaded += (_, _) => Draw();
    }

    private void Draw()
    {
        string status = Status ?? "";
        bool isKey = status == "Accent" || status.StartsWith("Status", StringComparison.Ordinal);
        string key = isKey ? status : UiKit.SeverityStatus(status);
        string? glyph = Glyph ?? (isKey ? null : ChartTheme.SeverityGlyph(status));
        Content = UiKit.Pill(this, Text ?? "", key, glyph);
    }
}
