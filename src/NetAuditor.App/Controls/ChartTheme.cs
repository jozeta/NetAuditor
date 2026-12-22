using Microsoft.UI;
using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Media;
using Windows.UI;

namespace NetAuditor.App.Controls;

/// <summary>
/// Looks up the app's theme brushes (Themes/Theme.xaml) for the theme an element actually shows, so charts
/// drawn in code follow light, dark and high contrast exactly like XAML does.
/// </summary>
public static class ChartTheme
{
    private static readonly Windows.UI.ViewManagement.AccessibilitySettings Accessibility = new();

    public static Brush Brush(FrameworkElement element, string key)
    {
        ArgumentNullException.ThrowIfNull(element);
        string theme = Accessibility.HighContrast ? "HighContrast" : element.ActualTheme == ElementTheme.Dark ? "Dark" : "Light";
        foreach (var dictionary in Application.Current.Resources.MergedDictionaries)
            if (dictionary.ThemeDictionaries.TryGetValue(theme, out var t) && t is ResourceDictionary rd && rd.TryGetValue(key, out var value) && value is Brush b)
                return b;
        return Application.Current.Resources.TryGetValue(key, out var fallback) && fallback is Brush f ? f : new SolidColorBrush(Colors.Gray);
    }

    /// <summary>
    /// Secondary text ink for the element's own theme (the Fluent TextFillColorSecondary values). Code-drawn text
    /// cannot use {ThemeResource}, and the application-level brush follows the app theme rather than the element's.
    /// </summary>
    public static Brush SecondaryText(FrameworkElement element)
    {
        ArgumentNullException.ThrowIfNull(element);
        if (Accessibility.HighContrast) return (Brush)Application.Current.Resources["SystemColorWindowTextColorBrush"];
        return new SolidColorBrush(element.ActualTheme == ElementTheme.Dark ? Windows.UI.Color.FromArgb(0xC5, 255, 255, 255) : Windows.UI.Color.FromArgb(0x9E, 0, 0, 0));
    }

    public static Color Color(FrameworkElement element, string key) =>
        Brush(element, key) is SolidColorBrush s ? s.Color : Colors.Gray;

    /// <summary>The same colour with a new alpha (0–255), for area fills and washes.</summary>
    public static Color WithAlpha(Color c, byte alpha) => Windows.UI.Color.FromArgb(alpha, c.R, c.G, c.B);

    public static bool HighContrast => Accessibility.HighContrast;

    /// <summary>Severity → status brush key (status colours are reserved for state, never used for series).</summary>
    public static string SeverityKey(string severity) => severity switch
    {
        "Critical" => "StatusCritical",
        "High" => "StatusSerious",
        "Medium" => "StatusWarning",
        "Low" => "Series1",
        _ => "StatusNeutral",
    };

    /// <summary>A glyph that carries the same meaning as the colour (Segoe Fluent Icons).</summary>
    public static string SeverityGlyph(string severity) => severity switch
    {
        "Critical" => "\uEA39", // error badge
        "High" => "\uE7BA",     // warning
        "Medium" => "\uE7BA",
        "Low" => "\uE946",      // info
        _ => "\uE946",
    };
}
