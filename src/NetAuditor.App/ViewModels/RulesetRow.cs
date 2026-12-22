using Microsoft.UI.Xaml;

namespace NetAuditor.App.ViewModels;

/// <summary>
/// One row of a ruleset-builder list: an optional check box (include), an optional choice (decision or width),
/// a title, a detail line and a badge. <see cref="Source"/> is the Core object it stands for.
/// </summary>
public sealed class RulesetRow
{
    public required string Title { get; init; }
    public string Detail { get; init; } = "";
    public string Badge { get; init; } = "";
    public bool Checked { get; set; }
    public bool CanCheck { get; init; }
    public List<string> Options { get; init; } = [];
    public int Selected { get; set; }
    public bool CanChoose { get; init; } = true;
    public object? Source { get; init; }

    public Visibility CheckVisibility => CanCheck ? Visibility.Visible : Visibility.Collapsed;
    public Visibility OptionsVisibility => Options.Count > 0 ? Visibility.Visible : Visibility.Collapsed;
    public Visibility BadgeVisibility => Badge.Length > 0 ? Visibility.Visible : Visibility.Collapsed;
    public string AccessibleName => string.Join(". ", new[] { Title, Badge, Detail }.Where(s => s.Length > 0));
}
