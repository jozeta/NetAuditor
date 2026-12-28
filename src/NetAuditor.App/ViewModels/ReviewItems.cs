using Microsoft.UI.Xaml;
using NetAuditor.Core.Review;

namespace NetAuditor.App.ViewModels;

/// <summary>A line on the review pages: a title, an explanation and, where it helps, a status pill.</summary>
public sealed class ReviewItem(string title, string text, string? badge = null, string badgeStatus = "StatusNeutral")
{
    public string Title { get; } = title;
    public string Text { get; } = text;
    public string Badge { get; } = badge ?? "";
    public string BadgeStatus { get; } = badgeStatus;
    public string BadgeGlyph => BadgeStatus switch { "StatusCritical" => "\uEA39", "StatusWarning" => "\uE7BA", "StatusGood" => "\uE73E", _ => "\uE946" };
    public Visibility BadgeVisibility => Badge.Length > 0 ? Visibility.Visible : Visibility.Collapsed;
    public string AccessibleName => $"{Title}. {(Badge.Length > 0 ? Badge + ". " : "")}{Text}";
}

/// <summary>One rule in the clean-up list, with its check box.</summary>
public sealed class CleanupItem(CleanupCandidate candidate)
{
    public CleanupCandidate Candidate { get; } = candidate;
    public bool Selected { get; set; } = candidate.Suggested;
    public string Title => Candidate.DisplayName;
    public string Text => $"{Candidate.Direction}. {Candidate.Reason}{(Candidate.Warning is { } w ? " " + w : "")}";
    public string Group => Candidate.Group switch { CleanupGroup.Redundant => "Redundant", CleanupGroup.Unused => "Unused", _ => "Too broad" };
    public string GroupStatus => Candidate.Group == CleanupGroup.Broad ? "StatusWarning" : "StatusNeutral";
    public string GroupGlyph => Candidate.Group == CleanupGroup.Broad ? "\uE7BA" : "\uE946";
    public string AccessibleName => $"{Title}, {Group}. {Text}";
}
