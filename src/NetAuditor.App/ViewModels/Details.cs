using System.Collections.ObjectModel;

namespace NetAuditor.App.ViewModels;

/// <summary>One part of the details panel. <see cref="Basis"/> says where the statement comes from.</summary>
public sealed record DetailSection(string Heading, string Body, string? Basis = null)
{
    public bool HasBasis => !string.IsNullOrEmpty(Basis);
}

/// <summary>A button in the details panel, e.g. "Create a rule from this connection…". It never changes anything by itself.</summary>
public sealed record DetailAction(string Label, Action Invoke, string? Help = null);

/// <summary>What the shared details panel shows for the selected item of any view.</summary>
public sealed class DetailsModel
{
    public required string Title { get; init; }
    public string? Subtitle { get; init; }
    public IReadOnlyList<DetailSection> Sections { get; init; } = [];
    /// <summary>Optional per-day values (e.g. a rule's matching connections), drawn as a small chart.</summary>
    public IReadOnlyList<(DateTime Day, double Value)>? Timeline { get; init; }
    public string? TimelineLabel { get; init; }
    public IReadOnlyList<DetailAction> Actions { get; init; } = [];

    /// <summary>Optional ranked list shown as bars near the top (e.g. the apps connecting to a country).</summary>
    public IReadOnlyList<Controls.RankItem>? Ranked { get; init; }
    public string? RankedTitle { get; init; }
    /// <summary>Where the ranked values come from (Observed, Evaluated…).</summary>
    public string? RankedBasis { get; init; }
    /// <summary>What a click on a ranked row does; null makes the rows plain text.</summary>
    public Action<Controls.RankItem>? RankedClicked { get; init; }

    /// <summary>The same content with actions added.</summary>
    public DetailsModel WithActions(params DetailAction[] actions) => new()
    {
        Title = Title, Subtitle = Subtitle, Sections = Sections, Timeline = Timeline, TimelineLabel = TimelineLabel, Actions = [.. Actions, .. actions],
        Ranked = Ranked, RankedTitle = RankedTitle, RankedBasis = RankedBasis, RankedClicked = RankedClicked,
    };
}

/// <summary>Holds the panel's current content; every page writes to it, the main window shows it.</summary>
public sealed class DetailsService : Observable
{
    private DetailsModel? _current;

    public DetailsModel? Current
    {
        get => _current;
        private set => Set(ref _current, value);
    }

    public ObservableCollection<DetailSection> Sections { get; } = [];

    public void Show(DetailsModel? model)
    {
        Current = model;
        Sections.Clear();
        if (model is null) return;
        foreach (var s in model.Sections) Sections.Add(s);
    }
}
