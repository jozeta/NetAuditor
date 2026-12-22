using System.Collections.ObjectModel;

namespace NetAuditor.App.ViewModels;

/// <summary>One part of the details panel. <see cref="Basis"/> says where the statement comes from.</summary>
public sealed record DetailSection(string Heading, string Body, string? Basis = null)
{
    public bool HasBasis => !string.IsNullOrEmpty(Basis);
}

/// <summary>What the shared details panel shows for the selected item of any view.</summary>
public sealed class DetailsModel
{
    public required string Title { get; init; }
    public string? Subtitle { get; init; }
    public IReadOnlyList<DetailSection> Sections { get; init; } = [];
    /// <summary>Optional per-day values (e.g. a rule's matching connections), drawn as a small chart.</summary>
    public IReadOnlyList<(DateTime Day, double Value)>? Timeline { get; init; }
    public string? TimelineLabel { get; init; }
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
