using NetAuditor.Core.Pipe;

namespace NetAuditor.Core.Review;

/// <summary>An allow rule that passed 30 days without use during the week.</summary>
public sealed record QuietRule(string RuleId, string DisplayName, DateTime LastUseUtc);

public sealed record WeeklySummary(
    DateTime FromUtc, DateTime ToUtc, string Headline,
    List<NewItem> NewPrograms, List<NewItem> NewDestinations, bool NewListsTruncated,
    List<RuleChangeRow> RuleChanges, List<ProgramChange> ProgramChanges, List<QuietRule> QuietRules, List<string> Limitations)
{
    public int Attention => ProgramChanges.Count + RuleChanges.Count(c => c.Kind is "Added" or "Changed" or "Enabled");
}

/// <summary>Puts one week on one page. It counts and sorts what other parts recorded; it judges nothing itself.</summary>
public static class WeeklySummaryBuilder
{
    public const int QuietDays = 30;

    /// <param name="observedSinceUtc">When recording started: everything is "new" until the history is older than the week.</param>
    public static WeeklySummary Build(
        DateTime nowUtc, NewSinceInfo news, IEnumerable<RuleChangeRow> ruleChanges, IEnumerable<ProgramChange> programChanges,
        IEnumerable<RuleRow> rules, DateTime? observedSinceUtc)
    {
        ArgumentNullException.ThrowIfNull(news);
        ArgumentNullException.ThrowIfNull(ruleChanges);
        ArgumentNullException.ThrowIfNull(programChanges);
        ArgumentNullException.ThrowIfNull(rules);
        var from = nowUtc.AddDays(-7);
        var limits = new List<string>();
        bool shortHistory = observedSinceUtc is null || observedSinceUtc > from;
        if (shortHistory) limits.Add("Recording started less than a week ago, so programs and destinations are listed as new although they may not be.");
        if (news.Truncated) limits.Add("There were more new programs or destinations than are listed here.");

        var changes = ruleChanges.Where(c => c.DetectedUtc >= from).OrderByDescending(c => c.DetectedUtc).ToList();
        var programs = programChanges.Where(c => c.SeenUtc >= from).OrderByDescending(c => c.SeenUtc).ToList();
        // Went quiet this week: the last use is 30 to 37 days back. Never-used rules are the clean-up assistant's subject.
        var quiet = rules.Where(r => r.Enabled && r.Action == "Allow" && r.LastUseUtc is { } last
                && last <= nowUtc.AddDays(-QuietDays) && last > nowUtc.AddDays(-QuietDays - 7))
            .Select(r => new QuietRule(r.Id, r.DisplayName, r.LastUseUtc!.Value)).OrderBy(r => r.LastUseUtc).ToList();

        string headline = string.Join(", ", new[]
        {
            Count(news.Applications.Count, "new program", news.Truncated), Count(news.Destinations.Count, "new destination", news.Truncated),
            Count(changes.Count, "rule change"), Count(programs.Count, "changed program file"),
        }.OfType<string>());
        return new(from, nowUtc, headline.Length == 0 ? "Nothing new this week" : headline,
            [.. news.Applications.OrderByDescending(a => a.FirstSeenUtc)], [.. news.Destinations.OrderByDescending(a => a.FirstSeenUtc)], news.Truncated,
            changes, programs, quiet, limits);
    }

    private static string? Count(int n, string what, bool more = false) =>
        n == 0 ? null : $"{n}{(more ? "+" : "")} {what}{(n == 1 && !more ? "" : "s")}";
}
