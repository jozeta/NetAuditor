using System.Text.Json;
using System.Text.Json.Serialization;
using NetAuditor.Core.Firewall;
using NetAuditor.Core.Planning;

namespace NetAuditor.Core.Ruleset;

/// <summary>
/// The user's choices in steps 2–4: compact enough to send to the collector, which regenerates the same rules
/// from it (generation is deterministic) to simulate the plan. Nothing in it is applied by itself.
/// </summary>
public sealed record RulesetSelection
{
    /// <summary>Keys of the applications the user chose Allow for.</summary>
    public List<string> ApprovedApps { get; init; } = [];
    /// <summary>Chosen width per generated rule (by draft ID); the recommendation applies where none is chosen.</summary>
    public Dictionary<string, ScopeLevel> Levels { get; init; } = [];
    /// <summary>Inbound rules the user included (they start excluded).</summary>
    public List<string> IncludedInbound { get; init; } = [];
    /// <summary>Generated outbound rules the user excluded.</summary>
    public List<string> ExcludedRules { get; init; } = [];
    /// <summary>Essentials the user excluded, by essential ID.</summary>
    public List<string> ExcludedEssentials { get; init; } = [];
    /// <summary>The user's choice per existing rule; the recommendation applies where none is chosen.</summary>
    public Dictionary<string, ExistingAdvice> ExistingChoices { get; init; } = [];
    /// <summary>Default actions to simulate.</summary>
    public List<PlannedDefault> Defaults { get; init; } = [];
}

/// <summary>Everything the ruleset builder keeps between sessions (the workflow can pause for weeks).</summary>
public sealed record RulesetProject
{
    public int Version { get; init; } = 1;
    public DateTime CreatedUtc { get; init; }
    public Dictionary<string, AppDecision> Decisions { get; init; } = [];
    public RulesetSelection Selection { get; init; } = new();
    /// <summary>Change sets applied through the local route, oldest first.</summary>
    public List<string> AppliedChangeIds { get; init; } = [];
    /// <summary>The backup taken before the first default-deny change: "Return to the previous configuration".</summary>
    public string? FirstBackupId { get; init; }
    /// <summary>Blocked-list entries the user marked as intentionally blocked (keys from <see cref="BlockedKey"/>).</summary>
    public List<string> IntentionallyBlocked { get; init; } = [];
    /// <summary>Programs that already got their one quiet "blocked" notification.</summary>
    public List<string> NotifiedBlockedApps { get; init; } = [];
    public DriftBaseline? Baseline { get; init; }
    /// <summary>The last administrator's package exported, for "Verify package A on this device".</summary>
    public CentralPackage? Package { get; init; }

    public const int MaxBytes = 8 * 1024 * 1024;

    private static readonly JsonSerializerOptions Options = new(JsonSerializerDefaults.Web)
    {
        WriteIndented = true, Converters = { new JsonStringEnumConverter() }, MaxDepth = 32,
    };

    public string ToJson() => JsonSerializer.Serialize(this, Options);

    /// <exception cref="InvalidDataException">Malformed or too large.</exception>
    public static RulesetProject Parse(string json)
    {
        ArgumentNullException.ThrowIfNull(json);
        if (json.Length > MaxBytes) throw new InvalidDataException("The ruleset project is too large.");
        try { return JsonSerializer.Deserialize<RulesetProject>(json, Options) ?? throw new InvalidDataException("The ruleset project is empty."); }
        catch (JsonException e) { throw new InvalidDataException("The ruleset project is not valid: " + e.Message, e); }
    }

    public static string SelectionToJson(RulesetSelection s) => JsonSerializer.Serialize(s, Options);

    public static RulesetSelection ParseSelection(string json)
    {
        try { return JsonSerializer.Deserialize<RulesetSelection>(json, Options) ?? throw new InvalidDataException("The selection is empty."); }
        catch (JsonException e) { throw new InvalidDataException("The selection is not valid: " + e.Message, e); }
    }

    /// <summary>The key a Blocked-list entry is grouped and marked by: program, direction, protocol, remote address and port.</summary>
    public static string BlockedKey(string? program, string? direction, int? protocol, string? remoteEndpoint) =>
        string.Join('|', (program ?? "").ToLowerInvariant(), direction ?? "", protocol?.ToString(System.Globalization.CultureInfo.InvariantCulture) ?? "", remoteEndpoint ?? "");
}

/// <summary>The planned configuration, ready to simulate or to apply.</summary>
public sealed record ComposedPlan(RulesetPlan Plan, List<string> Notes);

/// <summary>Turns the user's selection into a plan: chosen widths of approved rules, essentials, and existing-rule choices.</summary>
public static class RulesetComposer
{
    public static ComposedPlan Compose(
        RulesetSelection selection,
        IEnumerable<GeneratedRule> generated,
        IEnumerable<EssentialStatus> essentials,
        IEnumerable<ExistingRuleRecommendation> existing)
    {
        ArgumentNullException.ThrowIfNull(selection);
        var notes = new List<string>();
        var approved = new HashSet<string>(selection.ApprovedApps, StringComparer.Ordinal);
        var excluded = new HashSet<string>(selection.ExcludedRules, StringComparer.Ordinal);
        var inbound = new HashSet<string>(selection.IncludedInbound, StringComparer.Ordinal);
        var newRules = new List<RuleDraft>();

        var rules = generated.ToList();
        // An application without recent connections has nothing to make rules from. Default-deny would block it silently.
        int without = approved.Except(rules.Select(g => g.AppKey), StringComparer.Ordinal).Count();
        if (without > 0) notes.Add($"{without} allowed application(s) have no recent connections to make a rule from: no rule allows them, so default-deny blocks them.");
        foreach (var g in rules.Where(g => approved.Contains(g.AppKey)))
        {
            string id = g.Choices[0].Draft.Id;
            bool include = g.Direction == RuleDirection.Inbound ? inbound.Contains(id) : g.IncludedByDefault && !excluded.Contains(id);
            if (!include) continue;
            var level = selection.Levels.TryGetValue(id, out var chosen) ? chosen : g.Recommended;
            var choice = g.Choice(level);
            if (choice is null || !choice.Available)
            {
                notes.Add($"{g.Title}: the {level} choice is not available ({string.Join(" ", choice?.Problems ?? [])}); the rule is left out.");
                continue;
            }
            newRules.Add(choice.Draft);
        }

        var enable = new List<string>();
        var essentialIds = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        foreach (var e in essentials)
        {
            essentialIds.UnionWith(e.Item.PredefinedRuleIds);
            if (selection.ExcludedEssentials.Contains(e.Item.Id)) { notes.Add($"Essential \"{e.Item.Name}\" is excluded: it may stop working under default-deny."); continue; }
            enable.AddRange(e.PresentDisabled);
            if (e.Missing.Count > 0) notes.Add($"Essential \"{e.Item.Name}\": the predefined rule(s) {string.Join(", ", e.Missing)} do not exist here.");
            newRules.AddRange(e.Item.Drafts);
        }

        var disable = new List<string>();
        foreach (var r in existing)
        {
            var advice = selection.ExistingChoices.TryGetValue(r.RuleId, out var c) ? c : r.Advice;
            if (advice == ExistingAdvice.Keep || essentialIds.Contains(r.RuleId)) continue;
            if (r.Central) { notes.Add($"\"{r.DisplayName}\" is a central rule: {advice} goes on the administrator's change list."); continue; }
            disable.Add(r.RuleId);
        }

        return new ComposedPlan(new RulesetPlan
        {
            NewRules = [.. newRules.DistinctBy(d => d.Id)], EnableRuleIds = enable, DisableRuleIds = disable, Defaults = [.. selection.Defaults],
        }, notes);
    }
}

/// <summary>The rules created through RuleHelper and still in place, from the admin-written change records.</summary>
public static class AppliedRules
{
    /// <summary>Latest applied definition per rule name. Rolled-back, failed and undone changes do not count.</summary>
    public static Dictionary<string, RuleDraft> From(IEnumerable<Changes.ChangeRecord> records)
    {
        var drafts = new Dictionary<string, RuleDraft>(StringComparer.OrdinalIgnoreCase);
        foreach (var r in records.Where(r => r.Status is Changes.ChangeStatus.Verified or Changes.ChangeStatus.VerificationFailed && r.UndoneBy is null)
                     .OrderBy(r => r.AppliedUtc))
            foreach (var op in r.Applied.Operations)
                switch (op.Kind)
                {
                    case Changes.ChangeKind.CreateRule or Changes.ChangeKind.UpdateCreatedRule when op.Rule is not null:
                        drafts[op.Rule.RuleName] = op.Rule;
                        break;
                    case Changes.ChangeKind.RemoveCreatedRule when op.RuleId is not null:
                        drafts.Remove(op.RuleId);
                        break;
                }
        return drafts;
    }
}
