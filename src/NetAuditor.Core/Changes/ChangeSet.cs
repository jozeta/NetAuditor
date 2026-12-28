using System.Collections.Immutable;
using System.Text.Json;
using System.Text.Json.Serialization;
using NetAuditor.Core.Firewall;
using NetAuditor.Core.Planning;

namespace NetAuditor.Core.Changes;

/// <summary>The only kinds of change the product can make (prompt §2). There is deliberately no "turn the firewall off".</summary>
public enum ChangeKind
{
    CreateRule,
    /// <summary>Replace a rule this app created with a new definition (same ID).</summary>
    UpdateCreatedRule,
    RemoveCreatedRule,
    /// <summary>Disable an existing local rule (any local rule, not only ours).</summary>
    DisableRule,
    EnableRule,
    SetDefaultAction,
    /// <summary>Import a backup RuleHelper made earlier. The only way a default inbound action can become Allow again.</summary>
    RestoreBackup,
}

public sealed record ChangeOperation
{
    public required ChangeKind Kind { get; init; }
    public RuleDraft? Rule { get; init; }
    /// <summary>
    /// For an update: the definition the user saw when choosing to edit. RuleHelper compares it with its own
    /// fresh read and refuses when the rule has changed since, so an edit never reverts a change made elsewhere.
    /// </summary>
    public RuleDraft? Expected { get; init; }
    public string? RuleId { get; init; }
    public FirewallProfiles Profile { get; init; }
    public RuleDirection Direction { get; init; }
    public DefaultAction Action { get; init; }
    public string? BackupId { get; init; }

    public static ChangeOperation Create(RuleDraft rule) => new() { Kind = ChangeKind.CreateRule, Rule = rule };
    public static ChangeOperation Update(RuleDraft rule, RuleDraft? expected = null) =>
        new() { Kind = ChangeKind.UpdateCreatedRule, Rule = rule, RuleId = rule.RuleName, Expected = expected };
    public static ChangeOperation Remove(string ruleId) => new() { Kind = ChangeKind.RemoveCreatedRule, RuleId = ruleId };
    public static ChangeOperation Disable(string ruleId) => new() { Kind = ChangeKind.DisableRule, RuleId = ruleId };
    public static ChangeOperation Enable(string ruleId) => new() { Kind = ChangeKind.EnableRule, RuleId = ruleId };
    public static ChangeOperation SetDefault(FirewallProfiles profile, RuleDirection direction, DefaultAction action) =>
        new() { Kind = ChangeKind.SetDefaultAction, Profile = profile, Direction = direction, Action = action };
    public static ChangeOperation Restore(string backupId) => new() { Kind = ChangeKind.RestoreBackup, BackupId = backupId };
}

/// <summary>A reviewed set of changes, written by the app and applied by RuleHelper after the user confirms it there.</summary>
public sealed record ChangeSet
{
    public int Version { get; init; } = 1;
    /// <summary>32 lowercase hex characters.</summary>
    public required string Id { get; init; }
    public required string Title { get; init; }
    public required DateTime CreatedUtc { get; init; }
    public ImmutableArray<ChangeOperation> Operations { get; init; } = [];
    /// <summary>Set when this change set undoes another one.</summary>
    public string? UndoOf { get; init; }

    /// <summary>
    /// Minutes after which a one-time SYSTEM task restores the backup unless the user confirms that everything
    /// works (prompt §8 step 6). 0 = none. Required whenever a default action is set to Block.
    /// </summary>
    public int RollbackMinutes { get; init; }

    public const int MinRollbackMinutes = 2;
    public const int MaxRollbackMinutes = 60;

    /// <summary>True when the set switches a default to Block: the change that can cut the computer off.</summary>
    public bool TightensDefaults => Operations.Any(o => o.Kind == ChangeKind.SetDefaultAction && o.Action == DefaultAction.Block);
}

/// <summary>
/// The firewall as a change sees it. <see cref="Rules"/> and <see cref="Profiles"/> are the local values a
/// change may alter (RuleHelper reads the PersistentStore); <see cref="Effective"/> are the profile settings
/// Windows applies; <see cref="Policy"/> are values set centrally, which a local change cannot override.
/// </summary>
public sealed record FirewallState(ImmutableArray<FirewallRule> Rules, ImmutableArray<FirewallProfileSettings> Profiles)
{
    /// <summary>Profile settings coming from Group Policy or MDM. A value set there cannot be changed locally.</summary>
    public ImmutableArray<FirewallProfileSettings> Policy { get; init; } = [];

    /// <summary>Effective (ActiveStore) profile settings; empty when unknown.</summary>
    public ImmutableArray<FirewallProfileSettings> Effective { get; init; } = [];

    /// <summary>
    /// Builds the state from the local store, the effective store and Group Policy. A default action that is
    /// effective but neither local nor from Group Policy came from MDM: it is recorded as policy too.
    /// </summary>
    public static FirewallState ForLocalChanges(
        ImmutableArray<FirewallRule> localRules, ImmutableArray<FirewallProfileSettings> local,
        ImmutableArray<FirewallProfileSettings> effective, ImmutableArray<FirewallProfileSettings> groupPolicy)
    {
        var policy = ImmutableArray.CreateBuilder<FirewallProfileSettings>();
        foreach (var p in new[] { FirewallProfiles.Domain, FirewallProfiles.Private, FirewallProfiles.Public })
        {
            var gp = groupPolicy.FirstOrDefault(x => x.Profile == p) ?? new FirewallProfileSettings { Profile = p };
            var l = local.FirstOrDefault(x => x.Profile == p) ?? new FirewallProfileSettings { Profile = p };
            var e = effective.FirstOrDefault(x => x.Profile == p);
            DefaultAction Central(DefaultAction gpValue, DefaultAction localValue, DefaultAction? effectiveValue, DefaultAction windowsDefault) =>
                gpValue != DefaultAction.NotConfigured ? gpValue
                : effectiveValue is { } ev && ev != DefaultAction.NotConfigured && ev != (localValue == DefaultAction.NotConfigured ? windowsDefault : localValue) ? ev
                : DefaultAction.NotConfigured;
            policy.Add(gp with
            {
                DefaultInboundAction = Central(gp.DefaultInboundAction, l.DefaultInboundAction, e?.DefaultInboundAction, DefaultAction.Block),
                DefaultOutboundAction = Central(gp.DefaultOutboundAction, l.DefaultOutboundAction, e?.DefaultOutboundAction, DefaultAction.Allow),
            });
        }
        return new FirewallState(localRules, local) { Effective = effective, Policy = policy.ToImmutable() };
    }

    public FirewallRule? Find(string id) => Rules.FirstOrDefault(r => string.Equals(r.Id, id, StringComparison.OrdinalIgnoreCase));

    /// <summary>True for a rule this app created: our group, our name pattern, and the matching marker.</summary>
    public static bool IsCreatedByThisApp(FirewallRule rule)
    {
        ArgumentNullException.ThrowIfNull(rule);
        var id = RuleDraft.IdFromDescription(rule.Description);
        return id is not null && rule.Origin == RuleOrigin.Local
            && string.Equals(rule.Group, ProductInfo.FirewallRuleGroup, StringComparison.Ordinal)
            && string.Equals(rule.Id, $"{ProductInfo.Name}-{id}", StringComparison.Ordinal);
    }
}

/// <summary>
/// Enforces the hard boundaries on a change set. The app runs it before asking for elevation;
/// RuleHelper runs it again against the state it has just read, and refuses on any violation.
/// </summary>
public static partial class ChangeSetValidator
{
    public const int MaxOperations = 500;
    public const int MaxTitleLength = 200;

    /// <param name="environment">Resolves %VARIABLES% in program paths; without it paths are compared as written.</param>
    public static IReadOnlyList<string> Validate(ChangeSet set, FirewallState state, Func<string, string?>? environment = null, DateTime? nowUtc = null)
    {
        ArgumentNullException.ThrowIfNull(set);
        ArgumentNullException.ThrowIfNull(state);
        environment ??= _ => null;
        var now = nowUtc ?? DateTime.UtcNow;
        var v = new List<string>();
        if (set.Version != 1) v.Add($"Unsupported change set version {set.Version}.");
        if (!RuleDraft.IsValidId(set.Id)) v.Add("The change set ID is not valid.");
        if (set.UndoOf is not null && !RuleDraft.IsValidId(set.UndoOf)) v.Add("The undo reference is not valid.");
        if (set.RollbackMinutes != 0 && set.RollbackMinutes is < ChangeSet.MinRollbackMinutes or > ChangeSet.MaxRollbackMinutes)
            v.Add($"The automatic rollback must be between {ChangeSet.MinRollbackMinutes} and {ChangeSet.MaxRollbackMinutes} minutes.");
        var removedSoFar = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        for (int k = 0; k < set.Operations.Length; k++)
        {
            var o = set.Operations[k];
            string? target = o.RuleId ?? o.Rule?.RuleName;
            if (target is not null && removedSoFar.Contains(target) && o.Kind is not ChangeKind.CreateRule)
                v.Add($"Change {k + 1}: the rule {target} is removed earlier in this change set.");
            if (o.Kind == ChangeKind.RemoveCreatedRule && o.RuleId is not null) removedSoFar.Add(o.RuleId);
        }
        if (set.TightensDefaults && set.RollbackMinutes == 0)
            v.Add("Setting a default action to Block needs the automatic rollback, in case the computer loses its connection.");
        if (string.IsNullOrWhiteSpace(set.Title) || set.Title.Length > MaxTitleLength || set.Title.Any(char.IsControl)) v.Add("The title is missing, too long or contains control characters.");
        if (set.Operations.IsDefaultOrEmpty) v.Add("The change set contains no changes.");
        else if (set.Operations.Length > MaxOperations) v.Add($"More than {MaxOperations} changes in one set.");
        if (set.Operations.IsDefaultOrEmpty) return v;

        var newNames = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        for (int i = 0; i < set.Operations.Length; i++)
        {
            var op = set.Operations[i];
            string at = $"Change {i + 1}";
            switch (op.Kind)
            {
                case ChangeKind.CreateRule:
                    if (op.Rule is null) { v.Add($"{at}: no rule given."); break; }
                    v.AddRange(RuleDraftValidator.Validate(op.Rule).Where(p => p.IsError).Select(p => $"{at} ({op.Rule.DisplayName}): {p.Text}"));
                    if (state.Find(op.Rule.RuleName) is not null || !newNames.Add(op.Rule.RuleName))
                        v.Add($"{at}: a rule named {op.Rule.RuleName} already exists.");
                    RequireLocalRulesApply(op.Rule, state, at, v);
                    RequireValidExpiry(op.Rule, now, at, v);
                    break;
                case ChangeKind.UpdateCreatedRule:
                    if (op.Rule is null) { v.Add($"{at}: no rule given."); break; }
                    v.AddRange(RuleDraftValidator.Validate(op.Rule).Where(p => p.IsError).Select(p => $"{at} ({op.Rule.DisplayName}): {p.Text}"));
                    RequireOurs(op.Rule.RuleName, state, at, v);
                    RequireValidExpiry(op.Rule, now, at, v);
                    if (op.RuleId is not null && !string.Equals(op.RuleId, op.Rule.RuleName, StringComparison.Ordinal)) v.Add($"{at}: the rule ID does not match the rule.");
                    if (op.Expected is null)
                        v.Add($"{at}: an update must say which version of the rule it replaces. Open the rule again.");
                    if (state.Find(op.Rule.RuleName) is { } live)
                    {
                        // An update replaces the whole rule: conditions the builder cannot express would be dropped.
                        if (RuleDraft.FromCreatedRule(live) is null)
                            v.Add($"{at}: \"{live.DisplayName}\" now has conditions the rule builder cannot express; replacing it would drop them. Remove it and create a new rule instead.");
                        else if (op.Expected is { } expected && ChangeVerifier.Differences(expected, live, environment) is { Count: > 0 } changed)
                            v.Add($"{at}: \"{live.DisplayName}\" was changed since you opened it ({string.Join(" ", changed.Take(3))}). Open it again to edit the current version.");
                    }
                    break;
                case ChangeKind.RemoveCreatedRule:
                    RequireOurs(op.RuleId, state, at, v);
                    break;
                case ChangeKind.DisableRule:
                case ChangeKind.EnableRule:
                    if (op.RuleId is null || state.Find(op.RuleId) is not { } rule) { v.Add($"{at}: the rule {op.RuleId} does not exist."); break; }
                    if (!rule.Origin.IsLocal() || rule.Origin.IsHyperV())
                        v.Add($"{at}: \"{rule.DisplayName}\" comes from {rule.Origin}. Only local rules can be {(op.Kind == ChangeKind.DisableRule ? "disabled" : "enabled")} here; central rules must be changed by the administrator.");
                    break;
                case ChangeKind.SetDefaultAction:
                    if (op.Profile is not (FirewallProfiles.Domain or FirewallProfiles.Private or FirewallProfiles.Public)) v.Add($"{at}: name exactly one profile.");
                    if (op.Direction is not (RuleDirection.Inbound or RuleDirection.Outbound)) v.Add($"{at}: direction must be inbound or outbound.");
                    if (op.Action is not (DefaultAction.Allow or DefaultAction.Block or DefaultAction.NotConfigured)) v.Add($"{at}: unknown default action.");
                    if (op.Direction == RuleDirection.Inbound && op.Action == DefaultAction.Allow)
                        v.Add($"{at}: the default inbound action is never set to Allow (only restoring a backup can bring that back).");
                    var policy = state.Policy.FirstOrDefault(p => p.Profile == op.Profile);
                    if (policy is not null && (op.Direction == RuleDirection.Inbound ? policy.DefaultInboundAction : policy.DefaultOutboundAction) != DefaultAction.NotConfigured)
                        v.Add($"{at}: the {op.Direction.ToString().ToLowerInvariant()} default for {op.Profile} is set by central policy; a local change would have no effect.");
                    break;
                case ChangeKind.RestoreBackup:
                    if (op.BackupId is null || !BackupIdPattern().IsMatch(op.BackupId)) v.Add($"{at}: the backup ID is not valid.");
                    if (set.Operations.Length != 1) v.Add($"{at}: restoring a backup replaces the whole policy and must be the only change in its set.");
                    break;
                default:
                    v.Add($"{at}: unknown kind of change.");
                    break;
            }
        }
        return v;
    }

    private static void RequireValidExpiry(RuleDraft rule, DateTime now, string at, List<string> v)
    {
        if (rule.ExpiresUtc is not { } expires) return;
        if (expires <= now) v.Add($"{at}: the temporary rule \"{rule.DisplayName}\" has already ended. Choose a new time.");
        else if (expires - now > RuleDraft.MaxLifetime) v.Add($"{at}: a temporary rule lasts at most {RuleDraft.MaxLifetime.TotalDays:0} days.");
    }

    private static void RequireLocalRulesApply(RuleDraft rule, FirewallState state, string at, List<string> v)
    {
        var targeted = state.Effective.Where(p => (p.Profile & rule.Profiles) != 0).ToList();
        if (targeted.Count > 0 && targeted.All(p => !p.EffectiveAllowLocalRules))
            v.Add($"{at}: central policy makes Windows ignore local rules on every chosen profile, so this rule would have no effect. Use the Group Policy or Intune export.");
    }

    private static void RequireOurs(string? id, FirewallState state, string at, List<string> v)
    {
        if (id is null || state.Find(id) is not { } rule) { v.Add($"{at}: the rule {id} does not exist."); return; }
        if (!FirewallState.IsCreatedByThisApp(rule))
            v.Add($"{at}: \"{rule.DisplayName}\" was not created by {ProductInfo.Name}. Only rules this app created can be changed or removed.");
    }

    /// <summary>Backups are named yyyyMMdd-HHmmss-&lt;first 8 characters of the change set ID&gt;.</summary>
    [System.Text.RegularExpressions.GeneratedRegex(@"^[0-9]{8}-[0-9]{6}-[0-9a-f]{8}\z")]
    public static partial System.Text.RegularExpressions.Regex BackupIdPattern();
}

/// <summary>Builds the change set that reverses another, from the state before it was applied.</summary>
public static class UndoPlanner
{
    public static ChangeSet Plan(ChangeSet applied, FirewallState before, string backupId)
    {
        ArgumentNullException.ThrowIfNull(applied);
        ArgumentNullException.ThrowIfNull(before);
        var ops = new List<ChangeOperation>();
        bool needsBackup = false;
        // Reverse order: later changes are undone first.
        foreach (var op in applied.Operations.Reverse())
        {
            switch (op.Kind)
            {
                case ChangeKind.CreateRule: ops.Add(ChangeOperation.Remove(op.Rule!.RuleName)); break;
                case ChangeKind.UpdateCreatedRule:
                case ChangeKind.RemoveCreatedRule:
                    var old = before.Find(op.RuleId ?? op.Rule!.RuleName);
                    var draft = old is null ? null : RuleDraft.FromCreatedRule(old);
                    if (draft is null) { needsBackup = true; break; }
                    // Undoing an update expects the rule exactly as this change left it; any later edit makes RuleHelper refuse.
                    ops.Add(op.Kind == ChangeKind.UpdateCreatedRule ? ChangeOperation.Update(draft, op.Rule) : ChangeOperation.Create(draft));
                    break;
                case ChangeKind.DisableRule:
                    if (before.Find(op.RuleId!) is { Enabled: true }) ops.Add(ChangeOperation.Enable(op.RuleId!));
                    break;
                case ChangeKind.EnableRule:
                    if (before.Find(op.RuleId!) is { Enabled: false }) ops.Add(ChangeOperation.Disable(op.RuleId!));
                    break;
                case ChangeKind.SetDefaultAction:
                    var profile = before.Profiles.FirstOrDefault(p => p.Profile == op.Profile);
                    var previous = profile is null ? DefaultAction.NotConfigured
                        : op.Direction == RuleDirection.Inbound ? profile.DefaultInboundAction : profile.DefaultOutboundAction;
                    // Inbound Allow can only come back through the backup (hard boundary).
                    if (op.Direction == RuleDirection.Inbound && previous == DefaultAction.Allow) needsBackup = true;
                    else ops.Add(ChangeOperation.SetDefault(op.Profile, op.Direction, previous));
                    break;
                case ChangeKind.RestoreBackup:
                    needsBackup = true;
                    break;
            }
        }
        var undo = new ChangeSet
        {
            Id = RuleDraft.NewId(), Title = UndoTitle(applied.Title), CreatedUtc = DateTime.UtcNow, UndoOf = applied.Id,
            Operations = needsBackup ? [ChangeOperation.Restore(backupId)] : [.. ops],
        };
        // An undo that tightens a default (it was Block before the change) gets the same safety net as any other.
        return undo.TightensDefaults ? undo with { RollbackMinutes = applied.RollbackMinutes > 0 ? applied.RollbackMinutes : 10 } : undo;
    }

    /// <summary>"Undo: …", cut to the longest title the validator accepts: a change must never be impossible to undo because of its name.</summary>
    private static string UndoTitle(string title)
    {
        string text = "Undo: " + title;
        if (text.Length <= ChangeSetValidator.MaxTitleLength) return text;
        int length = ChangeSetValidator.MaxTitleLength - 1;
        if (char.IsHighSurrogate(text[length - 1])) length--;
        return text[..length] + "…";
    }
}

/// <summary>JSON form of a change set, with a size limit and strict parsing.</summary>
public static class ChangeSetJson
{
    public const int MaxBytes = 4 * 1024 * 1024;

    private static readonly JsonSerializerOptions Options = new()
    {
        WriteIndented = true,
        Converters = { new JsonStringEnumConverter() },
        UnmappedMemberHandling = JsonUnmappedMemberHandling.Disallow,
        MaxDepth = 16,
        RespectNullableAnnotations = true,
    };

    public static string Write(ChangeSet set) => JsonSerializer.Serialize(set, Options);

    /// <exception cref="InvalidDataException">Too large, malformed, or with unknown fields.</exception>
    public static ChangeSet Parse(string json)
    {
        ArgumentNullException.ThrowIfNull(json);
        if (json.Length > MaxBytes) throw new InvalidDataException("The change set is larger than 4 MiB.");
        ChangeSet set;
        try { set = JsonSerializer.Deserialize<ChangeSet>(json, Options) ?? throw new InvalidDataException("The change set is empty."); }
        catch (JsonException e) { throw new InvalidDataException("The change set is not valid JSON: " + e.Message, e); }
        // The serializer checks properties for null, but not the elements of a list.
        if (!set.Operations.IsDefault && set.Operations.Any(o => o is null || HasNullEntry(o.Rule) || HasNullEntry(o.Expected)))
            throw new InvalidDataException("The change set contains an empty (null) entry.");
        return set;
    }

    private static bool HasNullEntry(RuleDraft? d) =>
        d is not null && new[] { d.LocalPorts, d.RemotePorts, d.LocalAddresses, d.RemoteAddresses, d.IcmpTypes }.Any(list => list.IsDefault || list.Any(v => v is null));
}

/// <summary>Plain-language description of each change, for the app's confirmation and RuleHelper's window.</summary>
public static class ChangeDescriber
{
    /// <summary>
    /// Text as it is, with characters that are invisible or reorder the text around them written out ("[U+202E]").
    /// Rule names and paths are attacker-controlled: they must not be able to disguise what the user reviews.
    /// </summary>
    public static string Visible(string text)
    {
        ArgumentNullException.ThrowIfNull(text);
        var sb = new System.Text.StringBuilder(text.Length);
        for (int i = 0; i < text.Length;)
        {
            // An unpaired surrogate is not a character: it is written out like the invisible ones.
            bool valid = System.Text.Rune.TryGetRuneAt(text, i, out var rune);
            int code = valid ? rune.Value : text[i];
            if (!valid || IsInvisible(rune)) sb.Append(System.Globalization.CultureInfo.InvariantCulture, $"[U+{code:X4}]");
            else sb.Append(rune.ToString());
            i += valid ? rune.Utf16SequenceLength : 1;
        }
        return sb.ToString();
    }

    private static bool IsInvisible(System.Text.Rune r) =>
        System.Text.Rune.GetUnicodeCategory(r) is System.Globalization.UnicodeCategory.Control or System.Globalization.UnicodeCategory.Format
            or System.Globalization.UnicodeCategory.LineSeparator or System.Globalization.UnicodeCategory.ParagraphSeparator
            or System.Globalization.UnicodeCategory.PrivateUse or System.Globalization.UnicodeCategory.OtherNotAssigned
        || (System.Text.Rune.GetUnicodeCategory(r) == System.Globalization.UnicodeCategory.SpaceSeparator && r.Value != ' ')
        // Letters and symbols that are drawn as nothing, and variation selectors.
        || r.Value is 0x034F or 0x115F or 0x1160 or 0x17B4 or 0x17B5 or 0x2800 or 0x3164 or 0xFFA0 or (>= 0xFE00 and <= 0xFE0F) or (>= 0xE0100 and <= 0xE01EF);

    public static string Describe(ChangeOperation op, FirewallState? state = null)
    {
        ArgumentNullException.ThrowIfNull(op);
        return Visible(DescribeRaw(op, state));
    }

    private static string DescribeRaw(ChangeOperation op, FirewallState? state)
    {
        string Name(string? id) => id is null ? "(none)" : state?.Find(id) is { } r ? $"\"{r.DisplayName}\"" : id;
        return op.Kind switch
        {
            ChangeKind.CreateRule => $"Create rule \"{op.Rule!.DisplayName}\": {Summary(op.Rule)}{Expiry(op.Rule)}",
            ChangeKind.UpdateCreatedRule => $"Change rule \"{op.Rule!.DisplayName}\" to: {Summary(op.Rule)}{Expiry(op.Rule)}",
            ChangeKind.RemoveCreatedRule => $"Remove rule {Name(op.RuleId)} (created by {ProductInfo.Name})",
            ChangeKind.DisableRule => $"Disable rule {Name(op.RuleId)}",
            ChangeKind.EnableRule => $"Enable rule {Name(op.RuleId)}",
            ChangeKind.SetDefaultAction => $"Set the default {op.Direction.ToString().ToLowerInvariant()} action of the {op.Profile} profile to {(op.Action == DefaultAction.NotConfigured ? "the Windows default" : op.Action.ToString())}",
            ChangeKind.RestoreBackup => $"Restore the whole firewall policy from backup {op.BackupId} (replaces all local rules and settings with the saved ones)",
            _ => "Unknown change",
        };
    }

    private static string Expiry(RuleDraft d) => d.ExpiresUtc is { } t
        ? $" TEMPORARY: a scheduled task removes the rule after {t.ToLocalTime().ToString("g", System.Globalization.CultureInfo.CurrentCulture)}; it is removed automatically, also if the app is closed or uninstalled." : "";

    /// <summary>"Allow outbound TCP to 203.0.113.5 port 443 for app.exe, on Private and Public."</summary>
    public static string Summary(RuleDraft d)
    {
        ArgumentNullException.ThrowIfNull(d);
        // Every condition the rule carries is named: what is left out here is what the user did not review.
        string who = d.Program ?? "any program";
        if (d.Service is { Length: > 0 } service) who = $"service {service}{(d.Program is null ? "" : $" in {d.Program}")}";
        if (d.PackageSid is { Length: > 0 } package)
            who = $"the app package {package}{(d.Program is null && string.IsNullOrEmpty(d.Service) ? "" : $" ({who})")}";
        string List(string label, ImmutableArray<string> values) => values.IsDefaultOrEmpty ? "" : $"{label}{string.Join(", ", values)}";
        bool isOutbound = d.Direction == RuleDirection.Outbound;
        string ports = isOutbound ? List(" port ", d.RemotePorts) : List(" on local port ", d.LocalPorts);
        string icmp = List(" type ", d.IcmpTypes);
        string extra = (isOutbound ? List(", from local port ", d.LocalPorts) : List(", from remote port ", d.RemotePorts))
            + List(", on local address ", d.LocalAddresses)
            + (d.InterfaceTypes == InterfaceTypes.Any ? "" : $", only on {d.InterfaceTypes} interfaces");
        string addresses = d.RemoteAddresses.Length > 0 ? string.Join(", ", d.RemoteAddresses) : "any address";
        string profiles = d.Profiles == FirewallProfiles.All ? "all profiles" : string.Join(" and ", Enum.GetValues<FirewallProfiles>()
            .Where(p => p is FirewallProfiles.Domain or FirewallProfiles.Private or FirewallProfiles.Public && d.Profiles.HasFlag(p)));
        string tag = string.IsNullOrEmpty(d.PolicyAppId) ? "" : $", only for processes App Control tagged \"{d.PolicyAppId}\"";
        return Visible(isOutbound
            ? $"{d.Action} outbound {d.Protocol}{icmp} to {addresses}{ports} for {who}{tag}{extra}, on {profiles}{(d.Enabled ? "" : " (disabled)")}."
            : $"{d.Action} inbound {d.Protocol}{icmp}{ports} from {addresses} for {who}{tag}{extra}, on {profiles}{(d.Enabled ? "" : " (disabled)")}.");
    }
}
