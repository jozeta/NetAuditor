using System.Collections.Immutable;
using System.Text.Json;
using System.Text.Json.Serialization;
using NetAuditor.Core.Firewall;
using NetAuditor.Core.Planning;

namespace NetAuditor.Core.Changes;

/// <summary>
/// Reads the firewall back after a change set ran and checks every operation took effect exactly.
/// Rule conditions are compared as sets (so "443,80" equals "80,443"), never as text.
/// </summary>
public static class ChangeVerifier
{
    public static IReadOnlyList<string> Verify(ChangeSet set, FirewallState after, Func<string, string?> environment)
    {
        ArgumentNullException.ThrowIfNull(set);
        ArgumentNullException.ThrowIfNull(after);
        var problems = new List<string>();
        int i = 0;
        foreach (var op in set.Operations)
        {
            i++;
            string at = $"Change {i}";
            switch (op.Kind)
            {
                case ChangeKind.CreateRule:
                case ChangeKind.UpdateCreatedRule:
                    var actual = after.Find(op.Rule!.RuleName);
                    if (actual is null) { problems.Add($"{at}: the rule \"{op.Rule.DisplayName}\" is not present."); break; }
                    problems.AddRange(Differences(op.Rule, actual, environment).Select(d => $"{at} (\"{op.Rule.DisplayName}\"): {d}"));
                    break;
                case ChangeKind.RemoveCreatedRule:
                    if (after.Find(op.RuleId!) is not null) problems.Add($"{at}: the rule {op.RuleId} is still present.");
                    break;
                case ChangeKind.DisableRule:
                case ChangeKind.EnableRule:
                    bool want = op.Kind == ChangeKind.EnableRule;
                    if (after.Find(op.RuleId!) is not { } r) problems.Add($"{at}: the rule {op.RuleId} is no longer present.");
                    else if (r.Enabled != want) problems.Add($"{at}: \"{r.DisplayName}\" is still {(r.Enabled ? "enabled" : "disabled")}.");
                    break;
                case ChangeKind.SetDefaultAction:
                    var p = after.Profiles.FirstOrDefault(x => x.Profile == op.Profile);
                    var value = p is null ? (DefaultAction?)null : op.Direction == RuleDirection.Inbound ? p.DefaultInboundAction : p.DefaultOutboundAction;
                    if (value != op.Action) problems.Add($"{at}: the {op.Direction.ToString().ToLowerInvariant()} default of {op.Profile} is {value?.ToString() ?? "unreadable"}, expected {op.Action}.");
                    break;
                case ChangeKind.RestoreBackup:
                    break; // netsh's exit code is the check; the restored policy is whatever the backup held.
            }
        }
        return problems;
    }

    /// <summary>Conditions of the created rule that differ from the draft.</summary>
    /// <summary>ICMP types as a set: order and case do not matter, and "Any" is the same as none listed.</summary>
    private static HashSet<string> IcmpSet(IEnumerable<string> types) =>
        new(types.Select(t => t.Trim()).Where(t => t.Length > 0 && !t.Equals("Any", StringComparison.OrdinalIgnoreCase)), StringComparer.OrdinalIgnoreCase);

    private static string Icmp(IEnumerable<string> types) => IcmpSet(types) is { Count: > 0 } set ? string.Join(", ", set.Order(StringComparer.Ordinal)) : "any";

    public static IReadOnlyList<string> Differences(RuleDraft expected, FirewallRule actual, Func<string, string?> environment)
    {
        ArgumentNullException.ThrowIfNull(expected);
        ArgumentNullException.ThrowIfNull(actual);
        var d = new List<string>();
        var want = expected.ToFirewallRule();
        if (actual.Unreadable != UnreadableParts.None) d.Add($"some conditions could not be read back ({actual.Unreadable}).");
        if (actual.Direction != want.Direction) d.Add($"direction is {actual.Direction}, expected {want.Direction}.");
        if (actual.Action != want.Action) d.Add($"action is {actual.Action}, expected {want.Action}.");
        if (actual.Enabled != want.Enabled) d.Add($"enabled is {actual.Enabled}, expected {want.Enabled}.");
        if (actual.Profiles != want.Profiles) d.Add($"profiles are {actual.Profiles}, expected {want.Profiles}.");
        if (!string.Equals(actual.Group, want.Group, StringComparison.Ordinal)) d.Add($"group is \"{actual.Group}\", expected \"{want.Group}\".");
        if (RuleDraft.IdFromDescription(actual.Description) != expected.Id) d.Add("the description lost its marker.");
        if (RuleDraft.ExpiryFromDescription(actual.Description) != expected.ExpiresUtc) d.Add("the time the temporary rule expires is not the expected one.");
        if (actual.Protocol != want.Protocol) d.Add($"protocol is {actual.Protocol}, expected {want.Protocol}.");
        if (!actual.LocalPorts.Equals(want.LocalPorts)) d.Add($"local ports are {actual.LocalPorts}, expected {want.LocalPorts}.");
        if (!actual.RemotePorts.Equals(want.RemotePorts)) d.Add($"remote ports are {actual.RemotePorts}, expected {want.RemotePorts}.");
        if (!actual.LocalAddresses.Equals(want.LocalAddresses)) d.Add($"local addresses are {actual.LocalAddresses}, expected {want.LocalAddresses}.");
        if (!actual.RemoteAddresses.Equals(want.RemoteAddresses)) d.Add($"remote addresses are {actual.RemoteAddresses}, expected {want.RemoteAddresses}.");
        if (ProgramPaths.Normalize(actual.Program, environment) != ProgramPaths.Normalize(want.Program, environment)) d.Add($"program is {actual.Program ?? "any"}, expected {want.Program ?? "any"}.");
        if (!string.Equals(actual.Service, want.Service, StringComparison.OrdinalIgnoreCase)) d.Add($"service is {actual.Service ?? "any"}, expected {want.Service ?? "any"}.");
        if (!string.Equals(actual.Package, want.Package, StringComparison.OrdinalIgnoreCase)) d.Add($"package is {actual.Package ?? "any"}, expected {want.Package ?? "any"}.");
        if (!string.Equals(actual.PolicyAppId ?? "", want.PolicyAppId ?? "", StringComparison.Ordinal)) d.Add($"App Control tag is \"{actual.PolicyAppId}\", expected \"{want.PolicyAppId}\".");
        if (!IcmpSet(actual.IcmpTypes).SetEquals(IcmpSet(want.IcmpTypes)))
            d.Add($"ICMP types are {Icmp(actual.IcmpTypes)}, expected {Icmp(want.IcmpTypes)}.");
        if (actual.InterfaceTypes != want.InterfaceTypes) d.Add($"interface types are {actual.InterfaceTypes}, expected {want.InterfaceTypes}.");
        return d;
    }
}

public enum ChangeStatus
{
    /// <summary>Applied and every operation read back as expected.</summary>
    Verified,
    /// <summary>The script ran, but reading back found differences.</summary>
    VerificationFailed,
    /// <summary>The script stopped with an error; some operations may have run.</summary>
    Failed,
    /// <summary>The backup was imported after a failure.</summary>
    RolledBack,
    /// <summary>
    /// Written just before the change script starts and replaced when it ends. Left behind only if RuleHelper
    /// stopped mid-change: the firewall may be partly changed, and the backup is available.
    /// </summary>
    Applying,
}

/// <summary>What RuleHelper did, kept in the changes folder (administrators write, users read) for history and undo.</summary>
public sealed record ChangeRecord
{
    public int Version { get; init; } = 1;
    public required ChangeSet Applied { get; init; }
    /// <summary>The change set that reverses <see cref="Applied"/>; null when nothing can be undone (it failed before changing anything).</summary>
    public ChangeSet? Undo { get; init; }
    public required string BackupId { get; init; }
    public required DateTime AppliedUtc { get; init; }
    public required ChangeStatus Status { get; init; }
    public ImmutableArray<string> Problems { get; init; } = [];
    public string? AppliedBy { get; init; }
    /// <summary>Set on the record of a change set that a later change set undid.</summary>
    public string? UndoneBy { get; init; }

    /// <summary>Name of the one-time SYSTEM task that restores <see cref="BackupId"/> unless the change is confirmed.</summary>
    public string? RollbackTask { get; init; }
    public DateTime? RollbackDueUtc { get; init; }
    /// <summary>When the user confirmed that everything works and the rollback task was removed.</summary>
    public DateTime? RollbackConfirmedUtc { get; init; }

    /// <summary>The automatic rollback is still waiting: the user can confirm until it runs.</summary>
    public bool RollbackPending(DateTime nowUtc) =>
        RollbackTask is not null && RollbackConfirmedUtc is null && Status != ChangeStatus.RolledBack && RollbackDueUtc is { } due && nowUtc < due;

    /// <summary>Whether <paramref name="set"/> is exactly the undo recorded for this change (same operations and rollback), and it has not been undone yet.</summary>
    public bool IsRecordedUndo(ChangeSet set)
    {
        ArgumentNullException.ThrowIfNull(set);
        if (Undo is null || UndoneBy is not null || !string.Equals(set.UndoOf, Applied.Id, StringComparison.Ordinal)) return false;
        return set.RollbackMinutes == Undo.RollbackMinutes
            && JsonSerializer.Serialize(set.Operations, Options) == JsonSerializer.Serialize(Undo.Operations, Options);
    }

    /// <summary>The rollback time has passed without a confirmation: Windows has most likely restored the backup.</summary>
    public bool RollbackProbablyRan(DateTime nowUtc) =>
        RollbackTask is not null && RollbackConfirmedUtc is null && Status != ChangeStatus.RolledBack && RollbackDueUtc is { } due && nowUtc >= due;

    private static readonly JsonSerializerOptions Options = new()
    {
        WriteIndented = true, Converters = { new JsonStringEnumConverter() }, MaxDepth = 16,
    };

    public string ToJson() => JsonSerializer.Serialize(this, Options);

    /// <exception cref="InvalidDataException">Malformed or larger than the change-set limit.</exception>
    public static ChangeRecord Parse(string json)
    {
        ArgumentNullException.ThrowIfNull(json);
        if (json.Length > ChangeSetJson.MaxBytes * 2) throw new InvalidDataException("The change record is too large.");
        try { return JsonSerializer.Deserialize<ChangeRecord>(json, Options) ?? throw new InvalidDataException("The change record is empty."); }
        catch (JsonException e) { throw new InvalidDataException("The change record is not valid JSON: " + e.Message, e); }
    }
}
