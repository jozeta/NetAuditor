using System.Collections.Immutable;
using System.Security.Cryptography;
using System.Text;

namespace NetAuditor.Core.Firewall;

/// <summary>
/// A hash of what a rule does: every condition, action, direction, profile and state, with sets in
/// normal form (so "10.0.0.0/8" and "10.0.0.0/255.0.0.0" are equal). Names and descriptions are
/// labels and are left out. A new fingerprint starts a new usage period.
/// </summary>
public static class RuleFingerprint
{
    public static string Compute(FirewallRule rule) =>
        Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(Canonical(rule))))[..32];

    /// <summary>The fields that make up the definition, by name, in a stable order.</summary>
    public static IReadOnlyList<(string Name, string Value)> Fields(FirewallRule rule)
    {
        ArgumentNullException.ThrowIfNull(rule);
        static string Join(IEnumerable<string> values) => string.Join(",", values.Order(StringComparer.OrdinalIgnoreCase)).ToUpperInvariant();
        return
        [
            ("Enabled", rule.Enabled ? "True" : "False"),
            ("Direction", rule.Direction.ToString()),
            ("Action", rule.Action.ToString()),
            ("Profiles", rule.Profiles.ToString()),
            ("Program", rule.Program?.ToUpperInvariant() ?? ""),
            ("Package", rule.Package?.ToUpperInvariant() ?? ""),
            ("Service", rule.Service?.ToUpperInvariant() ?? ""),
            ("Protocol", rule.Protocol.ToString()),
            ("LocalPorts", rule.LocalPorts.ToString()),
            ("RemotePorts", rule.RemotePorts.ToString()),
            ("IcmpTypes", Join(rule.IcmpTypes)),
            ("LocalAddresses", rule.LocalAddresses.ToString()),
            ("RemoteAddresses", rule.RemoteAddresses.ToString()),
            ("InterfaceTypes", rule.InterfaceTypes.ToString()),
            ("Interfaces", Join(rule.Interfaces)),
            ("EdgeTraversal", rule.EdgeTraversal.ToString()),
            ("Owner", rule.Owner ?? ""),
            ("PolicyAppId", rule.PolicyAppId ?? ""),
            ("RemoteDynamicKeywords", Join(rule.RemoteDynamicKeywords)),
            ("SecurityConditions", Join(rule.SecurityConditions)),
            ("Origin", rule.Origin.ToString()),
            ("Unreadable", rule.Unreadable.ToString()),
        ];
    }

    private static string Canonical(FirewallRule rule) => string.Join("\n", Fields(rule).Select(f => $"{f.Name}={f.Value}"));
}

public enum RuleChangeKind { Added, Modified, Removed }

/// <summary>A stored version of a rule: its fingerprint and the fields it was computed from.</summary>
public sealed record StoredRuleVersion(string Hash, string DisplayName, ImmutableDictionary<string, string> Fields)
{
    public static StoredRuleVersion From(FirewallRule rule) =>
        new(RuleFingerprint.Compute(rule), rule.DisplayName, RuleFingerprint.Fields(rule).ToImmutableDictionary(f => f.Name, f => f.Value));
}

/// <summary>Who made a change, as Windows logged it. <see cref="EventId"/> names the Firewall log event.</summary>
public sealed record ChangeResponsible(string? Application, string? User, int EventId, DateTime TimeUtc);

/// <summary>
/// One rule change found by comparing two snapshots. <see cref="ChangedFields"/> lists the fields
/// that differ; <see cref="Before"/>/<see cref="After"/> hold the definitions.
/// </summary>
public sealed record RuleChange(
    RuleChangeKind Kind,
    string RuleId,
    string DisplayName,
    string? BeforeHash,
    string? AfterHash,
    ImmutableArray<string> ChangedFields,
    StoredRuleVersion? Before,
    StoredRuleVersion? After)
{
    public string Describe()
    {
        if (Kind != RuleChangeKind.Modified || Before is null || After is null) return $"{Kind}: {DisplayName}";
        return $"Modified: {DisplayName}: " + string.Join("; ", ChangedFields.Select(f =>
            $"{f} {Show(Before.Fields.GetValueOrDefault(f, ""))} -> {Show(After.Fields.GetValueOrDefault(f, ""))}"));
    }

    private static string Show(string value) => value.Length == 0 ? "(none)" : value;
}

public static class RuleChangeDetector
{
    /// <summary>Compares the stored current versions with a new snapshot.</summary>
    public static ImmutableArray<RuleChange> Diff(IReadOnlyDictionary<string, StoredRuleVersion> before, IEnumerable<FirewallRule> after)
    {
        ArgumentNullException.ThrowIfNull(before);
        ArgumentNullException.ThrowIfNull(after);
        var result = ImmutableArray.CreateBuilder<RuleChange>();
        var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        foreach (var rule in after)
        {
            if (!seen.Add(rule.Id)) continue; // duplicate IDs are reported by the reader
            var now = StoredRuleVersion.From(rule);
            if (!before.TryGetValue(rule.Id, out var old))
            {
                result.Add(new RuleChange(RuleChangeKind.Added, rule.Id, rule.DisplayName, null, now.Hash, [], null, now));
                continue;
            }
            if (old.Hash == now.Hash) continue;
            var changed = now.Fields.Keys.Union(old.Fields.Keys)
                .Where(k => old.Fields.GetValueOrDefault(k, "") != now.Fields.GetValueOrDefault(k, "")).Order(StringComparer.Ordinal).ToImmutableArray();
            result.Add(new RuleChange(RuleChangeKind.Modified, rule.Id, rule.DisplayName, old.Hash, now.Hash, changed, old, now));
        }
        foreach (var (id, old) in before)
            if (!seen.Contains(id))
                result.Add(new RuleChange(RuleChangeKind.Removed, id, old.DisplayName, old.Hash, null, [], old, null));
        return result.ToImmutable();
    }
}

/// <summary>
/// A rule event from the Windows Firewall operational log
/// (Microsoft-Windows-Windows Firewall With Advanced Security/Firewall). Verified on Windows 11
/// 26300: 2097 = rule added, 2099 = rule modified, 2052 = rule deleted, each with RuleId, RuleName,
/// ModifyingUser (SID) and ModifyingApplication. Values are as logged and attacker-controlled text.
/// </summary>
public sealed record FirewallLogEvent(DateTime TimeUtc, int EventId, RuleChangeKind? Kind, string? RuleId, string? RuleName, string? ModifyingUser, string? ModifyingApplication)
{
    public static RuleChangeKind? KindOf(int eventId) => eventId switch
    {
        2097 or 2004 => RuleChangeKind.Added,
        2099 or 2005 => RuleChangeKind.Modified,
        2052 or 2006 => RuleChangeKind.Removed,
        _ => null,
    };
}

public static class ChangeAttribution
{
    /// <summary>
    /// The latest log event for the same rule ID inside the window between the two snapshots that
    /// found the change. Null if Windows logged none: the change is then shown without a responsible
    /// process, never with a guessed one.
    /// </summary>
    public static ChangeResponsible? Attribute(RuleChange change, IEnumerable<FirewallLogEvent> events, DateTime windowStartUtc, DateTime windowEndUtc)
    {
        ArgumentNullException.ThrowIfNull(change);
        ArgumentNullException.ThrowIfNull(events);
        var match = events
            .Where(e => e.RuleId is not null && string.Equals(e.RuleId, change.RuleId, StringComparison.OrdinalIgnoreCase)
                        && e.TimeUtc >= windowStartUtc && e.TimeUtc <= windowEndUtc && e.Kind is not null)
            .OrderByDescending(e => e.Kind == change.Kind).ThenByDescending(e => e.TimeUtc)
            .FirstOrDefault();
        return match is null ? null : new ChangeResponsible(match.ModifyingApplication, match.ModifyingUser, match.EventId, match.TimeUtc);
    }
}
