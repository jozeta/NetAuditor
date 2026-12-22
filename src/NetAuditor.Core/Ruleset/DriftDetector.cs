using NetAuditor.Core.Changes;
using NetAuditor.Core.Firewall;

namespace NetAuditor.Core.Ruleset;

/// <summary>One rule as it was when the baseline was taken.</summary>
public sealed record BaselineRule(string Id, string DisplayName, string Hash, bool Enabled, bool IsAllow, string Origin, RuleDirection Direction);

/// <summary>A program's identity as it was when it was approved.</summary>
public sealed record BaselineApp(string Program, string? Publisher, string? SignatureStatus);

public sealed record BaselineDefaults(FirewallProfiles Profile, DefaultAction Inbound, DefaultAction Outbound);

/// <summary>The state the user accepted: taken after the ruleset is applied, or when the user accepts the current drift.</summary>
public sealed record DriftBaseline
{
    public required DateTime TakenUtc { get; init; }
    public List<BaselineRule> Rules { get; init; } = [];
    public List<BaselineDefaults> Defaults { get; init; } = [];
    public List<BaselineApp> Apps { get; init; } = [];

    public static DriftBaseline Take(IEnumerable<FirewallRule> rules, IEnumerable<FirewallProfileSettings> effectiveProfiles, IEnumerable<BaselineApp> apps, DateTime nowUtc) => new()
    {
        TakenUtc = nowUtc,
        Rules = [.. rules.Where(r => !r.Origin.IsHyperV()).Select(r => new BaselineRule(r.Id, r.DisplayName, RuleFingerprint.Compute(r), r.Enabled, r.IsAllow, r.Origin.ToString(), r.Direction))],
        Defaults = [.. effectiveProfiles.Select(p => new BaselineDefaults(p.Profile, p.EffectiveInbound, p.EffectiveOutbound))],
        Apps = [.. apps],
    };
}

public enum DriftKind { RuleAdded, RuleChanged, RuleRemoved, RuleEnabled, DefaultChanged, AppIdentityChanged, RuleUnused, RuleBroaderThanUse }

/// <param name="Highlight">Needs attention: an allow rule appeared that nobody reviewed (installers add these), or a default was loosened.</param>
public sealed record DriftItem(DriftKind Kind, string Subject, string Detail, bool Highlight, string? RuleId = null);

/// <summary>
/// Compares the firewall and the approved programs with the baseline (prompt §8, ongoing drift check).
/// It reports; it never reverses anything.
/// </summary>
public static class DriftDetector
{
    public static List<DriftItem> Compare(
        DriftBaseline baseline,
        IEnumerable<FirewallRule> rules,
        IEnumerable<FirewallProfileSettings> effectiveProfiles,
        IEnumerable<BaselineApp> currentApps,
        IEnumerable<RuleUseFacts> usage)
    {
        ArgumentNullException.ThrowIfNull(baseline);
        var items = new List<DriftItem>();
        var before = baseline.Rules.GroupBy(r => r.Id, StringComparer.OrdinalIgnoreCase).ToDictionary(g => g.Key, g => g.First(), StringComparer.OrdinalIgnoreCase);
        var now = rules.Where(r => !r.Origin.IsHyperV()).GroupBy(r => r.Id, StringComparer.OrdinalIgnoreCase).ToDictionary(g => g.Key, g => g.First(), StringComparer.OrdinalIgnoreCase);

        foreach (var (id, rule) in now)
        {
            if (!before.TryGetValue(id, out var old))
            {
                bool ours = FirewallState.IsCreatedByThisApp(rule);
                bool risky = rule.Enabled && rule.IsAllow && !ours;
                items.Add(new(DriftKind.RuleAdded, rule.DisplayName,
                    $"{rule.Direction} {rule.Action} rule from {rule.Origin}, {(rule.Enabled ? "enabled" : "disabled")}."
                    + (risky ? " An allow rule nobody reviewed: installers often add these by themselves." : ""), risky, rule.Id));
            }
            else if (old.Hash != RuleFingerprint.Compute(rule))
            {
                bool enabledNow = !old.Enabled && rule.Enabled;
                items.Add(new(enabledNow ? DriftKind.RuleEnabled : DriftKind.RuleChanged, rule.DisplayName,
                    enabledNow ? "A rule that was disabled is enabled again." : "The rule's definition changed since the baseline.",
                    rule.IsAllow && rule.Enabled, rule.Id));
            }
        }
        foreach (var (id, old) in before)
            if (!now.ContainsKey(id))
                items.Add(new(DriftKind.RuleRemoved, old.DisplayName, $"{old.Direction} rule from {old.Origin} was removed.", false, id));

        foreach (var p in effectiveProfiles)
        {
            var old = baseline.Defaults.FirstOrDefault(d => d.Profile == p.Profile);
            if (old is null) continue;
            if (old.Outbound != p.EffectiveOutbound)
                items.Add(new(DriftKind.DefaultChanged, $"{p.Profile} profile", $"The default outbound action changed from {old.Outbound} to {p.EffectiveOutbound}.", p.EffectiveOutbound == DefaultAction.Allow));
            if (old.Inbound != p.EffectiveInbound)
                items.Add(new(DriftKind.DefaultChanged, $"{p.Profile} profile", $"The default inbound action changed from {old.Inbound} to {p.EffectiveInbound}.", p.EffectiveInbound == DefaultAction.Allow));
        }

        var apps = currentApps.GroupBy(a => a.Program, StringComparer.OrdinalIgnoreCase).ToDictionary(g => g.Key, g => g.First(), StringComparer.OrdinalIgnoreCase);
        foreach (var old in baseline.Apps)
        {
            if (!apps.TryGetValue(old.Program, out var cur)) continue;
            if (!string.Equals(old.Publisher, cur.Publisher, StringComparison.Ordinal) && (old.Publisher is not null || cur.Publisher is not null))
                items.Add(new(DriftKind.AppIdentityChanged, Path.GetFileName(old.Program),
                    $"The publisher changed from \"{old.Publisher ?? "none"}\" to \"{cur.Publisher ?? "none"}\". The rules for this path now allow different software.", true));
            else if (!string.Equals(old.SignatureStatus, cur.SignatureStatus, StringComparison.Ordinal) && cur.SignatureStatus is not null)
                items.Add(new(DriftKind.AppIdentityChanged, Path.GetFileName(old.Program),
                    $"The signature status changed from \"{old.SignatureStatus ?? "unknown"}\" to \"{cur.SignatureStatus}\".", cur.SignatureStatus is "NotSigned" or "Invalid"));
        }

        foreach (var u in usage)
        {
            if (!now.TryGetValue(u.RuleId, out var rule) || !rule.Enabled || !rule.IsAllow) continue;
            if (u.UsageClass == "NoMatchingTraffic" && u.DisableSuggested)
                items.Add(new(DriftKind.RuleUnused, rule.DisplayName, "No matching traffic for long enough to suggest disabling it." + (u.RareEventWarning is { } w ? " " + w : ""), false, rule.Id));
            var ports = rule.Direction == RuleDirection.Inbound ? rule.LocalPorts : rule.RemotePorts;
            if (u.Flows > 0 && rule.Protocol.HasPorts && ports.IsAny && !u.DetailTruncated && u.UsedPorts is { Count: > 0 and <= 5 } used)
                items.Add(new(DriftKind.RuleBroaderThanUse, rule.DisplayName,
                    $"Allows any {(rule.Direction == RuleDirection.Inbound ? "local" : "remote")} port, but only {string.Join(", ", used.Order())} were used. A narrower rule would do.", false, rule.Id));
        }
        return [.. items.OrderByDescending(i => i.Highlight).ThenBy(i => i.Kind).ThenBy(i => i.Subject, StringComparer.CurrentCultureIgnoreCase)];
    }
}
