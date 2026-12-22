using NetAuditor.Core.Changes;
using NetAuditor.Core.Firewall;

namespace NetAuditor.Core.Ruleset;

/// <summary>One rule as it was when the baseline was taken.</summary>
public sealed record BaselineRule(string Id, string DisplayName, string Hash, bool Enabled, bool IsAllow, string Origin, RuleDirection Direction);

/// <summary>A program's identity as it was when it was approved.</summary>
public sealed record BaselineApp(string Program, string? Publisher, string? SignatureStatus, string? Sha256 = null);

public sealed record BaselineDefaults(FirewallProfiles Profile, DefaultAction Inbound, DefaultAction Outbound, bool Enabled = true, List<string>? DisabledInterfaces = null);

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
        Defaults = [.. effectiveProfiles.Select(p => new BaselineDefaults(p.Profile, p.EffectiveInbound, p.EffectiveOutbound, p.EffectiveEnabled, [.. p.DisabledInterfaceAliases]))],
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
        IEnumerable<RuleUseFacts> usage,
        IReadOnlySet<string>? appliedRuleNames = null)
    {
        ArgumentNullException.ThrowIfNull(baseline);
        appliedRuleNames ??= new HashSet<string>();
        var items = new List<DriftItem>();
        var before = baseline.Rules.GroupBy(r => r.Id, StringComparer.OrdinalIgnoreCase).ToDictionary(g => g.Key, g => g.First(), StringComparer.OrdinalIgnoreCase);
        var now = rules.Where(r => !r.Origin.IsHyperV()).GroupBy(r => r.Id, StringComparer.OrdinalIgnoreCase).ToDictionary(g => g.Key, g => g.First(), StringComparer.OrdinalIgnoreCase);

        foreach (var (id, rule) in now)
        {
            if (!before.TryGetValue(id, out var old))
            {
                // "Ours" only when a change applied through RuleHelper created it: the description marker alone can be copied.
                bool applied = appliedRuleNames.Contains(rule.Id) && FirewallState.IsCreatedByThisApp(rule);
                bool risky = rule.Enabled && rule.IsAllow && !applied;
                items.Add(new(DriftKind.RuleAdded, rule.DisplayName,
                    $"{rule.Direction} {rule.Action} rule from {rule.Origin}, {(rule.Enabled ? "enabled" : "disabled")}."
                    + (risky ? FirewallState.IsCreatedByThisApp(rule)
                        ? " It carries this app's marker, but no change applied here created it."
                        : " An allow rule nobody reviewed: installers often add these by themselves." : ""), risky, rule.Id));
            }
            else if (old.Hash != RuleFingerprint.Compute(rule))
            {
                bool enabledNow = !old.Enabled && rule.Enabled;
                bool blockWeakened = old.Enabled && !old.IsAllow;
                items.Add(new(enabledNow ? DriftKind.RuleEnabled : DriftKind.RuleChanged, rule.DisplayName,
                    enabledNow ? "A rule that was disabled is enabled again."
                    : blockWeakened ? $"This block rule changed{(rule.Enabled ? "" : " and is now disabled")}: what it blocked may now be allowed."
                    : "The rule's definition changed since the baseline.",
                    (rule.IsAllow && rule.Enabled) || blockWeakened, rule.Id));
            }
        }
        foreach (var (id, old) in before)
            if (!now.ContainsKey(id))
            {
                bool wasBlock = old.Enabled && !old.IsAllow;
                items.Add(new(DriftKind.RuleRemoved, old.DisplayName,
                    $"{old.Direction} {(old.IsAllow ? "allow" : "block")} rule from {old.Origin} was removed." + (wasBlock ? " What it blocked may now be allowed." : ""), wasBlock, id));
            }

        foreach (var p in effectiveProfiles)
        {
            var old = baseline.Defaults.FirstOrDefault(d => d.Profile == p.Profile);
            if (old is null) continue;
            if (old.Enabled && !p.EffectiveEnabled)
                items.Add(new(DriftKind.DefaultChanged, $"{p.Profile} profile", "Windows Firewall was turned off for this profile: nothing is filtered.", true));
            var newlyExempt = p.DisabledInterfaceAliases.Except(old.DisabledInterfaces ?? [], StringComparer.OrdinalIgnoreCase).ToList();
            if (newlyExempt.Count > 0)
                items.Add(new(DriftKind.DefaultChanged, $"{p.Profile} profile", $"The firewall is now off for interface(s) {string.Join(", ", newlyExempt)}.", true));
            if (old.Outbound != p.EffectiveOutbound)
                items.Add(new(DriftKind.DefaultChanged, $"{p.Profile} profile", $"The default outbound action changed from {old.Outbound} to {p.EffectiveOutbound}.", p.EffectiveOutbound == DefaultAction.Allow));
            if (old.Inbound != p.EffectiveInbound)
                items.Add(new(DriftKind.DefaultChanged, $"{p.Profile} profile", $"The default inbound action changed from {old.Inbound} to {p.EffectiveInbound}.", p.EffectiveInbound == DefaultAction.Allow));
        }

        var apps = currentApps.GroupBy(a => a.Program, StringComparer.OrdinalIgnoreCase).ToDictionary(g => g.Key, g => g.First(), StringComparer.OrdinalIgnoreCase);
        foreach (var old in baseline.Apps)
        {
            if (!apps.TryGetValue(old.Program, out var cur)) continue;
            bool validlySigned = cur.SignatureStatus is "Valid" && old.SignatureStatus is "Valid";
            if (!validlySigned && old.Sha256 is not null && cur.Sha256 is not null && !string.Equals(old.Sha256, cur.Sha256, StringComparison.OrdinalIgnoreCase))
                items.Add(new(DriftKind.AppIdentityChanged, Path.GetFileName(old.Program),
                    "The file changed and it is not validly signed, so nothing shows that the new file comes from the same publisher. The rules for this path now allow it.", true));
            else if (!string.Equals(old.Publisher, cur.Publisher, StringComparison.Ordinal) && (old.Publisher is not null || cur.Publisher is not null))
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
