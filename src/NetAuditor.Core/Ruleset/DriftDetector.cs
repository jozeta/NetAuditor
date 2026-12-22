using NetAuditor.Core.Changes;
using NetAuditor.Core.Firewall;

namespace NetAuditor.Core.Ruleset;

/// <summary>One rule in a drift snapshot: its fingerprint and the facts drift detection reports on.</summary>
/// <param name="CarriesMarker">Has this app's group, name and description marker (which anyone can copy).</param>
/// <param name="PortsAny">Any port on the side that matters (remote for outbound, local for inbound).</param>
public sealed record BaselineRule(
    string Id, string DisplayName, string Hash, bool Enabled, bool IsAllow, string Origin, RuleDirection Direction,
    string Action = "", bool CarriesMarker = false, bool HasPorts = false, bool PortsAny = false);

/// <summary>A program's identity: publisher, signature status and file hash.</summary>
public sealed record BaselineApp(string Program, string? Publisher, string? SignatureStatus, string? Sha256 = null);

public sealed record BaselineDefaults(FirewallProfiles Profile, DefaultAction Inbound, DefaultAction Outbound, bool Enabled = true, List<string>? DisabledInterfaces = null);

/// <summary>
/// A compact snapshot of the firewall and program identities. The collector produces the current one; the app
/// keeps the one the user accepted (after applying the ruleset, or after accepting the current drift). Nothing
/// is trusted by name: whatever is not in the accepted snapshot is reported.
/// </summary>
public sealed record DriftBaseline
{
    public required DateTime TakenUtc { get; init; }
    public List<BaselineRule> Rules { get; init; } = [];
    public List<BaselineDefaults> Defaults { get; init; } = [];
    public List<BaselineApp> Apps { get; init; } = [];

    public static DriftBaseline Take(IEnumerable<FirewallRule> rules, IEnumerable<FirewallProfileSettings> effectiveProfiles, IEnumerable<BaselineApp> apps, DateTime nowUtc) => new()
    {
        TakenUtc = nowUtc,
        Rules = [.. rules.Where(r => !r.Origin.IsHyperV()).Select(r => new BaselineRule(
            r.Id, r.DisplayName, RuleFingerprint.Compute(r), r.Enabled, r.IsAllow, r.Origin.ToString(), r.Direction,
            r.Action.ToString(), FirewallState.IsCreatedByThisApp(r), r.Protocol.HasPorts,
            (r.Direction == RuleDirection.Inbound ? r.LocalPorts : r.RemotePorts).IsAny))],
        Defaults = [.. effectiveProfiles.Select(p => new BaselineDefaults(p.Profile, p.EffectiveInbound, p.EffectiveOutbound, p.EffectiveEnabled, [.. p.DisabledInterfaceAliases]))],
        Apps = [.. apps],
    };
}

public enum DriftKind { RuleAdded, RuleChanged, RuleRemoved, RuleEnabled, DefaultChanged, AppIdentityChanged, RuleUnused, RuleBroaderThanUse }

/// <param name="Highlight">Needs attention: an allow rule nobody reviewed (installers add these), a loosened default, a lost block rule or a changed program.</param>
public sealed record DriftItem(DriftKind Kind, string Subject, string Detail, bool Highlight, string? RuleId = null);

/// <summary>
/// Compares the current snapshot with the accepted baseline (prompt §8, ongoing drift check).
/// It reports; it never reverses anything.
/// </summary>
public static class DriftDetector
{
    public static List<DriftItem> Compare(DriftBaseline baseline, DriftBaseline current, IEnumerable<RuleUseFacts> usage)
    {
        ArgumentNullException.ThrowIfNull(baseline);
        ArgumentNullException.ThrowIfNull(current);
        ArgumentNullException.ThrowIfNull(usage);
        var items = new List<DriftItem>();
        var before = ById(baseline.Rules);
        var now = ById(current.Rules);

        foreach (var (id, rule) in now)
        {
            if (!before.TryGetValue(id, out var old))
            {
                bool risky = rule.Enabled && rule.IsAllow;
                items.Add(new(DriftKind.RuleAdded, rule.DisplayName,
                    $"{rule.Direction} {rule.Action} rule from {rule.Origin}, {(rule.Enabled ? "enabled" : "disabled")}."
                    + (!risky ? "" : rule.CarriesMarker
                        ? " It carries this app's marker. If you created it on the Changes page, accept the current state; otherwise someone copied the marker."
                        : " An allow rule nobody reviewed: installers often add these by themselves."), risky, rule.Id));
            }
            else if (old.Hash != rule.Hash)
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

        foreach (var p in current.Defaults)
        {
            var old = baseline.Defaults.FirstOrDefault(d => d.Profile == p.Profile);
            if (old is null) continue;
            string subject = $"{p.Profile} profile";
            if (old.Enabled && !p.Enabled)
                items.Add(new(DriftKind.DefaultChanged, subject, "Windows Firewall was turned off for this profile: nothing is filtered.", true));
            var newlyExempt = (p.DisabledInterfaces ?? []).Except(old.DisabledInterfaces ?? [], StringComparer.OrdinalIgnoreCase).ToList();
            if (newlyExempt.Count > 0)
                items.Add(new(DriftKind.DefaultChanged, subject, $"The firewall is now off for interface(s) {string.Join(", ", newlyExempt)}.", true));
            if (old.Outbound != p.Outbound)
                items.Add(new(DriftKind.DefaultChanged, subject, $"The default outbound action changed from {old.Outbound} to {p.Outbound}.", p.Outbound == DefaultAction.Allow));
            if (old.Inbound != p.Inbound)
                items.Add(new(DriftKind.DefaultChanged, subject, $"The default inbound action changed from {old.Inbound} to {p.Inbound}.", p.Inbound == DefaultAction.Allow));
        }

        var apps = current.Apps.GroupBy(a => a.Program, StringComparer.OrdinalIgnoreCase).ToDictionary(g => g.Key, g => g.First(), StringComparer.OrdinalIgnoreCase);
        foreach (var old in baseline.Apps)
        {
            if (!apps.TryGetValue(old.Program, out var cur)) continue;
            string name = Path.GetFileName(old.Program);
            bool validlySigned = cur.SignatureStatus is "Valid" && old.SignatureStatus is "Valid";
            if (!validlySigned && old.Sha256 is not null && cur.Sha256 is null)
                items.Add(new(DriftKind.AppIdentityChanged, name,
                    "The program is not validly signed and its file could not be hashed now, so it cannot be shown to be the file you approved.", true));
            else if (!validlySigned && old.Sha256 is null)
                items.Add(new(DriftKind.AppIdentityChanged, name,
                    "The program is not validly signed and the baseline has no hash of it, so a replaced file would go unnoticed. Accept the current state to record its hash.", false));
            else if (!validlySigned && !string.Equals(old.Sha256, cur.Sha256, StringComparison.OrdinalIgnoreCase))
                items.Add(new(DriftKind.AppIdentityChanged, name,
                    "The file changed and it is not validly signed, so nothing shows that the new file comes from the same publisher. The rules for this path now allow it.", true));
            else if (!string.Equals(old.Publisher, cur.Publisher, StringComparison.Ordinal) && (old.Publisher is not null || cur.Publisher is not null))
                items.Add(new(DriftKind.AppIdentityChanged, name,
                    $"The publisher changed from \"{old.Publisher ?? "none"}\" to \"{cur.Publisher ?? "none"}\". The rules for this path now allow different software.", true));
            else if (!string.Equals(old.SignatureStatus, cur.SignatureStatus, StringComparison.Ordinal) && cur.SignatureStatus is not null)
                items.Add(new(DriftKind.AppIdentityChanged, name,
                    $"The signature status changed from \"{old.SignatureStatus ?? "unknown"}\" to \"{cur.SignatureStatus}\".", cur.SignatureStatus is "NotSigned" or "Invalid"));
        }

        foreach (var u in usage)
        {
            if (!now.TryGetValue(u.RuleId, out var rule) || !rule.Enabled || !rule.IsAllow) continue;
            if (u.UsageClass == "NoMatchingTraffic" && u.DisableSuggested)
                items.Add(new(DriftKind.RuleUnused, rule.DisplayName, "No matching traffic for long enough to suggest disabling it." + (u.RareEventWarning is { } w ? " " + w : ""), false, rule.Id));
            if (u.Flows > 0 && rule.HasPorts && rule.PortsAny && !u.DetailTruncated && u.UsedPorts is { Count: > 0 and <= 5 } used)
                items.Add(new(DriftKind.RuleBroaderThanUse, rule.DisplayName,
                    $"Allows any {(rule.Direction == RuleDirection.Inbound ? "local" : "remote")} port, but only {string.Join(", ", used.Order())} were used. A narrower rule would do.", false, rule.Id));
        }
        return [.. items.OrderByDescending(i => i.Highlight).ThenBy(i => i.Kind).ThenBy(i => i.Subject, StringComparer.CurrentCultureIgnoreCase)];
    }

    private static Dictionary<string, BaselineRule> ById(IEnumerable<BaselineRule> rules) =>
        rules.GroupBy(r => r.Id, StringComparer.OrdinalIgnoreCase).ToDictionary(g => g.Key, g => g.First(), StringComparer.OrdinalIgnoreCase);
}
