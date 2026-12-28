using NetAuditor.Core.Changes;
using NetAuditor.Core.Firewall;
using NetAuditor.Core.Planning;

namespace NetAuditor.Core.Ruleset;

public enum RulesetRoute
{
    /// <summary>Apply on this computer through RuleHelper, one profile at a time, with the automatic rollback.</summary>
    Local,
    /// <summary>Produce a Group Policy or Intune package for the administrator; nothing changes on this computer.</summary>
    CentralPackage,
}

/// <param name="LocalAllowed">A local route is possible (as the route, or as a pilot on a managed computer).</param>
/// <param name="LocalIsPilot">The computer is managed: a local change is only a pilot, and central policy may override it.</param>
public sealed record RouteChoice(RulesetRoute Recommended, bool LocalAllowed, bool LocalIsPilot, string Explanation);

/// <summary>Chooses the step-6 route from the management state (prompt §8 table).</summary>
public static class RoutePlanner
{
    public static RouteChoice Choose(ManagementState state)
    {
        ArgumentNullException.ThrowIfNull(state);
        if (!state.IsManaged)
            return new(RulesetRoute.Local, true, false,
                "This computer is not managed by Group Policy or MDM, so the ruleset is applied here, one profile at a time, with an automatic rollback.");

        bool localRulesApply = state.Profiles.All(p => p.LocalRulesApply);
        bool defaultsCentral = state.Profiles.Any(p =>
            p.InboundDefaultSource is SettingSource.GroupPolicy or SettingSource.OtherPolicy or SettingSource.Unknown
            || p.OutboundDefaultSource is SettingSource.GroupPolicy or SettingSource.OtherPolicy or SettingSource.Unknown);
        string who = state.Kind switch { ManagementKind.GroupPolicy => "Group Policy", ManagementKind.Mdm => "MDM (such as Intune)", _ => "Group Policy and MDM" };
        if (localRulesApply && !defaultsCentral)
            return new(RulesetRoute.CentralPackage, true, true,
                $"This computer is managed by {who}. Central policy allows local rules and does not set the default actions, so a local pilot is possible, "
                + "but the ruleset belongs in a central package: central policy can change at any time, and other computers need it too.");
        return new(RulesetRoute.CentralPackage, false, false,
            $"This computer is managed by {who}, and central policy "
            + (localRulesApply ? "sets the default actions" : "ignores local rules") + ". A local change would not take effect, so only a central package is offered.");
    }
}

/// <summary>Builds the change set for one local step: one profile, with outbound and inbound chosen separately.</summary>
public static class LocalStepPlanner
{
    public const int DefaultRollbackMinutes = 10;

    /// <summary>Marks the descriptions of rules the ruleset builder generates, so rules no longer in the plan can be found.</summary>
    public static bool IsRulesetRule(FirewallRule rule) =>
        FirewallState.IsCreatedByThisApp(rule) && rule.Description is { } d
        && (d.Contains("ruleset builder", StringComparison.Ordinal));

    /// <param name="existing">The local rules now. A planned rule that exists already is updated when its definition
    /// differs, and ruleset rules no longer in the plan are removed: an old, broader version never stays behind.</param>
    public static ChangeSet Build(RulesetPlan plan, FirewallProfiles profile, bool outbound, bool inbound, IReadOnlyCollection<FirewallRule> existing, DateTime nowUtc,
        Func<string, string?>? environment = null)
    {
        ArgumentNullException.ThrowIfNull(plan);
        ArgumentNullException.ThrowIfNull(existing);
        environment ??= _ => null;
        if (profile is not (FirewallProfiles.Domain or FirewallProfiles.Private or FirewallProfiles.Public))
            throw new ArgumentException("Enable one profile at a time.", nameof(profile));
        if (!outbound && !inbound) throw new ArgumentException("Choose outbound, inbound or both.", nameof(outbound));

        var ops = new List<ChangeOperation>();
        // Rules first, defaults last: if a rule fails, the defaults are never tightened.
        var byName = existing.GroupBy(r => r.Id, StringComparer.OrdinalIgnoreCase).ToDictionary(g => g.Key, g => g.First(), StringComparer.OrdinalIgnoreCase);
        foreach (var draft in plan.NewRules)
        {
            if (!byName.TryGetValue(draft.RuleName, out var live)) { ops.Add(ChangeOperation.Create(draft)); continue; }
            // Same name but not ours, or not expressible: RuleHelper's validator refuses it, and the review shows why.
            var current = RuleDraft.FromCreatedRule(live);
            if (current is null) { ops.Add(ChangeOperation.Create(draft)); continue; }
            // Including "enabled": the plan counts on the rule, and one that was switched off allows nothing.
            if (ChangeVerifier.Differences(draft, live, environment).Count > 0)
                ops.Add(ChangeOperation.Update(draft, current));
        }
        var planned = new HashSet<string>(plan.NewRules.Select(d => d.RuleName), StringComparer.OrdinalIgnoreCase);
        var removed = new HashSet<string>(existing.Where(r => IsRulesetRule(r) && !planned.Contains(r.Id)).Select(r => r.Id), StringComparer.OrdinalIgnoreCase);
        ops.AddRange(removed.Select(ChangeOperation.Remove));
        ops.AddRange(plan.EnableRuleIds.Distinct(StringComparer.OrdinalIgnoreCase).Where(id => !removed.Contains(id)).Select(ChangeOperation.Enable));
        ops.AddRange(plan.DisableRuleIds.Distinct(StringComparer.OrdinalIgnoreCase).Where(id => !removed.Contains(id)).Select(ChangeOperation.Disable));
        if (outbound) ops.Add(ChangeOperation.SetDefault(profile, RuleDirection.Outbound, DefaultAction.Block));
        if (inbound) ops.Add(ChangeOperation.SetDefault(profile, RuleDirection.Inbound, DefaultAction.Block));
        string what = outbound && inbound ? "outbound and inbound" : outbound ? "outbound" : "inbound";
        return new ChangeSet
        {
            Id = RuleDraft.NewId(), CreatedUtc = nowUtc, Operations = [.. ops], RollbackMinutes = DefaultRollbackMinutes,
            Title = $"Default-deny {what} on the {profile} profile",
        };
    }
}
