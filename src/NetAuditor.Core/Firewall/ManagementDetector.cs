using System.Collections.Immutable;
using System.Globalization;

namespace NetAuditor.Core.Firewall;

public enum ManagementKind { Standalone, GroupPolicy, Mdm, Mixed }

/// <summary>Where an effective setting comes from.</summary>
public enum SettingSource
{
    /// <summary>Set in the local store and not overridden.</summary>
    Local,
    /// <summary>Set by Group Policy (RSOP).</summary>
    GroupPolicy,
    /// <summary>Differs from both the local store and Group Policy: another policy source, such as MDM.</summary>
    OtherPolicy,
    /// <summary>Not configured anywhere: the Windows default applies.</summary>
    WindowsDefault,
    /// <summary>A store needed to tell could not be read.</summary>
    Unknown,
}

public sealed record ProfileManagement(
    FirewallProfiles Profile,
    SettingSource InboundDefaultSource,
    SettingSource OutboundDefaultSource,
    bool LocalRulesApply,
    SettingSource LocalRulesSource);

/// <summary>Who manages the firewall, with the evidence for each conclusion.</summary>
public sealed record ManagementState(
    ManagementKind Kind,
    bool Conflict,
    ImmutableArray<string> Evidence,
    ImmutableArray<ProfileManagement> Profiles)
{
    /// <summary>True when a local change may be overridden by central policy: produce an admin package instead.</summary>
    public bool IsManaged => Kind != ManagementKind.Standalone;
}

/// <summary>
/// Decides the management state from the rule origins, the profile settings per store
/// (ActiveStore vs PersistentStore vs RSOP) and registry evidence. Each conclusion names its evidence.
/// </summary>
public static class ManagementDetector
{
    public static ManagementState Detect(FirewallSnapshot snapshot)
    {
        ArgumentNullException.ThrowIfNull(snapshot);
        var evidence = ImmutableArray.CreateBuilder<string>();

        int gpoRules = snapshot.Rules.Count(r => r.Origin is RuleOrigin.GroupPolicy or RuleOrigin.HostFirewallGroupPolicy);
        int mdmRules = snapshot.Rules.Count(r => r.Origin is RuleOrigin.Mdm or RuleOrigin.HostFirewallMdm);
        if (gpoRules > 0) evidence.Add($"{Plural(gpoRules, "rule")} in the effective policy come from Group Policy.");
        if (mdmRules > 0) evidence.Add($"{Plural(mdmRules, "rule")} in the effective policy come from MDM.");

        bool gpoSettings = snapshot.GroupPolicyProfiles.Any(HasAnyConfigured);
        if (gpoSettings) evidence.Add("Group Policy (RSOP) configures firewall profile settings.");
        if (snapshot.Evidence.GroupPolicyFirewallKeyHasValues == true) evidence.Add(@"The registry key HKLM\SOFTWARE\Policies\Microsoft\WindowsFirewall holds policy values.");
        if (snapshot.Evidence.DomainJoined == true) evidence.Add("The computer is joined to an Active Directory domain.");
        foreach (var e in snapshot.Evidence.MdmEnrollments.Where(e => e.IsManagementEvidence).DistinctBy(e => e.ProviderId, StringComparer.OrdinalIgnoreCase))
            evidence.Add(e.ProviderId.Equals(MdmEnrollment.IntuneProviderId, StringComparison.OrdinalIgnoreCase)
                ? "The computer is enrolled in MDM (ProviderID \"MS DM Server\", used by Microsoft Intune)."
                : $"The computer is enrolled in MDM with an account (ProviderID \"{e.ProviderId}\").");
        var other = snapshot.Evidence.MdmEnrollments.Where(e => !e.IsManagementEvidence).Select(e => e.ProviderId).Distinct(StringComparer.OrdinalIgnoreCase).ToList();
        if (other.Count > 0)
            evidence.Add($"Enrollment entries without an account ({string.Join(", ", other.Select(p => $"\"{p}\""))}) were found; they are not counted as evidence of management.");

        bool otherPolicy = false;
        var profiles = ImmutableArray.CreateBuilder<ProfileManagement>();
        foreach (var active in snapshot.Profiles.OrderBy(p => p.Profile))
        {
            var local = snapshot.LocalProfiles.FirstOrDefault(p => p.Profile == active.Profile);
            var gpo = snapshot.GroupPolicyProfiles.FirstOrDefault(p => p.Profile == active.Profile);
            // Windows defaults: inbound Block, outbound Allow, local rules apply.
            var inbound = Source(active.DefaultInboundAction, local?.DefaultInboundAction, gpo?.DefaultInboundAction, DefaultAction.NotConfigured, DefaultAction.Block);
            var outbound = Source(active.DefaultOutboundAction, local?.DefaultOutboundAction, gpo?.DefaultOutboundAction, DefaultAction.NotConfigured, DefaultAction.Allow);
            var merge = Source(active.AllowLocalFirewallRules, local?.AllowLocalFirewallRules, gpo?.AllowLocalFirewallRules, GpoBool.NotConfigured, GpoBool.True);
            profiles.Add(new ProfileManagement(active.Profile, inbound, outbound, active.EffectiveAllowLocalRules, merge));
            // Windows defaults: the firewall is on, and inbound allow rules apply.
            var state = Source(active.Enabled, local?.Enabled, gpo?.Enabled, GpoBool.NotConfigured, GpoBool.True);
            var inboundRules = Source(active.AllowInboundRules, local?.AllowInboundRules, gpo?.AllowInboundRules, GpoBool.NotConfigured, GpoBool.True);
            foreach (var (name, source) in new[] { ("firewall state", state), ("setting for inbound allow rules", inboundRules), ("default inbound action", inbound), ("default outbound action", outbound), ("local rule merging", merge) })
                if (source == SettingSource.OtherPolicy)
                {
                    otherPolicy = true;
                    evidence.Add($"{active.Profile}: the effective {name} differs from both the local store and Group Policy, so another policy source (such as MDM) sets it.");
                }
        }

        bool byGpo = gpoRules > 0 || gpoSettings || snapshot.Evidence.GroupPolicyFirewallKeyHasValues == true;
        bool byMdm = mdmRules > 0 || otherPolicy;
        var kind = (byGpo, byMdm) switch
        {
            (true, true) => ManagementKind.Mixed,
            (true, false) => ManagementKind.GroupPolicy,
            (false, true) => ManagementKind.Mdm,
            _ => ManagementKind.Standalone,
        };
        if (kind == ManagementKind.Standalone)
            evidence.Add("No firewall rules or settings from Group Policy or MDM were found; settings come from the local store.");
        if (kind == ManagementKind.Mixed)
            evidence.Add("Group Policy and MDM both configure the firewall: a conflict. Which one wins depends on the MDM ControlPolicyConflict setting.");

        return new ManagementState(kind, kind == ManagementKind.Mixed, evidence.ToImmutable(), profiles.ToImmutable());
    }

    /// <summary>
    /// ActiveStore reports effective values, with Windows defaults filled in where nothing is
    /// configured (seen on a standalone computer: local NotConfigured, active Block). So an active
    /// value equal to the Windows default with nothing configured locally is the default, not policy.
    /// </summary>
    private static SettingSource Source<T>(T active, T? local, T? gpo, T notConfigured, T windowsDefault) where T : struct, Enum
    {
        if (gpo is null) return SettingSource.Unknown;
        if (!gpo.Value.Equals(notConfigured)) return SettingSource.GroupPolicy;
        if (local is null) return SettingSource.Unknown;
        if (local.Value.Equals(notConfigured))
            return active.Equals(notConfigured) || active.Equals(windowsDefault) ? SettingSource.WindowsDefault : SettingSource.OtherPolicy;
        return active.Equals(local.Value) ? SettingSource.Local : SettingSource.OtherPolicy;
    }

    private static bool HasAnyConfigured(FirewallProfileSettings p) =>
        p.Enabled != GpoBool.NotConfigured || p.DefaultInboundAction != DefaultAction.NotConfigured || p.DefaultOutboundAction != DefaultAction.NotConfigured
        || p.AllowInboundRules != GpoBool.NotConfigured || p.AllowLocalFirewallRules != GpoBool.NotConfigured || p.AllowLocalIPsecRules != GpoBool.NotConfigured
        || p.NotifyOnListen != GpoBool.NotConfigured || p.LogBlocked != GpoBool.NotConfigured || p.LogAllowed != GpoBool.NotConfigured;

    private static string Plural(int n, string noun) => n.ToString(CultureInfo.InvariantCulture) + " " + noun + (n == 1 ? "" : "s");
}
