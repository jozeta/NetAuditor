using System.Collections.Immutable;
using System.Globalization;
using NetAuditor.Core.Firewall;
using static NetAuditor.Core.Assessment.Frameworks;

namespace NetAuditor.Core.Assessment;

/// <summary>Wording shared by checks and by the CLI.</summary>
public static class CheckText
{
    public static string Profiles(FirewallProfiles p) =>
        p == FirewallProfiles.All ? "all profiles" : string.Join(", ", new[] { FirewallProfiles.Domain, FirewallProfiles.Private, FirewallProfiles.Public }.Where(x => (p & x) != 0));

    public static string Active(AssessmentContext c, FirewallProfiles p) =>
        (c.ActiveProfiles & p) != 0 ? $"{p} (in use now)" : $"{p} (not in use now)";

    public static string N(int n) => n.ToString("N0", CultureInfo.InvariantCulture);

    public static string Source(AssessmentContext c, FirewallProfiles p, Func<ProfileManagement, SettingSource> pick) =>
        c.Management.Profiles.FirstOrDefault(m => m.Profile == p) is { } m ? pick(m) switch
        {
            SettingSource.GroupPolicy => "set by Group Policy",
            SettingSource.OtherPolicy => "set by another policy source (such as MDM)",
            SettingSource.WindowsDefault => "Windows default",
            SettingSource.Local => "set locally",
            _ => "source unknown",
        } : "source unknown";

    /// <summary>On a managed computer the fix goes to the administrator; the app never bypasses central policy.</summary>
    public static string Fix(AssessmentContext c, string local) =>
        c.Management.IsManaged ? $"{local} This computer is centrally managed: send the change to the administrator as a package instead of changing it locally." : local;
}

/// <summary>CFG-00: settings of a profile could not be read, so nothing about it can be assessed.</summary>
public sealed class ProfilesReadableCheck : ICheck
{
    public string Id => "CFG-00";
    public string Title => "Profile settings readable";

    public IEnumerable<Finding> Run(AssessmentContext context)
    {
        ArgumentNullException.ThrowIfNull(context);
        foreach (var p in new[] { FirewallProfiles.Domain, FirewallProfiles.Private, FirewallProfiles.Public }.Where(p => context.Snapshot.Profile(p) is null))
            yield return new Finding
            {
                CheckId = Id, Title = $"Settings of the {p} profile could not be read", Severity = Severity.High, Confidence = Confidence.Unknown,
                Evidence = [$"No {p} entry in the effective profile settings; see the source problems."],
                Impact = "Whether the firewall is on for this profile, and what it does by default, is unknown. Configuration checks for it are skipped.",
                RootCause = "Read failure.", Remediation = "Run the audit again, elevated.",
            };
    }
}

/// <summary>CFG-01: the firewall is off for a profile.</summary>
public sealed class FirewallOffCheck : ICheck
{
    public string Id => "CFG-01";
    public string Title => "Firewall turned off";

    public IEnumerable<Finding> Run(AssessmentContext context)
    {
        ArgumentNullException.ThrowIfNull(context);
        var thirdParty = context.Snapshot.ThirdPartyFirewalls?.Where(f => f.Enabled == true).ToList() ?? [];
        foreach (var p in context.Snapshot.Profiles.Where(p => !p.EffectiveEnabled))
        {
            bool active = (context.ActiveProfiles & p.Profile) != 0;
            var evidence = ImmutableArray.CreateBuilder<string>();
            evidence.Add($"{CheckText.Active(context, p.Profile)}: Enabled = False ({CheckText.Source(context, p.Profile, m => m.InboundDefaultSource)} for defaults).");
            foreach (var f in thirdParty) evidence.Add($"Security Center reports another firewall as on: {f.DisplayName} (state decoded from an undocumented field).");
            yield return new Finding
            {
                CheckId = Id, Title = $"Windows Firewall is off for the {p.Profile} profile",
                Severity = thirdParty.Count > 0 ? Severity.Medium : active ? Severity.Critical : Severity.High,
                Groups = FindingGroups.Dangerous, Evidence = evidence.ToImmutable(),
                Impact = "No rule applies on networks of this profile: every inbound and outbound connection is allowed.",
                RootCause = thirdParty.Count > 0 ? "Another firewall product may have turned Windows Firewall off." : "The profile's firewall state is set to Off.",
                Remediation = CheckText.Fix(context, $"Turn the firewall on for the {p.Profile} profile (NetAuditor can prepare this change for review)."),
                Frameworks = [.. CisPerProfile(p.Profile, "9.1.1", "9.2.1", "9.3.1", "Ensure 'Windows Firewall: <Profile>: Firewall state' is set to 'On (recommended)'"), Csc45, Sc7, Sc7_5, Sc7_12, T1686_003],
            };
        }
        foreach (var p in context.Snapshot.Profiles.Where(p => p.EffectiveEnabled && !p.DisabledInterfaceAliases.IsDefaultOrEmpty))
            yield return new Finding
            {
                CheckId = Id, Title = $"Windows Firewall is off for {CheckText.N(p.DisabledInterfaceAliases.Length)} network interface(s) on the {p.Profile} profile",
                Severity = Severity.High, Groups = FindingGroups.Dangerous,
                Evidence = [$"{CheckText.Active(context, p.Profile)}: DisabledInterfaceAliases = {string.Join(", ", p.DisabledInterfaceAliases)}."],
                Impact = "No rule applies to these interfaces on this profile: every inbound and outbound connection through them is allowed.",
                RootCause = "The interfaces were excluded from the profile, by a person or by software such as a VPN client.",
                Remediation = CheckText.Fix(context, $"Remove the interfaces from the excluded (protected network connections) list of the {p.Profile} profile."),
                Frameworks = [Csc45, Sc7, Sc7_5],
            };
    }
}

/// <summary>CFG-02: the default inbound action is Allow.</summary>
public sealed class DefaultInboundAllowCheck : ICheck
{
    public string Id => "CFG-02";
    public string Title => "Default inbound action Allow";

    public IEnumerable<Finding> Run(AssessmentContext context)
    {
        ArgumentNullException.ThrowIfNull(context);
        foreach (var p in context.Snapshot.Profiles.Where(p => p.EffectiveEnabled && p.EffectiveInbound == DefaultAction.Allow && p.EffectiveAllowInboundRules))
            yield return new Finding
            {
                CheckId = Id, Title = $"{p.Profile} profile allows inbound connections by default",
                Severity = (context.ActiveProfiles & p.Profile) != 0 ? Severity.Critical : Severity.High,
                Groups = FindingGroups.Dangerous,
                Evidence = [$"{CheckText.Active(context, p.Profile)}: DefaultInboundAction = Allow ({CheckText.Source(context, p.Profile, m => m.InboundDefaultSource)})."],
                Impact = "Any program that listens can be reached from the network unless a block rule stops it.",
                RootCause = "The profile's default inbound action is Allow instead of Block.",
                Remediation = CheckText.Fix(context, $"Set the default inbound action of the {p.Profile} profile to Block."),
                Frameworks = [.. CisPerProfile(p.Profile, "9.1.2", "9.2.2", "9.3.2", "Ensure 'Windows Firewall: <Profile>: Inbound connections' is set to 'Block (default)'"), Csc45, Sc7, Sc7_5, T1686_003],
            };
    }
}

/// <summary>CFG-03 and CFG-04: dropped-packet logging off, or a log too small to be useful.</summary>
public sealed class LoggingCheck : ICheck
{
    /// <summary>CIS 9.x.5 / 9.3.7 recommend at least 16,384 KB; Windows' default is 4,096 KB.</summary>
    public const long MinimumLogKilobytes = 16_384;
    private const long WindowsDefaultLogKilobytes = 4_096;

    public string Id => "CFG-03";
    public string Title => "Firewall logging";

    public IEnumerable<Finding> Run(AssessmentContext context)
    {
        ArgumentNullException.ThrowIfNull(context);
        var profiles = context.Snapshot.Profiles.Where(p => p.EffectiveEnabled).ToList();
        var notLogging = profiles.Where(p => !p.EffectiveLogBlocked).ToList();
        if (notLogging.Count > 0)
            yield return new Finding
            {
                CheckId = "CFG-03", Title = "Dropped packets are not logged", Severity = Severity.Low,
                Evidence = [.. notLogging.Select(p => $"{p.Profile}: LogBlocked = {p.LogBlocked}.")],
                Impact = "Blocked connections leave no trace in pfirewall.log, so a rule that breaks an application, or a scan of this computer, cannot be seen there.",
                RootCause = "Logging of dropped packets is off (the Windows default).",
                Remediation = CheckText.Fix(context, "Turn on logging of dropped packets for these profiles."),
                Frameworks = [.. notLogging.SelectMany(p => CisPerProfile(p.Profile, "9.1.6", "9.2.6", "9.3.8", "Ensure 'Windows Firewall: <Profile>: Logging: Log dropped packets' is set to 'Yes'")),
                    Csc("8.2", "Collect Audit Logs"), Sp("AU-2", "Event Logging"), Sp("AU-12", "Audit Record Generation")],
            };

        var small = profiles.Where(p => (p.LogMaxSizeKilobytes ?? WindowsDefaultLogKilobytes) < MinimumLogKilobytes).ToList();
        if (small.Count > 0)
            yield return new Finding
            {
                CheckId = "CFG-04", Title = "Firewall log is small", Severity = Severity.Low,
                Evidence = [.. small.Select(p => $"{p.Profile}: LogMaxSizeKilobytes = {(p.LogMaxSizeKilobytes is { } k ? CheckText.N((int)k) : $"not set (Windows default {CheckText.N((int)WindowsDefaultLogKilobytes)})")} KB.")],
                Impact = "A small log is overwritten quickly, so events from a few hours ago may already be gone.",
                RootCause = $"The log size limit is below {CheckText.N((int)MinimumLogKilobytes)} KB.",
                Remediation = CheckText.Fix(context, $"Raise the log size limit to at least {CheckText.N((int)MinimumLogKilobytes)} KB."),
                Frameworks = [.. small.SelectMany(p => CisPerProfile(p.Profile, "9.1.5", "9.2.5", "9.3.7", "Ensure 'Windows Firewall: <Profile>: Logging: Size limit (KB)' is set to '16,384 KB or greater'")),
                    Csc("8.3", "Ensure Adequate Audit Log Storage"), Sp("AU-4", "Audit Log Storage Capacity")],
            };
    }
}

/// <summary>CFG-05: a connected network is classified Private. Only the user knows whether it is trusted.</summary>
public sealed class PrivateNetworkCheck : ICheck
{
    public string Id => "CFG-05";
    public string Title => "Network classified as Private";

    public IEnumerable<Finding> Run(AssessmentContext context)
    {
        ArgumentNullException.ThrowIfNull(context);
        foreach (var c in context.Snapshot.Connections.Where(c => c.Profile == FirewallProfiles.Private))
        {
            int privateOnlyAllows = context.EffectiveRules.Count(r => r.Direction == RuleDirection.Inbound && r.IsAllow && (r.Profiles & FirewallProfiles.Private) != 0 && (r.Profiles & FirewallProfiles.Public) == 0);
            yield return new Finding
            {
                CheckId = Id, Title = $"Network \"{c.NetworkName ?? c.InterfaceAlias}\" is treated as Private", Severity = Severity.Low,
                Confidence = Confidence.Unknown,
                Evidence = [$"Interface {c.InterfaceAlias}: network category Private.", $"{CheckText.N(privateOnlyAllows)} enabled inbound allow rules apply on Private networks but not on Public ones."],
                Impact = "If this network is not one you trust (a café, hotel or shared office), devices on it can reach services that are meant for home or work networks only.",
                RootCause = "The network was classified as Private, usually when it was first joined. Whether it is trusted cannot be determined automatically.",
                Remediation = "If you do not trust this network, set it to Public in Settings > Network & internet.",
                Frameworks = [Csc45, Sp("CM-6", "Configuration Settings")],
            };
        }
    }
}

/// <summary>CFG-06: outbound default Allow. Informational: it is the Windows and CIS default, not a failure.</summary>
public sealed class DefaultOutboundAllowCheck : ICheck
{
    public string Id => "CFG-06";
    public string Title => "Default outbound action Allow";

    public IEnumerable<Finding> Run(AssessmentContext context)
    {
        ArgumentNullException.ThrowIfNull(context);
        var allow = context.Snapshot.Profiles.Where(p => p.EffectiveEnabled && p.EffectiveOutbound == DefaultAction.Allow).ToList();
        if (allow.Count == 0) yield break;
        yield return new Finding
        {
            CheckId = Id, Title = "Outbound connections are allowed by default", Severity = Severity.Informational,
            Evidence = [.. allow.Select(p => $"{p.Profile}: DefaultOutboundAction = {p.DefaultOutboundAction} ({CheckText.Source(context, p.Profile, m => m.OutboundDefaultSource)}).")],
            Impact = "Any program, including unwanted ones, can connect out. This is the Windows default and is not a CIS benchmark failure.",
            RootCause = "Default outbound action Allow.",
            Remediation = "Optional, for stricter control: observe which programs connect out, create narrow outbound rules for them, then switch the default to Block. NetAuditor guides this step by step.",
            Frameworks = [Csc45, Sc7_5],
        };
    }
}

/// <summary>CFG-07: local rules have no effect because local rule merging is off.</summary>
public sealed class LocalRulesIgnoredCheck : ICheck
{
    public string Id => "CFG-07";
    public string Title => "Local rules have no effect";

    public IEnumerable<Finding> Run(AssessmentContext context)
    {
        ArgumentNullException.ThrowIfNull(context);
        foreach (var p in context.Snapshot.Profiles.Where(p => p.EffectiveEnabled && !p.EffectiveAllowLocalRules))
        {
            var affected = context.Snapshot.Rules.Where(r => r.Enabled && r.Origin.IsLocal() && (r.Profiles & p.Profile) != 0).ToList();
            yield return new Finding
            {
                CheckId = Id, Title = $"Local firewall rules are ignored on the {p.Profile} profile",
                Severity = affected.Count > 0 ? Severity.Medium : Severity.Informational,
                Groups = affected.Count > 0 ? FindingGroups.Broken : FindingGroups.None,
                Evidence = [$"{p.Profile}: AllowLocalFirewallRules = False ({CheckText.Source(context, p.Profile, m => m.LocalRulesSource)}).", $"{CheckText.N(affected.Count)} enabled local rules apply to this profile and are not enforced."],
                Impact = "Rules created on this computer, including ones applications add when installed, do nothing on this profile. CIS recommends this state on Public networks; it is listed so that you know those rules are inactive.",
                RootCause = "Central policy disables merging of local rules.",
                Remediation = "If an application needs one of these rules, ask the administrator to add it to the central policy. NetAuditor can prepare the package.",
                RuleIds = [.. affected.Select(r => r.Id)],
                Frameworks = p.Profile == FirewallProfiles.Public
                    ? [Cis("9.3.4", "Ensure 'Windows Firewall: Public: Settings: Apply local firewall rules' is set to 'No' (recommended state; not a failure)"), Cm5]
                    : [Cm5],
            };
        }
    }
}

/// <summary>CFG-08: notifications when a program starts listening (one click creates a broad allow rule).</summary>
public sealed class NotificationsCheck : ICheck
{
    public string Id => "CFG-08";
    public string Title => "Notifications on blocked listening";

    public IEnumerable<Finding> Run(AssessmentContext context)
    {
        ArgumentNullException.ThrowIfNull(context);
        var on = context.Snapshot.Profiles.Where(p => p.EffectiveEnabled && p.NotifyOnListen != GpoBool.False).ToList();
        if (on.Count == 0) yield break;
        yield return new Finding
        {
            CheckId = Id, Title = "Windows offers to allow programs when they start listening", Severity = Severity.Low,
            Evidence = [.. on.Select(p => $"{p.Profile}: NotifyOnListen = {p.NotifyOnListen}{(p.NotifyOnListen == GpoBool.NotConfigured ? " (Windows default: on)" : "")}.")],
            Impact = "One click on the Windows prompt creates an inbound allow rule for the program on any port and from any address.",
            RootCause = "Firewall notifications are on.",
            Remediation = CheckText.Fix(context, "Turn off the notification and create narrow rules through NetAuditor instead."),
            Frameworks = [.. on.SelectMany(p => CisPerProfile(p.Profile, "9.1.3", "9.2.3", "9.3.3", "Ensure 'Windows Firewall: <Profile>: Settings: Display a notification' is set to 'No'")), Sc7_12],
        };
    }
}

/// <summary>CFG-09: the firewall service or the Base Filtering Engine is not running.</summary>
public sealed class FirewallServiceCheck : ICheck
{
    public string Id => "CFG-09";
    public string Title => "Firewall services";

    public IEnumerable<Finding> Run(AssessmentContext context)
    {
        ArgumentNullException.ThrowIfNull(context);
        foreach (var (service, label) in new[] { (context.Snapshot.FirewallService, "Windows Defender Firewall (mpssvc)"), (context.Snapshot.FilteringEngineService, "Base Filtering Engine (BFE)") })
        {
            if (service is null)
            {
                yield return new Finding
                {
                    CheckId = Id, Title = $"State of {label} is unknown", Severity = Severity.Informational, Confidence = Confidence.Unknown,
                    Evidence = ["The service state could not be read; see the source problems."],
                    Impact = "Whether the firewall is enforcing could not be confirmed.", RootCause = "Read failure.", Remediation = "Run the audit again, elevated if possible.",
                };
                continue;
            }
            if (string.Equals(service.State, "Running", StringComparison.OrdinalIgnoreCase)) continue;
            yield return new Finding
            {
                CheckId = Id, Title = $"{label} is not running", Severity = Severity.Critical, Groups = FindingGroups.Dangerous,
                Evidence = [$"{service.Name}: State = {service.State}, StartMode = {service.StartMode}."],
                Impact = "Without this service Windows Firewall rules are not enforced as configured.",
                RootCause = "The service is stopped or disabled.",
                Remediation = $"Start {label} and set it to start automatically. Find out what stopped it: this is a common step in attacks.",
                Frameworks = [Csc45, Sc7_12, T1686_003],
            };
        }
    }
}

/// <summary>CFG-10: another firewall product is registered with Security Center.</summary>
public sealed class ThirdPartyFirewallCheck : ICheck
{
    public string Id => "CFG-10";
    public string Title => "Other firewall products";

    public IEnumerable<Finding> Run(AssessmentContext context)
    {
        ArgumentNullException.ThrowIfNull(context);
        var products = context.Snapshot.ThirdPartyFirewalls;
        if (products is null || products.Value.IsEmpty) yield break;
        yield return new Finding
        {
            CheckId = Id, Title = "Another firewall product is registered", Severity = Severity.Informational,
            Evidence = [.. products.Value.Select(p => $"{p.DisplayName}: {(p.Enabled switch { true => "reported on", false => "reported off", _ => "state not recognised" })} (productState 0x{p.ProductState:X}; undocumented field, best-effort decoding).")],
            Impact = "Another product may filter traffic in addition to, or instead of, Windows Firewall. NetAuditor explains and changes Windows Firewall only.",
            RootCause = "Third-party security software is installed.",
            Remediation = "Check that the two products do not leave gaps between them; configure the other product with its own tools.",
        };
    }
}

/// <summary>CFG-11: Group Policy and MDM both configure the firewall.</summary>
public sealed class ManagementConflictCheck : ICheck
{
    public string Id => "CFG-11";
    public string Title => "Group Policy and MDM conflict";

    public IEnumerable<Finding> Run(AssessmentContext context)
    {
        ArgumentNullException.ThrowIfNull(context);
        if (!context.Management.Conflict) yield break;
        yield return new Finding
        {
            CheckId = Id, Title = "Group Policy and MDM both configure the firewall", Severity = Severity.Medium,
            Evidence = context.Management.Evidence,
            Impact = "Two central sources set the same settings; the effective result depends on which one wins and can change without notice.",
            RootCause = "The computer receives firewall policy from both Group Policy and MDM.",
            Remediation = "Ask the administrators to manage the firewall from one source.",
            Frameworks = [Cm5],
        };
    }
}
