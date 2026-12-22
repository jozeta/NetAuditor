using System.Collections.Immutable;

namespace NetAuditor.Core.Assessment;

/// <summary>
/// Framework identifiers, copied from docs/framework-mappings.md (researched and verified
/// 2026-12-22). Edit that document first, with its source, then this file.
/// </summary>
public static class Frameworks
{
    public const string CisBenchmark = "CIS Microsoft Windows 11 Enterprise Benchmark";
    public const string CisBenchmarkVersion = "5.1.1";
    public const string CisControls = "CIS Critical Security Controls";
    public const string CisControlsVersion = "8.1";
    public const string Nist = "NIST SP 800-53";
    public const string NistVersion = "Rev. 5 (5.2.0)";
    public const string Attack = "MITRE ATT&CK Enterprise";
    public const string AttackVersion = "20.1";

    public static FrameworkRef Cis(string id, string title) => new(CisBenchmark, CisBenchmarkVersion, id, title);
    public static FrameworkRef Csc(string id, string title) => new(CisControls, CisControlsVersion, id, title);
    public static FrameworkRef Sp(string id, string title) => new(Nist, NistVersion, id, title);
    public static FrameworkRef Att(string id, string title) => new(Attack, AttackVersion, id, title);

    public static readonly FrameworkRef Csc45 = Csc("4.5", "Implement and Manage a Firewall on End-User Devices");
    public static readonly FrameworkRef Sc7 = Sp("SC-7", "Boundary Protection");
    public static readonly FrameworkRef Sc7_5 = Sp("SC-7(5)", "Deny by Default — Allow by Exception");
    public static readonly FrameworkRef Sc7_12 = Sp("SC-7(12)", "Host-based Protection");
    public static readonly FrameworkRef Cm5 = Sp("CM-5", "Access Restrictions for Change");
    public static readonly FrameworkRef Cm7 = Sp("CM-7", "Least Functionality");
    public static readonly FrameworkRef Cm7_1 = Sp("CM-7(1)", "Periodic Review");
    public static readonly FrameworkRef T1686_003 = Att("T1686.003", "Disable or Modify System Firewall: Windows Host Firewall");
    public static readonly FrameworkRef T1190 = Att("T1190", "Exploit Public-Facing Application");
    public static readonly FrameworkRef T1210 = Att("T1210", "Exploitation of Remote Services");
    public static readonly FrameworkRef T1133 = Att("T1133", "External Remote Services");

    /// <summary>CIS benchmark item per profile: Domain 9.1.x, Private 9.2.x, Public 9.3.x.</summary>
    public static ImmutableArray<FrameworkRef> CisPerProfile(Firewall.FirewallProfiles profile, string domain, string @private, string @public, string title) =>
        [Cis(profile switch { Firewall.FirewallProfiles.Domain => domain, Firewall.FirewallProfiles.Private => @private, _ => @public },
            title.Replace("<Profile>", profile.ToString(), StringComparison.Ordinal))];
}
