namespace NetAuditor.Core;

/// <summary>
/// Single source of truth for the product name and every identifier derived from it.
/// Rename the product here and nowhere else.
/// </summary>
public static class ProductInfo
{
    public const string Name = "NetAuditor";

    /// <summary>Windows service name of the collector.</summary>
    public const string CollectorServiceName = Name + "Collector";

    /// <summary>Protocol version of the read-only pipe. Bump on any breaking contract change.</summary>
    public const int PipeProtocolVersion = 1;

    /// <summary>Named pipe the collector serves (without the \\.\pipe\ prefix).</summary>
    public static string PipeName => $"{Name}.v{PipeProtocolVersion}";

    /// <summary>Real-time ETW session name owned by the collector.</summary>
    public const string EtwSessionName = Name + "-Collector";

    /// <summary>Firewall rule group for rules this product creates (used from Phase 6).</summary>
    public const string FirewallRuleGroup = Name;

    /// <summary>%ProgramData%\NetAuditor: database and backups. ACL restricted to SYSTEM and Administrators.</summary>
    public static string DataDirectory =>
        Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData), Name);

    /// <summary>Firewall backups RuleHelper made before each change. Administrators only.</summary>
    public static string BackupsDirectory => Path.Combine(DataDirectory, "backups");

    /// <summary>Scripts RuleHelper runs. Administrators only, so nobody can swap one between review and run.</summary>
    public static string ScriptsDirectory => Path.Combine(DataDirectory, "scripts");

    /// <summary>Change records (history and undo). Administrators write; users read, so the app can show them.</summary>
    public static string ChangesDirectory => Path.Combine(DataDirectory, "changes");

    /// <summary>File name of RuleHelper next to the app.</summary>
    public const string RuleHelperFileName = Name + ".RuleHelper.exe";

    /// <summary>Environment variable that must be "1" before a development build may write to the firewall.</summary>
    public const string AllowFirewallWritesVariable = "NETAUDITOR_ALLOW_FIREWALL_WRITES";
}
