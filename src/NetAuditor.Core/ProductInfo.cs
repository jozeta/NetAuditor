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
}
