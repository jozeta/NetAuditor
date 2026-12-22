using NetAuditor.Core;

namespace NetAuditor.Collector;

/// <summary>Configuration (section "Collector" in appsettings.json or command-line overrides).</summary>
public sealed class CollectorOptions
{
    public string DatabasePath { get; set; } = Path.Combine(ProductInfo.DataDirectory, "history.db");

    /// <summary>Apply the SYSTEM+Administrators ACL to the database directory. Only development tests disable it.</summary>
    public bool SecureDataDirectory { get; set; } = true;

    /// <summary>Set at startup when the configured data directory could not be used as is. Logged and shown on Coverage.</summary>
    public string? DataDirectoryWarning { get; set; }

    /// <summary>
    /// SID of the (non-elevated) user allowed to query the pipe, normally the user who installed the
    /// app. Empty in console mode means the current user; empty in service mode means administrators only.
    /// </summary>
    public string? AllowedUserSid { get; set; }

    public string PipeName { get; set; } = ProductInfo.PipeName;

    public int FlushIntervalSeconds { get; set; } = 5;
    public int ReconcileIntervalSeconds { get; set; } = 60;
    public int UdpIdleTimeoutSeconds { get; set; } = 120;
    public int DetailRetentionDays { get; set; } = 30;
    public int SummaryRetentionMonths { get; set; } = 12;

    /// <summary>Events queued between the ETW thread and the collector loop. Beyond this, events are dropped and counted.</summary>
    public int EventQueueCapacity { get; set; } = 200_000;
}
