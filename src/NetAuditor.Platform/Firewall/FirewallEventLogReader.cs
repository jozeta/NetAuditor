using System.Diagnostics.Eventing.Reader;
using System.Globalization;
using System.Net;
using System.Runtime.InteropServices;
using NetAuditor.Core.Firewall;
using NetAuditor.Core.Usage;
using NetAuditor.Platform.Processes;

namespace NetAuditor.Platform.Firewall;

/// <summary>
/// Read-only Event Log queries. Event field values are logged by Windows but can contain
/// attacker-chosen text (rule names, paths); they are passed on as data only.
/// </summary>
public static partial class FirewallEventLogReader
{
    public const string FirewallLog = "Microsoft-Windows-Windows Firewall With Advanced Security/Firewall";

    /// <summary>Rule added/modified/deleted events (2097/2099/2052, and the older 2004/2005/2006) after a time.</summary>
    public static IReadOnlyList<FirewallLogEvent> ReadRuleEvents(DateTime afterUtc, int max = 5000)
    {
        string xpath = $"*[System[(EventID=2097 or EventID=2099 or EventID=2052 or EventID=2004 or EventID=2005 or EventID=2006) and TimeCreated[@SystemTime>'{Iso(afterUtc)}']]]";
        var result = new List<FirewallLogEvent>();
        using var reader = new EventLogReader(new EventLogQuery(FirewallLog, PathType.LogName, xpath));
        for (EventRecord? r = reader.ReadEvent(); r is not null && result.Count < max; r = reader.ReadEvent())
        {
            using (r)
            {
                var data = Fields(r);
                result.Add(new FirewallLogEvent(
                    r.TimeCreated?.ToUniversalTime() ?? DateTime.MinValue, r.Id, FirewallLogEvent.KindOf(r.Id),
                    data.GetValueOrDefault("RuleId"), data.GetValueOrDefault("RuleName"),
                    data.GetValueOrDefault("ModifyingUser"), data.GetValueOrDefault("ModifyingApplication")));
            }
        }
        return result;
    }

    /// <summary>
    /// Security events 5157 (connection blocked) and 5152 (packet dropped). They exist only if the
    /// matching audit subcategory is on; this method never turns it on. Needs administrator rights.
    /// In these events "Source" is the local end and "Destination" the remote end in both directions
    /// (documented; checked in the VM test plan).
    /// </summary>
    public static IReadOnlyList<BlockedEvent> ReadSecurityBlocks(DateTime afterUtc, DevicePathConverter paths, int max = 10_000)
    {
        ArgumentNullException.ThrowIfNull(paths);
        string xpath = $"*[System[(EventID=5157 or EventID=5152) and TimeCreated[@SystemTime>'{Iso(afterUtc)}']]]";
        var result = new List<BlockedEvent>();
        using var reader = new EventLogReader(new EventLogQuery("Security", PathType.LogName, xpath));
        for (EventRecord? r = reader.ReadEvent(); r is not null && result.Count < max; r = reader.ReadEvent())
        {
            using (r)
            {
                var d = Fields(r);
                RuleDirection? direction = d.GetValueOrDefault("Direction") switch
                {
                    "%%14592" => RuleDirection.Inbound,
                    "%%14593" => RuleDirection.Outbound,
                    _ => null,
                };
                string? app = d.GetValueOrDefault("Application");
                result.Add(new BlockedEvent
                {
                    TimeUtc = r.TimeCreated?.ToUniversalTime() ?? DateTime.MinValue,
                    Source = r.Id == 5157 ? BlockSource.Security5157 : BlockSource.Security5152,
                    Direction = direction,
                    Protocol = Int(d.GetValueOrDefault("Protocol")),
                    LocalAddress = Ip(d.GetValueOrDefault("SourceAddress")),
                    LocalPort = Int(d.GetValueOrDefault("SourcePort")),
                    RemoteAddress = Ip(d.GetValueOrDefault("DestAddress")),
                    RemotePort = Int(d.GetValueOrDefault("DestPort")),
                    AppPath = string.IsNullOrEmpty(app) ? null : paths.Convert(app),
                    FilterOrigin = d.GetValueOrDefault("FilterOrigin"),
                    Layer = d.GetValueOrDefault("LayerName"),
                });
            }
        }
        return result;
    }

    private static Dictionary<string, string?> Fields(EventRecord r)
    {
        var map = new Dictionary<string, string?>(StringComparer.Ordinal);
        try
        {
            var xml = System.Xml.Linq.XDocument.Parse(r.ToXml());
            foreach (var el in xml.Descendants().Where(e => e.Name.LocalName == "Data"))
                if (el.Attribute("Name")?.Value is { } name) map[name] = el.Value;
        }
        catch (System.Xml.XmlException) { }
        return map;
    }

    private static string Iso(DateTime utc) => DateTime.SpecifyKind(utc, DateTimeKind.Utc).ToString("yyyy-MM-ddTHH:mm:ss.fffZ", CultureInfo.InvariantCulture);
    private static int? Int(string? s) => int.TryParse(s, NumberStyles.Integer, CultureInfo.InvariantCulture, out int v) ? v : null;
    private static IPAddress? Ip(string? s) => IPAddress.TryParse(s, out var a) ? a : null;

    // ---- audit policy state (read only) -----------------------------------------------------

    public static readonly Guid FilteringPlatformPacketDrop = new("0CCE9225-69AE-11D9-BED3-505054503030");
    public static readonly Guid FilteringPlatformConnection = new("0CCE9226-69AE-11D9-BED3-505054503030");

    public readonly record struct AuditSetting(bool Success, bool Failure);

    /// <summary>Current audit setting of a subcategory (needs administrator rights). Never changes it.</summary>
    /// <exception cref="System.ComponentModel.Win32Exception">The query failed (e.g. access denied).</exception>
    public static unsafe AuditSetting QueryAudit(Guid subcategory)
    {
        AUDIT_POLICY_INFORMATION* info;
        if (!AuditQuerySystemPolicy(&subcategory, 1, &info)) throw new System.ComponentModel.Win32Exception(Marshal.GetLastPInvokeError());
        try { return new AuditSetting((info->AuditingInformation & 1) != 0, (info->AuditingInformation & 2) != 0); }
        finally { AuditFree(info); }
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct AUDIT_POLICY_INFORMATION { public Guid AuditSubCategoryGuid; public uint AuditingInformation; public Guid AuditCategoryGuid; }

    [LibraryImport("advapi32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.U1)]
    private static unsafe partial bool AuditQuerySystemPolicy(Guid* subCategoryGuids, uint count, AUDIT_POLICY_INFORMATION** policy);

    [LibraryImport("advapi32.dll")]
    private static unsafe partial void AuditFree(void* buffer);
}
