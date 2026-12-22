using System.Text.Json;
using System.Text.Json.Serialization;

namespace NetAuditor.Core.Pipe;

/// <summary>
/// The complete set of pipe verbs. All are read-only queries; the protocol has no verb that
/// changes anything, by design. The server rejects any verb not listed here.
/// </summary>
public static class PipeVerbs
{
    public const string Status = "status";
    public const string Connections = "connections";
    public const string Top = "top";
    public const string Processes = "processes";
    public const string Coverage = "coverage";

    public static readonly IReadOnlySet<string> All = new HashSet<string>(StringComparer.Ordinal)
        { Status, Connections, Top, Processes, Coverage };
}

public sealed record PipeRequest(int Version, string Verb, Dictionary<string, string>? Args);

public sealed record PipeResponse(int Version, bool Ok, string? Error, JsonElement? Data);

public sealed record StatusInfo(
    string Product,
    int ProtocolVersion,
    DateTime CollectorStartedUtc,
    DateTime FirstDataUtc,
    long FlowsStored,
    int ActiveFlows,
    int TrackedProcesses,
    string DatabasePath,
    string SqliteVersion);

/// <summary>One flow as listed by <c>connections</c>. Hostname and service carry their basis.</summary>
public sealed record ConnectionRow(
    long FlowId,
    DateTime FirstSeenUtc,
    DateTime LastSeenUtc,
    int Pid,
    DateTime ProcessStartUtc,
    string? ProcessPath,
    string? Service,
    string Protocol,
    string Direction,
    string DirectionBasis,
    string LocalEndpoint,
    string RemoteEndpoint,
    string? Hostname,
    string HostnameSource,
    long BytesSent,
    long BytesReceived,
    bool Closed,
    // True: the program path came only from an ETW event and is not verified (see ProcessRow).
    bool PathUnverified = false);

public sealed record TopRow(string Key, long Flows, long BytesSent, long BytesReceived);

public sealed record ProcessRow(
    int Pid,
    DateTime StartUtc,
    DateTime? ExitUtc,
    string? Path,
    int ParentPid,
    string? UserSid,
    string? Services,
    string? Sha256,
    string? FileVersion,
    string? SignatureStatus,
    string? Publisher,
    DateTime FirstSeenUtc,
    // True: while the file was pinned, the same process instance still reported this path as its
    // image. That is a path match, not proof that this content is what runs. False or null: the
    // identity is only of the file found at that path (e.g. the process had already exited).
    bool? PathMatchesRunningProcess = null,
    // True: the path came only from an ETW event (any running program can write those) and could not
    // be read from the live process. Shown as unverified; its signature is not this process's identity.
    bool PathUnverified = false);

/// <summary>Health of one data source, as shown on the Coverage page.</summary>
public sealed record SourceHealthRow(string Source, string State, DateTime? LastEventUtc, long Events, long EventsLost, long Errors, string? Detail);

public sealed record CoverageInfo(
    DateTime ObservationStartUtc,
    TimeSpan CollectorUptime,
    IReadOnlyList<SourceHealthRow> Sources,
    IReadOnlyList<string> KnownBlindSpots);

public static class PipeJson
{
    public static readonly JsonSerializerOptions Options = new(JsonSerializerDefaults.Web)
    {
        Converters = { new JsonStringEnumConverter() },
        WriteIndented = false,
    };
}
