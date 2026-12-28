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
    public const string RuleUsage = "rule-usage";
    public const string RuleChanges = "rule-changes";
    public const string RuleTraffic = "rule-traffic";
    /// <summary>Per-program totals of the traffic credited to one rule.</summary>
    public const string RuleApps = "rule-apps";
    public const string Blocked = "blocked";
    public const string Exposure = "exposure";
    /// <summary>
    /// The assessment. Without arguments it answers at once, with FileChecksPending while program files are still being
    /// checked; with wait=1 it answers when it is complete.
    /// </summary>
    public const string Assessment = "assessment";
    public const string Rules = "rules";
    public const string NewSince = "new-since";
    public const string Traffic = "traffic";
    /// <summary>Replays a rule draft over the recorded history and compares it with the current rules. Changes nothing.</summary>
    public const string DraftCheck = "draft-check";
    /// <summary>Steps 1–4 of the ruleset builder: observation coverage, applications, essentials, existing-rule advice, route. Read-only.</summary>
    public const string RulesetContext = "ruleset-context";
    /// <summary>Generated rules for the approved applications (arg "apps": JSON list of application keys). Read-only.</summary>
    public const string RulesetGenerate = "ruleset-generate";
    /// <summary>Step 5: replays history against the planned configuration (arg "selection": JSON). Read-only.</summary>
    public const string RulesetSimulate = "ruleset-simulate";
    /// <summary>A compact snapshot of rules, defaults and program identities, with rule usage, for the drift check. Read-only.</summary>
    public const string DriftState = "drift-state";
    /// <summary>Checks package A of an administrator's package against this device's effective rules (arg "package": JSON). Read-only.</summary>
    public const string PackageVerify = "package-verify";
    /// <summary>Rules builder: every app with recorded connections, split into internet and local network, by subnet. Read-only.</summary>
    public const string BuilderContext = "builder-context";
    /// <summary>Rules builder: replays history against a plan of builder rules (arg "plan": JSON). Read-only.</summary>
    public const string BuilderSimulate = "builder-simulate";

    /// <summary>Programs with an allow rule whose file changed in a way a signed update does not. Read-only.</summary>
    public const string ProgramChanges = "program-changes";
    /// <summary>Local rules worth disabling, with reasons. Read-only.</summary>
    public const string Cleanup = "cleanup";

    public static readonly IReadOnlySet<string> All = new HashSet<string>(StringComparer.Ordinal)
        { Status, Connections, Top, Processes, Coverage, RuleUsage, RuleChanges, RuleTraffic, RuleApps, Blocked, Exposure, Assessment, Rules, NewSince, Traffic, DraftCheck,
          RulesetContext, RulesetGenerate, RulesetSimulate, DriftState, PackageVerify, BuilderContext, BuilderSimulate, ProgramChanges, Cleanup };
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
    bool PathUnverified = false,
    // Network profile the flow was evaluated under (null = not known) and the outcome of that evaluation.
    string? Profile = null,
    string? RuleOutcome = null,
    // Display names of the rules credited for the flow, with the credit kind, e.g. "Chrome (Sole)".
    IReadOnlyList<string>? Rules = null,
    // Signature of the program file at its path (see ProcessRow for what that does and does not prove).
    string? SignatureStatus = null,
    string? Publisher = null,
    string? UserSid = null,
    // False: which services the process hosted could not be read, so an empty Service is not "no service". Null: not recorded.
    bool? ServiceKnown = null);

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

/// <summary>Usage of one rule (its current version) over its observation period, with the classification.</summary>
public sealed record RuleUsageRow(
    string RuleId,
    string DisplayName,
    string Direction,
    string Action,
    bool Enabled,
    string Origin,
    string Class,
    string Period,
    string ScopeUse,
    IReadOnlyList<string> Reasons,
    bool DisableSuggested,
    string? Advice,
    string? RareEventWarning,
    DateTime VersionSinceUtc,
    DateTime? FirstUseUtc,
    DateTime? LastUseUtc,
    long SoleFlows,
    long SharedFlows,
    long PossibleFlows,
    long Bytes,
    int ActiveDays,
    IReadOnlyList<string> Applications,
    IReadOnlyList<string> RemoteAddresses,
    IReadOnlyList<int> Ports,
    IReadOnlyList<string> CoMatched,
    bool DetailTruncated);

/// <summary>A rule change found by comparing snapshots. The responsible process is shown only when Windows logged it.</summary>
public sealed record RuleChangeRow(
    DateTime DetectedUtc,
    DateTime WindowStartUtc,
    string Kind,
    string RuleId,
    string DisplayName,
    string Description,
    IReadOnlyList<string> ChangedFields,
    string? ResponsibleApplication,
    string? ResponsibleUser,
    int? ResponsibleEventId,
    DateTime? ResponsibleTimeUtc);

/// <summary>A connection evaluated against a rule (rule-traffic: from a rule to the traffic that matched it).</summary>
public sealed record RuleTrafficRow(
    long FlowId,
    DateTime FirstSeenUtc,
    string? ProcessPath,
    string? Service,
    string Protocol,
    string Direction,
    string LocalEndpoint,
    string RemoteEndpoint,
    string? Hostname,
    string Credit,
    string? Profile,
    long BytesSent,
    long BytesReceived,
    // True: the program path came only from an ETW event and is not verified (see ProcessRow).
    bool PathUnverified = false);

/// <summary>
/// One program's use of a rule: totals over every connection credited to the rule in the period.
/// Verified and event-only (unverified) paths are separate rows. Credit: Sole = this rule alone allowed it;
/// Shared = other rules allowed it too; Possible = it would have, if an undecidable condition held.
/// </summary>
public sealed record RuleAppRow(
    string? ProcessPath,
    bool PathUnverified,
    string? Services,
    long Connections,
    long Sole,
    long Shared,
    long Possible,
    long BytesSent,
    long BytesReceived,
    DateTime FirstSeenUtc,
    DateTime LastSeenUtc,
    int Destinations,
    IReadOnlyList<int> RemotePorts);

public sealed record BlockedRow(
    DateTime TimeUtc,
    string Source,
    string? Direction,
    int? Protocol,
    string? LocalEndpoint,
    string? RemoteEndpoint,
    string? AppPath,
    string? FilterName,
    string? FilterOrigin,
    string? Layer,
    string Basis,
    IReadOnlyList<string> RuleIds,
    IReadOnlyList<string> EvaluatedRuleIds,
    string Explanation,
    string? Profile);

public sealed record ExposureItem(
    string Protocol,
    int Port,
    string LocalAddress,
    int Pid,
    string? Program,
    string? Service,
    string Profile,
    string Decision,
    string Basis,
    IReadOnlyList<string> RuleIds,
    IReadOnlyList<string> Reasons);

public sealed record ExposureInfo(DateTime? RulesReadUtc, DateTime? ListenersReadUtc, string ActiveProfiles, IReadOnlyList<ExposureItem> Rows);

/// <summary>A finding as the Assessment page shows it.</summary>
public sealed record FindingRow(
    string CheckId,
    string Title,
    string Severity,
    IReadOnlyList<string> Groups,
    string Confidence,
    IReadOnlyList<string> Evidence,
    string Impact,
    string RootCause,
    string Remediation,
    IReadOnlyList<string> RuleIds,
    IReadOnlyList<string> Frameworks);

public sealed record ProfileStateRow(string Profile, string Enabled, string DefaultInbound, string DefaultOutbound, bool Active);

/// <summary>The assessment the collector computed from its own (elevated) firewall read.</summary>
public sealed record AssessmentInfo(
    DateTime GeneratedUtc,
    DateTime RulesReadUtc,
    int Score,
    IReadOnlyList<string> ScoreCalculation,
    string Management,
    IReadOnlyList<string> ManagementEvidence,
    IReadOnlyList<ProfileStateRow> Profiles,
    IReadOnlyList<FindingRow> Findings,
    IReadOnlyList<string> CheckErrors,
    IReadOnlyList<string> SourceProblems,
    bool Incomplete,
    // True: the configuration checks are done, and the checks that open program files are still running (see PipeVerbs.Assessment).
    bool FileChecksPending = false);

/// <summary>One effective rule for the Firewall rules page: what it allows, how narrowly, and how it was used.</summary>
public sealed record RuleRow(
    string Id,
    string DisplayName,
    string? Group,
    string Direction,
    string Action,
    bool Enabled,
    string Origin,
    string Profiles,
    string? Program,
    string? Service,
    string? Package,
    string Protocol,
    string LocalPorts,
    string RemotePorts,
    string RemoteAddresses,
    string Binding,
    string BindingSummary,
    IReadOnlyList<string> BindingReasons,
    string UsageClass,
    DateTime? LastUseUtc,
    long Flows,
    IReadOnlyList<string> Applications,
    IReadOnlyList<string> Tags,
    IReadOnlyList<string> FindingIds);

/// <param name="PathUnverified">
/// For programs: the path came only from an event (or is unknown) and is listed apart from verified
/// paths, so a forged path never merges with a real one.
/// </param>
public sealed record NewItem(string Name, DateTime FirstSeenUtc, long Flows, bool PathUnverified = false);

/// <summary>
/// Applications and destinations first seen after a time (Overview: "new since your last visit").
/// Destinations are remote addresses (with the last hostname seen for them): a hostname is
/// self-reported by DNS events and never hides a new address.
/// </summary>
/// <param name="Truncated">More items exist than were returned: a "first seen" check on these lists is incomplete.</param>
public sealed record NewSinceInfo(DateTime SinceUtc, IReadOnlyList<NewItem> Applications, IReadOnlyList<NewItem> Destinations, bool Truncated = false);

/// <summary>Traffic per hour, from the hourly summary (bytes are attributed to the hour they were counted in).</summary>
public sealed record TrafficPoint(DateTime HourUtc, long Flows, long BytesSent, long BytesReceived);

/// <summary>Result of <c>draft-check</c>: what a draft would have matched, how it relates to existing rules, and the profile settings it depends on.</summary>
public sealed record DraftCheckResult(
    int Days,
    Planning.DraftPreview Preview,
    List<Planning.DraftRelation> Relations,
    List<Firewall.FirewallProfileSettings> Profiles,
    DateTime RulesReadUtc);

/// <summary>Step 1: how much has been observed. The recommendation is at least 14 days, with restarts and an update cycle.</summary>
public sealed record BaselineCoverage(
    DateTime? ObservationStartUtc,
    double DaysObserved,
    int CollectorStarts,
    List<string> ProfilesSeen,
    DateTime? WindowsUpdateSeenUtc,
    long Connections,
    List<string> ProgramsSeen)
{
    public const int RecommendedDays = 14;
}

/// <summary>Result of <c>ruleset-context</c>: everything steps 1–4 and the route choice need.</summary>
public sealed record RulesetContextInfo(
    BaselineCoverage Coverage,
    List<Ruleset.ApplicationSummary> Applications,
    bool ApplicationsTruncated,
    List<Ruleset.EssentialStatus> Essentials,
    List<Ruleset.ExistingRuleRecommendation> Existing,
    string AdminChangeList,
    Ruleset.RouteChoice Route,
    string Management,
    List<Firewall.FirewallProfileSettings> Profiles,
    bool DomainJoined,
    /// <summary>Rules the ruleset builder created that exist now, as drafts (to update or remove them, never to duplicate).</summary>
    List<Planning.RuleDraft> RulesetRules,
    DateTime RulesReadUtc,
    List<string> Problems);

public sealed record RulesetGenerateResult(List<Ruleset.GeneratedRule> Rules, List<Ruleset.GenerationProblem> Problems);

/// <summary>The rules builder's starting point: the apps, today's profile settings and how far back the history goes.</summary>
public sealed record BuilderContextInfo(
    int Days,
    List<Builder.BuilderApp> Apps,
    bool AppsTruncated,
    List<Firewall.FirewallProfileSettings> Profiles,
    DateTime RulesReadUtc,
    List<Builder.BuilderExistingRule> ExistingRules,
    bool ExistingRulesTruncated)
{
    /// <summary>Most existing rules sent to the app (busiest first), to keep the response bounded.</summary>
    public const int MaxExistingRules = 1500;
}

public sealed record RulesetSimulateResult(int Days, Ruleset.SimulationResult Simulation, List<string> Notes);

public sealed record DriftStateInfo(Ruleset.DriftBaseline Current, List<Ruleset.RuleUseFacts> Usage);

/// <summary>What <c>package-verify</c> needs: the planned rules of package A and which of them are the management channel.</summary>
public sealed record PackageVerifyRequest(List<Planning.RuleDraft> Rules, List<string> ChannelRuleIds);

