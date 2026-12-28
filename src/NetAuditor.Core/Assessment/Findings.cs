using System.Collections.Immutable;
using System.Net;
using NetAuditor.Core.Firewall;

namespace NetAuditor.Core.Assessment;

public enum Severity { Informational = 0, Low = 1, Medium = 2, High = 3, Critical = 4 }

/// <summary>The groups the specification sorts findings into. A finding may be in several.</summary>
[Flags]
public enum FindingGroups { None = 0, Dangerous = 1, Redundant = 2, Unused = 4, Broken = 8 }

/// <summary>How sure a finding is: evaluated from configuration, or a possibility that could not be decided.</summary>
public enum Confidence { Evaluated, Unknown }

/// <summary>A framework reference. Identifiers come from docs/framework-mappings.md, never from memory.</summary>
public sealed record FrameworkRef(string Framework, string Version, string Id, string Title);

public sealed record Finding
{
    public required string CheckId { get; init; }
    public required string Title { get; init; }
    public required Severity Severity { get; init; }
    public FindingGroups Groups { get; init; }
    public Confidence Confidence { get; init; } = Confidence.Evaluated;
    /// <summary>Facts that show the problem, each one checkable by the user.</summary>
    public ImmutableArray<string> Evidence { get; init; } = [];
    public required string Impact { get; init; }
    public required string RootCause { get; init; }
    public required string Remediation { get; init; }
    public ImmutableArray<string> RuleIds { get; init; } = [];
    public ImmutableArray<FrameworkRef> Frameworks { get; init; } = [];
}

/// <summary>A program file's state, supplied by Platform (Core makes no system calls). Null fields are unknown.</summary>
public sealed record FileFacts(bool? Exists, bool? UserWritable, FileSignature Signature, string? SignatureDetail);

public enum FileSignature { Unknown, Valid, NotSigned, Invalid }

/// <summary>Looks up facts about a program path (as stored in a rule, before normalisation).</summary>
public interface IFileFacts
{
    FileFacts? Lookup(string path);
}

/// <summary>A listening socket, as seen in the socket tables.</summary>
public sealed record ListeningEndpoint(int Protocol, int Port, IPAddress LocalAddress, int Pid, string? ProgramPath, string? ServiceName)
{
    /// <inheritdoc cref="FlowQuery.HostedServices"/>
    public IReadOnlyCollection<string> HostedServices { get; init; } = [];
}

/// <summary>Everything a check may read. All of it is already collected; checks make no system calls.</summary>
public sealed class AssessmentContext
{
    private readonly Lazy<ImmutableArray<RuleRelation>> _relations;

    public AssessmentContext(FirewallSnapshot snapshot, Func<string, string?> environment, IFileFacts? files = null,
        IReadOnlyList<ListeningEndpoint>? listeners = null, IReadOnlyDictionary<string, NetAuditor.Core.Usage.UsageClassification>? usage = null)
    {
        Usage = usage;
        Snapshot = snapshot ?? throw new ArgumentNullException(nameof(snapshot));
        Environment = environment ?? throw new ArgumentNullException(nameof(environment));
        Files = files;
        Listeners = listeners;
        Management = ManagementDetector.Detect(snapshot);
        _relations = new(() => RuleSetAnalyzer.Analyze([.. snapshot.Rules.Where(r => !Planning.RuleDraft.IsTemporary(r))], environment));
    }

    public FirewallSnapshot Snapshot { get; }
    public Func<string, string?> Environment { get; }
    public IFileFacts? Files { get; }
    /// <summary>Null when the socket tables were not read.</summary>
    public IReadOnlyList<ListeningEndpoint>? Listeners { get; }
    public ManagementState Management { get; }
    /// <summary>Rule usage from the collector, by rule ID. Null when no usage history is available.</summary>
    public IReadOnlyDictionary<string, NetAuditor.Core.Usage.UsageClassification>? Usage { get; }
    public ImmutableArray<RuleRelation> Relations => _relations.Value;

    /// <summary>Profiles of the networks currently connected; all three if unknown.</summary>
    public FirewallProfiles ActiveProfiles =>
        Snapshot.Connections.IsDefaultOrEmpty ? FirewallProfiles.All : Snapshot.Connections.Aggregate(FirewallProfiles.None, (a, c) => a | c.Profile);

    /// <summary>Enabled rules that Windows actually applies (merge setting and enforcement status respected).</summary>
    public IEnumerable<FirewallRule> EffectiveRules => Snapshot.Rules.Where(r =>
        r.Enabled && !r.IsReportedNotEnforced
        && !(r.Origin.IsLocal() && Snapshot.Profiles.Where(p => (p.Profile & r.Profiles) != 0).ToList() is { Count: > 0 } known && known.All(p => !p.EffectiveAllowLocalRules)));
}

/// <summary>One small, independently tested check.</summary>
public interface ICheck
{
    string Id { get; }
    string Title { get; }
    IEnumerable<Finding> Run(AssessmentContext context);
}
