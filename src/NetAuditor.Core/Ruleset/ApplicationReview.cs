using System.Globalization;
using System.Net;
using NetAuditor.Core.Firewall;
using NetAuditor.Core.Planning;
using NetAuditor.Core.Views;

namespace NetAuditor.Core.Ruleset;

/// <summary>What the user decided for one application in step 2. Nothing is pre-approved.</summary>
public enum AppDecision { Undecided, Allow, DoNotAllow, Later }

/// <summary>One destination of an application, from the recorded history.</summary>
public sealed record AppDestination(string Protocol, string? Address, int? Port, string? Hostname, long Connections);

/// <summary>Signature facts about a program file, as the collector recorded them.</summary>
public sealed record AppIdentity(string? Publisher, string? SignatureStatus);

/// <summary>
/// One application or service, listed once for review (prompt §8 step 2): what it is, where it
/// connected and why it may need a closer look. Event-only paths are separate applications.
/// </summary>
public sealed record ApplicationSummary
{
    /// <summary>Stable key: program (lower case), service, package, and whether the path is unverified.</summary>
    public required string Key { get; init; }
    public string? Program { get; init; }
    public bool PathUnverified { get; init; }
    public string? Service { get; init; }
    public string? PackageSid { get; init; }
    public string? Publisher { get; init; }
    public string? SignatureStatus { get; init; }
    public long Connections { get; init; }
    public long Outbound { get; init; }
    public long Inbound { get; init; }
    public DateTime? FirstSeenUtc { get; init; }
    public DateTime? LastSeenUtc { get; init; }
    public int DistinctAddresses { get; init; }
    public List<int> RemotePorts { get; init; } = [];
    public List<int> LocalPorts { get; init; } = [];
    public List<AppDestination> Destinations { get; init; } = [];
    public List<string> Concerns { get; init; } = [];
    /// <summary>Higher = review first.</summary>
    public int ReviewPriority { get; init; }

    public string Label =>
        (Program is null ? "(unknown program)" : Path.GetFileName(Program))
        + (Service is { Length: > 0 } s ? $" ({s})" : "")
        + (PathUnverified ? " [unverified path]" : "");
}

public static class ApplicationReview
{
    public const int MaxDestinations = 20;

    public static string KeyOf(string? program, string? service, string? packageSid, bool pathUnverified) =>
        string.Join('|', (program ?? "").ToLowerInvariant(), (service ?? "").ToLowerInvariant(), packageSid ?? "", pathUnverified ? "unverified" : "verified");

    public static string KeyOf(HistoryFlow f) => KeyOf(f.Program, f.Service, f.PackageSid, f.PathUnverified || f.Program is null);

    /// <summary>
    /// Groups the recorded connections per application, most worrying first: unverified or unknown
    /// programs, unsigned files, user-writable paths, script hosts, unusual ports and inbound use.
    /// </summary>
    public static List<ApplicationSummary> Build(IEnumerable<HistoryFlow> flows, Func<string, AppIdentity?> identity)
    {
        ArgumentNullException.ThrowIfNull(flows);
        ArgumentNullException.ThrowIfNull(identity);
        var result = new List<ApplicationSummary>();
        foreach (var group in flows.GroupBy(KeyOf, StringComparer.Ordinal))
        {
            var first = group.First();
            bool unverified = first.PathUnverified || first.Program is null;
            var id = first.Program is null || unverified ? null : identity(first.Program);
            long outbound = group.Where(f => f.Direction == RuleDirection.Outbound).Sum(f => f.Count);
            long inbound = group.Where(f => f.Direction == RuleDirection.Inbound).Sum(f => f.Count);
            var remotePorts = group.Where(f => f.Direction == RuleDirection.Outbound && f.RemotePort is > 0).Select(f => f.RemotePort!.Value).Distinct().Order().ToList();
            var localPorts = group.Where(f => f.Direction == RuleDirection.Inbound && f.LocalPort is > 0).Select(f => f.LocalPort!.Value).Distinct().Order().ToList();
            var destinations = group.Where(f => f.Direction == RuleDirection.Outbound)
                .GroupBy(f => (f.Protocol, Address: f.RemoteAddress?.ToString(), f.RemotePort))
                .Select(g => new AppDestination(ProtocolName(g.Key.Protocol), g.Key.Address, g.Key.RemotePort,
                    g.Select(f => f.Hostname).FirstOrDefault(h => !string.IsNullOrEmpty(h)), g.Sum(f => f.Count)))
                .OrderByDescending(d => d.Connections).Take(MaxDestinations).ToList();

            var concerns = new List<string>();
            int priority = 0;
            void Concern(int weight, string text) { concerns.Add(text); priority += weight; }
            if (first.Program is null) Concern(60, "The program is not known: a rule cannot be tied to it.");
            else if (unverified) Concern(50, "The path is known only from an event and was not verified; any program could have reported it.");
            if (id?.SignatureStatus is "NotSigned" or "Invalid")
                Concern(30, $"The file is not validly signed (status \"{id.SignatureStatus}\"). Check that you know where it came from.");
            if (ReviewHighlighter.IsUsuallyUserWritable(first.Program))
                Concern(30, "The program is in a folder users can write to, so another program could replace it.");
            if (RuleDraftValidator.IsScriptHost(first.Program))
                Concern(30, "A script host or interpreter: an allow rule for it allows every script it runs.");
            var unusual = remotePorts.Where(p => !ReviewHighlighter.CommonPorts.Contains(p)).Take(5).ToList();
            if (unusual.Count > 0)
                Concern(10, "Uncommon remote ports: " + string.Join(", ", unusual.Select(p => p.ToString(CultureInfo.InvariantCulture))) + ".");
            if (inbound > 0)
                Concern(10, $"Accepted inbound connections on local port(s) {string.Join(", ", localPorts.Take(5).Select(p => p.ToString(CultureInfo.InvariantCulture)))}. Inbound needs its own review on the Exposure page.");

            result.Add(new ApplicationSummary
            {
                Key = group.Key, Program = first.Program, PathUnverified = unverified, Service = first.Service,
                PackageSid = string.IsNullOrEmpty(first.PackageSid) ? null : first.PackageSid,
                Publisher = id?.Publisher, SignatureStatus = id?.SignatureStatus,
                Connections = outbound + inbound, Outbound = outbound, Inbound = inbound,
                FirstSeenUtc = group.Min(f => f.FirstSeenUtc), LastSeenUtc = group.Max(f => f.LastSeenUtc),
                DistinctAddresses = group.Select(f => f.RemoteAddress).OfType<IPAddress>().Distinct().Count(),
                RemotePorts = remotePorts, LocalPorts = localPorts, Destinations = destinations, Concerns = concerns, ReviewPriority = priority,
            });
        }
        return [.. result.OrderByDescending(a => a.ReviewPriority).ThenByDescending(a => a.Connections).ThenBy(a => a.Key, StringComparer.Ordinal)];
    }

    internal static string ProtocolName(int protocol) => protocol switch
    {
        6 => "TCP", 17 => "UDP", 1 => "ICMPv4", 58 => "ICMPv6", _ => protocol.ToString(CultureInfo.InvariantCulture),
    };
}
