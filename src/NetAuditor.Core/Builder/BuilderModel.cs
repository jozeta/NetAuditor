using System.Collections.Immutable;
using NetAuditor.Core.Firewall;

namespace NetAuditor.Core.Builder;

/// <summary>Where a rules-builder rule applies.</summary>
public enum BuilderScope
{
    /// <summary>Any remote address.</summary>
    Everywhere,
    /// <summary>Public addresses only (<see cref="BuilderPlanner.InternetRanges"/>).</summary>
    Internet,
    /// <summary>Private, link-local, CGNAT and multicast addresses (<see cref="BuilderPlanner.LocalNetworkRanges"/>).</summary>
    LocalNetwork,
    /// <summary>The listed addresses, ranges or subnets.</summary>
    Destinations,
}

/// <summary>
/// One rule as the user builds it in the rules builder: an app (or every app, for block rules), allow or block,
/// and where. <see cref="BuilderPlanner.ToDrafts"/> turns it into narrow firewall rules; nothing is applied by
/// building it.
/// </summary>
public sealed record BuilderRule
{
    /// <summary>32 lowercase hex characters (<see cref="Planning.RuleDraft.NewId"/>). Names the firewall rule it becomes.</summary>
    public required string Id { get; init; }
    /// <summary>The app this rule was built for (<see cref="Ruleset.ApplicationReview.KeyOf(string?, string?, string?, bool)"/>), if any.</summary>
    public string? AppKey { get; init; }
    public string? Program { get; init; }
    public string? Service { get; init; }
    public string? PackageSid { get; init; }
    /// <summary>The path is known only from an event, so the rule may bind to a path another program reported.</summary>
    public bool PathUnverified { get; init; }
    /// <summary>Short name for lists, e.g. "chrome.exe" or "svchost.exe (Dnscache)".</summary>
    public string AppLabel { get; init; } = "";

    public RuleAction Action { get; init; } = RuleAction.Allow;
    public RuleDirection Direction { get; init; } = RuleDirection.Outbound;
    public BuilderScope Scope { get; init; } = BuilderScope.Everywhere;
    /// <summary>Addresses, ranges or subnets, used when <see cref="Scope"/> is <see cref="BuilderScope.Destinations"/>.</summary>
    public ImmutableArray<string> Destinations { get; init; } = [];
    /// <summary>"Any", "TCP" or "UDP". With ports and "Any", one rule is made for each of TCP and UDP.</summary>
    public string Protocol { get; init; } = "Any";
    /// <summary>Remote ports for outbound rules, local ports for inbound rules. Empty means any.</summary>
    public ImmutableArray<string> Ports { get; init; } = [];
    public FirewallProfiles Profiles { get; init; } = FirewallProfiles.All;
    /// <summary>A switched-off rule stays in the list but has no effect and is not exported.</summary>
    public bool Enabled { get; init; } = true;
    public string? Note { get; init; }
}

/// <summary>Everything the user has built: the rules and the default actions to switch to Block.</summary>
public sealed record BuilderPlan
{
    public ImmutableArray<BuilderRule> Rules { get; init; } = [];
    /// <summary>Profiles whose default outbound action becomes Block (default deny).</summary>
    public FirewallProfiles DefaultDenyOutbound { get; init; }
    /// <summary>Profiles whose default inbound action becomes Block. An inbound Allow is never planned.</summary>
    public FirewallProfiles DefaultDenyInbound { get; init; }
    /// <summary>
    /// IDs of existing local rules the plan turns off. The export disables them (it never deletes a rule) and its
    /// -Remove enables them again; rules from Group Policy or MDM are not affected.
    /// </summary>
    public ImmutableArray<string> TurnOffRuleIds { get; init; } = [];
}

/// <summary>An enabled rule that exists today, with what it decided in the recorded history.</summary>
/// <param name="CanTurnOff">Local rule: the plan may turn it off. Group Policy and MDM rules are shown but cannot be.</param>
/// <param name="CreatedByApp">Created by this app (its rule group).</param>
/// <param name="DecidesToday">Recorded connections this rule decides today (Evaluated).</param>
/// <param name="MatchesToday">Recorded connections it matches today, including those another rule decides.</param>
/// <param name="AppKeys">The apps whose connections it matches (at most <see cref="BuilderReplay.MaxAppsPerRule"/>).</param>
public sealed record BuilderExistingRule(
    string Id, string DisplayName, string Summary, RuleAction Action, RuleDirection Direction, string? Program, string? Service,
    RuleOrigin Origin, bool CanTurnOff, bool CreatedByApp, long DecidesToday, long MatchesToday, List<string> AppKeys);

/// <summary>Observed traffic of one app to one subnet (IPv4 /24, IPv6 /64), in one direction.</summary>
public sealed record BuilderSubnet(
    string Network, BuilderScope Scope, RuleDirection Direction, long Connections, List<int> Ports, List<string> Hostnames);

/// <summary>One app in the rules builder's list, with its traffic split into internet and local network.</summary>
public sealed record BuilderApp
{
    public required string Key { get; init; }
    public required string Label { get; init; }
    public string? Program { get; init; }
    public string? Service { get; init; }
    public string? PackageSid { get; init; }
    public bool PathUnverified { get; init; }
    public string? Publisher { get; init; }
    public string? SignatureStatus { get; init; }
    public long Connections { get; init; }
    public long Outbound { get; init; }
    public long Inbound { get; init; }
    public long InternetConnections { get; init; }
    public long LocalConnections { get; init; }
    /// <summary>Loopback traffic: Windows Firewall does not filter it, so no rule changes it.</summary>
    public long ThisComputerConnections { get; init; }
    public DateTime? FirstSeenUtc { get; init; }
    public DateTime? LastSeenUtc { get; init; }
    public List<int> RemotePorts { get; init; } = [];
    public List<int> LocalPorts { get; init; } = [];
    /// <summary>Busiest first, at most <see cref="BuilderInventory.MaxSubnets"/>.</summary>
    public List<BuilderSubnet> Subnets { get; init; } = [];
    /// <summary>Why the app deserves a closer look (unsigned, user-writable folder, script host…).</summary>
    public List<string> Concerns { get; init; } = [];
}

/// <summary>Allowed, blocked and undecided connections.</summary>
public sealed record VerdictCounts(long Allowed, long Blocked, long Unknown)
{
    public long Total => Allowed + Blocked + Unknown;
}

/// <summary>How the plan leaves an app overall.</summary>
public enum BuilderAppStatus { Allowed, Blocked, Partly, Unknown }

/// <summary>One app's recorded connections under today's rules and under the plan.</summary>
public sealed record BuilderAppEffect
{
    public required string Key { get; init; }
    public required string Label { get; init; }
    public string? Program { get; init; }
    public long Connections { get; init; }
    public long AllowedNow { get; init; }
    public long BlockedNow { get; init; }
    public long UnknownNow { get; init; }
    public long AllowedPlanned { get; init; }
    public long BlockedPlanned { get; init; }
    public long UnknownPlanned { get; init; }
    public long NewlyBlocked { get; init; }
    public long NewlyAllowed { get; init; }
    public List<string> NewlyBlockedExamples { get; init; } = [];
    public List<string> NewlyAllowedExamples { get; init; } = [];
    /// <summary>Planned verdicts of the internet and local-network connections.</summary>
    public VerdictCounts Internet { get; init; } = new(0, 0, 0);
    public VerdictCounts Local { get; init; } = new(0, 0, 0);
    public BuilderAppStatus Status { get; init; }
}

/// <summary>What one builder rule does in the replay.</summary>
/// <param name="Decides">Connections whose planned verdict this rule decides.</param>
/// <param name="Matches">Connections the rule matches, including those another rule decides (e.g. a block rule overriding this allow rule).</param>
public sealed record BuilderRuleEffect(string RuleId, long Decides, long Matches);

/// <summary>The recorded history replayed against today's configuration and against the plan. Evaluated, not observed.</summary>
public sealed record BuilderEffect
{
    public long Connections { get; init; }
    public long AllowedNow { get; init; }
    public long BlockedNow { get; init; }
    public long UnknownNow { get; init; }
    public long AllowedPlanned { get; init; }
    public long BlockedPlanned { get; init; }
    public long UnknownPlanned { get; init; }
    /// <summary>Allowed today, blocked by the plan: what would stop working.</summary>
    public long NewlyBlocked { get; init; }
    /// <summary>Blocked today, allowed by the plan.</summary>
    public long NewlyAllowed { get; init; }
    public VerdictCounts Internet { get; init; } = new(0, 0, 0);
    public VerdictCounts Local { get; init; } = new(0, 0, 0);
    /// <summary>Most newly blocked first.</summary>
    public List<BuilderAppEffect> Apps { get; init; } = [];
    public List<BuilderRuleEffect> Rules { get; init; } = [];
    public List<string> Notes { get; init; } = [];
}
