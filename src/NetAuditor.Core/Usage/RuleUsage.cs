using System.Collections.Immutable;
using System.Globalization;
using NetAuditor.Core.Firewall;

namespace NetAuditor.Core.Usage;

/// <summary>Usage of one rule version on one UTC day. Detail sets are capped; the counts are exact.</summary>
public sealed class RuleUsageDay
{
    public required string RuleId { get; init; }
    public required string RuleHash { get; init; }
    public required DateOnly Day { get; init; }
    public long SoleFlows { get; set; }
    public long SharedFlows { get; set; }
    public long PossibleFlows { get; set; }
    public long Bytes { get; set; }
    public DateTime FirstUtc { get; set; } = DateTime.MaxValue;
    public DateTime LastUtc { get; set; } = DateTime.MinValue;
    public FirewallProfiles Profiles { get; set; }
    public HashSet<string> Applications { get; } = new(StringComparer.OrdinalIgnoreCase);
    public HashSet<string> RemoteAddresses { get; } = new(StringComparer.OrdinalIgnoreCase);
    public HashSet<int> Ports { get; } = [];
    /// <summary>Other rules that matched the same flows (for "covered" explanations).</summary>
    public HashSet<string> CoMatched { get; } = new(StringComparer.OrdinalIgnoreCase);
    public bool DetailTruncated { get; set; }
}

/// <summary>
/// Collects rule usage in memory between database writes. Keyed by (rule ID, rule version hash,
/// day): a changed rule starts a new usage period, and the old one is kept.
/// </summary>
public sealed class RuleUsageAccumulator(int maxDetail = 50)
{
    private readonly Dictionary<(string, string, DateOnly), RuleUsageDay> _days = [];

    public void Add(ObservedFlow flow, FlowMatch match, Func<string, string?> hashOf)
    {
        ArgumentNullException.ThrowIfNull(flow);
        ArgumentNullException.ThrowIfNull(match);
        ArgumentNullException.ThrowIfNull(hashOf);
        var allIds = match.Credits.Where(c => c.Credit != RuleCredit.Possible).Select(c => c.RuleId).ToList();
        foreach (var credit in match.Credits)
        {
            if (hashOf(credit.RuleId) is not { } hash) continue;
            var day = Get(credit.RuleId, hash, flow.StartUtc);
            switch (credit.Credit)
            {
                case RuleCredit.Sole: day.SoleFlows++; break;
                case RuleCredit.Shared: day.SharedFlows++; break;
                default: day.PossibleFlows++; break;
            }
            if (credit.Credit == RuleCredit.Possible) continue; // detail only for real matches
            if (flow.StartUtc < day.FirstUtc) day.FirstUtc = flow.StartUtc;
            if (flow.StartUtc > day.LastUtc) day.LastUtc = flow.StartUtc;
            day.Profiles |= flow.Profile;
            AddCapped(day, day.Applications, flow.AppLabel);
            AddCapped(day, day.RemoteAddresses, flow.RemoteAddress.ToString());
            if (!day.Ports.Contains(flow.ServicePort)) { if (day.Ports.Count < maxDetail) day.Ports.Add(flow.ServicePort); else day.DetailTruncated = true; }
            foreach (var other in allIds.Where(o => !o.Equals(credit.RuleId, StringComparison.OrdinalIgnoreCase)))
                AddCapped(day, day.CoMatched, other);
        }
    }

    /// <summary>Credits bytes of an ongoing flow to the rules it matched (not to "possible" ones).</summary>
    public void AddBytes(FlowMatch match, DateTime atUtc, long bytes, Func<string, string?> hashOf)
    {
        ArgumentNullException.ThrowIfNull(match);
        ArgumentNullException.ThrowIfNull(hashOf);
        if (bytes <= 0) return;
        foreach (var credit in match.Credits.Where(c => c.Credit != RuleCredit.Possible))
            if (hashOf(credit.RuleId) is { } hash) Get(credit.RuleId, hash, atUtc).Bytes += bytes;
    }

    /// <summary>Returns everything collected since the last call and starts empty.</summary>
    public IReadOnlyCollection<RuleUsageDay> Drain()
    {
        var all = _days.Values.ToList();
        _days.Clear();
        return all;
    }

    private RuleUsageDay Get(string id, string hash, DateTime atUtc)
    {
        var key = (id, hash, DateOnly.FromDateTime(atUtc));
        if (!_days.TryGetValue(key, out var day))
            _days[key] = day = new RuleUsageDay { RuleId = id, RuleHash = hash, Day = key.Item3 };
        return day;
    }

    private void AddCapped(RuleUsageDay day, HashSet<string> set, string value)
    {
        if (set.Contains(value)) return;
        if (set.Count < maxDetail) set.Add(value); else day.DetailTruncated = true;
    }
}

/// <summary>Usage of one rule version over its whole observation period (summed days).</summary>
public sealed record RuleUsageSummary
{
    public required string RuleId { get; init; }
    public long SoleFlows { get; init; }
    public long SharedFlows { get; init; }
    public long PossibleFlows { get; init; }
    public long Bytes { get; init; }
    public DateTime? FirstUseUtc { get; init; }
    public DateTime? LastUseUtc { get; init; }
    public int ActiveDays { get; init; }
    public FirewallProfiles Profiles { get; init; }
    public ImmutableArray<string> Applications { get; init; } = [];
    public ImmutableArray<string> RemoteAddresses { get; init; } = [];
    public ImmutableArray<int> Ports { get; init; } = [];
    public ImmutableArray<string> CoMatched { get; init; } = [];
    public bool DetailTruncated { get; init; }

    public long MatchedFlows => SoleFlows + SharedFlows;
}

/// <summary>
/// When the collector was running and which network profiles were active. A rule can be called
/// unused only for time that was observed.
/// </summary>
public sealed record ObservationCoverage
{
    /// <summary>Collector runs: start to last heartbeat.</summary>
    public required ImmutableArray<(DateTime Start, DateTime End)> Runs { get; init; }
    /// <summary>Days on which each profile was active on some interface while the collector ran.</summary>
    public required IReadOnlySet<(FirewallProfiles Profile, DateOnly Day)> ProfileDays { get; init; }
    /// <summary>Events lost (queue overflow, ETW buffer loss) in the whole period, when not known per day.</summary>
    public long EventsLost { get; init; }
    /// <summary>Events lost per UTC day. When set, it replaces <see cref="EventsLost"/>.</summary>
    public IReadOnlyDictionary<DateOnly, long>? LostByDay { get; init; }

    public long LostSince(DateTime fromUtc) => LostByDay is null ? EventsLost
        : LostByDay.Where(d => d.Key >= DateOnly.FromDateTime(fromUtc)).Sum(d => d.Value);
    /// <summary>Whether a blocked-traffic source (WFP drop events or audit events) is working now. Used only when <see cref="BlockedByDay"/> is not set.</summary>
    public bool BlockedTrafficObserved { get; init; }
    /// <summary>Per UTC day: seconds a blocked-traffic source was working, and blocked events lost.</summary>
    public IReadOnlyDictionary<DateOnly, (long Seconds, long Lost)>? BlockedByDay { get; init; }

    /// <summary>Time blocked traffic was observed since a moment (whole days from that date).</summary>
    public TimeSpan BlockedUptimeSince(DateTime fromUtc) => BlockedByDay is null
        ? (BlockedTrafficObserved ? UptimeSince(fromUtc) : TimeSpan.Zero)
        : TimeSpan.FromSeconds(BlockedByDay.Where(d => d.Key >= DateOnly.FromDateTime(fromUtc)).Sum(d => d.Value.Seconds));

    public long BlockedLostSince(DateTime fromUtc) => BlockedByDay is null ? 0
        : BlockedByDay.Where(d => d.Key >= DateOnly.FromDateTime(fromUtc)).Sum(d => d.Value.Lost);
    public required DateTime NowUtc { get; init; }

    public TimeSpan UptimeSince(DateTime fromUtc) => Runs.Aggregate(TimeSpan.Zero, (sum, r) =>
        r.End <= fromUtc ? sum : sum + (r.End - (r.Start < fromUtc ? fromUtc : r.Start)));

    public FirewallProfiles ProfilesSince(DateTime fromUtc)
    {
        var day = DateOnly.FromDateTime(fromUtc);
        return ProfileDays.Where(p => p.Day >= day).Aggregate(FirewallProfiles.None, (a, p) => a | p.Profile);
    }

    public DateTime? FirstObservedUtc => Runs.IsDefaultOrEmpty ? null : Runs.Min(r => r.Start);
}

public enum UsageClass
{
    /// <summary>Evaluated as the only rule that applied to observed traffic.</summary>
    Used,
    /// <summary>Would have allowed real traffic, but other rules always matched too.</summary>
    Covered,
    /// <summary>Nothing in the observation period matched it.</summary>
    NoMatchingTraffic,
    /// <summary>Usage cannot be measured for this rule (see reasons).</summary>
    NotMeasurable,
}

public sealed record UsageClassification(
    string RuleId,
    UsageClass Class,
    string Period,
    string ScopeUse,
    ImmutableArray<string> Reasons,
    bool DisableSuggested,
    string? Advice,
    string? RareEventWarning,
    RuleUsageSummary? Usage);

public static class RuleUsageClassifier
{
    /// <summary>Days of observation before disabling an unused rule is suggested.</summary>
    public const int MinimumDaysBeforeDisable = 30;

    private static readonly string[] RareEventWords =
        ["vpn", "ras", "ike", "ipsec", "l2tp", "pptp", "sstp", "print", "spool", "backup", "restore", "recovery", "update", "wuauserv", "bits", "upgrade", "license", "licence", "sync"];

    /// <param name="versionStartUtc">When the current version of the rule was first seen. The period starts there.</param>
    public static UsageClassification Classify(FirewallRule rule, RuleUsageSummary? usage, ObservationCoverage coverage, DateTime versionStartUtc)
    {
        ArgumentNullException.ThrowIfNull(rule);
        ArgumentNullException.ThrowIfNull(coverage);
        var start = coverage.FirstObservedUtc is { } first && first > versionStartUtc ? first : versionStartUtc;
        var uptime = coverage.UptimeSince(start);
        var profiles = coverage.ProfilesSince(start);
        double days = Math.Floor(uptime.TotalDays * 10) / 10;
        string period = uptime <= TimeSpan.Zero
            ? "Not observed yet."
            : $"Observed for {days.ToString("0.#", CultureInfo.InvariantCulture)} days of collector uptime since {start:yyyy-MM-dd}; active profiles: {(profiles == FirewallProfiles.None ? "none recorded" : profiles.ToString())}.";
        string scope = ScopeUse(rule, usage);
        string? rare = RareEventWarning(rule);
        var reasons = ImmutableArray.CreateBuilder<string>();

        UsageClassification Result(UsageClass c, bool disable = false, string? advice = null) =>
            new(rule.Id, c, period, scope, reasons.ToImmutable(), disable, advice, rare, usage);

        // Rules whose use cannot be seen at all.
        if (!rule.Enabled) { reasons.Add("The rule is disabled."); return Result(UsageClass.NotMeasurable); }
        if (rule.IsReportedNotEnforced) { reasons.Add("Windows reports the rule as not enforced."); return Result(UsageClass.NotMeasurable); }
        if (!rule.Protocol.IsAny && !rule.Protocol.HasPorts)
        {
            reasons.Add("Only TCP and UDP traffic is observed; this rule is for another protocol.");
            return Result(UsageClass.NotMeasurable);
        }
        if (rule.Action == RuleAction.AllowBypass)
        {
            reasons.Add("Authenticated-bypass rules apply only to IPsec-authenticated traffic, which is not observed.");
            return Result(UsageClass.NotMeasurable);
        }
        if (rule.Action == RuleAction.Block)
        {
            // Block rules are measured only over the time blocked traffic was really observed.
            var blockedUptime = coverage.BlockedUptimeSince(start);
            if (blockedUptime <= TimeSpan.Zero)
            {
                reasons.Add("Blocked traffic was not observed (no working blocked-traffic source), so block rules cannot be measured.");
                return Result(UsageClass.NotMeasurable);
            }
            uptime = blockedUptime < uptime ? blockedUptime : uptime;
            if (blockedUptime < coverage.UptimeSince(start))
                reasons.Add($"Blocked traffic was observed for {blockedUptime.TotalDays.ToString("0.#", CultureInfo.InvariantCulture)} days of the period only.");
        }
        if (uptime <= TimeSpan.Zero) { reasons.Add("The collector has not run since this version of the rule appeared."); return Result(UsageClass.NotMeasurable); }

        if (usage is { SoleFlows: > 0 })
        {
            reasons.Add($"{usage.SoleFlows} connections were evaluated as {(rule.Action == RuleAction.Block ? "blocked" : "allowed")} by this rule alone.");
            return Result(UsageClass.Used);
        }
        if (usage is { SharedFlows: > 0 })
        {
            reasons.Add($"{usage.SharedFlows} connections matched this rule, but always together with other rules"
                + (usage.CoMatched.IsDefaultOrEmpty ? "." : $" ({string.Join(", ", usage.CoMatched.Take(5))})."));
            return Result(UsageClass.Covered);
        }
        if ((rule.Profiles & profiles) == 0)
        {
            reasons.Add($"The rule is for the {rule.Profiles} profile(s), which were never active in the period.");
            return Result(UsageClass.NotMeasurable);
        }
        if (usage is { PossibleFlows: > 0 })
        {
            reasons.Add($"{usage.PossibleFlows} connections may have matched; the rule's conditions could not be decided for them.");
            return Result(UsageClass.NotMeasurable);
        }

        // No matching traffic.
        bool enoughDays = uptime.TotalDays >= MinimumDaysBeforeDisable;
        if (!enoughDays) reasons.Add($"Fewer than {MinimumDaysBeforeDisable} days observed: too early to suggest disabling.");
        long lost = coverage.LostSince(start) + (rule.Action == RuleAction.Block ? coverage.BlockedLostSince(start) : 0);
        if (lost > 0) reasons.Add($"{lost} events were lost in the period; traffic may have been missed.");
        var missingProfiles = rule.Profiles & ~profiles & FirewallProfiles.All;
        if (missingProfiles != FirewallProfiles.None) reasons.Add($"Not observed on the {missingProfiles} profile(s).");
        bool disable = enoughDays && lost == 0;
        string advice = disable
            ? "Disable it first and keep it for a while; remove it only later if nothing breaks."
              + (rule.Origin.IsPolicy() ? " The rule comes from central policy: ask the administrator." : "")
            : "Keep observing.";
        return Result(UsageClass.NoMatchingTraffic, disable, advice);
    }

    public static string? RareEventWarning(FirewallRule rule)
    {
        ArgumentNullException.ThrowIfNull(rule);
        string text = $"{rule.DisplayName} {rule.Group} {rule.Service} {Path.GetFileName(rule.Program ?? "")}".ToLowerInvariant();
        var words = text.Split([' ', '-', '_', '(', ')', '.', '\\', '/', ','], StringSplitOptions.RemoveEmptyEntries);
        var hit = RareEventWords.FirstOrDefault(w => words.Any(t => t == w || (w.Length >= 5 && t.StartsWith(w, StringComparison.Ordinal))));
        return hit is null ? null
            : $"This rule looks related to a rare event (\"{hit}\"): VPN, printing, backup, recovery, updates or yearly software can stay unused for months.";
    }

    /// <summary>What the rule allows compared with what was used, e.g. "allows any remote address; only 3 addresses on port 443 were used".</summary>
    public static string ScopeUse(FirewallRule rule, RuleUsageSummary? usage)
    {
        ArgumentNullException.ThrowIfNull(rule);
        string addresses = rule.RemoteAddresses.IsAny ? "any remote address" : $"remote {rule.RemoteAddresses}";
        var ports = rule.Direction == RuleDirection.Inbound ? rule.LocalPorts : rule.RemotePorts;
        string portKind = rule.Direction == RuleDirection.Inbound ? "local" : "remote";
        string portText = !rule.Protocol.IsAny && !rule.Protocol.HasPorts ? "" : ports.IsAny ? $" and any {portKind} port" : $" and {portKind} port {ports}";
        string allows = $"allows {addresses}{portText}";
        if (usage is null || usage.MatchedFlows == 0) return allows + "; nothing used it.";
        string more = usage.DetailTruncated ? " or more" : "";
        string usedPorts = usage.Ports.IsDefaultOrEmpty ? "" : $" on {(usage.Ports.Length == 1 ? "port" : "ports")} {string.Join(", ", usage.Ports.Order().Take(10))}";
        return $"{allows}; {usage.RemoteAddresses.Length}{more} remote {(usage.RemoteAddresses.Length == 1 ? "address" : "addresses")}{usedPorts} were used by {usage.Applications.Length}{more} {(usage.Applications.Length == 1 ? "program" : "programs")}.";
    }
}
