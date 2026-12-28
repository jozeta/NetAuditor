using System.Collections.Concurrent;
using System.Collections.Immutable;
using System.ComponentModel;
using NetAuditor.Collector.Storage;
using NetAuditor.Core.Firewall;
using NetAuditor.Core.Usage;
using NetAuditor.Platform.Firewall;
using NetAuditor.Platform.Processes;

namespace NetAuditor.Collector;

/// <summary>
/// The effective rules as last read, ready for evaluation. Immutable: replaced as a whole.
/// </summary>
public sealed record FirewallView(
    long Version,
    DateTime ReadUtc,
    FirewallSnapshot Snapshot,
    RuleEvaluator Evaluator,
    ImmutableDictionary<string, string> HashByRule,
    NetworkContext Network,
    Func<string, string?> Environment);

/// <summary>
/// Reads firewall state for usage tracking, on its own threads so CIM and Event Log calls never
/// stall event processing:
/// <list type="bullet">
/// <item>every minute: network profiles, and the Firewall log for rule changes. The full rule set is read again
/// when the log shows a change, the profiles change, or every 10 minutes.</item>
/// <item>every 15 seconds: blocked traffic (WFP drop events; Security 5157/5152 only if auditing is already on).</item>
/// </list>
/// Read-only: it never changes firewall, WFP or audit settings.
/// </summary>
public sealed class FirewallMonitor(ILogger log)
{
    private volatile FirewallView? _view;
    private readonly ConcurrentQueue<BlockedEvent> _blocked = new();
    private readonly ConcurrentQueue<FirewallLogEvent> _ruleEvents = new();
    private readonly ConcurrentDictionary<string, HealthRow> _health = new(StringComparer.Ordinal);
    private long _version, _blockedDropped;

    /// <summary>A service resolves no per-user variables: such rule paths stay Unknown.</summary>
    public static readonly Func<string, string?> ServiceEnvironment = ProgramPaths.WithoutPerUserVariables(Environment.GetEnvironmentVariable);

    public FirewallView? Current => _view;

    public IReadOnlyCollection<HealthRow> Health => [.. _health.Values];

    /// <summary>True while WFP drop events (or audit events) are being read without errors.</summary>
    public bool BlockedTrafficObserved { get; private set; }

    /// <summary>Blocked events dropped because the queue was full (counted as lost for block-rule usage).</summary>
    public long BlockedDropped => Interlocked.Read(ref _blockedDropped);

    public bool TryDequeueBlocked(out BlockedEvent e) => _blocked.TryDequeue(out e!);

    public bool TryDequeueRuleEvent(out FirewallLogEvent e) => _ruleEvents.TryDequeue(out e!);

    public Task RunAsync(CancellationToken ct) => Task.WhenAll(
        Task.Run(() => RulesLoopAsync(ct), ct),
        Task.Run(() => BlockedLoopAsync(ct), ct));

    // ---- rules, profiles, rule-change log ----------------------------------------------------

    private async Task RulesLoopAsync(CancellationToken ct)
    {
        DateTime lastFull = DateTime.MinValue, lastLogEvent = DateTime.UtcNow - TimeSpan.FromDays(1);
        FirewallProfiles lastProfiles = FirewallProfiles.None;
        string lastProfileKey = "";
        bool pending = false; // a reason to read the rules again that has not been acted on, because the read failed
        using var timer = new PeriodicTimer(TimeSpan.FromMinutes(1));
        do
        {
            bool refresh = pending || DateTime.UtcNow - lastFull > TimeSpan.FromMinutes(10);
            try
            {
                var events = FirewallEventLogReader.ReadRuleEvents(lastLogEvent);
                foreach (var e in events) { _ruleEvents.Enqueue(e); if (e.TimeUtc > lastLogEvent) lastLogEvent = e.TimeUtc; }
                while (_ruleEvents.Count > 20_000 && _ruleEvents.TryDequeue(out _)) { }
                refresh |= events.Count > 0;
                SetHealth("Firewall log (rule changes)", "OK", events.Count > 0 ? lastLogEvent : null, events.Count, 0, 0,
                    "Rule added/changed/deleted events 2097/2099/2052 name the program that made the change.");
            }
            catch (Exception ex) when (ex is System.Diagnostics.Eventing.Reader.EventLogException or UnauthorizedAccessException or InvalidOperationException)
            {
                SetHealth("Firewall log (rule changes)", "Degraded", null, 0, 0, 1, ex.Message);
                refresh = true; // without the log, poll the rules instead
            }

            try
            {
                var profiles = CimFirewallReader.ReadConnectionProfiles(out var problems);
                string key = string.Join(";", profiles.OrderBy(p => p.InterfaceIndex).Select(p => $"{p.InterfaceIndex}:{p.Profile}"));
                if (key != lastProfileKey) { refresh = true; lastProfileKey = key; }
                var network = NetworkContextReader.Read(profiles);
                lastProfiles = network.ActiveProfiles;
                pending = refresh;
                if (refresh || _view is null) Refresh(network);
                else _view = _view with { Network = network };
                SetHealth("Network profiles", problems.IsEmpty ? "OK" : "Degraded", DateTime.UtcNow, profiles.Length, 0, problems.Length,
                    problems.IsEmpty ? $"Active: {lastProfiles}." : string.Join(" ", problems.Select(p => p.Message)));
                if (refresh) lastFull = DateTime.UtcNow;
                pending = false;
            }
            catch (Exception ex) when (ex is System.Management.ManagementException or System.Runtime.InteropServices.COMException
                                       or UnauthorizedAccessException or System.Net.NetworkInformation.NetworkInformationException)
            {
                SetHealth("Firewall rules", "Degraded", null, 0, 0, 1, ex.Message);
                log.LogWarning(ex, "Reading the firewall rules failed.");
            }
            catch (Exception ex) when (ex is not OperationCanceledException)
            {
                // Not expected, but this loop must not end: the rules would silently stay as they are now, shown as OK.
                SetHealth("Firewall rules", "Degraded", null, 0, 0, 1, ex.Message);
                log.LogError(ex, "Reading the firewall rules failed unexpectedly.");
            }
        }
        while (await NextTick(timer, ct));
    }

    private void Refresh(NetworkContext network)
    {
        // The time before the read: a change made while reading may be missing from it.
        var readUtc = DateTime.UtcNow;
        var snapshot = CimFirewallReader.Read();
        var view = new FirewallView(Interlocked.Increment(ref _version), readUtc, snapshot,
            new RuleEvaluator(snapshot.Rules, snapshot.Profiles, ServiceEnvironment),
            snapshot.Rules.GroupBy(r => r.Id, StringComparer.OrdinalIgnoreCase)
                .ToImmutableDictionary(g => g.Key, g => RuleFingerprint.Compute(g.First()), StringComparer.OrdinalIgnoreCase),
            network, ServiceEnvironment);
        _view = view;
        SetHealth("Firewall rules", snapshot.Problems.IsEmpty ? "OK" : "Degraded", view.ReadUtc, snapshot.Rules.Length, 0, snapshot.Problems.Length,
            snapshot.Problems.IsEmpty ? "Effective rules (ActiveStore) used to evaluate each connection."
                : string.Join(" ", snapshot.Problems.Select(p => $"{p.Source}: {p.Message}")));
    }

    // ---- blocked traffic -----------------------------------------------------------------------

    private async Task BlockedLoopAsync(CancellationToken ct)
    {
        var paths = new DevicePathConverter();
        DateTime lastWfp = DateTime.UtcNow, lastAudit = DateTime.UtcNow, lastAuditCheck = DateTime.MinValue;
        bool auditOn = false;
        WfpNetEventReader? wfp = null;
        using var timer = new PeriodicTimer(TimeSpan.FromSeconds(15));
        try
        {
            do
            {
                var now = DateTime.UtcNow;
                try
                {
                    wfp ??= new WfpNetEventReader();
                    var drops = wfp.ReadDrops(lastWfp, now);
                    Enqueue(drops);
                    if (drops.Count > 0) lastWfp = drops.Max(d => d.TimeUtc);
                    BlockedTrafficObserved = true;
                    SetHealth("Blocked traffic (WFP drop events)", "OK", drops.Count > 0 ? lastWfp : null, drops.Count, Interlocked.Read(ref _blockedDropped), 0,
                        "Read-only. Names the WFP filter by display name; rule names are not unique, so all candidate rules are listed.");
                }
                catch (Win32Exception ex)
                {
                    BlockedTrafficObserved = false;
                    wfp?.Dispose(); wfp = null;
                    SetHealth("Blocked traffic (WFP drop events)", "Unavailable", null, 0, 0, 1, $"{ex.Message} Needs administrator rights.");
                }
                catch (Exception ex) when (ex is not OperationCanceledException)
                {
                    // Not expected, but this loop must not end while blocked traffic is still reported as observed.
                    BlockedTrafficObserved = false;
                    wfp?.Dispose(); wfp = null;
                    SetHealth("Blocked traffic (WFP drop events)", "Degraded", null, 0, 0, 1, ex.Message);
                    log.LogError(ex, "Reading blocked traffic failed unexpectedly.");
                }

                if (now - lastAuditCheck > TimeSpan.FromMinutes(10))
                {
                    lastAuditCheck = now;
                    try
                    {
                        var connection = FirewallEventLogReader.QueryAudit(FirewallEventLogReader.FilteringPlatformConnection);
                        var drop = FirewallEventLogReader.QueryAudit(FirewallEventLogReader.FilteringPlatformPacketDrop);
                        auditOn = connection.Failure || drop.Failure;
                        SetHealth("Blocked traffic (Security 5157/5152)", auditOn ? "OK" : "Off", null, 0, 0, 0, auditOn
                            ? "Audit events name the rule ID (Filter Origin)."
                            : "Auditing of Filtering Platform Connection failures is off. Turning it on is opt-in (with backup and restore) and is never done by the collector.");
                    }
                    catch (Win32Exception ex)
                    {
                        auditOn = false;
                        SetHealth("Blocked traffic (Security 5157/5152)", "Unavailable", null, 0, 0, 1, ex.Message);
                    }
                }
                if (auditOn)
                {
                    try
                    {
                        var events = FirewallEventLogReader.ReadSecurityBlocks(lastAudit, paths);
                        Enqueue(events);
                        if (events.Count > 0) lastAudit = events.Max(e => e.TimeUtc);
                        BlockedTrafficObserved = true;
                    }
                    catch (Exception ex) when (ex is not OperationCanceledException)
                    {
                        if (ex is not (System.Diagnostics.Eventing.Reader.EventLogException or UnauthorizedAccessException)) log.LogError(ex, "Reading audit events failed unexpectedly.");
                        SetHealth("Blocked traffic (Security 5157/5152)", "Degraded", null, 0, 0, 1, ex.Message);
                    }
                }
            }
            while (await NextTick(timer, ct));
        }
        finally { wfp?.Dispose(); }
    }

    private void Enqueue(IEnumerable<BlockedEvent> events)
    {
        foreach (var e in events)
        {
            if (_blocked.Count >= 50_000) { Interlocked.Increment(ref _blockedDropped); continue; }
            _blocked.Enqueue(e);
        }
    }

    private void SetHealth(string source, string state, DateTime? last, long events, long lost, long errors, string? detail) =>
        _health[source] = new HealthRow(source, state, last, events, lost, errors, detail);

    private static async Task<bool> NextTick(PeriodicTimer timer, CancellationToken ct)
    {
        try { return await timer.WaitForNextTickAsync(ct); }
        catch (OperationCanceledException) { return false; }
    }
}
