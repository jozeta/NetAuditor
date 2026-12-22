using NetAuditor.Collector.Storage;

namespace NetAuditor.Collector;

/// <summary>
/// Live figures published by the collector loop for the pipe server. Replaced as a whole
/// (immutable snapshot) so readers never see a half-updated state.
/// </summary>
public sealed class CollectorState
{
    private volatile Snapshot _current = new(DateTime.UtcNow, 0, 0, [], "");

    public Snapshot Current => _current;

    public void Publish(Snapshot snapshot) => _current = snapshot;

    private volatile FirewallState? _firewall;

    /// <summary>The rules, listeners and blocked-traffic status as last published by the collector loop.</summary>
    public FirewallState? Firewall => _firewall;

    public void PublishFirewall(FirewallView? view, IReadOnlyList<NetAuditor.Core.Assessment.ListeningEndpoint>? listeners, DateTime? listenersReadUtc, bool blockedTrafficObserved) =>
        _firewall = new FirewallState(view, listeners, listenersReadUtc, blockedTrafficObserved);

    public sealed record FirewallState(FirewallView? View, IReadOnlyList<NetAuditor.Core.Assessment.ListeningEndpoint>? Listeners, DateTime? ListenersReadUtc, bool BlockedTrafficObserved);

    public sealed record Snapshot(
        DateTime StartedUtc,
        int ActiveFlows,
        int TrackedProcesses,
        IReadOnlyList<HealthRow> Sources,
        string SqliteVersion);
}
