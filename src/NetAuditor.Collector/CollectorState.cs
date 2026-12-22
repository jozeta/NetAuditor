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

    public sealed record Snapshot(
        DateTime StartedUtc,
        int ActiveFlows,
        int TrackedProcesses,
        IReadOnlyList<HealthRow> Sources,
        string SqliteVersion);
}
