using System.Net;
using System.Net.Sockets;
using NetAuditor.Core.Firewall;
using NetAuditor.Core.Geo;
using NetAuditor.Core.Planning;
using NetAuditor.Core.Ruleset;

namespace NetAuditor.Core.Builder;

/// <summary>
/// The rules builder's app list: every app with recorded connections, its traffic split into internet and local
/// network, and its destinations grouped by subnet so a rule can allow or block a whole subnet.
/// </summary>
public static class BuilderInventory
{
    public const int MaxSubnets = 40;

    public static List<BuilderApp> Build(IEnumerable<HistoryFlow> flows, Func<string, AppIdentity?> identity)
    {
        ArgumentNullException.ThrowIfNull(flows);
        var list = flows as IReadOnlyCollection<HistoryFlow> ?? [.. flows];
        // Identity, concerns, ports and first/last seen come from the ruleset review, so both views agree.
        var reviews = ApplicationReview.Build(list, identity).ToDictionary(a => a.Key, StringComparer.Ordinal);
        var result = new List<BuilderApp>();
        foreach (var group in list.GroupBy(ApplicationReview.KeyOf, StringComparer.Ordinal))
        {
            var review = reviews[group.Key];
            long internet = 0, local = 0, thisComputer = 0;
            var subnets = new Dictionary<(string Network, RuleDirection Direction), SubnetAcc>();
            foreach (var f in group)
            {
                var scope = f.RemoteAddress is null ? (BuilderScope?)null : ScopeOf(f.RemoteAddress);
                if (f.RemoteAddress is not null && LocationInfo.ScopeOf(f.RemoteAddress) == AddressScope.ThisComputer) { thisComputer += f.Count; continue; }
                if (scope == BuilderScope.Internet) internet += f.Count;
                else if (scope == BuilderScope.LocalNetwork) local += f.Count;
                if (f.RemoteAddress is null || scope is null) continue;
                var key = (SubnetOf(f.RemoteAddress), f.Direction);
                if (!subnets.TryGetValue(key, out var acc)) subnets[key] = acc = new SubnetAcc(scope.Value);
                acc.Connections += f.Count;
                int? port = f.Direction == RuleDirection.Outbound ? f.RemotePort : f.LocalPort;
                if (port is > 0) acc.Ports.Add(port.Value);
                if (!string.IsNullOrEmpty(f.Hostname)) acc.Hosts[f.Hostname] = acc.Hosts.GetValueOrDefault(f.Hostname) + f.Count;
            }
            result.Add(new BuilderApp
            {
                Key = group.Key, Label = review.Label, Program = review.Program, Service = review.Service, PackageSid = review.PackageSid,
                PathUnverified = review.PathUnverified, Publisher = review.Publisher, SignatureStatus = review.SignatureStatus,
                Connections = review.Connections, Outbound = review.Outbound, Inbound = review.Inbound,
                InternetConnections = internet, LocalConnections = local, ThisComputerConnections = thisComputer,
                FirstSeenUtc = review.FirstSeenUtc, LastSeenUtc = review.LastSeenUtc,
                RemotePorts = review.RemotePorts, LocalPorts = review.LocalPorts, Concerns = review.Concerns,
                Subnets =
                [
                    .. subnets.OrderByDescending(s => s.Value.Connections).ThenBy(s => s.Key.Network, StringComparer.Ordinal).Take(MaxSubnets)
                        .Select(s => new BuilderSubnet(s.Key.Network, s.Value.Scope, s.Key.Direction, s.Value.Connections, [.. s.Value.Ports.Order()],
                            [.. s.Value.Hosts.OrderByDescending(h => h.Value).ThenBy(h => h.Key, StringComparer.Ordinal).Take(5).Select(h => h.Key)])),
                ],
            });
        }
        return [.. result.OrderByDescending(a => a.Connections).ThenBy(a => a.Key, StringComparer.Ordinal)];
    }

    /// <summary>Internet for public addresses; local network for private, link-local, CGNAT and multicast; null for loopback.</summary>
    public static BuilderScope? ScopeOf(IPAddress address) => LocationInfo.ScopeOf(address) switch
    {
        AddressScope.Public => BuilderScope.Internet,
        AddressScope.ThisComputer => null,
        _ => BuilderScope.LocalNetwork,
    };

    /// <summary>The /24 (IPv4) or /64 (IPv6) network an address is in, e.g. "203.0.113.0/24".</summary>
    public static string SubnetOf(IPAddress address)
    {
        ArgumentNullException.ThrowIfNull(address);
        var a = Network.AddressDecoding.Normalize(address);
        var bytes = a.GetAddressBytes();
        int keep = a.AddressFamily == AddressFamily.InterNetwork ? 3 : 8;
        for (int i = keep; i < bytes.Length; i++) bytes[i] = 0;
        return $"{new IPAddress(bytes)}/{keep * 8}";
    }

    private sealed class SubnetAcc(BuilderScope scope)
    {
        public BuilderScope Scope { get; } = scope;
        public long Connections { get; set; }
        public HashSet<int> Ports { get; } = [];
        public Dictionary<string, long> Hosts { get; } = new(StringComparer.OrdinalIgnoreCase);
    }
}
