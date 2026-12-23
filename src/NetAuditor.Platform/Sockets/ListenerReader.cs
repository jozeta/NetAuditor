using NetAuditor.Core.Assessment;
using NetAuditor.Core.Model;
using NetAuditor.Core.Processes;
using NetAuditor.Platform.Processes;

namespace NetAuditor.Platform.Sockets;

/// <summary>Listening TCP sockets and bound UDP sockets, with program and service, for the exposure view.</summary>
public static class ListenerReader
{
    public static List<ListeningEndpoint> FromSockets(IEnumerable<SocketEntry> sockets, IReadOnlyDictionary<int, IReadOnlyList<string>> services)
    {
        ArgumentNullException.ThrowIfNull(sockets);
        ArgumentNullException.ThrowIfNull(services);
        var paths = new Dictionary<int, string?>();
        var result = new List<ListeningEndpoint>();
        foreach (var s in sockets.Where(s => s.IsListener))
        {
            if (!paths.TryGetValue(s.Pid, out var path)) paths[s.Pid] = path = ProcessInspector.ImagePath(s.Pid);
            var hosted = services.GetValueOrDefault(s.Pid) ?? [];
            var attribution = ServiceAttribution.Resolve(hosted, s.OwnerModule);
            // Service name: exact match, "" when the process hosts no service, null when ambiguous.
            string? service = attribution.Kind switch
            {
                ServiceAttributionKind.Exact => attribution.Services[0],
                ServiceAttributionKind.None => "",
                _ => null,
            };
            result.Add(new ListeningEndpoint(s.Protocol == TransportProtocol.Tcp ? 6 : 17, s.LocalPort, s.LocalAddress, s.Pid, path, service) { HostedServices = hosted });
        }
        return result;
    }

    public static List<ListeningEndpoint> Read()
    {
        var services = ServiceMap.Read();
        return FromSockets(SocketTableReader.Read(pid => services.TryGetValue(pid, out var h) && h.Count > 1), services);
    }
}
