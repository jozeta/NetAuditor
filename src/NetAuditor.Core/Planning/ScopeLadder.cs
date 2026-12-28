using System.Collections.Immutable;
using System.Net;
using System.Net.Sockets;
using NetAuditor.Core.Firewall;
using NetAuditor.Core.Network;

namespace NetAuditor.Core.Planning;

/// <summary>What a rule is being built from: one observed connection (or an application and a destination).</summary>
public sealed record ScopeSubject
{
    public required RuleDirection Direction { get; init; }
    public string? Program { get; init; }
    public string? Service { get; init; }
    public string? PackageSid { get; init; }
    public string Protocol { get; init; } = "TCP";
    public IPAddress? RemoteAddress { get; init; }
    public int? RemotePort { get; init; }
    public int? LocalPort { get; init; }
    public string? Hostname { get; init; }
    /// <summary>Network owner from the location database (an estimate), used only to spot CDNs.</summary>
    public string? Organisation { get; init; }
}

/// <summary>One step of the ladder: a complete draft and why it is (or is not) the recommended one.</summary>
public sealed record ScopeOption(string Name, string Explanation, RuleDraft Draft, int Breadth, bool Recommended, string Reason);

/// <summary>
/// Suggests rule scopes from narrow to broad for one connection, and recommends one with a reason.
/// The program binding is the tightest available: package, else program plus service, else program.
/// </summary>
public static class ScopeLadder
{
    private static readonly string[] CdnMarkers =
    [
        "akamai", "cloudflare", "fastly", "amazon", "aws", "cloudfront", "google", "microsoft", "azure", "edgecast", "edgio",
        "limelight", "stackpath", "imperva", "incapsula", "bunny", "cdn77", "level 3", "lumen", "verizon digital", "oracle cloud",
        "edgekey", "edgesuite", "azureedge", "googleusercontent", "cdn",
    ];

    /// <summary>True when the organisation or hostname suggests a CDN or large cloud, whose addresses are shared and change.</summary>
    public static bool LooksLikeCdn(string? organisation, string? hostname) =>
        CdnMarkers.Any(m => (organisation?.Contains(m, StringComparison.OrdinalIgnoreCase) ?? false)
                            || (hostname?.Contains(m, StringComparison.OrdinalIgnoreCase) ?? false));

    public static IReadOnlyList<ScopeOption> Suggest(ScopeSubject s)
    {
        ArgumentNullException.ThrowIfNull(s);
        // A scope is always for one piece of software: with no program, service or package there is nothing to narrow to.
        if (string.IsNullOrEmpty(s.Program) && string.IsNullOrEmpty(s.Service) && string.IsNullOrEmpty(s.PackageSid)) return [];
        string id = RuleDraft.NewId();
        bool ports = IpProtocol.Parse(s.Protocol).HasPorts;
        string who = s.PackageSid is not null ? "this app" : s.Service is { Length: > 0 } svc ? $"service {svc}" : FileLabel(s.Program);
        string where = s.Hostname ?? s.RemoteAddress?.ToString() ?? "the destination";
        var baseDraft = new RuleDraft
        {
            Id = id, DisplayName = who, Direction = s.Direction, Action = RuleAction.Allow, Program = s.Program,
            Service = string.IsNullOrEmpty(s.Service) ? null : s.Service, PackageSid = s.PackageSid, Protocol = s.Protocol,
            Description = s.Hostname is null ? null : $"Seen connecting to {s.Hostname}.",
        };
        return s.Direction == RuleDirection.Outbound ? Outbound(s, baseDraft, ports, who, where) : Inbound(s, baseDraft, ports, who);
    }

    private static List<ScopeOption> Outbound(ScopeSubject s, RuleDraft d, bool ports, string who, string where)
    {
        string port = s.RemotePort?.ToString(System.Globalization.CultureInfo.InvariantCulture) ?? "";
        ImmutableArray<string> remotePort = ports && port.Length > 0 ? [port] : [];
        string portText = remotePort.IsEmpty ? "" : $" port {port}";
        var list = new List<ScopeOption>();
        if (s.RemoteAddress is { } address)
        {
            list.Add(new("This address and port", $"Only {address}{portText}.",
                d with { DisplayName = $"{who} to {where}{portText}", RemoteAddresses = [address.ToString()], RemotePorts = remotePort }, 0, false, ""));
            string network = Network(address);
            list.Add(new("This network and port", $"Any address in {network}{portText}.",
                d with { DisplayName = $"{who} to {network}{portText}", RemoteAddresses = [network], RemotePorts = remotePort }, 1, false, ""));
        }
        list.Add(new("This port, any address", remotePort.IsEmpty ? $"Any address, {s.Protocol}." : $"Any address on{portText}.",
            d with { DisplayName = $"{who}{(remotePort.IsEmpty ? $" {s.Protocol}" : portText)} to any address", RemotePorts = remotePort }, 2, false, ""));
        list.Add(new("Any destination", $"Any address and port ({s.Protocol}).", d with { DisplayName = $"{who} to any destination" }, 3, false, ""));

        bool cdn = LooksLikeCdn(s.Organisation, s.Hostname);
        int pick = cdn || s.RemoteAddress is null ? list.FindIndex(o => o.Name == "This port, any address") : 0;
        string reason = cdn
            ? "The destination looks like a CDN or large cloud: its addresses are shared with other services and change, so an address rule would break. The port still narrows the rule."
            : s.RemoteAddress is null ? "No address was observed."
            : "The narrowest rule that covers what was seen. Widen it if the program also uses other addresses.";
        list[pick] = list[pick] with { Recommended = true, Reason = reason };
        return list;
    }

    private static List<ScopeOption> Inbound(ScopeSubject s, RuleDraft d, bool ports, string who)
    {
        string port = s.LocalPort?.ToString(System.Globalization.CultureInfo.InvariantCulture) ?? "";
        ImmutableArray<string> localPort = ports && port.Length > 0 ? [port] : [];
        string portText = localPort.IsEmpty ? "" : $" on port {port}";
        var list = new List<ScopeOption>();
        if (s.RemoteAddress is { } sender)
            list.Add(new("This sender", $"Only from {sender}{portText}.",
                d with { DisplayName = $"{who}{portText} from {sender}", LocalPorts = localPort, RemoteAddresses = [sender.ToString()] }, 0, false, ""));
        list.Add(new("The local subnet", $"From computers on the same subnet{portText}.",
            d with { DisplayName = $"{who}{portText} from the local subnet", LocalPorts = localPort, RemoteAddresses = ["LocalSubnet"] }, 1, false, ""));
        list.Add(new("Any sender", $"From any address, including the internet when the profile allows it{portText}.",
            d with { DisplayName = $"{who}{portText} from any address", LocalPorts = localPort }, 2, false, ""));

        bool localSender = s.RemoteAddress is { } a && !AddressDecoding.IsPublic(a);
        int pick = localSender || s.RemoteAddress is null ? list.FindIndex(o => o.Name == "The local subnet") : 0;
        string reason = localSender ? "The sender has a private address. If it is on the same subnet, this covers it without opening the port to the internet; for a sender behind a router or VPN, choose \"This sender\"."
            : s.RemoteAddress is null ? "No sender was observed; the local subnet is the narrowest useful start."
            : "The sender is on the internet: allow only that sender. Opening the port to any address is a separate, deliberate choice.";
        list[pick] = list[pick] with { Recommended = true, Reason = reason };
        return list;
    }

    /// <summary>The /24 (IPv4) or /48 (IPv6) network containing the address.</summary>
    public static string Network(IPAddress address)
    {
        ArgumentNullException.ThrowIfNull(address);
        var a = AddressDecoding.Normalize(address);
        var b = a.GetAddressBytes();
        if (a.AddressFamily == AddressFamily.InterNetwork) return $"{b[0]}.{b[1]}.{b[2]}.0/24";
        for (int i = 6; i < 16; i++) b[i] = 0;
        return $"{new IPAddress(b)}/48";
    }

    private static string FileLabel(string? program) =>
        program is null ? "Any program" : RuleDraftValidator.FileName(program);
}
