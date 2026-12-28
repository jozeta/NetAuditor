using System.Collections.Immutable;
using NetAuditor.Core.Firewall;
using NetAuditor.Core.Planning;

namespace NetAuditor.Core.Ruleset;

/// <summary>When an essential applies.</summary>
public enum EssentialCondition { Always, DomainJoined }

/// <summary>
/// One piece of core Windows networking that must keep working under default-deny (prompt §8 step 3).
/// Windows' own predefined rules are preferred; a rule of ours is generated only where none exists.
/// </summary>
public sealed record EssentialItem
{
    public required string Id { get; init; }
    public required string Name { get; init; }
    public required string Why { get; init; }
    public EssentialCondition When { get; init; } = EssentialCondition.Always;
    /// <summary>Names (rule IDs) of Windows' predefined rules that provide it; they are kept enabled.</summary>
    public ImmutableArray<string> PredefinedRuleIds { get; init; } = [];
    /// <summary>Rules of ours, only where Windows has no predefined rule.</summary>
    public ImmutableArray<RuleDraft> Drafts { get; init; } = [];
    /// <summary>Where the definition comes from, and what still needs to be tested.</summary>
    public required string Basis { get; init; }
    /// <summary>Not yet tested in the VM: the rule may be too narrow and stop the feature.</summary>
    public bool NeedsVmTest { get; init; } = true;
}

/// <summary>What the current firewall has for one essential.</summary>
public sealed record EssentialStatus(EssentialItem Item, List<string> PresentEnabled, List<string> PresentDisabled, List<string> Missing)
{
    /// <summary>Every predefined rule exists; the disabled ones will be enabled.</summary>
    public bool Complete => Missing.Count == 0;
}

/// <summary>
/// The Windows essentials set. Predefined rule names were read from Windows 11 (group "Core Networking",
/// <c>@FirewallAPI.dll,-25000</c>) on the development computer. Our own rules follow the services each
/// feature runs in; every one is marked untested until the VM experiment (including Windows Update) has run.
/// </summary>
public static class WindowsEssentials
{
    private const string Svchost = @"%SystemRoot%\System32\svchost.exe";

    private static RuleDraft Out(string seed, string name, string? program, string? service, string protocol, params string[] ports) => new()
    {
        Id = RulesetGenerator.StableId("essential|" + seed),
        DisplayName = name,
        Description = $"Windows essential, added by the {ProductInfo.Name} ruleset builder.",
        Direction = RuleDirection.Outbound, Action = RuleAction.Allow, Program = program, Service = service, Protocol = protocol,
        RemotePorts = [.. ports],
    };

    public static readonly ImmutableArray<EssentialItem> Catalog =
    [
        new()
        {
            Id = "dhcp", Name = "DHCP (IPv4 and IPv6 addresses)",
            Why = "Without it the computer gets no address from the router and loses the network when its lease runs out.",
            PredefinedRuleIds = ["CoreNet-DHCP-Out", "CoreNet-DHCP-In", "CoreNet-DHCPV6-Out", "CoreNet-DHCPV6-In"],
            Basis = "Windows predefined rules (Core Networking).", NeedsVmTest = false,
        },
        new()
        {
            Id = "dns", Name = "DNS name resolution",
            Why = "Every program needs names resolved. The DNS Client service sends the queries for them.",
            PredefinedRuleIds = ["CoreNet-DNS-Out-UDP"],
            Drafts = [Out("dns-tcp", "Windows essentials: DNS over TCP", Svchost, "Dnscache", "TCP", "53")],
            Basis = "Windows predefined rule for UDP; TCP 53 added for large answers (the DNS Client falls back to TCP when an answer is truncated).",
        },
        new()
        {
            Id = "ipv6-core", Name = "IPv6 neighbour discovery and ICMP errors",
            Why = "IPv6 cannot find the router or neighbours without neighbour discovery; path MTU discovery needs Packet Too Big.",
            PredefinedRuleIds =
            [
                "CoreNet-ICMP6-NDS-Out", "CoreNet-ICMP6-NDS-In", "CoreNet-ICMP6-NDA-Out", "CoreNet-ICMP6-NDA-In",
                "CoreNet-ICMP6-RS-Out", "CoreNet-ICMP6-RS-In", "CoreNet-ICMP6-RA-Out", "CoreNet-ICMP6-RA-In",
                "CoreNet-ICMP6-LR-Out", "CoreNet-ICMP6-LR-In", "CoreNet-ICMP6-LR2-Out", "CoreNet-ICMP6-LR2-In",
                "CoreNet-ICMP6-LQ-Out", "CoreNet-ICMP6-LQ-In", "CoreNet-ICMP6-LD-Out", "CoreNet-ICMP6-LD-In",
                "CoreNet-ICMP6-PTB-Out", "CoreNet-ICMP6-PTB-In", "CoreNet-ICMP6-TE-Out", "CoreNet-ICMP6-TE-In",
                "CoreNet-ICMP6-PP-Out", "CoreNet-ICMP6-PP-In", "CoreNet-ICMP6-DU-In", "CoreNet-ICMP4-DUFRAG-In",
                "CoreNet-IGMP-Out", "CoreNet-IGMP-In",
            ],
            Basis = "Windows predefined rules (Core Networking).", NeedsVmTest = false,
        },
        new()
        {
            Id = "time", Name = "Time synchronisation",
            Why = "A wrong clock breaks TLS certificates and sign-in. The Windows Time service uses NTP on UDP 123.",
            Drafts = [Out("time", "Windows essentials: time (NTP)", Svchost, "W32Time", "UDP", "123")],
            Basis = "No predefined outbound rule exists. Windows Time runs in svchost as service W32Time.",
        },
        new()
        {
            Id = "windows-update", Name = "Windows Update",
            Why = "Security updates. Downloads go through several services; if any is missing, updates fail quietly.",
            Drafts =
            [
                Out("wu-wuauserv", "Windows essentials: Windows Update service", Svchost, "wuauserv", "TCP", "80", "443"),
                Out("wu-bits", "Windows essentials: Background Intelligent Transfer", Svchost, "BITS", "TCP", "80", "443"),
                Out("wu-dosvc", "Windows essentials: Delivery Optimization", Svchost, "DoSvc", "TCP", "80", "443"),
                Out("wu-usosvc", "Windows essentials: Update Orchestrator", Svchost, "UsoSvc", "TCP", "80", "443"),
                Out("wu-mouso", "Windows essentials: Update Orchestrator worker", @"%SystemRoot%\System32\MoUsoCoreWorker.exe", null, "TCP", "80", "443"),
            ],
            Basis = "Service-bound rules. Microsoft notes that Windows Update may fail with service-bound svchost rules: this needs the VM experiment. "
                    + "If it fails, the choice is a broader rule; the builder shows that exposure and asks before adding it.",
        },
        new()
        {
            Id = "defender", Name = "Microsoft Defender updates and cloud protection",
            Why = "Security intelligence updates and cloud lookups. Defender's engine runs from a versioned folder, so its rules bind to the services.",
            Drafts =
            [
                Out("defender-windefend", "Windows essentials: Defender Antivirus service", null, "WinDefend", "TCP", "443"),
                Out("defender-mdcore", "Windows essentials: Defender Core service", null, "MDCoreSvc", "TCP", "443"),
                Out("defender-smartscreen", "Windows essentials: SmartScreen", @"%SystemRoot%\System32\smartscreen.exe", null, "TCP", "443"),
            ],
            Basis = "Bound by service SID because the program path changes with every platform update. Signature downloads also use Windows Update.",
        },
        new()
        {
            Id = "certificates", Name = "Certificate checks",
            Why = "Windows downloads root certificate updates and revocation lists; without them some TLS connections fail.",
            Drafts = [Out("crypt", "Windows essentials: Cryptographic Services", Svchost, "CryptSvc", "TCP", "80", "443")],
            Basis = "The Cryptographic Services service updates roots. Programs fetch revocation data themselves, under their own rules.",
        },
        new()
        {
            Id = "ncsi", Name = "Network status detection",
            Why = "Windows tests whether the internet is reachable; without it the network shows \"No internet\" and some apps stay offline.",
            Drafts = [Out("ncsi", "Windows essentials: network status (NCSI)", Svchost, "NlaSvc", "TCP", "80", "443")],
            Basis = "Network Location Awareness runs the active probe. DNS for the probe is covered by the DNS essential.",
        },
        new()
        {
            Id = "domain", Name = "Active Directory domain (Group Policy, sign-in)", When = EssentialCondition.DomainJoined,
            Why = "Group Policy and domain sign-in. Losing them cuts the computer off from its administrators.",
            PredefinedRuleIds = ["CoreNet-GP-Out-TCP", "CoreNet-GP-NP-Out-TCP", "CoreNet-GP-LSASS-Out-TCP"],
            Drafts =
            [
                Out("ad-kerberos-tcp", "Windows essentials: Kerberos (TCP)", @"%SystemRoot%\System32\lsass.exe", null, "TCP", "88", "464"),
                Out("ad-kerberos-udp", "Windows essentials: Kerberos (UDP)", @"%SystemRoot%\System32\lsass.exe", null, "UDP", "88", "464"),
                Out("ad-ldap-udp", "Windows essentials: LDAP ping (UDP)", @"%SystemRoot%\System32\lsass.exe", null, "UDP", "389"),
            ],
            Basis = "Windows predefined Group Policy rules plus Kerberos and LDAP for lsass. A managed computer should get these from its central package instead.",
        },
    ];

    /// <summary>
    /// For a central package that ignores local rules: Windows' predefined rules are local, so without these the devices
    /// get no address and resolve no names, and could then not receive a corrected policy either.
    /// </summary>
    public static IReadOnlyList<RuleDraft> WithoutLocalRules { get; } =
    [
        Out("central-dhcp4-out", "Windows essentials: DHCP (out)", Svchost, "Dhcp", "UDP", "67") with { LocalPorts = ["68"] },
        In("central-dhcp4-in", "Windows essentials: DHCP (in)", Svchost, "Dhcp", "UDP") with { LocalPorts = ["68"], RemotePorts = ["67"] },
        Out("central-dhcp6-out", "Windows essentials: DHCPv6 (out)", Svchost, "Dhcp", "UDP", "547") with { LocalPorts = ["546"] },
        In("central-dhcp6-in", "Windows essentials: DHCPv6 (in)", Svchost, "Dhcp", "UDP") with { LocalPorts = ["546"], RemotePorts = ["547"] },
        Out("central-dns-udp", "Windows essentials: DNS over UDP", Svchost, "Dnscache", "UDP", "53"),
        Out("dns-tcp", "Windows essentials: DNS over TCP", Svchost, "Dnscache", "TCP", "53"),
        // Packet Too Big, router and neighbour discovery.
        Out("central-icmp6-out", "Windows essentials: IPv6 neighbour discovery (out)", null, null, "ICMPv6") with { IcmpTypes = ["2", "133", "135", "136"] },
        In("central-icmp6-in", "Windows essentials: IPv6 neighbour discovery (in)", null, null, "ICMPv6") with { IcmpTypes = ["2", "134", "135", "136"] },
    ];

    private static RuleDraft In(string seed, string name, string? program, string? service, string protocol) =>
        Out(seed, name, program, service, protocol) with { Direction = RuleDirection.Inbound };

    /// <summary>The essentials that apply here.</summary>
    public static IEnumerable<EssentialItem> For(bool domainJoined) =>
        Catalog.Where(e => e.When == EssentialCondition.Always || (e.When == EssentialCondition.DomainJoined && domainJoined));

    /// <summary>Which predefined rules exist and whether they are enabled. Only local or policy rules with the exact name count.</summary>
    public static EssentialStatus Resolve(EssentialItem item, IEnumerable<FirewallRule> rules)
    {
        ArgumentNullException.ThrowIfNull(item);
        var byId = rules.Where(r => !r.Origin.IsHyperV()).GroupBy(r => r.Id, StringComparer.Ordinal).ToDictionary(g => g.Key, g => g.First(), StringComparer.Ordinal);
        List<string> enabled = [], disabled = [], missing = [];
        foreach (var id in item.PredefinedRuleIds)
        {
            if (!byId.TryGetValue(id, out var r)) missing.Add(id);
            else if (r.Enabled) enabled.Add(id);
            else disabled.Add(id);
        }
        return new EssentialStatus(item, enabled, disabled, missing);
    }
}
