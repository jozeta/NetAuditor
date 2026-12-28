using System.Collections.Immutable;
using System.Globalization;

namespace NetAuditor.Core.Firewall;

// Enumeration values are those of the NetSecurity module and the MSFT_NetFirewall* CIM classes
// (verified 2026-12-22 from the class qualifiers and Microsoft.PowerShell.Cmdletization.GeneratedTypes.NetSecurity).

public enum RuleDirection { Inbound = 1, Outbound = 2 }

/// <summary><c>AllowBypass</c> allows authenticated (IPsec) traffic even when a block rule matches.</summary>
public enum RuleAction { Allow = 2, AllowBypass = 3, Block = 4 }

[Flags]
public enum FirewallProfiles { None = 0, Domain = 1, Private = 2, Public = 4, All = Domain | Private | Public }

/// <summary>Where a rule comes from (<c>PolicyStoreSourceType</c>).</summary>
public enum RuleOrigin
{
    None = 0, Local = 1, GroupPolicy = 2, Dynamic = 3, Generated = 4, Hardcoded = 5, Mdm = 6,
    HostFirewallLocal = 8, HostFirewallGroupPolicy = 9, HostFirewallDynamic = 10, HostFirewallMdm = 11,
}

public enum EdgeTraversal { Block = 0, Allow = 1, DeferToUser = 2, DeferToApp = 3 }

/// <summary>Interface types a rule applies to. <see cref="Any"/> (0) means all.</summary>
[Flags]
public enum InterfaceTypes { Any = 0, Wired = 1, Wireless = 2, RemoteAccess = 4 }

/// <summary><c>GpoBoolean</c>: a setting can be explicitly true, false, or left to the default.</summary>
public enum GpoBool { False = 0, True = 1, NotConfigured = 2 }

/// <summary>Profile default action. <see cref="NotConfigured"/> falls back to the Windows default.</summary>
public enum DefaultAction { NotConfigured = 0, Allow = 2, Block = 4 }

public static class RuleOrigins
{
    public static bool IsPolicy(this RuleOrigin origin) =>
        origin is RuleOrigin.GroupPolicy or RuleOrigin.Mdm or RuleOrigin.HostFirewallGroupPolicy or RuleOrigin.HostFirewallMdm;

    /// <summary>Local rules: the only kind the local merge setting can switch off, and the only kind a user may edit.</summary>
    public static bool IsLocal(this RuleOrigin origin) => origin is RuleOrigin.Local or RuleOrigin.HostFirewallLocal;

    public static bool IsHyperV(this RuleOrigin origin) => origin >= RuleOrigin.HostFirewallLocal;
}

/// <summary>IP protocol of a rule: <see cref="Any"/> or one protocol number.</summary>
public readonly record struct IpProtocol(int? Number)
{
    public static readonly IpProtocol Any = new(null);
    public static readonly IpProtocol Tcp = new(6);
    public static readonly IpProtocol Udp = new(17);
    public static readonly IpProtocol IcmpV4 = new(1);
    public static readonly IpProtocol IcmpV6 = new(58);

    public bool IsAny => Number is null;

    /// <summary>Ports apply only to TCP and UDP.</summary>
    public bool HasPorts => Number is 6 or 17;

    /// <exception cref="FormatException">Not a protocol name or number 0–255.</exception>
    public static IpProtocol Parse(string? value)
    {
        string v = (value ?? "").Trim();
        if (v.Length == 0 || v.Equals("Any", StringComparison.OrdinalIgnoreCase) || v == "*") return Any;
        return v.ToUpperInvariant() switch
        {
            "TCP" => Tcp,
            "UDP" => Udp,
            "ICMPV4" => IcmpV4,
            "ICMPV6" => IcmpV6,
            _ when int.TryParse(v, NumberStyles.None, CultureInfo.InvariantCulture, out int n) && n <= 255 => new IpProtocol(n),
            _ => throw new FormatException($"'{v}' is not a protocol name or number."),
        };
    }

    public override string ToString() => Number switch
    {
        null => "Any",
        6 => "TCP",
        17 => "UDP",
        1 => "ICMPv4",
        58 => "ICMPv6",
        int n => n.ToString(CultureInfo.InvariantCulture),
    };
}

/// <summary>Parts of a rule that could not be read. Conditions in these parts evaluate as Unknown.</summary>
[Flags]
public enum UnreadableParts
{
    None = 0,
    PortsAndProtocol = 1,
    Addresses = 2,
    Interfaces = 4,
    InterfaceTypes = 8,
    Application = 16,
    Service = 32,
    Security = 64,
}

/// <summary>
/// One firewall rule from the effective policy (ActiveStore): the rule plus the conditions of its
/// filter classes, joined on InstanceID. Text values (names, paths) are as Windows stores them and
/// are attacker-controlled data, never code.
/// </summary>
public sealed record FirewallRule
{
    public required string Id { get; init; }
    public required string DisplayName { get; init; }
    public string? Group { get; init; }
    public string? Description { get; init; }
    public bool Enabled { get; init; } = true;
    public RuleDirection Direction { get; init; } = RuleDirection.Inbound;
    public RuleAction Action { get; init; } = RuleAction.Allow;
    public FirewallProfiles Profiles { get; init; } = FirewallProfiles.All;
    public RuleOrigin Origin { get; init; } = RuleOrigin.Local;
    public string? PolicyStoreSource { get; init; }

    /// <summary>Program path as stored (may contain environment variables). Null = any program.</summary>
    public string? Program { get; init; }
    /// <summary>Package (AppContainer) SID. Null = any.</summary>
    public string? Package { get; init; }
    /// <summary>Service short name. Null = any; "*" = any service (but not a non-service process).</summary>
    public string? Service { get; init; }

    public IpProtocol Protocol { get; init; } = IpProtocol.Any;
    public PortSet LocalPorts { get; init; } = PortSet.Any;
    public PortSet RemotePorts { get; init; } = PortSet.Any;
    public ImmutableArray<string> IcmpTypes { get; init; } = [];
    public AddressSet LocalAddresses { get; init; } = AddressSet.Any;
    public AddressSet RemoteAddresses { get; init; } = AddressSet.Any;
    public InterfaceTypes InterfaceTypes { get; init; } = InterfaceTypes.Any;
    /// <summary>Interface aliases. Empty = any interface.</summary>
    public ImmutableArray<string> Interfaces { get; init; } = [];
    public EdgeTraversal EdgeTraversal { get; init; } = EdgeTraversal.Block;

    /// <summary>User SID the rule is limited to (local user owner). Null = any.</summary>
    public string? Owner { get; init; }
    public string? PolicyAppId { get; init; }
    public ImmutableArray<string> RemoteDynamicKeywords { get; init; } = [];
    /// <summary>IPsec conditions (authentication, encryption, users, machines), as text. Empty = none.</summary>
    public ImmutableArray<string> SecurityConditions { get; init; } = [];

    /// <summary>Raw <c>EnforcementStatus</c> values, e.g. "Full" or "LocalFirewallRulesDisallowed".</summary>
    public ImmutableArray<string> EnforcementStatus { get; init; } = [];

    public UnreadableParts Unreadable { get; init; }

    public bool IsAllow => Action is RuleAction.Allow or RuleAction.AllowBypass;

    /// <summary>
    /// The rule has conditions Windows does not expose. Seen on Store-app capability rules: an owner
    /// SID, no program and no package, yet each rule is bound to one app package. Two such rules
    /// that look identical can apply to different apps, so they are never compared as sets.
    /// </summary>
    public bool HasHiddenConditions => Owner is not null && Program is null && Package is null;

    /// <summary>
    /// Windows reports that it does not enforce this rule at all. The status is a list: with "Full" in it the rule is
    /// enforced somewhere, and whether local rules apply is checked per profile.
    /// </summary>
    public bool IsReportedNotEnforced => !EnforcementStatus.Contains("Full") && EnforcementStatus.Any(s =>
        s is "LocalFirewallRulesDisallowed" or "DisabledObject" or "NotTargetPlatform" or "Invalid");
}

/// <summary>Settings of one firewall profile, as read from the effective policy.</summary>
public sealed record FirewallProfileSettings
{
    public required FirewallProfiles Profile { get; init; }
    public GpoBool Enabled { get; init; } = GpoBool.NotConfigured;
    public DefaultAction DefaultInboundAction { get; init; }
    public DefaultAction DefaultOutboundAction { get; init; }
    public GpoBool AllowInboundRules { get; init; } = GpoBool.NotConfigured;
    public GpoBool AllowLocalFirewallRules { get; init; } = GpoBool.NotConfigured;
    public GpoBool AllowLocalIPsecRules { get; init; } = GpoBool.NotConfigured;
    public GpoBool NotifyOnListen { get; init; } = GpoBool.NotConfigured;
    public GpoBool LogAllowed { get; init; } = GpoBool.NotConfigured;
    public GpoBool LogBlocked { get; init; } = GpoBool.NotConfigured;
    public GpoBool LogIgnored { get; init; } = GpoBool.NotConfigured;
    public string? LogFileName { get; init; }
    public long? LogMaxSizeKilobytes { get; init; }
    public ImmutableArray<string> DisabledInterfaceAliases { get; init; } = [];

    // Windows defaults for settings left NotConfigured (Windows Firewall documentation): the firewall
    // is on, inbound blocks, outbound allows, rules and local merging apply, and nothing is logged.
    public bool EffectiveEnabled => Enabled != GpoBool.False;
    public DefaultAction EffectiveInbound => DefaultInboundAction == DefaultAction.NotConfigured ? DefaultAction.Block : DefaultInboundAction;
    public DefaultAction EffectiveOutbound => DefaultOutboundAction == DefaultAction.NotConfigured ? DefaultAction.Allow : DefaultOutboundAction;
    public bool EffectiveAllowInboundRules => AllowInboundRules != GpoBool.False;
    public bool EffectiveAllowLocalRules => AllowLocalFirewallRules != GpoBool.False;
    public bool EffectiveLogBlocked => LogBlocked == GpoBool.True;
}
