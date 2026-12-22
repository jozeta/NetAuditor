using System.Collections.Immutable;

namespace NetAuditor.Core.Firewall;

/// <summary>
/// Turns raw CIM values into the rule model. A value that cannot be interpreted is never dropped
/// silently: its part of the rule becomes Unreadable (so conditions on it evaluate as Unknown) and
/// a problem is reported.
/// </summary>
public static class FirewallRuleMapper
{
    // EnforcementStatus value map (MSFT_NetFirewallRule qualifiers, verified 2026-12-22).
    private static readonly string[] EnforcementNames =
    [
        "Invalid", "Full", "FirewallOffInProfile", "CategoryOff", "DisabledObject", "InactiveProfile",
        "LocalAddressResolutionEmpty", "RemoteAddressResolutionEmpty", "LocalPortResolutionEmpty", "RemotePortResolutionEmpty",
        "InterfaceResolutionEmpty", "ApplicationResolutionEmpty", "RemoteMachineEmpty", "RemoteUserEmpty",
        "LocalGlobalOpenPortsDisallowed", "LocalAuthorizedApplicationsDisallowed", "LocalFirewallRulesDisallowed",
        "LocalConsecRulesDisallowed", "NotTargetPlatform", "OptimizedOut", "LocalUserEmpty", "TransportMachinesEmpty",
        "TunnelMachinesEmpty", "TupleResolutionEmpty", "NetNameResolutionEmpty", "Duplicate",
    ];

    public static string EnforcementName(int value) =>
        value >= 0 && value < EnforcementNames.Length ? EnforcementNames[value] : $"Unknown({value})";

    public static (FirewallRule Rule, ImmutableArray<string> Problems) Map(RawRule raw)
    {
        ArgumentNullException.ThrowIfNull(raw);
        var problems = ImmutableArray.CreateBuilder<string>();
        var unreadable = raw.Unreadable | raw.Negated;
        if (raw.Negated != UnreadableParts.None) problems.Add($"Negated conditions ({raw.Negated}) are not modelled; they are treated as unknown.");

        T Enum<T>(int? value, T fallback, string field) where T : struct, System.Enum
        {
            if (value is { } v && System.Enum.IsDefined(typeof(T), v)) return (T)(object)v;
            problems.Add(value is null ? $"{field} is missing." : $"{field} has the unknown value {value}.");
            return fallback;
        }

        // The fallbacks are deliberately the "most exposed" reading where safety depends on it
        // (inbound, allow, all profiles); each fallback is reported as a problem above.
        var rule = new FirewallRule
        {
            Id = raw.InstanceId,
            DisplayName = string.IsNullOrEmpty(raw.DisplayName) ? raw.InstanceId : raw.DisplayName,
            Group = string.IsNullOrEmpty(raw.DisplayGroup) ? null : raw.DisplayGroup,
            Description = raw.Description,
            Enabled = raw.Enabled is not 2, // 1 True, 2 False
            Direction = Enum(raw.Direction, RuleDirection.Inbound, "Direction"),
            Action = Enum(raw.Action, RuleAction.Allow, "Action"),
            Profiles = raw.Profiles is 0 or null ? FirewallProfiles.All : (FirewallProfiles)(raw.Profiles.Value & (int)FirewallProfiles.All),
            Origin = Enum(raw.PolicyStoreSourceType, RuleOrigin.None, "PolicyStoreSourceType"),
            PolicyStoreSource = raw.PolicyStoreSource,
            EdgeTraversal = raw.EdgeTraversalPolicy is null ? EdgeTraversal.Block : Enum(raw.EdgeTraversalPolicy, EdgeTraversal.Allow, "EdgeTraversalPolicy"),
            Owner = NullIfEmpty(raw.Owner),
            PolicyAppId = NullIfEmpty(raw.PolicyAppId),
            RemoteDynamicKeywords = raw.RemoteDynamicKeywordAddresses.IsDefault ? [] : raw.RemoteDynamicKeywordAddresses,
            EnforcementStatus = raw.EnforcementStatus.IsDefault ? [] : [.. raw.EnforcementStatus.Select(EnforcementName)],
        };
        if (raw.Enabled is not (1 or 2)) problems.Add($"Enabled has the value {raw.Enabled?.ToString(System.Globalization.CultureInfo.InvariantCulture) ?? "(missing)"}; treated as enabled.");

        // Protocol and ports.
        if (!unreadable.HasFlag(UnreadableParts.PortsAndProtocol))
        {
            try
            {
                rule = rule with
                {
                    Protocol = IpProtocol.Parse(raw.Protocol),
                    LocalPorts = PortSet.Parse(raw.LocalPort.IsDefault ? [] : raw.LocalPort),
                    RemotePorts = PortSet.Parse(raw.RemotePort.IsDefault ? [] : raw.RemotePort),
                    IcmpTypes = raw.IcmpType.IsDefault ? [] : [.. raw.IcmpType.Where(t => !t.Equals("Any", StringComparison.OrdinalIgnoreCase))],
                };
            }
            catch (FormatException e) { unreadable |= UnreadableParts.PortsAndProtocol; problems.Add($"Ports or protocol: {e.Message}"); }
        }

        // Addresses.
        if (!unreadable.HasFlag(UnreadableParts.Addresses))
        {
            try
            {
                rule = rule with
                {
                    LocalAddresses = AddressSet.Parse(raw.LocalAddress.IsDefault ? [] : raw.LocalAddress),
                    RemoteAddresses = AddressSet.Parse(raw.RemoteAddress.IsDefault ? [] : raw.RemoteAddress),
                };
            }
            catch (FormatException e) { unreadable |= UnreadableParts.Addresses; problems.Add($"Addresses: {e.Message}"); }
        }

        // Application and service.
        if (!unreadable.HasFlag(UnreadableParts.Application))
            rule = rule with { Program = AnyToNull(raw.AppPath), Package = AnyToNull(raw.Package) };
        if (!unreadable.HasFlag(UnreadableParts.Service))
            rule = rule with { Service = AnyToNull(raw.ServiceName) };

        // Interfaces.
        if (!unreadable.HasFlag(UnreadableParts.InterfaceTypes) && raw.InterfaceType is { } it)
        {
            if ((it & ~7) != 0) { unreadable |= UnreadableParts.InterfaceTypes; problems.Add($"InterfaceType has the unknown value {it}."); }
            else rule = rule with { InterfaceTypes = (InterfaceTypes)it };
        }
        if (!unreadable.HasFlag(UnreadableParts.Interfaces) && !raw.InterfaceAlias.IsDefaultOrEmpty)
        {
            var aliases = raw.InterfaceAlias.Where(a => !a.Equals("Any", StringComparison.OrdinalIgnoreCase)).ToImmutableArray();
            rule = rule with { Interfaces = aliases };
        }

        // IPsec conditions: kept as text; any of them makes the rule's match depend on authentication.
        if (!unreadable.HasFlag(UnreadableParts.Security))
        {
            var security = ImmutableArray.CreateBuilder<string>();
            if (raw.Authentication is > 0) security.Add($"Authentication={raw.Authentication}");
            if (raw.Encryption is > 0) security.Add($"Encryption={raw.Encryption}");
            if (raw.OverrideBlockRules == true) security.Add("OverrideBlockRules");
            if (NullIfEmpty(raw.LocalUsers) is { } lu) security.Add($"LocalUsers={lu}");
            if (NullIfEmpty(raw.RemoteUsers) is { } ru) security.Add($"RemoteUsers={ru}");
            if (NullIfEmpty(raw.RemoteMachines) is { } rm) security.Add($"RemoteMachines={rm}");
            rule = rule with { SecurityConditions = security.ToImmutable() };
        }

        return (rule with { Unreadable = unreadable }, problems.ToImmutable());
    }

    /// <summary>Maps <c>MSFT_NetFirewallProfile</c> values. Null values stay NotConfigured.</summary>
    public static FirewallProfileSettings MapProfile(FirewallProfiles profile, IReadOnlyDictionary<string, object?> values)
    {
        ArgumentNullException.ThrowIfNull(values);
        GpoBool B(string name) => values.TryGetValue(name, out var v) && v is not null && Convert.ToInt32(v, System.Globalization.CultureInfo.InvariantCulture) is var i && i is >= 0 and <= 2 ? (GpoBool)i : GpoBool.NotConfigured;
        DefaultAction A(string name) => values.TryGetValue(name, out var v) && v is not null && Convert.ToInt32(v, System.Globalization.CultureInfo.InvariantCulture) is var i && i is 2 or 4 ? (DefaultAction)i : DefaultAction.NotConfigured;
        return new FirewallProfileSettings
        {
            Profile = profile,
            Enabled = B("Enabled"),
            DefaultInboundAction = A("DefaultInboundAction"),
            DefaultOutboundAction = A("DefaultOutboundAction"),
            AllowInboundRules = B("AllowInboundRules"),
            AllowLocalFirewallRules = B("AllowLocalFirewallRules"),
            AllowLocalIPsecRules = B("AllowLocalIPsecRules"),
            NotifyOnListen = B("NotifyOnListen"),
            LogAllowed = B("LogAllowed"),
            LogBlocked = B("LogBlocked"),
            LogIgnored = B("LogIgnored"),
            LogFileName = values.TryGetValue("LogFileName", out var f) ? f as string : null,
            LogMaxSizeKilobytes = values.TryGetValue("LogMaxSizeKilobytes", out var s) && s is not null ? Convert.ToInt64(s, System.Globalization.CultureInfo.InvariantCulture) : null,
            DisabledInterfaceAliases = values.TryGetValue("DisabledInterfaceAliases", out var d) && d is string[] arr
                ? [.. arr.Where(a => !a.Equals("NotConfigured", StringComparison.OrdinalIgnoreCase))] : [],
        };
    }

    private static string? NullIfEmpty(string? s) => string.IsNullOrWhiteSpace(s) ? null : s;

    private static string? AnyToNull(string? s) => NullIfEmpty(s) is { } v && !v.Equals("Any", StringComparison.OrdinalIgnoreCase) ? v : null;
}
