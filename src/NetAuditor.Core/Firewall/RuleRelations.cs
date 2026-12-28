namespace NetAuditor.Core.Firewall;

/// <summary>A rule prepared for comparison: its program path normalised once.</summary>
public sealed record RuleShape(FirewallRule Rule, string? Program)
{
    public static RuleShape Of(FirewallRule rule, Func<string, string?> environment) =>
        new(rule, ProgramPaths.Normalize(rule?.Program, environment ?? throw new ArgumentNullException(nameof(environment))));
}

/// <summary>
/// Set relations between rules, proven per condition with exact set operations. "Covers" answers
/// only true when it is certain: anything that cannot be decided (a run-time keyword, an unreadable
/// condition, a condition that is not modelled) makes it false. The property tests check every
/// "covers" against brute-force evaluation.
/// </summary>
public static class RuleRelations
{
    /// <summary>True if every connection that <paramref name="narrow"/> matches is also matched by <paramref name="broad"/>.</summary>
    public static bool Covers(RuleShape broad, RuleShape narrow)
    {
        ArgumentNullException.ThrowIfNull(broad);
        ArgumentNullException.ThrowIfNull(narrow);
        FirewallRule b = broad.Rule, n = narrow.Rule;
        if (b.Direction != n.Direction) return false;
        if ((n.Profiles & ~b.Profiles) != 0) return false;
        if (b.Unreadable != UnreadableParts.None || n.Unreadable != UnreadableParts.None) return false;
        if (b.HasHiddenConditions) return false;

        // Protocol and ports.
        if (!b.Protocol.IsAny && b.Protocol != n.Protocol) return false;
        if (b.Protocol.HasPorts && !(n.LocalPorts.IsSubsetOf(b.LocalPorts) && n.RemotePorts.IsSubsetOf(b.RemotePorts))) return false;
        if (!IcmpCovers(b, n)) return false;

        // Addresses.
        if (!n.LocalAddresses.IsSubsetOf(b.LocalAddresses) || !n.RemoteAddresses.IsSubsetOf(b.RemoteAddresses)) return false;

        // Application, package, service.
        if (broad.Program is not null && (broad.Program != narrow.Program || !ProgramPaths.IsResolved(broad.Program))) return false;
        if (b.Package is not null && !string.Equals(b.Package, n.Package, StringComparison.OrdinalIgnoreCase)) return false;
        if (b.Service is not null)
        {
            if (n.Service is null) return false;                         // any process vs services only
            if (b.Service != "*" && !string.Equals(b.Service, n.Service, StringComparison.OrdinalIgnoreCase)) return false;
        }

        // Interfaces.
        if (b.InterfaceTypes != InterfaceTypes.Any && (n.InterfaceTypes == InterfaceTypes.Any || (n.InterfaceTypes & ~b.InterfaceTypes) != 0)) return false;
        if (!b.Interfaces.IsDefaultOrEmpty && (n.Interfaces.IsDefaultOrEmpty || n.Interfaces.Except(b.Interfaces, StringComparer.OrdinalIgnoreCase).Any())) return false;

        // Edge traversal widens what an inbound rule matches.
        if (n.Direction == RuleDirection.Inbound && !EdgeCovers(b.EdgeTraversal, n.EdgeTraversal)) return false;

        // Conditions that are not modelled: the broad rule must not have them, or have exactly the same.
        return OpaqueCovers(b, n);
    }

    /// <summary>Whether some connection matches both rules: Yes, No, or Unknown when it depends on something undecidable.</summary>
    public static Match Overlaps(RuleShape a, RuleShape b)
    {
        ArgumentNullException.ThrowIfNull(a);
        ArgumentNullException.ThrowIfNull(b);
        FirewallRule x = a.Rule, y = b.Rule;
        if (x.Direction != y.Direction || (x.Profiles & y.Profiles) == 0) return Match.No;
        var m = x.Unreadable != UnreadableParts.None || y.Unreadable != UnreadableParts.None ? Match.Unknown : Match.Yes;

        if (!x.Protocol.IsAny && !y.Protocol.IsAny && x.Protocol != y.Protocol) return Match.No;
        if (x.Protocol.HasPorts && y.Protocol.HasPorts)
        {
            m = MatchLogic.And(m, x.LocalPorts.Overlaps(y.LocalPorts));
            m = MatchLogic.And(m, x.RemotePorts.Overlaps(y.RemotePorts));
        }
        m = MatchLogic.And(m, x.LocalAddresses.Overlaps(y.LocalAddresses));
        m = MatchLogic.And(m, x.RemoteAddresses.Overlaps(y.RemoteAddresses));
        if (m == Match.No) return m;

        if (a.Program is not null && b.Program is not null) m = MatchLogic.And(m, ProgramPaths.Compare(a.Program, b.Program));
        if (m == Match.No) return m;
        if (x.Package is not null && y.Package is not null && !string.Equals(x.Package, y.Package, StringComparison.OrdinalIgnoreCase)) return Match.No;
        if (x.Service is not null && y.Service is not null && x.Service != "*" && y.Service != "*"
            && !string.Equals(x.Service, y.Service, StringComparison.OrdinalIgnoreCase)) return Match.No;
        if (x.InterfaceTypes != InterfaceTypes.Any && y.InterfaceTypes != InterfaceTypes.Any && (x.InterfaceTypes & y.InterfaceTypes) == 0) return Match.No;
        if (!x.Interfaces.IsDefaultOrEmpty && !y.Interfaces.IsDefaultOrEmpty && !x.Interfaces.Intersect(y.Interfaces, StringComparer.OrdinalIgnoreCase).Any()) return Match.No;

        // "This program" and "this service" need not be the same process: some connection may match both, or none.
        if (HasOwnIdentity(x, y) && HasOwnIdentity(y, x)) m = MatchLogic.And(m, Match.Unknown);

        bool opaque = HasOpaque(x) || HasOpaque(y) || !x.IcmpTypes.IsDefaultOrEmpty || !y.IcmpTypes.IsDefaultOrEmpty;
        return opaque ? MatchLogic.And(m, Match.Unknown) : m;
    }

    /// <summary>Whether <paramref name="a"/> names a program, service or package where <paramref name="b"/> names none of that kind.</summary>
    private static bool HasOwnIdentity(FirewallRule a, FirewallRule b) =>
        (a.Program is not null && b.Program is null) || (a.Service is not null && b.Service is null) || (a.Package is not null && b.Package is null);

    /// <summary>Rank of how much an edge traversal setting lets in; the two "defer" settings are not comparable.</summary>
    private static bool EdgeCovers(EdgeTraversal broad, EdgeTraversal narrow) =>
        broad == narrow || narrow == EdgeTraversal.Block || broad == EdgeTraversal.Allow;

    private static bool IcmpCovers(FirewallRule b, FirewallRule n)
    {
        static bool IsAny(FirewallRule r) => r.IcmpTypes.IsDefaultOrEmpty || r.IcmpTypes.Contains("Any", StringComparer.OrdinalIgnoreCase);
        if (IsAny(b)) return true;
        return !IsAny(n) && !n.IcmpTypes.Except(b.IcmpTypes, StringComparer.OrdinalIgnoreCase).Any();
    }

    private static bool HasOpaque(FirewallRule r) =>
        r.Owner is not null || r.PolicyAppId is not null || !r.RemoteDynamicKeywords.IsDefaultOrEmpty || !r.SecurityConditions.IsDefaultOrEmpty;

    private static bool OpaqueCovers(FirewallRule b, FirewallRule n)
    {
        if (!HasOpaque(b)) return true;
        return string.Equals(b.Owner, n.Owner, StringComparison.OrdinalIgnoreCase)
               && string.Equals(b.PolicyAppId, n.PolicyAppId, StringComparison.OrdinalIgnoreCase)
               && b.RemoteDynamicKeywords.Order().SequenceEqual(n.RemoteDynamicKeywords.Order())
               && b.SecurityConditions.Order().SequenceEqual(n.SecurityConditions.Order());
    }
}
