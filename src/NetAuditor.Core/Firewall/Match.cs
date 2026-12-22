namespace NetAuditor.Core.Firewall;

/// <summary>
/// Three-valued match. <see cref="Unknown"/> means the answer depends on something not known here
/// (a keyword resolved at run time, a field that could not be read): it is never turned into a guess.
/// </summary>
public enum Match { No = 0, Yes = 1, Unknown = 2 }

public static class MatchLogic
{
    /// <summary>All conditions must hold: any No wins, then any Unknown.</summary>
    public static Match And(Match a, Match b) => a == Match.No || b == Match.No ? Match.No : a == Match.Unknown || b == Match.Unknown ? Match.Unknown : Match.Yes;

    /// <summary>Any condition may hold: any Yes wins, then any Unknown.</summary>
    public static Match Or(Match a, Match b) => a == Match.Yes || b == Match.Yes ? Match.Yes : a == Match.Unknown || b == Match.Unknown ? Match.Unknown : Match.No;

    public static Match From(bool value) => value ? Match.Yes : Match.No;
}
