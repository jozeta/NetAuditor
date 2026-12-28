using NetAuditor.Core.Pipe;

namespace NetAuditor.Core.Usage;

/// <summary>What would let a blocked connection through.</summary>
public enum BlockRemedy
{
    /// <summary>Nothing allowed it, so the default action blocked it: a narrow allow rule would let it through.</summary>
    AllowRule,
    /// <summary>A local block rule stopped it. An allow rule does not help: a block rule always wins.</summary>
    ChangeBlockRule,
    /// <summary>A rule from Group Policy or MDM stopped it: only the administrator can change that.</summary>
    AskAdministrator,
    /// <summary>No program was listening on the port, so there was nothing to reach. A rule would change nothing.</summary>
    NothingListening,
    /// <summary>Windows itself, not a firewall rule or default action, stopped it.</summary>
    NotARule,
    Unknown,
}

/// <param name="StoppedBy">What stopped the connection, with its basis in words.</param>
/// <param name="WhatWouldAllow">What would let it through, or why nothing should.</param>
/// <param name="RuleIds">The block rules involved.</param>
public sealed record BlockAdvice(BlockRemedy Remedy, string StoppedBy, string WhatWouldAllow, IReadOnlyList<string> RuleIds);

/// <summary>
/// Explains one blocked connection: what stopped it and what would let it through. It says only what the record supports;
/// a filter it does not know stays unknown.
/// </summary>
public static class BlockAdvisor
{
    private const string BlockWins = "In Windows Firewall a block rule always wins, so a new allow rule would not help.";

    // Names Windows gives its own filters: "Filter Origin" in events 5157 and 5152, and filter display names in WFP events.
    private static readonly (string Text, BlockRemedy Remedy, string StoppedBy, string WhatWouldAllow)[] KnownFilters =
    [
        ("stealth", BlockRemedy.NothingListening, "Windows' stealth filter: no program was listening on that port.",
            "Nothing needs allowing. If a program should answer here, start it first; the port then becomes reachable only if a rule allows it."),
        ("port scanning prevention", BlockRemedy.NothingListening, "Windows' port-scanning filter: no program was listening on that port.",
            "Nothing needs allowing. If a program should answer here, start it first; the port then becomes reachable only if a rule allows it."),
        ("query user", BlockRemedy.AllowRule, "The default inbound action: no rule allows this program to accept connections.",
            "An inbound allow rule for this program. Allow only the senders that need it."),
        ("service hardening", BlockRemedy.NotARule, "Windows Service Hardening: the service itself is limited to the traffic it needs.",
            "A firewall rule does not lift this limit. It is part of how Windows protects the service."),
        ("quarantine", BlockRemedy.NotARule, "Windows' quarantine filter, used while a network interface is being identified.",
            "Usually nothing: it ends by itself when Windows has recognised the network."),
        ("boot", BlockRemedy.NotARule, "Windows' boot-time filter, active until the firewall service has started.",
            "Nothing: it ends when the firewall service is running."),
        ("appcontainer loopback", BlockRemedy.NotARule, "Store apps may not connect to this computer itself (loopback).",
            "A firewall rule does not lift this. It is an app isolation setting."),
        ("universal windows platform", BlockRemedy.NotARule, "The default for Store apps: the app has no permission or rule for this traffic.",
            "Usually the app's own network permission is missing. A program rule does not apply to a Store app; a rule must name its package."),
    ];

    public static BlockAdvice Explain(BlockedRow blocked, IEnumerable<RuleRow> rules)
    {
        ArgumentNullException.ThrowIfNull(blocked);
        ArgumentNullException.ThrowIfNull(rules);
        bool observed = blocked.RuleIds.Count > 0 && blocked.Basis is nameof(BlockBasis.ObservedRule) or nameof(BlockBasis.ObservedNameOnly);
        IReadOnlyList<string> named = observed ? blocked.RuleIds : blocked.Basis == nameof(BlockBasis.Evaluated) ? blocked.EvaluatedRuleIds : [];
        if (named.Count > 0) return FromRules(blocked, named, observed, rules);

        if ((blocked.FilterOrigin ?? blocked.FilterName) is { Length: > 0 } filter)
        {
            foreach (var known in KnownFilters)
                if (filter.Contains(known.Text, StringComparison.OrdinalIgnoreCase))
                    return new(known.Remedy, $"{known.StoppedBy} Windows reported the filter \"{filter}\".", known.WhatWouldAllow, []);
            if (filter.Contains("default", StringComparison.OrdinalIgnoreCase))
                return Default(blocked, $"Windows reported the filter \"{filter}\".");
        }
        else if (blocked.Explanation.StartsWith(BlockAttributor.EvaluatedDefault, StringComparison.Ordinal))
            return Default(blocked, "Windows did not name a filter; this is evaluated from the current rules.");

        if (blocked.Explanation.StartsWith(BlockAttributor.EvaluatedAllow, StringComparison.Ordinal))
            return new(BlockRemedy.Unknown, "Not known. The current rules would allow this connection.",
                "It may work now: the rules may have changed since. If it is still blocked, something other than the firewall rules stops it, for example another security product.", []);
        return new(BlockRemedy.Unknown, "Not known: the record does not name a rule or a filter this app recognises.",
            "Not known. Turning on Windows' block auditing (Coverage page) makes Windows name the program and the rule for later blocks.", []);
    }

    private static BlockAdvice Default(BlockedRow b, string basis)
    {
        bool inbound = b.Direction == "Inbound";
        return new(BlockRemedy.AllowRule, $"The default {(inbound ? "inbound " : b.Direction == "Outbound" ? "outbound " : "")}action: no rule allowed this connection. {basis}",
            string.IsNullOrEmpty(b.AppPath)
                ? "An allow rule for the program. Windows did not report which program it was, so a rule cannot be prepared: a rule without a program would allow every program."
                : inbound ? "An inbound allow rule for this program and port. Allow only the senders that need it."
                : "An outbound allow rule for this program, as narrow as its use allows.", []);
    }

    private static BlockAdvice FromRules(BlockedRow blocked, IReadOnlyList<string> named, bool observed, IEnumerable<RuleRow> rules)
    {
        var wanted = new HashSet<string>(named, StringComparer.OrdinalIgnoreCase);
        var found = rules.Where(r => wanted.Contains(r.Id)).ToList();
        var active = found.Where(r => r.Enabled && r.Action == "Block").ToList();
        string basis = !observed ? "This is evaluated from the current rules; Windows did not name a rule."
            : blocked.Basis == nameof(BlockBasis.ObservedNameOnly) && named.Count > 1 ? "Windows reported only the name, and several rules have it."
            : "Windows named the rule.";
        if (active.Count == 0)
            return new(BlockRemedy.Unknown, found.Count == 0 ? $"A rule that no longer exists ({string.Join(", ", named.Take(3))}). {basis}"
                    : $"The rule \"{found[0].DisplayName}\", which is now off or no longer blocks. {basis}",
                "It may work now. If not, wait for the next block: it is recorded with its own reason.", [.. named]);

        string names = string.Join(", ", active.Take(3).Select(r => $"\"{r.DisplayName}\"")) + (active.Count > 3 ? $" and {active.Count - 3} more" : "");
        string stopped = $"{(active.Count == 1 ? "The block rule" : "Block rules:")} {names}. {basis}";
        var ids = active.Select(r => r.Id).ToList();
        if (active.Any(r => r.Origin is not ("Local" or "Static" or "Dynamic")))
            return new(BlockRemedy.AskAdministrator, stopped, $"{BlockWins} The rule comes from {active.First(r => r.Origin is not ("Local" or "Static" or "Dynamic")).Origin}: ask the administrator to change it.", ids);
        return new(BlockRemedy.ChangeBlockRule, stopped,
            $"{BlockWins} Turn the block rule off, or make it narrower, if this traffic should be allowed. Check first why the rule exists.", ids);
    }
}
