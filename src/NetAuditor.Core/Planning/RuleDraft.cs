using System.Collections.Immutable;
using System.Text.RegularExpressions;
using NetAuditor.Core.Firewall;

namespace NetAuditor.Core.Planning;

/// <summary>
/// A rule the user is building, or one in a change set or export. The same model feeds the builder,
/// RuleHelper and every export format, so they cannot drift apart.
/// Empty port and address lists mean "any".
/// </summary>
public sealed partial record RuleDraft
{
    /// <summary>32 lowercase hex characters issued by this app. It names the rule and marks its description.</summary>
    public required string Id { get; init; }
    public required string DisplayName { get; init; }
    public string? Description { get; init; }
    public RuleDirection Direction { get; init; } = RuleDirection.Outbound;
    public RuleAction Action { get; init; } = RuleAction.Allow;
    public bool Enabled { get; init; } = true;

    public string? Program { get; init; }
    public string? Service { get; init; }
    /// <summary>Package (AppContainer) SID, S-1-15-2-….</summary>
    public string? PackageSid { get; init; }
    public string? PolicyAppId { get; init; }

    /// <summary>"Any", "TCP", "UDP", "ICMPv4", "ICMPv6" or a protocol number.</summary>
    public string Protocol { get; init; } = "Any";
    public ImmutableArray<string> LocalPorts { get; init; } = [];
    public ImmutableArray<string> RemotePorts { get; init; } = [];
    public ImmutableArray<string> LocalAddresses { get; init; } = [];
    public ImmutableArray<string> RemoteAddresses { get; init; } = [];
    public ImmutableArray<string> IcmpTypes { get; init; } = [];
    public FirewallProfiles Profiles { get; init; } = FirewallProfiles.All;
    public InterfaceTypes InterfaceTypes { get; init; } = InterfaceTypes.Any;

    /// <summary>
    /// A temporary rule: RuleHelper registers a task that removes it after this time (UTC, whole minutes).
    /// It is part of the description, so whoever reads the rule sees it and the task can check it.
    /// </summary>
    public DateTime? ExpiresUtc { get; init; }

    public static readonly TimeSpan MaxLifetime = TimeSpan.FromDays(31);

    /// <summary>The rule's Name (instance ID): product name plus the ID, so undo finds exactly this rule.</summary>
    public string RuleName => $"{ProductInfo.Name}-{Id}";

    /// <summary>The marker appended to the description: "[NetAuditor id=…]".</summary>
    public string Marker => $"[{ProductInfo.Name} id={Id}]";

    /// <summary>"[expires 2026-12-28T13:00Z]", directly before the marker, or null for a permanent rule.</summary>
    private string? ExpiryMarker => ExpiresUtc is { } t ? string.Create(System.Globalization.CultureInfo.InvariantCulture, $"[expires {t:yyyy-MM-dd'T'HH:mm}Z]") : null;

    public string FullDescription => string.Join(' ', new[] { string.IsNullOrWhiteSpace(Description) ? null : Description.Trim(), ExpiryMarker, Marker }.OfType<string>());

    /// <summary>A rule that ends by itself. It never makes a permanent rule redundant.</summary>
    public static bool IsTemporary(FirewallRule rule) => ExpiryFromDescription(rule?.Description) is not null;

    /// <summary>The expiry in the description of a rule this app created, or null.</summary>
    public static DateTime? ExpiryFromDescription(string? description) =>
        description is not null && ExpiryPattern().Match(description) is { Success: true } m
        && DateTime.TryParseExact(m.Groups[1].Value, "yyyy-MM-dd'T'HH:mm", System.Globalization.CultureInfo.InvariantCulture,
            System.Globalization.DateTimeStyles.AssumeUniversal | System.Globalization.DateTimeStyles.AdjustToUniversal, out var t) ? t : null;

    /// <summary>The ID in a description's marker, or null when there is no well-formed marker.</summary>
    public static string? IdFromDescription(string? description)
    {
        if (description is null) return null;
        var m = MarkerPattern().Match(description);
        return m.Success ? m.Groups[1].Value : null;
    }

    /// <summary>
    /// Where the rule as it is now (a Firewall rules row) differs from this draft, field by field. Empty when
    /// every field the row carries matches. Used before editing: a rule changed outside the app is not
    /// silently reverted to an older definition.
    /// </summary>
    public IReadOnlyList<string> DifferencesFrom(Pipe.RuleRow live)
    {
        ArgumentNullException.ThrowIfNull(live);
        var r = ToFirewallRule();
        var diffs = new List<string>();
        void Check(string field, string? expected, string? actual, StringComparison cmp = StringComparison.Ordinal)
        {
            if (!string.Equals(expected ?? "", actual ?? "", cmp)) diffs.Add($"{field}: recorded \"{expected}\", now \"{actual}\"");
        }
        Check("Direction", r.Direction.ToString(), live.Direction);
        Check("Action", r.Action.ToString(), live.Action);
        Check("Profiles", r.Profiles.ToString(), live.Profiles);
        Check("Program", r.Program, live.Program, StringComparison.OrdinalIgnoreCase);
        Check("Service", r.Service, live.Service, StringComparison.OrdinalIgnoreCase);
        Check("Package", r.Package, live.Package, StringComparison.OrdinalIgnoreCase);
        Check("Protocol", r.Protocol.ToString(), live.Protocol);
        Check("Local ports", r.LocalPorts.ToString(), live.LocalPorts);
        Check("Remote ports", r.RemotePorts.ToString(), live.RemotePorts);
        Check("Remote addresses", r.RemoteAddresses.ToString(), live.RemoteAddresses);
        return diffs;
    }

    public static bool IsValidId(string? id) => id is not null && IdPattern().IsMatch(id);

    public static string NewId() => Guid.NewGuid().ToString("N");

    /// <summary>The rule as the evaluator sees it (for history previews, duplicates and conflicts).</summary>
    /// <exception cref="FormatException">A port, address or protocol value is invalid.</exception>
    public FirewallRule ToFirewallRule() => new()
    {
        Id = RuleName, DisplayName = DisplayName, Description = FullDescription, Group = ProductInfo.FirewallRuleGroup,
        Enabled = Enabled, Direction = Direction, Action = Action, Profiles = Profiles, Origin = RuleOrigin.Local,
        Program = NullIfEmpty(Program), Service = NullIfEmpty(Service), Package = NullIfEmpty(PackageSid), PolicyAppId = NullIfEmpty(PolicyAppId),
        Protocol = IpProtocol.Parse(Protocol), LocalPorts = PortSet.Parse(LocalPorts), RemotePorts = PortSet.Parse(RemotePorts),
        LocalAddresses = AddressSet.Parse(LocalAddresses), RemoteAddresses = AddressSet.Parse(RemoteAddresses),
        IcmpTypes = IcmpTypes, InterfaceTypes = InterfaceTypes,
    };

    /// <summary>The draft that would recreate a rule this app created (for undo of an update or removal).</summary>
    public static RuleDraft? FromCreatedRule(FirewallRule rule)
    {
        ArgumentNullException.ThrowIfNull(rule);
        var id = IdFromDescription(rule.Description);
        if (id is null || rule.Id != $"{ProductInfo.Name}-{id}") return null;
        // Only a rule whose every condition a draft can express is recreated from its reading; anything
        // else (unreadable parts, owners, interfaces, IPsec, edge traversal, dynamic keywords) would come
        // back wider. The undo then restores the backup instead.
        if (rule.Unreadable != UnreadableParts.None || rule.Owner is not null || !rule.Interfaces.IsDefaultOrEmpty
            || !rule.SecurityConditions.IsDefaultOrEmpty || !rule.RemoteDynamicKeywords.IsDefaultOrEmpty
            || rule.EdgeTraversal != EdgeTraversal.Block || rule.Action is not (RuleAction.Allow or RuleAction.Block))
            return null;
        var expires = ExpiryFromDescription(rule.Description);
        string description = rule.Description!;
        if (expires is not null) description = ExpiryPattern().Replace(description, "[" + ProductInfo.Name + " id=");
        description = description.Replace($"[{ProductInfo.Name} id={id}]", "", StringComparison.Ordinal).Trim();
        return new RuleDraft
        {
            Id = id, DisplayName = rule.DisplayName, Description = description.Length == 0 ? null : description, ExpiresUtc = expires,
            Direction = rule.Direction, Action = rule.Action, Enabled = rule.Enabled, Program = rule.Program, Service = rule.Service,
            PackageSid = rule.Package, PolicyAppId = rule.PolicyAppId, Protocol = rule.Protocol.ToString(),
            LocalPorts = Values(rule.LocalPorts.IsAny, rule.LocalPorts.ToString()), RemotePorts = Values(rule.RemotePorts.IsAny, rule.RemotePorts.ToString()),
            LocalAddresses = Values(rule.LocalAddresses.IsAny, rule.LocalAddresses.ToString()),
            RemoteAddresses = Values(rule.RemoteAddresses.IsAny, rule.RemoteAddresses.ToString()),
            IcmpTypes = rule.IcmpTypes, Profiles = rule.Profiles, InterfaceTypes = rule.InterfaceTypes,
        };
    }

    private static ImmutableArray<string> Values(bool any, string text) =>
        any ? [] : [.. text.Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries)];

    private static string? NullIfEmpty(string? s) => string.IsNullOrWhiteSpace(s) ? null : s.Trim();

    [GeneratedRegex(@"\[" + ProductInfo.Name + @" id=([0-9a-f]{32})\]")]
    private static partial Regex MarkerPattern();

    [GeneratedRegex(@"\[expires ([0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2})Z\] \[" + ProductInfo.Name + " id=")]
    private static partial Regex ExpiryPattern();

    // \z, not $: $ also matches before a trailing line break.
    [GeneratedRegex(@"^[0-9a-f]{32}\z")]
    private static partial Regex IdPattern();
}

public enum DraftProblemLevel { Error, Warning }

public sealed record DraftProblem(DraftProblemLevel Level, string Field, string Text)
{
    public bool IsError => Level == DraftProblemLevel.Error;
}

/// <summary>
/// Checks a draft against what Windows Firewall accepts and against the product's rules (no svchost
/// without a service, no script host to any address, no wildcards). Run in the app and again in RuleHelper.
/// </summary>
public static partial class RuleDraftValidator
{
    public const int MaxNameLength = 255;
    public const int MaxDescriptionLength = 1000;
    public const int MaxListLength = 1000;

    private static readonly HashSet<string> ScriptHosts = new(StringComparer.OrdinalIgnoreCase)
    {
        "powershell.exe", "pwsh.exe", "powershell_ise.exe", "cmd.exe", "wscript.exe", "cscript.exe", "mshta.exe",
        "rundll32.exe", "regsvr32.exe", "python.exe", "pythonw.exe", "node.exe", "java.exe", "javaw.exe", "bash.exe", "wsl.exe",
    };

    /// <summary>Port words Windows Firewall accepts in a rule. Reading existing rules accepts any word; a new rule must use one of these.</summary>
    private static readonly HashSet<string> PortKeywords = new(StringComparer.OrdinalIgnoreCase)
    {
        "RPC", "RPCEPMap", "IPHTTPSIn", "IPHTTPSOut", "Teredo", "PlayToDiscovery", "Ply2Disc", "mDNS",
    };

    // Any white space: line breaks become spaces when the rule is written, and would complete the marker then.
    [GeneratedRegex(@"\[expires\s", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex ExpiryLookalike();

    public static bool IsScriptHost(string? program) => program is not null && ScriptHosts.Contains(FileName(program));

    public static IReadOnlyList<DraftProblem> Validate(RuleDraft d)
    {
        ArgumentNullException.ThrowIfNull(d);
        var p = new List<DraftProblem>();
        void Error(string field, string text) => p.Add(new(DraftProblemLevel.Error, field, text));

        if (!RuleDraft.IsValidId(d.Id)) Error("Id", "The rule ID must be 32 lowercase hexadecimal characters issued by this app.");
        if (string.IsNullOrWhiteSpace(d.DisplayName)) Error("DisplayName", "The rule needs a name.");
        else if (d.DisplayName.Length > MaxNameLength) Error("DisplayName", $"The name is longer than {MaxNameLength} characters.");
        if (d.DisplayName.Any(char.IsControl)) Error("DisplayName", "The name contains control characters.");
        if ((d.Description?.Length ?? 0) > MaxDescriptionLength) Error("Description", $"The description is longer than {MaxDescriptionLength} characters.");
        if (d.Description is { } text && ExpiryLookalike().IsMatch(text)) Error("Description", "The description cannot contain \"[expires \": temporary rules are marked that way.");
        if (d.ExpiresUtc is { } expires && (expires.Kind != DateTimeKind.Utc || expires.Ticks % TimeSpan.TicksPerMinute != 0)) Error("ExpiresUtc", "The end of a temporary rule must be a whole minute in UTC.");
        if (d.Action is not (RuleAction.Allow or RuleAction.Block)) Error("Action", "Only Allow and Block rules can be created here.");
        if (d.Direction is not (RuleDirection.Inbound or RuleDirection.Outbound)) Error("Direction", "Direction must be Inbound or Outbound.");
        if ((d.Profiles & FirewallProfiles.All) == 0 || (d.Profiles & ~FirewallProfiles.All) != 0) Error("Profiles", "Choose at least one profile.");

        const InterfaceTypes knownInterfaces = InterfaceTypes.Wired | InterfaceTypes.Wireless | InterfaceTypes.RemoteAccess;
        if ((d.InterfaceTypes & ~knownInterfaces) != 0) Error("InterfaceTypes", "Interface types are wired, wireless and remote access.");

        IpProtocol protocol = IpProtocol.Any;
        try { protocol = IpProtocol.Parse(d.Protocol); }
        catch (FormatException e) { Error("Protocol", e.Message); }
        if (!protocol.HasPorts && (d.LocalPorts.Length > 0 || d.RemotePorts.Length > 0))
            Error("Ports", "Ports can only be set for TCP or UDP.");
        if (d.IcmpTypes.Length > 0 && protocol.Number is not (1 or 58))
            Error("IcmpTypes", "ICMP types can only be set for ICMPv4 or ICMPv6.");

        foreach (var (field, values) in new[] { ("LocalPorts", d.LocalPorts), ("RemotePorts", d.RemotePorts), ("LocalAddresses", d.LocalAddresses), ("RemoteAddresses", d.RemoteAddresses), ("IcmpTypes", d.IcmpTypes) })
        {
            if (values.Length > MaxListLength) Error(field, $"More than {MaxListLength} entries.");
            if (values.Any(string.IsNullOrWhiteSpace)) Error(field, "An entry is blank. Leave the list empty to mean any.");
            if (values.Length > 1 && values.Any(v => v.Trim() == "*" || v.Trim().Equals("Any", StringComparison.OrdinalIgnoreCase)))
                Error(field, "\"Any\" cannot be combined with other entries: the rule would match everything.");
            if (values.Any(v => v.Length > 100 || v.Any(char.IsControl) || v.Contains(',', StringComparison.Ordinal)))
                Error(field, "An entry is too long, contains a comma or contains control characters: give one value per entry.");
        }
        try
        {
            var words = PortSet.Parse(d.LocalPorts).Keywords.Union(PortSet.Parse(d.RemotePorts).Keywords);
            if (words.FirstOrDefault(w => !PortKeywords.Contains(w)) is { } unknown)
                Error("Ports", $"\"{unknown}\" is not a port keyword Windows Firewall knows. Give the port number.");
        }
        catch (FormatException e) { Error("Ports", e.Message); }
        try { _ = AddressSet.Parse(d.LocalAddresses); _ = AddressSet.Parse(d.RemoteAddresses); }
        catch (FormatException e) { Error("Addresses", e.Message); }
        if (d.IcmpTypes.Any(t => !IsIcmpType(t))) Error("IcmpTypes", "ICMP types are a number 0–255, optionally with \":code\".");

        if (d.Program is { } program)
        {
            if (program.Length > 1024 || program.Any(char.IsControl) || program.Contains('"', StringComparison.Ordinal))
                Error("Program", "The program path is too long or contains quotes or control characters.");
            // Windows ignores them when it opens the file, so "svchost.exe " would pass for another program below.
            if (program != program.Trim() || program.EndsWith('.'))
                Error("Program", "The program path starts or ends with a space, or ends with a full stop.");
            if (program.IndexOfAny(['*', '?']) >= 0)
                Error("Program", "Windows Firewall does not support wildcards in program paths. Name one program.");
            if (!(PathPattern().IsMatch(program) || program.Equals("System", StringComparison.OrdinalIgnoreCase)))
                Error("Program", "The program must be a full path (for example C:\\… or %ProgramFiles%\\…), or System.");
            if (FileName(program).Equals("svchost.exe", StringComparison.OrdinalIgnoreCase) && string.IsNullOrWhiteSpace(d.Service))
                Error("Service", "svchost.exe runs many Windows services. A rule for it must name one service; otherwise it allows all of them.");
            if (IsScriptHost(program) && d.Action == RuleAction.Allow && CoversAnyDestination(d.RemoteAddresses))
                Error("RemoteAddresses", $"{FileName(program)} can run any script. An allow rule for it must name the destination addresses it may reach, not any address or the whole internet.");
        }
        // "Any" and "*" mean every service to Windows: a rule must name one service or none.
        if (d.Service is { } service && (service.Trim().Equals("Any", StringComparison.OrdinalIgnoreCase) || service.Trim() == "*"))
            Error("Service", "Name one service. \"Any\" or \"*\" would match every Windows service.");
        else if (d.Service is { Length: > 0 } named && !ServicePattern().IsMatch(named))
            Error("Service", "A service is named by its short name (letters, digits, _ . - $), at most 256 characters.");
        if (!string.IsNullOrEmpty(d.PolicyAppId) && !string.IsNullOrEmpty(d.Service))
            Error("PolicyAppId", "Windows does not allow an App Control tag and a service in the same rule (Firewall CSP).");
        if (d.PolicyAppId is { Length: > 0 } tag && !TagPattern().IsMatch(tag))
            Error("PolicyAppId", "An App Control tag is letters, digits and _ . : / only, at most 256 characters (Firewall CSP).");
        if (d.PackageSid is { Length: > 0 } sid && !PackagePattern().IsMatch(sid))
            Error("PackageSid", "A package is identified by its AppContainer SID (S-1-15-2-…).");
        return p;
    }

    /// <summary>Largest destination a script-host allow rule may name: 65,536 IPv4 addresses (a /16) or an IPv6 /32.</summary>
    public static readonly UInt128 MaxScriptHostV4 = (UInt128)1 << 16;
    public static readonly UInt128 MaxScriptHostV6 = (UInt128)1 << 96;

    private static readonly HashSet<string> BroadKeywords = new(StringComparer.OrdinalIgnoreCase) { "Any", "Internet", "Intranet", "IntranetRemoteAccess", "PlayToDevice" };

    /// <summary>
    /// True unless the list names a narrow destination: empty ("any"), any broad keyword, more than a /16 of IPv4
    /// or more than a /32 of IPv6 counts as broad. Unparseable lists are reported by the parse check instead.
    /// </summary>
    private static bool CoversAnyDestination(ImmutableArray<string> addresses)
    {
        try
        {
            var set = AddressSet.Parse(addresses);
            return set.IsAny || set.IsEffectivelyAny || set.Keywords.Any(BroadKeywords.Contains)
                || Size(set.V4) > MaxScriptHostV4 || Size(set.V6) > MaxScriptHostV6;
        }
        catch (FormatException) { return false; }
    }

    private static UInt128 Size(IntervalSet set)
    {
        UInt128 total = 0;
        foreach (var (lo, hi) in set.Ranges)
        {
            UInt128 n = hi - lo;
            if (n == UInt128.MaxValue || total > UInt128.MaxValue - n - 1) return UInt128.MaxValue;
            total += n + 1;
        }
        return total;
    }

    /// <summary>"Any", a type, "type:code" or "type:*", with type and code 0-255.</summary>
    private static bool IsIcmpType(string text)
    {
        var m = IcmpPattern().Match(text);
        return m.Success && m.Groups["n"].Captures.All(c => int.Parse(c.ValueSpan, System.Globalization.CultureInfo.InvariantCulture) <= 255);
    }

    internal static string FileName(string path)
    {
        int i = path.LastIndexOfAny(['\\', '/']);
        return i >= 0 ? path[(i + 1)..] : path;
    }

    // A drive path, a UNC path, or a path starting with an environment variable such as %ProgramFiles%.
    [GeneratedRegex(@"^([A-Za-z]:\\|\\\\[^\\]+\\|%[A-Za-z0-9_()]+%\\)")]
    private static partial Regex PathPattern();

    [GeneratedRegex(@"^[A-Za-z0-9_.$-]{1,256}\z")]
    private static partial Regex ServicePattern();

    // Firewall CSP, PolicyAppId: "any alphanumeric character and any of the characters ':', '/', '.', and '_'".
    [GeneratedRegex(@"^[A-Za-z0-9_.:/]{1,256}\z")]
    public static partial Regex TagPattern();

    [GeneratedRegex(@"^S-1-15-2(-[0-9]{1,10}){1,15}\z")]
    private static partial Regex PackagePattern();

    [GeneratedRegex(@"^(Any|(?<n>[0-9]{1,3})(:((?<n>[0-9]{1,3})|\*))?)\z", RegexOptions.IgnoreCase)]
    private static partial Regex IcmpPattern();
}
