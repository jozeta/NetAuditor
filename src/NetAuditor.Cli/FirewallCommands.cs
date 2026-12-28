using System.Globalization;
using System.Net;
using System.Text.Json;
using System.Text.Json.Serialization;
using NetAuditor.Core;
using NetAuditor.Core.Assessment;
using NetAuditor.Core.Firewall;
using NetAuditor.Core.Model;
using NetAuditor.Core.Processes;
using NetAuditor.Platform.Firewall;
using NetAuditor.Platform.Identity;
using NetAuditor.Platform.Processes;
using NetAuditor.Platform.Pipe;
using NetAuditor.Platform.Sockets;

namespace NetAuditor.Cli;

/// <summary>
/// <c>audit</c> and <c>rules</c>: read the firewall configuration directly (read-only CIM queries)
/// and assess it. Nothing is changed. Without elevation, port and address conditions cannot be read
/// and are reported as unknown.
/// </summary>
internal static class FirewallCommands
{
    private static readonly JsonSerializerOptions JsonOptions = new()
    {
        WriteIndented = true,
        Converters = { new JsonStringEnumConverter(), new IpAddressConverter() },
    };

    public static int Audit(Dictionary<string, string> options)
    {
        bool json = options.ContainsKey("json");
        var snapshot = CimFirewallReader.Read();
        IFileFacts? files = options.ContainsKey("no-files") ? null : new FileFactsProvider(new FileIdentityReader());
        if (files is not null)
            Console.Error.WriteLine($"Checking {snapshot.Rules.Where(r => r.Program is not null).Select(r => r.Program!.ToUpperInvariant()).Distinct().Count()} program files (hash and signature); this can take a while. --no-files skips it.");
        var listeners = options.ContainsKey("no-sockets") ? null : ReadListeners();
        var usage = options.ContainsKey("no-usage") ? null : ReadUsage(options.GetValueOrDefault("pipe", ProductInfo.PipeName));
        var context = new AssessmentContext(snapshot, ExpandVariable, files, listeners, usage);
        var result = Assessor.Assess(context);

        if (json)
        {
            Console.WriteLine(JsonSerializer.Serialize(new
            {
                Product = ProductInfo.Name,
                snapshot.ReadAt,
                snapshot.Elevated,
                Management = result.Management,
                Profiles = snapshot.Profiles,
                snapshot.Connections,
                snapshot.FirewallService,
                snapshot.FilteringEngineService,
                snapshot.ThirdPartyFirewalls,
                snapshot.HyperV,
                RuleCount = snapshot.Rules.Length,
                RulesByOrigin = snapshot.Rules.GroupBy(r => r.Origin.ToString()).ToDictionary(g => g.Key, g => g.Count()),
                SourceProblems = snapshot.Problems,
                result.Findings,
                result.Exposure,
                result.Score,
                result.CheckErrors,
            }, JsonOptions));
            return 0;
        }

        Console.WriteLine($"{ProductInfo.Name} firewall audit, {snapshot.ReadAt.ToLocalTime():yyyy-MM-dd HH:mm:ss} (read-only; elevated: {(snapshot.Elevated ? "yes" : "no")})");
        if (!snapshot.Elevated)
            Console.WriteLine("Not elevated: port and address conditions cannot be read, so checks that need them report Unknown. Run from an elevated prompt for a complete audit.");

        Section("Management");
        Console.WriteLine($"  {result.Management.Kind}{(result.Management.Conflict ? " (conflict)" : "")}");
        foreach (var e in result.Management.Evidence) Console.WriteLine($"  - {Table.Clean(e)}");

        Section("Profiles");
        var inUse = context.ActiveProfiles;
        Table.Print(snapshot.Profiles.Select(p =>
        {
            var m = result.Management.Profiles.FirstOrDefault(x => x.Profile == p.Profile);
            return new[]
            {
                p.Profile.ToString(), (inUse & p.Profile) != 0 ? "yes" : "no", p.EffectiveEnabled ? "on" : "OFF",
                $"{p.EffectiveInbound} ({m?.InboundDefaultSource})", $"{p.EffectiveOutbound} ({m?.OutboundDefaultSource})",
                $"{(p.EffectiveAllowLocalRules ? "apply" : "IGNORED")} ({m?.LocalRulesSource})",
                p.EffectiveLogBlocked ? "yes" : "no", p.LogMaxSizeKilobytes?.ToString("N0", CultureInfo.CurrentCulture) ?? "default",
            };
        }), "PROFILE", "IN USE", "STATE", "INBOUND (SOURCE)", "OUTBOUND (SOURCE)", "LOCAL RULES (SOURCE)", "LOG DROPS", "LOG KB");
        foreach (var c in snapshot.Connections) Console.WriteLine($"  {Table.Clean(c.InterfaceAlias)}: {Table.Clean(c.NetworkName)} -> {c.Profile}");

        Section("Services and other firewalls");
        Console.WriteLine($"  mpssvc: {snapshot.FirewallService?.State ?? "unknown"}   BFE: {snapshot.FilteringEngineService?.State ?? "unknown"}");
        Console.WriteLine(snapshot.ThirdPartyFirewalls is { } tp
            ? $"  Security Center firewalls: {(tp.IsEmpty ? "none registered" : string.Join(", ", tp.Select(t => Table.Clean(t.DisplayName))))}"
            : "  Security Center: not readable");
        if (snapshot.HyperV is { } hv) Console.WriteLine($"  Hyper-V firewall: {hv.RuleCount} rules, {hv.VmSettingCount} VM settings{(hv.Notes.IsEmpty ? "" : " (" + string.Join("; ", hv.Notes) + ")")}");

        Section("Rules");
        Console.WriteLine($"  {snapshot.Rules.Length:N0} rules, {snapshot.Rules.Count(r => r.Enabled):N0} enabled. By origin: " +
            string.Join(", ", snapshot.Rules.GroupBy(r => r.Origin).OrderByDescending(g => g.Count()).Select(g => $"{g.Key} {g.Count():N0}")));

        if (!snapshot.Problems.IsEmpty)
        {
            Section("Sources that could not be read fully");
            foreach (var p in snapshot.Problems) Console.WriteLine($"  - {Table.Clean(p.Source)}: {Table.Clean(p.Message)}");
        }

        Section($"Findings ({result.Findings.Length})");
        foreach (var f in result.Findings)
        {
            Console.WriteLine();
            Console.WriteLine($"  [{f.Severity.ToString().ToUpperInvariant()}] {f.CheckId}  {Table.Clean(f.Title)}{(f.Confidence == Confidence.Unknown ? "  (confidence: unknown)" : "")}");
            if (f.Groups != FindingGroups.None) Console.WriteLine($"    Group:       {f.Groups}");
            foreach (var e in f.Evidence.Take(6)) Console.WriteLine($"    Evidence:    {Table.Clean(e)}");
            if (f.Evidence.Length > 6) Console.WriteLine($"    Evidence:    … and {f.Evidence.Length - 6} more (see --json)");
            Console.WriteLine($"    Impact:      {Table.Clean(f.Impact)}");
            Console.WriteLine($"    Root cause:  {Table.Clean(f.RootCause)}");
            Console.WriteLine($"    Fix:         {Table.Clean(f.Remediation)}");
            if (!f.Frameworks.IsEmpty)
                Console.WriteLine($"    References:  {string.Join("; ", f.Frameworks.Select(r => $"{Short(r.Framework)} {r.Version} {r.Id}").Distinct())}");
        }

        if (listeners is not null)
        {
            Section("Exposure: listening sockets and what the firewall does with a new inbound connection");
            Table.Print(result.Exposure.OrderBy(r => r.Endpoint.Port).Select(r => new[]
            {
                $"{(r.Endpoint.Protocol == 6 ? "TCP" : "UDP")} {r.Endpoint.LocalAddress}:{r.Endpoint.Port}",
                $"{Path.GetFileName(r.Endpoint.ProgramPath ?? "?")} ({r.Endpoint.Pid})", r.Endpoint.ServiceName ?? "?", r.Profile.ToString(),
                $"{r.Decision}{(r.Basis == EvaluationBasis.Unknown ? "?" : "")}",
                r.DecidingRules.Length > 0 ? string.Join(", ", r.DecidingRules) : r.PossibleRules.Length > 0 ? "maybe: " + string.Join(", ", r.PossibleRules) : "profile default",
            }), "LISTENER", "PROCESS", "SERVICE", "PROFILE", "RESULT", "RULE");
            Console.WriteLine("Result is evaluated from configuration for an unspecified remote address; '?' means it depends on something unknown (e.g. the remote address).");
        }

        Section($"Score: {result.Score.Value} / 100");
        foreach (var line in result.Score.Calculation) Console.WriteLine($"  {line}");
        foreach (var e in result.CheckErrors) Console.WriteLine($"  check error: {Table.Clean(e)}");
        return 0;
    }

    public static int Rules(Dictionary<string, string> options)
    {
        var snapshot = CimFirewallReader.Read();
        IEnumerable<FirewallRule> rules = snapshot.Rules;
        if (options.TryGetValue("origin", out var origin))
        {
            if (!Enum.TryParse<RuleOrigin>(origin, ignoreCase: true, out var o) || !Enum.IsDefined(o) || char.IsAsciiDigit(origin[0]))
            {
                Console.Error.WriteLine($"Unknown origin '{origin}'. Use one of: {string.Join(", ", Enum.GetNames<RuleOrigin>())}.");
                return 2;
            }
            rules = rules.Where(r => r.Origin == o);
        }
        if (options.TryGetValue("direction", out var d))
        {
            RuleDirection? wanted = d.ToUpperInvariant() switch { "IN" or "INBOUND" => RuleDirection.Inbound, "OUT" or "OUTBOUND" => RuleDirection.Outbound, _ => null };
            if (wanted is null)
            {
                Console.Error.WriteLine($"Unknown direction '{d}'. Use in or out.");
                return 2;
            }
            rules = rules.Where(r => r.Direction == wanted);
        }
        if (options.ContainsKey("enabled")) rules = rules.Where(r => r.Enabled);
        var list = rules.OrderBy(r => r.Origin).ThenBy(r => r.Direction).ThenBy(r => r.DisplayName, StringComparer.CurrentCultureIgnoreCase).ToList();

        string Ports(FirewallRule r) => r.Unreadable.HasFlag(UnreadableParts.PortsAndProtocol) ? "unknown" : r.Protocol.HasPorts ? r.LocalPorts.ToString() : "";
        string Remote(FirewallRule r) => r.Unreadable.HasFlag(UnreadableParts.Addresses) ? "unknown" : r.RemoteAddresses.ToString();
        string Proto(FirewallRule r) => r.Unreadable.HasFlag(UnreadableParts.PortsAndProtocol) ? "unknown" : r.Protocol.ToString();

        if (options.ContainsKey("json"))
        {
            Console.WriteLine(JsonSerializer.Serialize(list.Select(r => new
            {
                r.Id, r.DisplayName, r.Group, r.Enabled, r.Direction, r.Action, Profiles = r.Profiles.ToString(), r.Origin, r.PolicyStoreSource,
                r.Program, r.Package, r.Service, Protocol = Proto(r), LocalPorts = Ports(r), RemotePorts = r.Unreadable.HasFlag(UnreadableParts.PortsAndProtocol) ? "unknown" : r.RemotePorts.ToString(),
                LocalAddresses = r.Unreadable.HasFlag(UnreadableParts.Addresses) ? "unknown" : r.LocalAddresses.ToString(), RemoteAddresses = Remote(r),
                r.EdgeTraversal, InterfaceTypes = r.InterfaceTypes.ToString(), r.Interfaces, r.EnforcementStatus, Unreadable = r.Unreadable.ToString(),
            }), JsonOptions));
            return 0;
        }

        Table.Print(list.Select(r => new[]
        {
            r.Origin.ToString(), r.Enabled ? "yes" : "no", r.Direction == RuleDirection.Inbound ? "in" : "out", r.Action.ToString(), CheckText.Profiles(r.Profiles),
            Proto(r), Ports(r), Remote(r), r.Program ?? r.Service ?? r.Package ?? "any", r.DisplayName,
        }), "ORIGIN", "ON", "DIR", "ACTION", "PROFILES", "PROTO", "LOCAL PORTS", "REMOTE", "PROGRAM/SERVICE", "NAME");
        if (!snapshot.Elevated) Console.WriteLine("Not elevated: protocol, ports and addresses are 'unknown'. Run elevated to read them.");
        return 0;
    }

    private static string Short(string framework) => framework switch
    {
        Frameworks.CisBenchmark => "CIS Win11",
        Frameworks.CisControls => "CIS Controls",
        Frameworks.Nist => "NIST 800-53",
        Frameworks.Attack => "ATT&CK",
        _ => framework,
    };

    private static void Section(string title)
    {
        Console.WriteLine();
        Console.WriteLine(title);
        Console.WriteLine(new string('=', Math.Min(title.Length, 78)));
    }

    /// <summary>Environment variables as the firewall service would expand them (machine scope for system paths).</summary>
    private static string? ExpandVariable(string name)
    {
        string value = Environment.ExpandEnvironmentVariables($"%{name}%");
        return value.Equals($"%{name}%", StringComparison.OrdinalIgnoreCase) ? null : value;
    }

    private static List<ListeningEndpoint> ReadListeners() => ListenerReader.Read();

    /// <summary>
    /// Rule usage from the collector, for the unused-rule check (RUL-11). The audit still runs
    /// without it: the check is then skipped and that is said on stderr.
    /// </summary>
    private static Dictionary<string, NetAuditor.Core.Usage.UsageClassification>? ReadUsage(string pipe)
    {
        try
        {
            using var client = CollectorClient.Connect(pipe, TimeSpan.FromSeconds(2));
            var data = client.QueryAsync(NetAuditor.Core.Pipe.PipeVerbs.RuleUsage, [], CancellationToken.None).GetAwaiter().GetResult();
            var rows = data.Deserialize<List<NetAuditor.Core.Pipe.RuleUsageRow>>(NetAuditor.Core.Pipe.PipeJson.Options) ?? [];
            return rows.Where(r => Enum.TryParse<NetAuditor.Core.Usage.UsageClass>(r.Class, out _)).DistinctBy(r => r.RuleId, StringComparer.OrdinalIgnoreCase).ToDictionary(r => r.RuleId, r =>
                new NetAuditor.Core.Usage.UsageClassification(r.RuleId, Enum.Parse<NetAuditor.Core.Usage.UsageClass>(r.Class), r.Period, r.ScopeUse,
                    [.. r.Reasons], r.DisableSuggested, r.Advice, r.RareEventWarning,
                    new NetAuditor.Core.Usage.RuleUsageSummary { RuleId = r.RuleId, CoMatched = [.. r.CoMatched] }), StringComparer.OrdinalIgnoreCase);
        }
        catch (Exception ex) when (ex is TimeoutException or IOException or UnauthorizedAccessException or InvalidOperationException or JsonException)
        {
            Console.Error.WriteLine($"Rule usage not available ({ex.Message}); the unused-rule check (RUL-11) is skipped.");
            return null;
        }
    }

    private sealed class IpAddressConverter : JsonConverter<IPAddress>
    {
        public override IPAddress? Read(ref Utf8JsonReader reader, Type typeToConvert, JsonSerializerOptions options) =>
            IPAddress.Parse(reader.GetString() ?? "");

        public override void Write(Utf8JsonWriter writer, IPAddress value, JsonSerializerOptions options) => writer.WriteStringValue(value.ToString());
    }
}
