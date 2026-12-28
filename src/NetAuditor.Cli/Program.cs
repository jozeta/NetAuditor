using System.Diagnostics;
using System.Globalization;
using System.Text.Json;
using NetAuditor.Cli;
using NetAuditor.Platform.Pipe;
using NetAuditor.Core;
using NetAuditor.Core.CommandLine;
using NetAuditor.Core.Model;
using NetAuditor.Core.Pipe;
using NetAuditor.Core.Processes;
using NetAuditor.Platform.Processes;
using NetAuditor.Platform.Sockets;

// netauditor: headless access to the collector's history, plus direct read-only probes.
var commands = new Dictionary<string, CommandOptions>(StringComparer.Ordinal)
{
    ["status"] = new([], []),
    ["connections"] = new([], ["since", "limit", "filter"]),
    ["top"] = new([], ["by", "since", "limit"]),
    ["processes"] = new([], ["limit"]),
    ["coverage"] = new([], []),
    ["sockets"] = new(["compare-netstat"], []),
    ["audit"] = new(["no-files", "no-sockets", "no-usage"], []),
    ["rules"] = new(["enabled"], ["origin", "direction"]),
    ["usage"] = new([], ["class", "rule"]),
    ["changes"] = new([], ["since", "limit"]),
    ["rule-traffic"] = new([], ["rule", "since", "limit"]),
    ["blocked"] = new([], ["since", "limit", "filter"]),
    ["exposure"] = new([], []),
    ["report"] = new([], ["out", "redact", "format"]),
    ["compare"] = new([], ["old", "new"]),
    ["program-changes"] = new([], ["since", "limit"]),
    ["cleanup"] = new([], []),
};
var parsed = CommandLineParser.Parse(args, commands, new CommandOptions(["json"], ["pipe"]));
if (parsed.Error is { } refused)
{
    Console.Error.WriteLine($"error: {refused} See 'netauditor help'.");
    return 2;
}
var (command, options) = (parsed.Command, parsed.Options);
bool json = options.ContainsKey("json");

try
{
    switch (command)
    {
        case "status": await Query(PipeVerbs.Status, []); break;
        case "connections": await Query(PipeVerbs.Connections, Pick("since", "limit", "filter")); break;
        case "top": await Query(PipeVerbs.Top, Pick("since", "limit", "by")); break;
        case "processes": await Query(PipeVerbs.Processes, Pick("limit")); break;
        case "coverage": await Query(PipeVerbs.Coverage, []); break;
        case "usage": await Query(PipeVerbs.RuleUsage, Pick("rule", "class")); break;
        case "changes": await Query(PipeVerbs.RuleChanges, Pick("since", "limit")); break;
        case "rule-traffic": await Query(PipeVerbs.RuleTraffic, Pick("rule", "since", "limit")); break;
        case "blocked": await Query(PipeVerbs.Blocked, Pick("since", "limit", "filter")); break;
        case "exposure": await Query(PipeVerbs.Exposure, []); break;
        case "sockets": Sockets(options.ContainsKey("compare-netstat")); break;
        case "audit": return FirewallCommands.Audit(options);
        case "rules": return FirewallCommands.Rules(options);
        case "compare": return ReportCommand.Compare(options, json);
        case "program-changes": await Query(PipeVerbs.ProgramChanges, Pick("since", "limit")); break;
        case "cleanup": await Query(PipeVerbs.Cleanup, []); break;
        case "report": return await ReportCommand.RunAsync(options);
        default: Usage(); return 0;
    }
    return 0;
}
catch (Exception ex) when (ex is TimeoutException or IOException or UnauthorizedAccessException or InvalidOperationException
                           or ArgumentException or JsonException or InvalidDataException
                           or System.Management.ManagementException or System.Runtime.InteropServices.COMException)
{
    Console.Error.WriteLine($"error: {ex.Message}");
    if (ex is TimeoutException) Console.Error.WriteLine($"Is the collector running? (service {ProductInfo.CollectorServiceName}, pipe {ProductInfo.PipeName})");
    return 1;
}

Dictionary<string, string> Pick(params string[] keys) =>
    keys.Where(options.ContainsKey).ToDictionary(k => k, k => options[k]);

async Task Query(string verb, Dictionary<string, string> queryArgs)
{
    using var client = CollectorClient.Connect(options.GetValueOrDefault("pipe", ProductInfo.PipeName), TimeSpan.FromSeconds(3));
    var data = await client.QueryAsync(verb, queryArgs, CancellationToken.None);
    if (json) { Console.WriteLine(JsonSerializer.Serialize(data, new JsonSerializerOptions { WriteIndented = true })); return; }

    switch (verb)
    {
        case PipeVerbs.Status:
            var s = data.Deserialize<StatusInfo>(PipeJson.Options)!;
            Console.WriteLine($"{s.Product} collector, protocol v{s.ProtocolVersion}");
            Console.WriteLine($"  running since   {Local(s.CollectorStartedUtc)}");
            Console.WriteLine($"  history since   {Local(s.FirstDataUtc)}");
            Console.WriteLine($"  flows stored    {s.FlowsStored:N0}   active {s.ActiveFlows:N0}   processes tracked {s.TrackedProcesses:N0}");
            Console.WriteLine($"  database        {s.DatabasePath} (SQLite {s.SqliteVersion})");
            break;
        case PipeVerbs.Connections:
            Table.Print(data.Deserialize<List<ConnectionRow>>(PipeJson.Options)!.Select(c => new[]
            {
                Local(c.LastSeenUtc, "HH:mm:ss"), $"{(c.PathUnverified ? "[unverified] " : "")}{Path.GetFileName(c.ProcessPath ?? "?")} ({c.Pid})", c.Service ?? "",
                $"{c.Protocol} {Arrow(c.Direction)}", c.RemoteEndpoint, c.Hostname is null ? "unknown" : $"{c.Hostname} [{Abbrev(c.HostnameSource)}]",
                Bytes(c.BytesSent), Bytes(c.BytesReceived), c.Closed ? "closed" : "open",
            }), "LAST", "PROCESS", "SERVICE", "PROTO", "REMOTE", "HOSTNAME [SOURCE]", "SENT", "RECV", "STATE");
            Console.WriteLine("Hostname source: same = DNS answer to this process, other = DNS answer to another process (weaker).");
            break;
        case PipeVerbs.Top:
            Table.Print(data.Deserialize<List<TopRow>>(PipeJson.Options)!.Select(t => new[]
                { t.Key, t.Flows.ToString("N0", CultureInfo.CurrentCulture), Bytes(t.BytesSent), Bytes(t.BytesReceived) }),
                options.GetValueOrDefault("by", "app").ToUpperInvariant(), "FLOWS", "SENT", "RECV");
            break;
        case PipeVerbs.Processes:
            Table.Print(data.Deserialize<List<ProcessRow>>(PipeJson.Options)!.Select(p => new[]
            {
                p.Pid.ToString(CultureInfo.InvariantCulture), Local(p.StartUtc), p.Path is null ? "?" : p.PathUnverified ? $"[unverified] {p.Path}" : p.Path, p.Services ?? "",
                p.SignatureStatus ?? "pending", p.Publisher ?? "", p.FileVersion ?? "", p.Sha256 is not { Length: >= 12 } ? "" : p.Sha256[..12] + "…",
                p.PathUnverified ? "unverified path" : p.SignatureStatus is null ? "" : p.PathMatchesRunningProcess == true ? "path, process running" : "path only",
            }), "PID", "STARTED", "PATH", "SERVICES", "SIGNATURE", "PUBLISHER", "VERSION", "SHA-256", "MATCHED BY");
            Console.WriteLine("Matched by: the identity is of the file at the process's path. \"process running\" = the process still reported that path when the file was checked. Neither proves the file is what ran.");
            break;
        case PipeVerbs.Coverage:
            var cov = data.Deserialize<CoverageInfo>(PipeJson.Options)!;
            Console.WriteLine($"Observation since {Local(cov.ObservationStartUtc)}, collector uptime {cov.CollectorUptime.TotalHours:F1} h");
            Table.Print(cov.Sources.Select(h => new[]
            {
                h.Source, h.State, h.LastEventUtc is null ? "" : Local(h.LastEventUtc.Value, "HH:mm:ss"),
                h.Events.ToString("N0", CultureInfo.CurrentCulture), h.EventsLost.ToString("N0", CultureInfo.CurrentCulture),
                h.Errors.ToString("N0", CultureInfo.CurrentCulture), h.Detail ?? "",
            }), "SOURCE", "STATE", "LAST EVENT", "EVENTS", "LOST", "ERRORS", "DETAIL");
            Console.WriteLine("\nKnown blind spots:");
            foreach (var b in cov.KnownBlindSpots) Console.WriteLine($"  - {b}");
            break;
        case PipeVerbs.RuleUsage:
            var usage = data.Deserialize<List<RuleUsageRow>>(PipeJson.Options)!;
            if (options.ContainsKey("rule"))
            {
                foreach (var u in usage)
                {
                    Console.WriteLine($"{Table.Clean(u.DisplayName)} ({Table.Clean(u.RuleId)})  {u.Direction} {u.Action}{(u.Enabled ? "" : " (disabled)")}  origin {u.Origin}");
                    Console.WriteLine($"  Class: {u.Class}{(u.DisableSuggested ? "  -> disabling suggested" : "")}");
                    Console.WriteLine($"  {Table.Clean(u.Period)}");
                    Console.WriteLine($"  Scope: {Table.Clean(u.ScopeUse)}");
                    foreach (var r in u.Reasons) Console.WriteLine($"  - {Table.Clean(r)}");
                    if (u.RareEventWarning is { } w) Console.WriteLine($"  ! {Table.Clean(w)}");
                    if (u.Advice is { } a) Console.WriteLine($"  Advice: {Table.Clean(a)}");
                    Console.WriteLine($"  Connections: {u.SoleFlows:N0} alone, {u.SharedFlows:N0} shared, {u.PossibleFlows:N0} possible; {Bytes(u.Bytes)}; {u.ActiveDays} active days; " +
                                      $"first {(u.FirstUseUtc is { } f ? Local(f) : "-")}, last {(u.LastUseUtc is { } l ? Local(l) : "-")}");
                    if (u.Applications.Count > 0) Console.WriteLine($"  Programs: {Table.Clean(string.Join(", ", u.Applications))}");
                    if (u.RemoteAddresses.Count > 0) Console.WriteLine($"  Remote addresses: {Table.Clean(string.Join(", ", u.RemoteAddresses.Take(20)))}{(u.DetailTruncated ? " (list capped)" : "")}");
                }
                break;
            }
            Table.Print(usage.OrderBy(u => u.Class).ThenBy(u => u.DisplayName, StringComparer.CurrentCulture).Select(u => new[]
            {
                u.Class + (u.DisableSuggested ? " *" : ""), u.DisplayName, u.Direction == "Inbound" ? "in" : "out", u.Action, u.Enabled ? "yes" : "no",
                (u.SoleFlows + u.SharedFlows).ToString("N0", CultureInfo.CurrentCulture), u.LastUseUtc is { } last ? Local(last, "yyyy-MM-dd") : "-",
                u.Reasons.Count > 0 ? u.Reasons[0] : "",
            }), "CLASS", "RULE", "DIR", "ACTION", "ON", "CONNS", "LAST USE", "WHY");
            Console.WriteLine("* = no matching traffic for at least 30 days of observation: disabling can be considered (disable first, remove later).");
            Console.WriteLine("Connections are evaluated against the rules (Evaluated). Details: usage --rule <id>.");
            foreach (var g in usage.GroupBy(u => u.Class)) Console.WriteLine($"  {g.Key}: {g.Count()}");
            break;
        case PipeVerbs.RuleChanges:
            Table.Print(data.Deserialize<List<RuleChangeRow>>(PipeJson.Options)!.Select(c => new[]
            {
                Local(c.DetectedUtc), c.Kind, c.DisplayName, c.Kind == "Modified" ? c.Description : "",
                c.ResponsibleApplication is null ? "not logged" : $"{c.ResponsibleApplication} ({c.ResponsibleUser}, event {c.ResponsibleEventId})",
            }), "DETECTED", "CHANGE", "RULE", "WHAT", "MADE BY (Windows Firewall log)");
            break;
        case PipeVerbs.ProgramChanges:
            Table.Print(data.Deserialize<List<NetAuditor.Core.Review.ProgramChange>>(PipeJson.Options)!.Select(c => new[]
                { Local(c.SeenUtc), c.Kind.ToString(), c.Program, c.Explanation, string.Join(", ", c.Rules.Take(3)) }), "SEEN", "CHANGE", "PROGRAM", "WHAT", "ALLOWED BY");
            break;
        case PipeVerbs.Cleanup:
            var plan = data.Deserialize<NetAuditor.Core.Review.CleanupPlan>(PipeJson.Options)!;
            Table.Print(plan.Candidates.Select(c => new[] { c.Group.ToString(), c.Suggested ? "yes" : "", c.DisplayName, c.Direction == NetAuditor.Core.Firewall.RuleDirection.Inbound ? "in" : "out", c.Reason }),
                "GROUP", "SUGGESTED", "RULE", "DIR", "WHY");
            Console.WriteLine($"Nothing is changed. {plan.CentralCount} more rules come from central policy. Turn rules off on the Clean up rules page of the app.");
            break;
        case PipeVerbs.RuleTraffic:
            Table.Print(data.Deserialize<List<RuleTrafficRow>>(PipeJson.Options)!.Select(t => new[]
            {
                Local(t.FirstSeenUtc), (t.PathUnverified ? "[unverified] " : "") + Path.GetFileName(t.ProcessPath ?? "?"), t.Service ?? "", $"{t.Protocol} {Arrow(t.Direction)}",
                t.RemoteEndpoint, t.Hostname ?? "", t.Credit, t.Profile ?? "?", Bytes(t.BytesSent + t.BytesReceived),
            }), "FIRST SEEN", "PROCESS", "SERVICE", "PROTO", "REMOTE", "HOSTNAME", "CREDIT", "PROFILE", "BYTES");
            Console.WriteLine("Credit: Sole = the only matching rule; Shared = one of several matching rules (Windows uses one, unnamed); Possible = could not be decided.");
            break;
        case PipeVerbs.Blocked:
            Table.Print(data.Deserialize<List<BlockedRow>>(PipeJson.Options)!.Select(b => new[]
            {
                Local(b.TimeUtc, "MM-dd HH:mm:ss"), b.Direction is null ? "?" : Arrow(b.Direction), b.Protocol?.ToString(CultureInfo.InvariantCulture) ?? "?",
                b.RemoteEndpoint ?? "", b.LocalEndpoint ?? "", Path.GetFileName(b.AppPath ?? ""), b.Basis, b.Explanation,
            }), "TIME", "DIR", "PROTO", "REMOTE", "LOCAL", "PROGRAM", "BASIS", "WHY");
            break;
        case PipeVerbs.Exposure:
            var ex = data.Deserialize<ExposureInfo>(PipeJson.Options)!;
            Console.WriteLine($"Active profiles: {ex.ActiveProfiles}. Rules read {(ex.RulesReadUtc is { } rr ? Local(rr) : "-")}, sockets read {(ex.ListenersReadUtc is { } lr ? Local(lr) : "-")}.");
            Table.Print(ex.Rows.Where(r => r.Decision != "Block").Select(r => new[]
            {
                $"{r.Protocol} {r.Port}", r.LocalAddress, Path.GetFileName(r.Program ?? "?") + $" ({r.Pid})", r.Service ?? "?", r.Profile, r.Decision, r.Basis,
                string.Join(", ", r.RuleIds.Take(3)),
            }), "LISTENER", "ADDRESS", "PROGRAM", "SERVICE", "PROFILE", "DECISION", "BASIS", "RULES");
            Console.WriteLine($"{ex.Rows.Count(r => r.Decision == "Block")} listener/profile combinations are blocked and not shown.");
            break;
    }
}

// Direct socket-table read, no collector needed. Used to validate against netstat.
void Sockets(bool compare)
{
    var services = ServiceMap.Read();
    var sockets = SocketTableReader.Read(pid => services.TryGetValue(pid, out var s) && s.Count > 1);
    var names = ProcessInspector.Snapshot().ToDictionary(p => p.Pid, p => p.ExeName);
    if (!compare)
    {
        Table.Print(sockets.OrderBy(s => s.Protocol).ThenBy(s => s.LocalPort).Select(s => new[]
        {
            s.Protocol.ToString(), $"{s.LocalAddress}:{s.LocalPort}", s.RemoteAddress is null ? "" : $"{s.RemoteAddress}:{s.RemotePort}",
            s.TcpState?.ToString() ?? "", $"{names.GetValueOrDefault(s.Pid, "?")} ({s.Pid})",
            ServiceAttribution.Resolve(services.TryGetValue(s.Pid, out var h) ? h : [], s.OwnerModule).Display,
        }), "PROTO", "LOCAL", "REMOTE", "STATE", "PROCESS", "SERVICE");
        return;
    }

    var psi = new ProcessStartInfo(Path.Combine(Environment.SystemDirectory, "netstat.exe"), "-ano")
    { RedirectStandardOutput = true, UseShellExecute = false, WorkingDirectory = Environment.SystemDirectory };
    using var netstat = Process.Start(psi)!;
    var lines = netstat.StandardOutput.ReadToEnd().Split('\n').Select(l => l.Trim()).ToList();
    netstat.WaitForExit();
    int tcp = sockets.Count(s => s.Protocol == TransportProtocol.Tcp), udp = sockets.Count - tcp;
    int nsTcp = lines.Count(l => l.StartsWith("TCP", StringComparison.Ordinal)), nsUdp = lines.Count(l => l.StartsWith("UDP", StringComparison.Ordinal));
    var svchost = sockets.Where(s => names.GetValueOrDefault(s.Pid, "").Equals("svchost.exe", StringComparison.OrdinalIgnoreCase)).ToList();
    var attributions = svchost.Select(s => ServiceAttribution.Resolve(services.TryGetValue(s.Pid, out var h) ? h : [], s.OwnerModule).Kind).ToList();
    Console.WriteLine($"Socket table  TCP {tcp,5}  UDP {udp,5}");
    Console.WriteLine($"netstat -ano  TCP {nsTcp,5}  UDP {nsUdp,5}  (read a moment later; small drift is expected)");
    Console.WriteLine($"svchost sockets: {svchost.Count}, service exact {attributions.Count(k => k == ServiceAttributionKind.Exact)}, " +
                      $"ambiguous {attributions.Count(k => k == ServiceAttributionKind.Ambiguous)}, none {attributions.Count(k => k == ServiceAttributionKind.None)}");
}

static void Usage() => Console.WriteLine($"""
    {ProductInfo.Name} CLI

      status                                  collector status
      connections [--since 1h] [--limit 100] [--filter text]
      top [--by app|service|remote|host] [--since 24h] [--limit 20]
      processes [--limit 100]                 processes with network activity, signature and hash
      coverage                                data sources, lost events, blind spots
      sockets [--compare-netstat]             read socket tables directly (no collector needed)
      audit [--no-files] [--no-sockets] [--no-usage]
                                              read-only firewall assessment (elevate for ports and addresses)
      rules [--origin Local|GroupPolicy|Mdm|…] [--direction in|out] [--enabled]
                                              effective rules (ActiveStore) with their origin
      usage [--class Used|Covered|NoMatchingTraffic|NotMeasurable] [--rule id]
                                              rule usage with observation period (collector)
      changes [--since 30d] [--limit 200]     rule changes and who made them, where Windows logged it
      rule-traffic --rule id [--since 30d]    connections evaluated against one rule
      blocked [--since 24h] [--filter text]   blocked traffic (WFP drop events; audit events if enabled)
      exposure                                listening ports against the inbound rules, per active profile
      report --out folder [--redact all|none|users,host,addresses] [--format html,csv,json]
                                              audit report (HTML, CSV, JSON) in a new subfolder
      compare --old report.json --new report.json
                                              differences between two exported reports (no collector needed)
      program-changes [--since 30d]           allowed programs whose file was replaced suspiciously
      cleanup                                 redundant, unused and broad local rules (read-only)

      --json                                  raw JSON output
    """);

static string Local(DateTime utc, string format = "yyyy-MM-dd HH:mm:ss") =>
    utc == DateTime.MinValue ? "-" : utc.ToLocalTime().ToString(format, CultureInfo.CurrentCulture);

static string Bytes(long b) => b switch
{
    < 1024 => $"{b} B",
    < 1024 * 1024 => $"{b / 1024.0:F1} KB",
    < 1024L * 1024 * 1024 => $"{b / 1048576.0:F1} MB",
    _ => $"{b / 1073741824.0:F2} GB",
};

static string Arrow(string direction) => direction switch { "Outbound" => "out", "Inbound" => "in", _ => "?" };

static string Abbrev(string source) => source switch
{
    nameof(NetAuditor.Core.Dns.HostnameSource.ObservedDnsSameProcess) => "same",
    nameof(NetAuditor.Core.Dns.HostnameSource.ObservedDnsOtherProcess) => "other",
    _ => source,
};
