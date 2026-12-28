using System.Collections.Immutable;
using System.Globalization;
using NetAuditor.Core.Network;
using NetAuditor.Core.Geo;
using NetAuditor.Core.Pipe;
using NetAuditor.Core.Views;

namespace NetAuditor.App.ViewModels;

/// <summary>
/// Builds the details panel for each kind of item. Every statement names its basis; what is not
/// known is said to be not known. Highlights point at evidence and never call anything malicious.
/// </summary>
public static class Explainer
{
    /// <param name="sameProgram">Loaded connections of the same program, for the highlights.</param>
    /// <param name="newDestinations">Remote addresses first seen since the last visit.</param>
    public static DetailsModel Connection(ConnectionItem item, KnowledgeBase knowledge, IEnumerable<ConnectionItem> sameProgram, IReadOnlySet<string> newDestinations, bool newDestinationsTruncated)
    {
        var r = item.Row;
        bool verified = !r.PathUnverified && r.ProcessPath is not null;
        var sections = new List<DetailSection>();

        var program = knowledge.ExplainProgram(r.ProcessPath, r.Publisher, r.SignatureStatus, string.IsNullOrEmpty(r.Service) ? null : r.Service, verified);
        sections.Add(new("Program",
            $"{r.ProcessPath ?? "Not known."}{(r.PathUnverified ? "\nThe path came only from an event and could not be read from the running process: it is not verified." : "")}" +
            $"{(!string.IsNullOrEmpty(r.Service) ? $"\nService: {r.Service}" : r.ServiceKnown == false ? "\nService: not known (the services of the process could not be read)" : "")}" +
            $"\nSignature: {Signature(r)}\nProcess ID {r.Pid}, started {Format.Time(r.ProcessStartUtc)}",
            "Observed (process events and the file on disk)."));
        sections.Add(new("What the program probably is", program.What + (program.IfBlocked is { } pb ? $"\nIf blocked: {pb}" : "\nIf blocked: not known."), program.Basis));

        var destination = knowledge.ExplainDestination(r.Hostname);
        sections.Add(new("Destination",
            $"{r.RemoteEndpoint}{(r.Hostname is { } h ? $"\nHostname: {h}" : "\nHostname: not known")}",
            r.Hostname is null ? null : $"Hostname source: {r.HostnameSource}. A DNS answer links a name to an address; several names can share one address."));
        sections.Add(Location(item));
        sections.Add(new("What the destination probably is", destination.What + (destination.IfBlocked is { } db ? $"\nIf blocked: {db}" : ""), destination.Basis));

        sections.Add(new("Firewall rule", RuleText(r), r.RuleOutcome is null or "NotEvaluated"
            ? "Not evaluated: the network profile or direction of this connection is not known."
            : $"Evaluated against the rules in effect when the connection was seen, for the {r.Profile ?? "unknown"} profile. Windows does not report which rule it used."));

        sections.Add(new("Traffic",
            $"{r.Direction} {r.Protocol.ToUpperInvariant()} · {Format.Bytes(r.BytesSent)} sent, {Format.Bytes(r.BytesReceived)} received\n" +
            $"First seen {Format.Time(r.FirstSeenUtc)}, last seen {Format.Time(r.LastSeenUtc)}{(r.Closed ? " (closed)" : " (open)")}\n" +
            $"Direction basis: {r.DirectionBasis}", "Observed (Kernel-Network events)."));

        var highlights = ReviewHighlighter.Find(Activity(item, sameProgram, newDestinations));
        string incomplete = newDestinationsTruncated ? " The list of new destinations was too long to load completely, so the new-destination check is incomplete." : "";
        sections.Add(highlights.Count == 0
            ? new("Worth a look", "Nothing in the loaded connections of this program stands out.", "Checks: signature, folder, new destinations, uncommon ports, regular intervals, Office or script host." + incomplete)
            : new("Worth a look", string.Join("\n\n", highlights.Select(x => $"{x.Title}: {x.Evidence}")), "Evidence from the loaded connections of this program. These are reasons to look, not a verdict." + incomplete));

        return new DetailsModel { Title = Format.FileName(r.ProcessPath), Subtitle = $"{r.Direction} {r.Protocol.ToUpperInvariant()} {r.RemoteEndpoint}", Sections = sections };
    }

    /// <summary>One program's loaded activity, as the highlighter sees it.</summary>
    public static AppActivity Activity(ConnectionItem item, IEnumerable<ConnectionItem> sameProgram, IReadOnlySet<string> newDestinations)
    {
        var r = item.Row;
        bool verified = !r.PathUnverified && r.ProcessPath is not null;
        var connections = sameProgram.ToList();
        return new AppActivity
        {
            ProgramPath = r.ProcessPath,
            // Several process instances can share a path; the worst known signature counts.
            SignatureStatus = WorstSignature(connections.Select(c => c.Row.SignatureStatus).Append(r.SignatureStatus)),
            PathUserWritable = verified && ReviewHighlighter.IsUsuallyUserWritable(r.ProcessPath) ? true : null,
            PathWritableBasis = "location",
            Connections = [.. connections.Where(c => c.Facts.RemoteAddress is not null).Select(c => new ActivityConnection(
                c.Facts.RemoteAddress!, c.Facts.RemotePort, c.Row.FirstSeenUtc, newDestinations.Contains(c.Facts.RemoteAddress!.ToString()), c.Row.Hostname,
                Inbound: c.Row.Direction == "Inbound"))],
        };
    }

    /// <summary>Invalid, then NotSigned, then Valid; null when none is known.</summary>
    public static string? WorstSignature(IEnumerable<string?> statuses)
    {
        var known = statuses.Where(s => s is "Invalid" or "NotSigned" or "Valid").ToHashSet();
        return known.Contains("Invalid") ? "Invalid" : known.Contains("NotSigned") ? "NotSigned" : known.Contains("Valid") ? "Valid" : null;
    }

    private static string Signature(ConnectionRow r) => r.SignatureStatus switch
    {
        null => "not known for this process (checked only when the running process still had this path)",
        "Valid" => $"valid, {r.Publisher ?? "publisher not read"}",
        "NotSigned" => "not signed",
        var s => s,
    };

    private static string RuleText(ConnectionRow r) => r.RuleOutcome switch
    {
        "AllowedByRule" when r.Rules is { Count: > 0 } rules => "Allowed by: " + string.Join("; ", rules) +
            "\nSole = the only matching allow rule. Shared = one of several; Windows uses one without saying which. Possible = a condition could not be decided.",
        "AllowedByDefault" => "No rule matched: allowed by the default outbound action (Allow).",
        "Disagreement" => "The evaluation says this connection would be blocked, yet it was observed. A condition the evaluation cannot see (for example a policy store or a security condition) may apply.",
        "NotFiltered" => "Loopback traffic stays inside this computer; Windows Firewall rules do not filter it for desktop programs.",
        "NotEvaluated" or null => "Not evaluated.",
        var other => other,
    };

    public static DetailsModel Rule(RuleRow r, IReadOnlyList<RuleTrafficRow>? traffic, RuleUsageRow? usage)
    {
        var sections = new List<DetailSection>
        {
            new("Rule", $"{r.Direction} {r.Action}, {(r.Enabled ? "enabled" : "disabled")}\nOrigin: {r.Origin}{(r.Group is { } g ? $"\nGroup: {g}" : "")}\nProfiles: {r.Profiles}\nID: {r.Id}",
                "Effective rules read from Windows Firewall (ActiveStore)."),
            new("Applies to", $"Program: {r.Program ?? "any"}\nService: {r.Service ?? "any"}\nPackage: {r.Package ?? "any"}\n" +
                $"Protocol: {r.Protocol} · local ports {r.LocalPorts} · remote ports {r.RemotePorts}\nRemote addresses: {r.RemoteAddresses}"),
            new($"Binding: {r.Binding}", $"{r.BindingSummary}\n" + string.Join("\n", r.BindingReasons.Select(x => "• " + x)),
                "How narrowly the rule is tied to software. Windows matches programs by path, never by signature or hash."),
        };
        if (usage is not null)
            sections.Add(new($"Usage: {usage.Class}", $"{usage.Period}\n{usage.ScopeUse}\n" + string.Join("\n", usage.Reasons.Select(x => "• " + x)) +
                (usage.Advice is { } a ? $"\n\nAdvice: {a}" : "") + (usage.RareEventWarning is { } w ? $"\n\n{w}" : ""),
                "Evaluated: observed connections matched against this version of the rule, over the time the collector was running."));
        else
            sections.Add(new($"Usage: {r.UsageClass}", $"Last use: {Format.TimeOrNever(r.LastUseUtc)}\nMatching connections: {Format.Count(r.Flows)}" +
                (r.Applications.Count > 0 ? "\nPrograms: " + string.Join(", ", r.Applications.Take(10)) : "")));
        if (r.Tags.Count > 0 || r.FindingIds.Count > 0)
            sections.Add(new("Assessment", $"{string.Join(", ", r.Tags)}\nFindings: {string.Join(", ", r.FindingIds)}", "See the Assessment page for the evidence."));
        if (traffic is { Count: > 0 })
            sections.Add(new("Recent matching traffic", string.Join("\n", traffic.Take(15).Select(t =>
                $"{Format.Time(t.FirstSeenUtc)} {Format.FileName(t.ProcessPath)}{(t.PathUnverified ? " [unverified]" : "")} → {t.Hostname ?? t.RemoteEndpoint} ({t.Credit})")),
                "Evaluated per connection."));

        var timeline = traffic is null ? null : (IReadOnlyList<(DateTime, double)>)[.. traffic
            .GroupBy(t => t.FirstSeenUtc.ToLocalTime().Date).OrderBy(g => g.Key).Select(g => (g.Key, (double)g.Count()))];
        return new DetailsModel { Title = r.DisplayName, Subtitle = $"{r.Direction} {r.Action}", Sections = sections, Timeline = timeline, TimelineLabel = "Matching connections per day (last 30 days, up to 500)" };
    }

    /// <summary>Where the remote address probably is. Never presented as observed.</summary>
    public static DetailSection Location(ConnectionItem item)
    {
        var address = item.Facts.RemoteAddress;
        if (address is null) return new("Location", "Not known: the remote address could not be read.");
        var scope = LocationInfo.ScopeOf(address);
        if (scope != AddressScope.Public) return new("Location", LocationInfo.DescribeScope(scope), "From the address itself (no database needed).");
        if (item.Location is { } l)
            return new("Location (estimate)", $"{l.Place}\nNetwork: {l.Network}", l.Basis +
                (App.Locations.RequiresAttribution ? " IP Geolocation by DB-IP (db-ip.com), CC BY 4.0." : ""));
        return new("Location", App.Locations.HasData
            ? "Not known: the address is not in the location database."
            : "Not known: no location database is imported. Settings › Location data explains how to add one (it stays on this computer).");
    }

    /// <summary>The connections to one country or one cluster of places on the map.</summary>
    /// <param name="openApp">Called with an app's file name when its row is clicked; null makes the rows plain text.</param>
    public static DetailsModel MapPlace(string title, IReadOnlyList<ConnectionItem> items, Services.LocationService locations, Action<string>? openApp = null)
    {
        string basis = locations.IsSynthetic ? "Made-up locations (synthetic data)."
            : (items.FirstOrDefault(i => i.Location is not null)?.Location?.Basis ?? "Estimated from the location database, not observed.") +
              (locations.RequiresAttribution ? " IP Geolocation by DB-IP (db-ip.com), CC BY 4.0." : "");
        if (items.Count == 0)
            return new DetailsModel { Title = title, Subtitle = "No connections with the current search", Sections = [new("Location", "No connection in the current search and time range was located here.", basis)] };
        static string Top<T>(IEnumerable<IGrouping<T, ConnectionItem>> groups, Func<T, string> name, int n) =>
            string.Join("\n", groups.OrderByDescending(g => g.Count()).Take(n)
                .Select(g => $"{name(g.Key)}: {Format.Count(g.Count())} connections, {Format.Bytes(g.Sum(i => i.TotalBytes))}"));
        var programs = items.GroupBy(i => (i.Row.ProcessPath ?? "", i.Row.PathUnverified));
        var destinations = items.GroupBy(i => i.Row.Hostname ?? i.Remote, StringComparer.OrdinalIgnoreCase);
        var places = items.GroupBy(i => i.Location?.Place ?? "not known", StringComparer.Ordinal);
        var networks = items.GroupBy(i => i.Location?.Network ?? "not known", StringComparer.Ordinal);
        // Every app connecting here, most connections first: name, how many destinations, how much data.
        const int MaxApps = 30;
        var apps = programs.OrderByDescending(g => g.Count()).ToList();
        var ranked = apps.Take(MaxApps).Select(g =>
        {
            string name = Format.FileName(g.Key.Item1.Length == 0 ? null : g.Key.Item1);
            int hosts = g.Select(i => i.Row.Hostname ?? i.Remote).Distinct(StringComparer.OrdinalIgnoreCase).Count();
            string detail = (g.Key.Item2 ? "unverified path · " : "") + $"{Format.Count(hosts)} destination{(hosts == 1 ? "" : "s")} · {Format.Bytes(g.Sum(i => i.TotalBytes))}";
            return new Controls.RankItem(name + (g.Key.Item2 ? " [unverified]" : ""), detail, g.Count(), Format.Count(g.Count()), g.Key.Item1.Length == 0 ? null : name);
        }).ToList();
        return new DetailsModel
        {
            Title = title,
            Subtitle = $"{Format.Count(items.Count)} connections · {Format.Bytes(items.Sum(i => i.TotalBytes))} · {Format.Count(apps.Count)} app{(apps.Count == 1 ? "" : "s")}",
            Ranked = ranked,
            RankedTitle = $"Apps connecting here ({Format.Count(apps.Count)})",
            RankedBasis = "Connections per app. Observed (process events)." + (apps.Count > MaxApps ? $" The {MaxApps} busiest are shown." : "")
                + (openApp is not null ? " Select an app to see its connections." : ""),
            RankedClicked = openApp is null ? null : item => { if (item.Tag is string app) openApp(app); },
            Sections =
            [
                new("Destinations", Top(destinations, k => k, 15), "Hostnames from DNS answers where known, otherwise the address."),
                new("Places", Top(places, k => k, 10), basis),
                new("Networks", Top(networks, k => k, 10), basis),
            ],
        };
    }

    /// <summary>One connection credited to a rule, from the rule's "Used by" panel.</summary>
    public static DetailsModel RuleConnection(RuleTrafficRow t, RuleRow rule) => new()
    {
        Title = Format.FileName(t.ProcessPath) + (t.PathUnverified ? " [unverified]" : ""),
        Subtitle = $"{t.Direction} {t.Protocol.ToUpperInvariant()} {t.RemoteEndpoint}",
        Sections =
        [
            new("Program", (t.ProcessPath ?? "Not known.") + (t.Service is { Length: > 0 } s ? $"\nService: {s}" : ""),
                t.PathUnverified ? "Unverified: the path comes only from a process event; the running process could not be read." : "Observed (process events and the file on disk)."),
            new("Connection", $"{t.LocalEndpoint} → {t.RemoteEndpoint}{(t.Hostname is { } h ? $"\nHostname: {h}" : "")}\nFirst seen {Format.Time(t.FirstSeenUtc)}\n" +
                $"{Format.Bytes(t.BytesSent)} sent, {Format.Bytes(t.BytesReceived)} received\nProfile: {t.Profile ?? "not known"}", "Observed."),
            new($"Rule credit: {t.Credit}", t.Credit switch
            {
                "Sole" => $"Only \"{rule.DisplayName}\" matched this connection.",
                "Shared" => $"\"{rule.DisplayName}\" and at least one other rule matched; any of them would have allowed it.",
                _ => $"\"{rule.DisplayName}\" matches only if a condition that could not be decided (for example an interface type) holds.",
            }, "Evaluated against the rules in effect when the connection was seen. Windows does not report which rule it used."),
        ],
    };

    public static DetailsModel Finding(FindingRow f) => new()
    {
        Title = f.Title,
        Subtitle = $"{f.Severity} · {f.CheckId} · confidence {f.Confidence}",
        Sections =
        [
            new("Evidence", f.Evidence.Count == 0 ? "None recorded." : string.Join("\n", f.Evidence.Select(e => "• " + e)),
                f.Confidence == "Unknown" ? "Unknown: a condition could not be decided, so this is a possibility, not a certainty." : "Evaluated from the firewall configuration."),
            new("Impact", f.Impact),
            new("Root cause", f.RootCause),
            new("Suggested fix", f.Remediation + "\n\nNothing is changed automatically. Changes are made only after you review and confirm them."),
            .. f.RuleIds.Count > 0 ? [new DetailSection("Rules", string.Join("\n", f.RuleIds))] : Array.Empty<DetailSection>(),
            .. f.Frameworks.Count > 0 ? [new DetailSection("References", string.Join("\n", f.Frameworks))] : Array.Empty<DetailSection>(),
        ],
    };

    public static DetailsModel Exposure(ExposureItem e) => new()
    {
        Title = $"{e.Protocol} {e.Port.ToString(CultureInfo.InvariantCulture)} on {e.LocalAddress}",
        Subtitle = $"{e.Profile} profile: {e.Decision}",
        Sections =
        [
            new("Listening program", $"{e.Program ?? "Not known."}{(e.Service is { } s ? $"\nService: {s}" : "")}\nProcess ID {e.Pid}", "Observed (socket table)."),
            new("Firewall", $"Decision: {e.Decision} ({e.Basis})\n" + (e.RuleIds.Count > 0 ? "Rules: " + string.Join("; ", e.RuleIds) + "\n" : "") + string.Join("\n", e.Reasons.Select(x => "• " + x)),
                "Evaluated for a new inbound connection from another computer on the network."),
            new("Scope", ScopeText(e.LocalAddress)),
        ],
    };

    private static string ScopeText(string localAddress)
    {
        if (!System.Net.IPAddress.TryParse(localAddress, out var parsed)) return "The listening address could not be read.";
        var a = AddressDecoding.Normalize(parsed);
        if (System.Net.IPAddress.IsLoopback(a)) return "Listens on a loopback address: not reachable from other computers.";
        if (a.Equals(System.Net.IPAddress.Any) || a.Equals(System.Net.IPAddress.IPv6Any)) return "Listens on all addresses: reachable from other computers on any network, if the firewall allows it.";
        if (a.IsIPv6LinkLocal || (a.AddressFamily == System.Net.Sockets.AddressFamily.InterNetwork && a.GetAddressBytes() is [169, 254, ..]))
            return "Listens on a link-local address: reachable from computers on the same network segment, if the firewall allows it.";
        return "Listens on an address other computers can reach, if the firewall allows it.";
    }

    /// <param name="advice">Null when the rules could not be read; then only the record itself is shown.</param>
    public static DetailsModel Blocked(BlockedRow b, NetAuditor.Core.Usage.BlockAdvice? advice) => new()
    {
        Title = $"Blocked {b.Direction ?? ""} {b.RemoteEndpoint ?? ""}".Trim(),
        Subtitle = Format.Time(b.TimeUtc),
        Sections =
        [
            new("Traffic", $"Local {b.LocalEndpoint ?? "?"} · remote {b.RemoteEndpoint ?? "?"}\nProtocol {b.Protocol?.ToString(CultureInfo.InvariantCulture) ?? "?"}\nProgram: {b.AppPath ?? "not reported"}\nProfile: {b.Profile ?? "not known"}",
                $"Observed ({b.Source})."),
            .. advice is null ? Array.Empty<DetailSection>() :
            [
                new("What stopped it", advice.StoppedBy),
                new("What would allow it", advice.WhatWouldAllow, "Advice only. Many blocks are wanted: allow traffic only when something you use needs it."),
            ],
            new("What Windows recorded", b.Explanation + (b.FilterName is { } fn ? $"\nWFP filter: {fn}" : "") + (b.Layer is { } l ? $"\nLayer: {l}" : ""),
                $"Basis: {b.Basis}. ObservedRule = Windows named the rule; ObservedNameOnly = matched by filter name (all candidates listed); Evaluated = our evaluation; Unknown = not known."),
            .. b.RuleIds.Count > 0 ? [new DetailSection("Rules", string.Join("\n", b.RuleIds))] : Array.Empty<DetailSection>(),
        ],
    };

    public static DetailsModel Source(SourceHealthRow s) => new()
    {
        Title = s.Source,
        Subtitle = s.State,
        Sections =
        [
            new("State", $"{s.State}\nLast event: {Format.TimeOrNever(s.LastEventUtc)}\n{Format.Count(s.Events)} events, {Format.Count(s.EventsLost)} lost, {Format.Count(s.Errors)} errors"),
            new("What this source can and cannot see", s.Detail ?? "No details."),
        ],
    };

    /// <summary>A change RuleHelper made: each operation in words, the verification result and the backup.</summary>
    public static DetailsModel Change(NetAuditor.Core.Changes.ChangeRecord record)
    {
        var sections = new List<DetailSection>
        {
            new("What was changed", string.Join("\n", record.Applied.Operations.Select((o, i) => $"{i + 1}. {NetAuditor.Core.Changes.ChangeDescriber.Describe(o)}"))),
            new("Result", record.Status + (record.Problems.IsDefaultOrEmpty ? "" : "\n" + string.Join("\n", record.Problems.Select(p => "• " + p))),
                "RuleHelper read the firewall back after applying and compared every change with what was reviewed."),
            new("Backup", $"{record.BackupId}\nTaken just before this change, in {NetAuditor.Core.ProductInfo.BackupsDirectory} (administrators only)."),
        };
        if (record.Undo is { } undo)
            sections.Add(new("Undo would", string.Join("\n", undo.Operations.Select((o, i) => $"{i + 1}. {NetAuditor.Core.Changes.ChangeDescriber.Describe(o)}"))));
        if (record.UndoneBy is not null) sections.Add(new("Undone", $"This change was undone (change {record.UndoneBy})."));
        return new DetailsModel
        {
            Title = record.Applied.Title,
            Subtitle = $"{Format.Time(record.AppliedUtc)}{(record.AppliedBy is { } by ? " by " + by : "")}",
            Sections = sections,
        };
    }

    internal static ImmutableHashSet<string> AddressSet(NewSinceInfo? news) =>
        news is null ? [] : [.. news.Destinations.Select(d => d.Name.Split(' ')[0])];
}
