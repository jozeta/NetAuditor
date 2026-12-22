using System.Collections.Immutable;
using NetAuditor.Core.Geo;
using NetAuditor.Core.Pipe;
using NetAuditor.Core.Views;

namespace NetAuditor.App.ViewModels;

/// <summary>A connection row with its display text and search facts computed once (lists stay fast at 50,000 rows).</summary>
public sealed class ConnectionItem
{
    public ConnectionItem(ConnectionRow row, LocationInfo? location = null)
    {
        Row = row;
        Location = location;
        var (address, port) = Format.Endpoint(row.RemoteEndpoint);
        var (_, localPort) = Format.Endpoint(row.LocalEndpoint);
        Facts = new ConnectionFacts
        {
            ProcessPath = row.ProcessPath, Service = string.IsNullOrEmpty(row.Service) ? null : row.Service, Hostname = row.Hostname,
            RemoteAddress = address, RemotePort = port, LocalPort = localPort, Protocol = row.Protocol, Direction = row.Direction,
            Profile = row.Profile, Open = !row.Closed, SignatureStatus = row.SignatureStatus, User = row.UserSid,
            RuleNames = row.Rules is { Count: > 0 } r ? [.. r] : ImmutableArray<string>.Empty,
            // Location is an estimate from the imported database; the details panel says so.
            Country = location?.CountryCode, Organisation = location?.Organisation,
            Asn = location?.Asn is { } asn ? "AS" + asn.ToString(System.Globalization.CultureInfo.InvariantCulture) : null,
        };
        Time = Format.Time(row.LastSeenUtc);
        App = Format.FileName(row.ProcessPath) + (row.PathUnverified ? " [unverified]" : "");
        Remote = row.RemoteEndpoint;
        Host = row.Hostname ?? "";
        Direction = row.Direction == "Inbound" ? "In" : row.Direction == "Outbound" ? "Out" : "?";
        Protocol = row.Protocol.ToUpperInvariant();
        Bytes = Format.Bytes(row.BytesSent + row.BytesReceived);
        Rule = row.RuleOutcome switch
        {
            "AllowedByRule" => row.Rules is { Count: > 0 } rules ? string.Join(", ", rules) : "rule",
            "AllowedByDefault" => "default (allow)",
            "Disagreement" => "evaluated as blocked",
            "NotFiltered" => "loopback",
            "NotEvaluated" or null => "not evaluated",
            var other => other,
        };
        AccessibleName = $"{App}, {Direction} {Protocol} to {(Host.Length > 0 ? Host : Remote)}, {Bytes}, {Time}";
    }

    public ConnectionRow Row { get; }
    public ConnectionFacts Facts { get; }
    /// <summary>Estimated location of the remote address, or null (not public, no data, or not in the database).</summary>
    public LocationInfo? Location { get; }
    public string Time { get; }
    public string App { get; }
    public string Remote { get; }
    public string Host { get; }
    public string Direction { get; }
    public string Protocol { get; }
    public string Bytes { get; }
    public string Rule { get; }
    public string AccessibleName { get; }
    public long TotalBytes => Row.BytesSent + Row.BytesReceived;
}

/// <summary>A group in the Connections list (by application, service, domain, country or organisation).</summary>
public sealed record ConnectionGroup(string Key, string FilterTerm, int Connections, long Bytes, int Programs)
{
    public string ConnectionsText => Format.Count(Connections) + " connections";
    public string BytesText => Format.Bytes(Bytes);
    public string ProgramsText => Programs == 1 ? "1 program" : $"{Programs} programs";
    public string AccessibleName => $"{Key}: {ConnectionsText}, {BytesText}, {ProgramsText}";
}

public sealed class RuleItem(RuleRow row)
{
    public RuleRow Row { get; } = row;
    public string Name => Row.DisplayName;
    public string Direction => Row.Direction == "Inbound" ? "In" : "Out";
    public string Action => Row.Action;
    public string Enabled => Row.Enabled ? "Yes" : "No";
    public string Origin => Row.Origin;
    public string Binding => Row.Binding;
    public string Usage => Row.UsageClass switch
    {
        "NoMatchingTraffic" => "No matching traffic",
        "NotMeasurable" => "Not measurable",
        var c => c,
    };
    public string LastUse => Format.TimeOrNever(Row.LastUseUtc);
    public string Tags => string.Join(", ", Row.Tags);
    /// <summary>Pill colours: Allow and Block are facts, not verdicts, so Allow is the accent and Block a muted red.</summary>
    public string ActionStatus => Row.Action == "Block" ? "StatusCritical" : "Accent";
    public string ActionGlyph => Row.Action == "Block" ? "\uF140" : "\uE73E";
    public string DirectionGlyph => Row.Direction == "Inbound" ? "\uE896" : "\uE898";
    /// <summary>The most important flag as a pill; the rest are counted.</summary>
    public string FlagText => Row.Tags.Count switch { 0 => "", 1 => Row.Tags[0], var n => $"{TopTag} +{n - 1}" };
    public string FlagStatus => TopTag switch { "Dangerous" => "StatusCritical", "Broken" => "StatusSerious", "Redundant" => "StatusWarning", _ => "StatusNeutral" };
    public Microsoft.UI.Xaml.Visibility FlagVisibility => Row.Tags.Count > 0 ? Microsoft.UI.Xaml.Visibility.Visible : Microsoft.UI.Xaml.Visibility.Collapsed;
    private string TopTag => Row.Tags.OrderBy(t => t switch { "Dangerous" => 0, "Broken" => 1, "Redundant" => 2, _ => 3 }).FirstOrDefault() ?? "";
    public string AccessibleName => $"{Name}, {Row.Direction} {Action}, {(Row.Enabled ? "enabled" : "disabled")}, binding {Binding}, usage {Usage}{(Tags.Length > 0 ? ", " + Tags : "")}";
}

public sealed class FindingItem(FindingRow row)
{
    public FindingRow Row { get; } = row;
    public string Severity => Row.Severity;
    /// <summary>A shape per severity, so colour is never the only signal (Segoe Fluent Icons).</summary>
    public string Glyph => Row.Severity switch
    {
        "Critical" => "\uEA39", // ErrorBadge
        "High" => "\uE7BA",     // Warning
        "Medium" => "\uE946",   // Info
        "Low" => "\uE73E",      // CheckMark-ish: low
        _ => "\uE946",
    };
    public string Title => Row.Title;
    public string Meta => $"{Row.CheckId} · {Row.Confidence}{(Row.Groups.Count > 0 ? " · " + string.Join(", ", Row.Groups) : "")}";
    public string AccessibleName => $"{Severity}: {Title}. {Meta}";
}

public sealed class ExposureViewItem(ExposureItem row)
{
    public ExposureItem Row { get; } = row;
    public string Port => $"{Row.Protocol} {Row.Port}";
    public string Address => Row.LocalAddress;
    public string Program => Format.FileName(Row.Program) + (string.IsNullOrEmpty(Row.Service) ? "" : $" ({Row.Service})");
    public string Profile => Row.Profile;
    public string Decision => Row.Decision switch { "Allow" => "Reachable", "Block" => "Blocked", _ => "Not known" };
    public string Basis => Row.Basis;
    /// <summary>Theme status key for the decision pill; reachable is a warning (worth checking), not a verdict.</summary>
    public string DecisionStatus => Row.Decision switch { "Allow" => "StatusWarning", "Block" => "StatusGood", _ => "StatusNeutral" };
    public string DecisionGlyph => Row.Decision switch { "Allow" => "\uE7BA", "Block" => "\uE73E", _ => "\uE9CE" };
    public string AccessibleName => $"{Port} on {Address}, {Program}, {Profile} profile: {Decision} ({Basis})";
}

public sealed class BlockedItem(BlockedRow row, int repeats = 1, bool intended = false)
{
    public BlockedRow Row { get; } = row;
    /// <summary>How many entries with the same program, direction, protocol and remote end this row stands for.</summary>
    public int Repeats { get; } = repeats;
    public bool Intended { get; } = intended;
    public string Key => NetAuditor.Core.Ruleset.RulesetProject.BlockedKey(Row.AppPath, Row.Direction, Row.Protocol, Row.RemoteEndpoint);
    public string Time => Format.Time(Row.TimeUtc);
    public string Direction => Row.Direction ?? "?";
    public string Remote => Row.RemoteEndpoint ?? "";
    public string Local => Row.LocalEndpoint ?? "";
    public string App => (Row.AppPath is null ? "" : Format.FileName(Row.AppPath)) + (Repeats > 1 ? $" (×{Repeats})" : "");
    public string Basis => Intended ? "Intentionally blocked · " + Row.Basis : Row.Basis;
    public string Filter => Row.FilterName ?? "";
    public string BasisText => Intended ? "Intended" : Row.Basis;
    public string BasisStatus => Intended ? "StatusGood" : "StatusNeutral";
    public string DirectionGlyph => Row.Direction == "Inbound" ? "\uE896" : Row.Direction == "Outbound" ? "\uE898" : "\uE9CE";
    public string AccessibleName => $"{Time}, {Direction} {Remote} to {Local}, {App}, {Basis}";
}

public sealed class SourceItem(SourceHealthRow row)
{
    public SourceHealthRow Row { get; } = row;
    public string Source => Row.Source;
    public string State => Row.State;
    public string Glyph => Row.State switch { "OK" or "Running" => "\uE73E", "Off" or "Unavailable" => "\uE711", _ => "\uE7BA" };
    public string Status => Row.State switch { "OK" or "Running" => "StatusGood", "Off" or "Unavailable" => "StatusNeutral", _ => "StatusWarning" };
    public string Counts => $"{Format.Count(Row.Events)} events · {Format.Count(Row.EventsLost)} lost · {Format.Count(Row.Errors)} errors";
    public string Detail => Row.Detail ?? "";
    public string AccessibleName => $"{Source}: {State}. {Counts}. {Detail}";
}

public sealed record TextItem(string Text, string? Secondary = null)
{
    public string AccessibleName => Secondary is null ? Text : $"{Text}, {Secondary}";
}

/// <summary>One program's use of a rule, for the "Used by" panel. A null row is the "All programs" entry.</summary>
public sealed class RuleAppItem
{
    public RuleAppItem(RuleAppRow row)
    {
        Row = row;
        Program = Format.FileName(row.ProcessPath) + (row.PathUnverified ? " [unverified]" : "") + (row.Services is { } s ? $" ({s})" : "");
        Connections = Format.Count(row.Connections);
        Traffic = Format.Bytes(row.BytesSent + row.BytesReceived);
        LastUsed = Format.Time(row.LastSeenUtc);
        var credit = new List<string>();
        if (row.Sole > 0) credit.Add($"{Format.Count(row.Sole)} sole");
        if (row.Shared > 0) credit.Add($"{Format.Count(row.Shared)} shared");
        if (row.Possible > 0) credit.Add($"{Format.Count(row.Possible)} possible");
        Credit = string.Join(" · ", credit);
        Destinations = $"{Format.Count(row.Destinations)} {(row.Destinations == 1 ? "address" : "addresses")}" +
            (row.RemotePorts.Count > 0 ? ", ports " + string.Join(", ", row.RemotePorts.Take(6)) + (row.RemotePorts.Count > 6 ? " …" : "") : "");
        Summary = $"{Connections} connections · {Traffic} · last used {LastUsed} · {Credit} · {Destinations}";
        AccessibleName = $"{Program}: {Connections} connections, {Traffic}, last used {LastUsed}, {Credit}, {Destinations}";
    }

    private RuleAppItem(long connections, int programs)
    {
        Program = $"All programs ({programs})";
        Connections = Format.Count(connections);
        Traffic = Credit = Destinations = LastUsed = "";
        Summary = $"{Connections} connections in total";
        AccessibleName = $"All programs: {programs} programs, {Connections} connections";
    }

    public static RuleAppItem All(IReadOnlyList<RuleAppRow> rows) => new(rows.Sum(r => r.Connections), rows.Count);

    public RuleAppRow? Row { get; }
    public string Program { get; }
    public string Connections { get; }
    public string Traffic { get; }
    public string LastUsed { get; }
    public string Credit { get; }
    public string Destinations { get; }
    public string Summary { get; }
    public string AccessibleName { get; }
}

/// <summary>One connection credited to a rule, for the "Used by" panel.</summary>
public sealed class RuleTrafficItem(RuleTrafficRow row)
{
    public RuleTrafficRow Row { get; } = row;
    public string Time { get; } = Format.Time(row.FirstSeenUtc);
    public string Program { get; } = Format.FileName(row.ProcessPath) + (row.PathUnverified ? " [unverified]" : "");
    public string Direction { get; } = row.Direction == "Inbound" ? "In" : row.Direction == "Outbound" ? "Out" : "?";
    public string Destination { get; } = row.Hostname is { Length: > 0 } h ? $"{h} ({row.RemoteEndpoint})" : row.RemoteEndpoint;
    public string Traffic { get; } = Format.Bytes(row.BytesSent + row.BytesReceived);
    public string Credit { get; } = row.Credit;
    public string Headline => $"{Time}  {Direction}  {Destination}";
    public string Summary => $"{Program} · {Row.Protocol.ToUpperInvariant()} · {Traffic} · {Credit.ToLowerInvariant()}";
    public string AccessibleName => $"{Time}, {Program}, {Direction} {Row.Protocol} {Destination}, {Traffic}, credit {Credit}";
}

/// <summary>One step of the scope ladder in the rule builder.</summary>
public sealed class ScopeItem(NetAuditor.Core.Planning.ScopeOption option)
{
    public NetAuditor.Core.Planning.ScopeOption Option { get; } = option;
    public string Heading { get; } = option.Recommended ? $"{option.Name} (recommended)" : option.Name;
    public string Explanation { get; } = option.Explanation;
    public string Reason { get; } = option.Reason;
    public Microsoft.UI.Xaml.Visibility HasReason { get; } = option.Reason.Length > 0 ? Microsoft.UI.Xaml.Visibility.Visible : Microsoft.UI.Xaml.Visibility.Collapsed;
    public string AccessibleName => $"{Heading}. {Explanation} {Reason}";
}

/// <summary>One piece of builder advice, shown as an info bar.</summary>
public sealed class AdviceItem(string title, string text, Microsoft.UI.Xaml.Controls.InfoBarSeverity severity)
{
    public string Title { get; } = title;
    public string Text { get; } = text;
    public Microsoft.UI.Xaml.Controls.InfoBarSeverity Severity { get; } = severity;
}

/// <summary>One change RuleHelper made, for the Changes page.</summary>
public sealed class ChangeItem(NetAuditor.Core.Changes.ChangeRecord record)
{
    public NetAuditor.Core.Changes.ChangeRecord Record { get; } = record;
    public string Time { get; } = Format.Time(record.AppliedUtc);
    public string Title { get; } = record.Applied.Title;
    public string Summary { get; } = record.Applied.Operations.Length == 1
        ? NetAuditor.Core.Changes.ChangeDescriber.Describe(record.Applied.Operations[0])
        : $"{record.Applied.Operations.Length} changes";
    public string Status { get; } = (record.Status switch
    {
        NetAuditor.Core.Changes.ChangeStatus.Verified => "Applied and verified",
        NetAuditor.Core.Changes.ChangeStatus.VerificationFailed => "Applied, differences found",
        NetAuditor.Core.Changes.ChangeStatus.Failed => "Failed",
        NetAuditor.Core.Changes.ChangeStatus.RolledBack => "Rolled back",
        NetAuditor.Core.Changes.ChangeStatus.Applying => "Interrupted while applying: restore the backup",
        _ => record.Status.ToString(),
    }) + (record.UndoneBy is not null ? " · undone" : "") + (record.Applied.UndoOf is not null ? " · an undo" : "")
        + (record.RollbackPending(DateTime.UtcNow) ? " · waiting for confirmation" : record.RollbackProbablyRan(DateTime.UtcNow) ? " · rollback probably ran" : "");

    /// <summary>Theme status key for the status pill (icon and words carry the same meaning).</summary>
    public string StatusKey { get; } = record.RollbackPending(DateTime.UtcNow) ? "StatusWarning" : record.Status switch
    {
        NetAuditor.Core.Changes.ChangeStatus.Verified => "StatusGood",
        NetAuditor.Core.Changes.ChangeStatus.VerificationFailed => "StatusWarning",
        NetAuditor.Core.Changes.ChangeStatus.Failed or NetAuditor.Core.Changes.ChangeStatus.Applying => "StatusCritical",
        _ => "StatusNeutral",
    };
    public string StatusGlyph => StatusKey switch { "StatusGood" => "\uE73E", "StatusWarning" => "\uE7BA", "StatusCritical" => "\uEA39", _ => "\uE7A7" };

    /// <summary>Undo is offered once, for a change that was applied and not rolled back.</summary>
    public bool CanUndo => Record.Undo is not null && Record.UndoneBy is null && Record.Status != NetAuditor.Core.Changes.ChangeStatus.RolledBack;

    public string AccessibleName => $"{Time}, {Title}, {Status}";
}
