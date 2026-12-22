using System.Collections.Immutable;
using NetAuditor.Core.Pipe;
using NetAuditor.Core.Views;

namespace NetAuditor.App.ViewModels;

/// <summary>A connection row with its display text and search facts computed once (lists stay fast at 50,000 rows).</summary>
public sealed class ConnectionItem
{
    public ConnectionItem(ConnectionRow row)
    {
        Row = row;
        var (address, port) = Format.Endpoint(row.RemoteEndpoint);
        var (_, localPort) = Format.Endpoint(row.LocalEndpoint);
        Facts = new ConnectionFacts
        {
            ProcessPath = row.ProcessPath, Service = string.IsNullOrEmpty(row.Service) ? null : row.Service, Hostname = row.Hostname,
            RemoteAddress = address, RemotePort = port, LocalPort = localPort, Protocol = row.Protocol, Direction = row.Direction,
            Profile = row.Profile, Open = !row.Closed, SignatureStatus = row.SignatureStatus, User = row.UserSid,
            RuleNames = row.Rules is { Count: > 0 } r ? [.. r] : ImmutableArray<string>.Empty,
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
    public string AccessibleName => $"{Port} on {Address}, {Program}, {Profile} profile: {Decision} ({Basis})";
}

public sealed class BlockedItem(BlockedRow row)
{
    public BlockedRow Row { get; } = row;
    public string Time => Format.Time(Row.TimeUtc);
    public string Direction => Row.Direction ?? "?";
    public string Remote => Row.RemoteEndpoint ?? "";
    public string Local => Row.LocalEndpoint ?? "";
    public string App => Row.AppPath is null ? "" : Format.FileName(Row.AppPath);
    public string Basis => Row.Basis;
    public string Filter => Row.FilterName ?? "";
    public string AccessibleName => $"{Time}, {Direction} {Remote} to {Local}, {App}, {Basis}";
}

public sealed class SourceItem(SourceHealthRow row)
{
    public SourceHealthRow Row { get; } = row;
    public string Source => Row.Source;
    public string State => Row.State;
    public string Glyph => Row.State switch { "OK" or "Running" => "\uE73E", "Off" or "Unavailable" => "\uE711", _ => "\uE7BA" };
    public string Counts => $"{Format.Count(Row.Events)} events · {Format.Count(Row.EventsLost)} lost · {Format.Count(Row.Errors)} errors";
    public string Detail => Row.Detail ?? "";
    public string AccessibleName => $"{Source}: {State}. {Counts}. {Detail}";
}

public sealed record TextItem(string Text, string? Secondary = null)
{
    public string AccessibleName => Secondary is null ? Text : $"{Text}, {Secondary}";
}
