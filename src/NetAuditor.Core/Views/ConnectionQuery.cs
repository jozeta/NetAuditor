using System.Collections.Immutable;
using System.Globalization;
using System.Net;
using System.Text;
using NetAuditor.Core.Firewall;

namespace NetAuditor.Core.Views;

/// <summary>The fields of one connection that the list, the map and the search work on.</summary>
public sealed record ConnectionFacts
{
    public string? ProcessPath { get; init; }
    public string? Service { get; init; }
    public string? Hostname { get; init; }
    public IPAddress? RemoteAddress { get; init; }
    public int RemotePort { get; init; }
    public int LocalPort { get; init; }
    public string Protocol { get; init; } = "";
    public string Direction { get; init; } = "";
    public string? Country { get; init; }
    public string? Organisation { get; init; }
    public string? Asn { get; init; }
    public string? Profile { get; init; }
    public bool Open { get; init; }
    public string? SignatureStatus { get; init; }
    public string? User { get; init; }
    /// <summary>Names (and IDs) of the rules credited for this connection. Empty = default action.</summary>
    public ImmutableArray<string> RuleNames { get; init; } = [];
}

/// <summary>
/// The search language of the Connections list, e.g. <c>app:chrome country:US port:443 -port:80</c>.
/// Terms with the same key are alternatives (OR); different keys must all match (AND); a leading
/// "-" excludes. A bare word searches program, service, hostname, address and organisation.
/// A value that is not known (no country, no hostname) never matches a positive filter; use
/// <c>country:unknown</c> to find those.
/// </summary>
public sealed class ConnectionQuery
{
    public static readonly ImmutableArray<string> Keys =
        ["app", "service", "host", "ip", "port", "lport", "rport", "proto", "dir", "country", "org", "asn", "profile", "state", "signed", "user", "rule"];

    private readonly List<List<Func<ConnectionFacts, bool>>> _includeGroups = [];
    private readonly List<Func<ConnectionFacts, bool>> _excludes = [];

    public IReadOnlyList<string> Errors { get; }
    public bool IsEmpty => _includeGroups.Count == 0 && _excludes.Count == 0;

    private ConnectionQuery(List<string> errors) => Errors = errors;

    public bool Matches(ConnectionFacts row)
    {
        ArgumentNullException.ThrowIfNull(row);
        foreach (var group in _includeGroups)
        {
            bool any = false;
            foreach (var t in group) if (t(row)) { any = true; break; }
            if (!any) return false;
        }
        foreach (var t in _excludes) if (t(row)) return false;
        return true;
    }

    public static ConnectionQuery Parse(string? text)
    {
        var errors = new List<string>();
        var q = new ConnectionQuery(errors);
        var groups = new Dictionary<string, List<Func<ConnectionFacts, bool>>>(StringComparer.OrdinalIgnoreCase);
        foreach (var token in Tokenize(text ?? ""))
        {
            bool exclude = token.StartsWith('-') && token.Length > 1;
            string body = exclude ? token[1..] : token;
            // An IPv6 address has colons but is not "filter:value".
            int colon = System.Net.IPAddress.TryParse(body, out _) ? -1 : body.IndexOf(':', StringComparison.Ordinal);
            string key = colon > 0 ? body[..colon].ToLowerInvariant() : "text";
            string value = colon > 0 ? body[(colon + 1)..] : body;
            if (colon > 0 && !Keys.Contains(key)) { errors.Add($"Unknown filter \"{key}\". Use one of: {string.Join(", ", Keys)}."); continue; }
            if (value.Length == 0) { errors.Add($"\"{key}:\" needs a value."); continue; }
            var test = Build(key, value, errors);
            if (test is null) continue;
            if (exclude) q._excludes.Add(test);
            else
            {
                if (!groups.TryGetValue(key, out var list)) groups[key] = list = [];
                list.Add(test);
            }
        }
        q._includeGroups.AddRange(groups.Values);
        return q;
    }

    private static Func<ConnectionFacts, bool>? Build(string key, string value, List<string> errors)
    {
        bool unknown = value.Equals("unknown", StringComparison.OrdinalIgnoreCase);
        switch (key)
        {
            case "text":
                return r => Has(r.ProcessPath, value) || Has(r.Service, value) || Has(r.Hostname, value) || Has(r.Organisation, value)
                            || (r.RemoteAddress?.ToString().Contains(value, StringComparison.OrdinalIgnoreCase) ?? false);
            case "app": return unknown ? r => string.IsNullOrEmpty(r.ProcessPath) : r => Has(r.ProcessPath, value);
            case "service": return unknown ? r => string.IsNullOrEmpty(r.Service) : r => Has(r.Service, value);
            case "host":
                if (unknown) return r => string.IsNullOrEmpty(r.Hostname);
                if (value.StartsWith("*.", StringComparison.Ordinal) && value.Length > 2)
                {
                    // "*.example.com": the domain itself or any subdomain, on label boundaries.
                    string domain = value[2..];
                    return r => r.Hostname is { } h && (h.TrimEnd('.').Equals(domain, StringComparison.OrdinalIgnoreCase)
                                                         || h.TrimEnd('.').EndsWith("." + domain, StringComparison.OrdinalIgnoreCase));
                }
                return r => Has(r.Hostname, value);
            case "org": return unknown ? r => string.IsNullOrEmpty(r.Organisation) : r => Has(r.Organisation, value);
            case "asn": return unknown ? r => string.IsNullOrEmpty(r.Asn) : r => Equal(r.Asn?.TrimStart('A', 'S', 'a', 's'), value.TrimStart('A', 'S', 'a', 's'));
            case "country": return unknown ? r => string.IsNullOrEmpty(r.Country) : r => Equal(r.Country, value);
            case "profile": return unknown ? r => string.IsNullOrEmpty(r.Profile) : r => Equal(r.Profile, value);
            case "user": return unknown ? r => string.IsNullOrEmpty(r.User) : r => Has(r.User, value);
            case "rule":
                return value.Equals("default", StringComparison.OrdinalIgnoreCase)
                    ? r => r.RuleNames.IsDefaultOrEmpty
                    : r => !r.RuleNames.IsDefaultOrEmpty && r.RuleNames.Any(n => n.Contains(value, StringComparison.OrdinalIgnoreCase));
            case "proto": return r => Equal(r.Protocol, value);
            case "dir":
                string dir = value.ToLowerInvariant() switch { "in" or "inbound" => "Inbound", "out" or "outbound" => "Outbound", _ => "" };
                if (dir.Length == 0) { errors.Add("dir: use in or out."); return null; }
                return r => r.Direction == dir;
            case "state":
                if (value.Equals("open", StringComparison.OrdinalIgnoreCase)) return r => r.Open;
                if (value.Equals("closed", StringComparison.OrdinalIgnoreCase)) return r => !r.Open;
                errors.Add("state: use open or closed."); return null;
            case "signed":
                if (value is "yes" or "true") return r => r.SignatureStatus == "Valid";
                if (value is "no" or "false") return r => r.SignatureStatus is not null and not "Valid";
                errors.Add("signed: use yes or no."); return null;
            case "ip":
                try
                {
                    var set = AddressSet.Parse([value]);
                    return r => r.RemoteAddress is { } a && set.Contains(a) == Match.Yes;
                }
                catch (FormatException) { errors.Add($"ip: \"{value}\" is not an address, range or CIDR block."); return null; }
            case "port" or "lport" or "rport":
                if (!TryRange(value, out int lo, out int hi)) { errors.Add($"{key}: \"{value}\" is not a port (0–65535) or range like 1000-2000."); return null; }
                return key switch
                {
                    "lport" => r => r.LocalPort >= lo && r.LocalPort <= hi,
                    "rport" => r => r.RemotePort >= lo && r.RemotePort <= hi,
                    _ => r => (r.LocalPort >= lo && r.LocalPort <= hi) || (r.RemotePort >= lo && r.RemotePort <= hi),
                };
            default: return null;
        }
    }

    private static bool Has(string? field, string value) => field is not null && field.Contains(value, StringComparison.OrdinalIgnoreCase);
    private static bool Equal(string? field, string value) => field is not null && field.Equals(value, StringComparison.OrdinalIgnoreCase);

    private static bool TryRange(string value, out int lo, out int hi)
    {
        lo = hi = 0;
        var parts = value.Split('-');
        if (parts.Length is < 1 or > 2) return false;
        if (!int.TryParse(parts[0], NumberStyles.None, CultureInfo.InvariantCulture, out lo)) return false;
        hi = lo;
        if (parts.Length == 2 && !int.TryParse(parts[1], NumberStyles.None, CultureInfo.InvariantCulture, out hi)) return false;
        return lo <= hi && hi <= 65535;
    }

    /// <summary>Splits on whitespace; double quotes keep spaces (key:"two words" or "two words").</summary>
    private static List<string> Tokenize(string text)
    {
        var tokens = new List<string>();
        var current = new StringBuilder();
        bool quoted = false;
        foreach (char c in text)
        {
            if (c == '"') { quoted = !quoted; continue; }
            if (char.IsWhiteSpace(c) && !quoted)
            {
                if (current.Length > 0) { tokens.Add(current.ToString()); current.Clear(); }
                continue;
            }
            current.Append(c);
        }
        if (current.Length > 0) tokens.Add(current.ToString());
        return tokens;
    }
}
