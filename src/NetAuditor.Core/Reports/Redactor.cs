using System.Globalization;
using System.Net;
using System.Net.Sockets;
using System.Text.RegularExpressions;

namespace NetAuditor.Core.Reports;

/// <summary>What a report hides. Each option is independent; all off means the report is unredacted.</summary>
public sealed record RedactionOptions(bool UserNames, bool ComputerName, bool InternalAddresses)
{
    public static RedactionOptions None => new(false, false, false);
    public static RedactionOptions All => new(true, true, true);
    public bool Any => UserNames || ComputerName || InternalAddresses;
}

/// <summary>
/// Removes personal and internal details from report text before it is written:
/// user names (profile paths, DOMAIN\user, the known account names, account SIDs), the computer name, and
/// internal addresses (RFC 1918, link-local, CGNAT, IPv6 link-local and unique-local), which get consistent
/// pseudonyms such as [internal-1] so the report still shows which entries share an address.
/// One instance per report: the pseudonym numbering is per instance.
/// </summary>
public sealed partial class Redactor
{
    private readonly RedactionOptions _options;
    private readonly Regex? _computer;
    private readonly Regex? _accounts;
    private readonly Regex? _names;
    private readonly Dictionary<string, string> _pseudonyms = new(StringComparer.OrdinalIgnoreCase);

    public Redactor(RedactionOptions options, string? computerName, IEnumerable<string>? userNames, IEnumerable<string>? domainNames)
    {
        _options = options ?? throw new ArgumentNullException(nameof(options));
        var users = (userNames ?? []).Where(u => u.Length >= 2).Distinct(StringComparer.OrdinalIgnoreCase).ToList();
        var domains = (domainNames ?? []).Append(computerName ?? "").Where(d => d.Length >= 2).Distinct(StringComparer.OrdinalIgnoreCase).ToList();
        if (!string.IsNullOrWhiteSpace(computerName))
            _computer = new Regex($@"(?<![\w-]){Regex.Escape(computerName)}(?![\w-])", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant, TimeSpan.FromSeconds(1));
        // Known names first and whole: a name with a space would otherwise be cut at it.
        string known = string.Concat(users.OrderByDescending(u => u.Length).Select(u => Regex.Escape(u) + @"(?![\w-])|"));
        if (domains.Count > 0)
            _accounts = new Regex($@"(?<![\w-])(?:{string.Join("|", domains.Select(Regex.Escape))})\\(?:{known}[^\s\\/:*?""<>|,;]+)",
                RegexOptions.IgnoreCase | RegexOptions.CultureInvariant, TimeSpan.FromSeconds(1));
        // Bare account names only when they are long enough not to hit ordinary words by accident.
        var safeNames = users.Where(u => u.Length >= 3).ToList();
        if (safeNames.Count > 0)
            _names = new Regex($@"(?<![\w-])(?:{string.Join("|", safeNames.OrderByDescending(u => u.Length).Select(Regex.Escape))})(?![\w-])", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant, TimeSpan.FromSeconds(1));
    }

    public RedactionOptions Options => _options;

    public string Text(string? value)
    {
        if (string.IsNullOrEmpty(value) || !_options.Any) return value ?? "";
        string s = value;
        if (_options.UserNames)
        {
            s = AccountSid().Replace(s, "[sid]");
            s = ProfilePath().Replace(s, m => m.Groups["root"].Value + "[user]");
            if (_accounts is not null) s = _accounts.Replace(s, @"[domain]\[user]");
            if (_names is not null) s = _names.Replace(s, "[user]");
        }
        if (_options.ComputerName && _computer is not null) s = _computer.Replace(s, "[computer]");
        if (_options.InternalAddresses)
        {
            s = Ipv6Candidate().Replace(s, m => Pseudonym(m.Value, m.Groups["addr"].Value) ?? m.Value);
            s = Ipv4Candidate().Replace(s, m => Pseudonym(m.Value, m.Value) ?? m.Value);
        }
        return s;
    }

    public List<string> Texts(IEnumerable<string>? values) => [.. (values ?? []).Select(Text)];

    /// <summary>The pseudonym for an internal address, or null when the text is not one.</summary>
    private string? Pseudonym(string whole, string address)
    {
        if (!IPAddress.TryParse(address, out var ip) || !IsInternal(ip)) return null;
        if (ip.AddressFamily == AddressFamily.InterNetwork && address.Count(c => c == '.') != 3) return null;
        string key = ip.ToString();
        if (!_pseudonyms.TryGetValue(key, out var name))
        {
            name = $"[internal-{(_pseudonyms.Count + 1).ToString(CultureInfo.InvariantCulture)}]";
            _pseudonyms[key] = name;
        }
        return name;
    }

    public static bool IsInternal(IPAddress ip)
    {
        ArgumentNullException.ThrowIfNull(ip);
        if (ip.IsIPv4MappedToIPv6) ip = ip.MapToIPv4();
        if (ip.AddressFamily == AddressFamily.InterNetwork)
        {
            var b = ip.GetAddressBytes();
            return b[0] == 10
                || (b[0] == 172 && b[1] >= 16 && b[1] <= 31)
                || (b[0] == 192 && b[1] == 168)
                || (b[0] == 169 && b[1] == 254)
                || (b[0] == 100 && b[1] >= 64 && b[1] <= 127);
        }
        if (ip.AddressFamily == AddressFamily.InterNetworkV6)
        {
            var b = ip.GetAddressBytes();
            return (b[0] == 0xFE && (b[1] & 0xC0) == 0x80) // fe80::/10 link-local
                || (b[0] & 0xFE) == 0xFC;                  // fc00::/7 unique local
        }
        return false;
    }

    // Account SIDs (machine, domain and Entra ID accounts); well-known SIDs such as S-1-5-18 are not personal.
    [GeneratedRegex(@"S-1-(?:5-21(?:-\d+){3,4}|12-1(?:-\d+){4})", RegexOptions.CultureInvariant, 1000)]
    private static partial Regex AccountSid();

    // ...\Users\<name> with any prefix: a drive (C:), a kernel device path (\Device\HarddiskVolume3), a UNC or
    // \\?\ path; either slash, any case. Only the name is replaced; the rest of the path is kept.
    [GeneratedRegex(@"(?<root>[\\/]Users[\\/])(?!\[user\])[^\\/:*?""<>|\r\n]+", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant, 1000)]
    private static partial Regex ProfilePath();

    // Dotted quads not inside longer dotted numbers (so version strings like 10.0.26100.1 are left alone).
    [GeneratedRegex(@"(?<![\d.])\d{1,3}(?:\.\d{1,3}){3}(?![\d]|\.\d)", RegexOptions.CultureInvariant, 1000)]
    private static partial Regex Ipv4Candidate();

    // IPv6 candidates, with an optional zone (%12); only parsed internal addresses are replaced.
    [GeneratedRegex(@"(?<![0-9A-Fa-f:])(?<addr>[0-9A-Fa-f]{0,4}(?::[0-9A-Fa-f]{0,4}){2,7})(?:%[0-9A-Za-z]+)?(?![0-9A-Fa-f:])", RegexOptions.CultureInvariant, 1000)]
    private static partial Regex Ipv6Candidate();
}
