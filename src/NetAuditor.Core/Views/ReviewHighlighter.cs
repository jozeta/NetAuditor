using System.Collections.Immutable;
using System.Globalization;
using System.Net;
using NetAuditor.Core.Network;

namespace NetAuditor.Core.Views;

public enum HighlightKind { NotSigned, UserWritablePath, FirstTimeDestination, UnusualPort, RegularInterval, ScriptOrOfficeHost }

/// <summary>Something worth a look, with the evidence. A highlight is never a verdict that a program is malicious.</summary>
public sealed record Highlight(HighlightKind Kind, string Title, string Evidence);

public sealed record ActivityConnection(IPAddress Remote, int RemotePort, DateTime StartUtc, bool FirstTimeDestination, string? Hostname, bool Inbound = false);

/// <summary>One program's recent activity, as the details panel and the highlight list see it.</summary>
public sealed record AppActivity
{
    public string? ProgramPath { get; init; }
    /// <summary>"Valid", "NotSigned", "Invalid", … as the collector recorded it; null, "NotChecked" or "Error" = not known.</summary>
    public string? SignatureStatus { get; init; }
    /// <summary>True when a non-administrator can change the file or its folder; null = not known.</summary>
    public bool? PathUserWritable { get; init; }
    /// <summary>How <see cref="PathUserWritable"/> was decided: "checked" (the file's ACL) or "location" (the folder it is in).</summary>
    public string PathWritableBasis { get; init; } = "checked";
    public ImmutableArray<ActivityConnection> Connections { get; init; } = [];
}

/// <summary>
/// Points out activity worth reviewing (prompt §10): unsigned programs, programs in user-writable
/// paths, first-time destinations, unusual ports, regular beacon-like intervals, and Office or
/// script hosts making external connections. Each comes with its evidence; none is a judgement.
/// </summary>
public static class ReviewHighlighter
{
    /// <summary>Ports most software uses. Anything else is "unusual" here, which only means: worth a look.</summary>
    public static readonly IReadOnlySet<int> CommonPorts = new HashSet<int>
    {
        20, 21, 22, 25, 53, 67, 68, 80, 88, 110, 123, 135, 137, 138, 139, 143, 389, 443, 445, 465, 500, 547, 587, 636, 853, 993, 995,
        1900, 3389, 3478, 3479, 3480, 3481, 4500, 5222, 5223, 5228, 5353, 5355, 7680, 8080, 8443,
    };

    private static readonly string[] ScriptAndOfficeHosts =
    [
        "winword.exe", "excel.exe", "powerpnt.exe", "msaccess.exe", "mspub.exe", "visio.exe", "onenote.exe",
        "wscript.exe", "cscript.exe", "mshta.exe", "powershell.exe", "pwsh.exe", "powershell_ise.exe", "cmd.exe",
        "rundll32.exe", "regsvr32.exe", "msiexec.exe", "certutil.exe", "bitsadmin.exe", "hh.exe", "msbuild.exe", "installutil.exe",
    ];

    /// <summary>Minimum connections to one destination before regularity means anything.</summary>
    public const int MinimumIntervalSamples = 6;

    /// <summary>
    /// True when the path is in a folder that standard users can normally write to (user profiles,
    /// ProgramData, temp folders). A judgement by location only: the ACL is not read.
    /// </summary>
    public static bool IsUsuallyUserWritable(string? path)
    {
        if (string.IsNullOrEmpty(path) || path.Length < 3 || path[1] != ':') return false;
        string p = path.ToUpperInvariant().Replace('/', '\\');
        return p[2..].StartsWith(@"\USERS\", StringComparison.Ordinal) || p[2..].StartsWith(@"\PROGRAMDATA\", StringComparison.Ordinal)
               || p.Contains(@"\APPDATA\", StringComparison.Ordinal) || p.Contains(@"\TEMP\", StringComparison.Ordinal)
               || p[2..].StartsWith(@"\WINDOWS\TEMP\", StringComparison.Ordinal);
    }

    public static IReadOnlyList<Highlight> Find(AppActivity activity)
    {
        ArgumentNullException.ThrowIfNull(activity);
        var result = new List<Highlight>();
        string name = Path.GetFileName(activity.ProgramPath ?? "");

        if (activity.SignatureStatus is { } sig && sig is "NotSigned" or "Invalid")
            result.Add(new(HighlightKind.NotSigned, "Not validly signed",
                $"The file's signature status is \"{sig}\". Unsigned software is common; check that you know where it came from."));

        if (activity.PathUserWritable == true)
            result.Add(new(HighlightKind.UserWritablePath, "Runs from a folder standard users can change",
                activity.PathWritableBasis == "location"
                    ? $"{activity.ProgramPath}: this folder is normally writable by a standard user (judged by location, not checked), so a firewall rule for this path would also cover a replacement."
                    : $"{activity.ProgramPath}: a non-administrator account can replace this file, so a firewall rule for it also covers any replacement."));

        // Connections the program made. For one it accepted, the remote port is the other side's random choice.
        var external = activity.Connections.Where(c => !c.Inbound && AddressDecoding.IsPublic(c.Remote)).ToList();

        var first = external.Where(c => c.FirstTimeDestination).Select(c => c.Hostname ?? c.Remote.ToString()).Distinct().ToList();
        if (first.Count > 0)
            result.Add(new(HighlightKind.FirstTimeDestination, "New destinations",
                $"First seen in this period: {string.Join(", ", first.Take(5))}{(first.Count > 5 ? $" and {first.Count - 5} more" : "")}."));

        var unusual = external.Where(c => !CommonPorts.Contains(c.RemotePort)).Select(c => c.RemotePort).Distinct().Order().ToList();
        if (unusual.Count > 0)
            result.Add(new(HighlightKind.UnusualPort, "Uncommon remote ports",
                $"Remote ports {string.Join(", ", unusual.Take(10))} are not among the commonly used ones; many programs have good reasons for them."));

        foreach (var group in external.GroupBy(c => (c.Remote, c.RemotePort)))
        {
            var times = group.Select(c => c.StartUtc).Order().ToList();
            if (times.Count < MinimumIntervalSamples) continue;
            var gaps = times.Zip(times.Skip(1), (a, b) => (b - a).TotalSeconds).Where(g => g > 0).ToList();
            if (gaps.Count < MinimumIntervalSamples - 1) continue;
            double mean = gaps.Average();
            double sd = Math.Sqrt(gaps.Sum(g => (g - mean) * (g - mean)) / gaps.Count);
            if (mean < 10 || sd / mean > 0.1) continue; // under 10 s is polling, not a pattern worth showing
            string every = mean >= 120 ? $"{(mean / 60).ToString("0.#", CultureInfo.InvariantCulture)} min" : $"{mean.ToString("0", CultureInfo.InvariantCulture)} s";
            var host = group.First().Hostname ?? group.Key.Remote.ToString();
            result.Add(new(HighlightKind.RegularInterval, "Connects at regular intervals",
                $"{times.Count} connections to {host}:{group.Key.RemotePort} about every {every} (variation {sd / mean:P0}). Update checks and sync clients do this too."));
        }

        if (external.Count > 0 && ScriptAndOfficeHosts.Contains(name, StringComparer.OrdinalIgnoreCase))
            result.Add(new(HighlightKind.ScriptOrOfficeHost, "Office or script host connecting out",
                $"{name} made {external.Count} external connection(s). Documents and scripts can download content this way; check that it was expected."));

        return result;
    }
}
