using System.Collections.Immutable;
using System.Text.RegularExpressions;

namespace NetAuditor.Core.Planning;

public sealed record PortabilityResult(RuleDraft Rule, ImmutableArray<string> Flags)
{
    public bool IsPortable => Flags.IsEmpty;
}

/// <summary>
/// Prepares a rule for another computer (prompt §9): machine paths become variables the firewall
/// service resolves, and what cannot move is flagged for the user to edit or exclude. Nothing is
/// dropped or widened.
/// </summary>
public static partial class Portability
{
    // Longest prefix first, so "Program Files (x86)" is not taken for "Program Files".
    private static readonly (string Prefix, string Variable)[] Known =
    [
        (@"C:\Program Files (x86)\", @"%ProgramFiles(x86)%\"),
        (@"C:\Program Files\", @"%ProgramFiles%\"),
        (@"C:\ProgramData\", @"%ProgramData%\"),
        (@"C:\Windows\", @"%SystemRoot%\"),
    ];

    public static PortabilityResult Analyze(RuleDraft draft)
    {
        ArgumentNullException.ThrowIfNull(draft);
        var flags = ImmutableArray.CreateBuilder<string>();
        string? program = draft.Program;
        if (program is not null)
        {
            foreach (var (prefix, variable) in Known)
                if (program.StartsWith(prefix, StringComparison.OrdinalIgnoreCase)) { program = variable + program[prefix.Length..]; break; }
            if (UserProfilePath().IsMatch(program))
                flags.Add("The program is in a user profile. Firewall rules cannot use per-user variables reliably, and the user name differs on other computers.");
            else if (program.Length > 2 && program[1] == ':' && !program.StartsWith('%'))
                flags.Add($"The program is on drive {program[..2]} outside the standard folders; the path may not exist on other computers.");
            if (VersionSegment().IsMatch(program))
                flags.Add("The program path contains a version number; other computers may have a different version installed.");
        }
        if (draft.PackageSid is not null)
            flags.Add("Store app package SIDs are the same on every computer only for the same package family; check that the app is installed there.");
        if (draft.LocalAddresses.Any(a => !Firewall.AddressSet.KnownKeywords.Contains(a)))
            flags.Add("The rule names a local address of this computer; other computers have different addresses.");
        if (draft.RemoteAddresses.Any(IsPrivateLiteral))
            flags.Add("The rule names a private (local network) remote address; it may mean a different device on another network.");
        return new PortabilityResult(draft with { Program = program }, flags.ToImmutable());
    }

    private static bool IsPrivateLiteral(string value)
    {
        string first = value.Split('/', '-')[0];
        return System.Net.IPAddress.TryParse(first, out var a) && !Network.AddressDecoding.IsPublic(a);
    }

    [GeneratedRegex(@"^(%USERPROFILE%|%LOCALAPPDATA%|%APPDATA%|%HOMEPATH%|[A-Za-z]:\\Users\\)", RegexOptions.IgnoreCase)]
    private static partial Regex UserProfilePath();

    [GeneratedRegex(@"\\[^\\]*\d+\.\d+[^\\]*\\")]
    private static partial Regex VersionSegment();
}
