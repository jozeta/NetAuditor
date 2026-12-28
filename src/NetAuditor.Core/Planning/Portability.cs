using System.Collections.Immutable;
using System.Text.RegularExpressions;

namespace NetAuditor.Core.Planning;

public sealed record PortabilityResult(RuleDraft Rule, ImmutableArray<string> Flags)
{
    public bool IsPortable => Flags.IsEmpty;
}

/// <summary>
/// The standard folders of the computer a rule comes from, without a trailing backslash. Null = not known, so paths there are
/// left as they are. Core makes no system calls: Platform reads the values.
/// </summary>
public sealed record MachineFolders(string? Windows, string? ProgramFiles, string? ProgramFilesX86, string? ProgramData)
{
    /// <summary>A standard installation on drive C:.</summary>
    public static MachineFolders Default { get; } = new(@"C:\Windows", @"C:\Program Files", @"C:\Program Files (x86)", @"C:\ProgramData");

    /// <param name="variable">Looks up SystemRoot, ProgramFiles, ProgramFiles(x86) and ProgramData.</param>
    public static MachineFolders From(Func<string, string?> variable)
    {
        ArgumentNullException.ThrowIfNull(variable);
        string? Folder(string name) =>
            variable(name)?.TrimEnd('\\') is { Length: > 3 } v && char.IsAsciiLetter(v[0]) && v[1] == ':' && v[2] == '\\' ? v : null;
        return new MachineFolders(Folder("SystemRoot"), Folder("ProgramFiles"), Folder("ProgramFiles(x86)"), Folder("ProgramData"));
    }
}

/// <summary>
/// Prepares a rule for another computer (prompt §9): machine paths become variables the firewall
/// service resolves, and what cannot move is flagged for the user to edit or exclude. Nothing is
/// dropped or widened.
/// </summary>
public static partial class Portability
{
    /// <param name="folders">The standard folders of this computer; a standard installation on C: when left out.</param>
    public static PortabilityResult Analyze(RuleDraft draft, MachineFolders? folders = null)
    {
        ArgumentNullException.ThrowIfNull(draft);
        folders ??= MachineFolders.Default;
        // The backslash keeps "Program Files (x86)" from being taken for "Program Files".
        (string? Folder, string Variable)[] known =
        [
            (folders.ProgramFilesX86, "%ProgramFiles(x86)%"), (folders.ProgramFiles, "%ProgramFiles%"),
            (folders.ProgramData, "%ProgramData%"), (folders.Windows, "%SystemRoot%"),
        ];
        var flags = ImmutableArray.CreateBuilder<string>();
        string? program = draft.Program;
        if (program is not null)
        {
            foreach (var (folder, variable) in known)
                if (folder is not null && program.StartsWith(folder + "\\", StringComparison.OrdinalIgnoreCase)) { program = variable + program[folder.Length..]; break; }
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
