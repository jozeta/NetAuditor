using NetAuditor.Core.Firewall;

namespace NetAuditor.Core.Review;

/// <summary>One version of a program file, as the collector checked it.</summary>
public sealed record FileVersionSeen(string Program, string Sha256, string? Publisher, string? SignatureStatus, string? FileVersion, DateTime CheckedUtc);

public enum ProgramChangeKind
{
    /// <summary>It was validly signed and is not any more.</summary>
    SignatureLost,
    /// <summary>Validly signed before and after, by different publishers.</summary>
    PublisherChanged,
    /// <summary>An unsigned file was replaced by another unsigned file: nothing links the two.</summary>
    UnsignedReplaced,
}

/// <param name="Rules">Names of the enabled allow rules that name this path, and so now allow the new file.</param>
/// <param name="RuleIds">Their IDs.</param>
public sealed record ProgramChange(
    ProgramChangeKind Kind, string Program, DateTime SeenUtc, string Explanation, List<string> Rules, List<string> RuleIds);

/// <summary>
/// Windows Firewall allows a path, not a file: whoever replaces the file inherits its rules. This finds programs
/// with an allow rule whose file changed in a way an ordinary signed update does not. It compares the versions the
/// collector saw run, so a file that never ran with network activity is not covered.
/// </summary>
public static class ProgramChangeDetector
{
    public static List<ProgramChange> Detect(
        IEnumerable<FileVersionSeen> versions, IEnumerable<FirewallRule> rules, Func<string, string?> environment, DateTime sinceUtc)
    {
        ArgumentNullException.ThrowIfNull(versions);
        ArgumentNullException.ThrowIfNull(rules);
        ArgumentNullException.ThrowIfNull(environment);
        var rulesByProgram = rules.Where(r => r.Enabled && r.IsAllow && r.Program is not null)
            .Select(r => (Rule: r, Path: ProgramPaths.Normalize(r.Program, environment))).Where(x => x.Path is not null)
            .ToLookup(x => x.Path!, x => x.Rule, StringComparer.OrdinalIgnoreCase);

        var changes = new List<ProgramChange>();
        foreach (var file in versions.GroupBy(v => ProgramPaths.Normalize(v.Program, environment) ?? "", StringComparer.OrdinalIgnoreCase))
        {
            var allowedBy = rulesByProgram[file.Key].ToList();
            if (allowedBy.Count == 0) continue;
            FileVersionSeen? old = null;
            // A version whose signature could not be checked is no evidence and no baseline either: otherwise one failed
            // check between a signed file and its replacement would hide the change.
            foreach (var now in file.Where(v => IsConclusive(v.SignatureStatus)).OrderBy(v => v.CheckedUtc))
            {
                if (old is not null && now.CheckedUtc >= sinceUtc && Compare(old, now) is var (kind, text))
                    changes.Add(new(kind, now.Program, now.CheckedUtc, text,
                        [.. allowedBy.Select(r => r.DisplayName).Distinct(StringComparer.Ordinal)], [.. allowedBy.Select(r => r.Id)]));
                old = now;
            }
        }
        return [.. changes.OrderByDescending(c => c.SeenUtc)];
    }

    public static bool IsConclusive(string? signatureStatus) => signatureStatus is "Valid" or "NotSigned" or "Invalid";

    private static (ProgramChangeKind, string)? Compare(FileVersionSeen old, FileVersionSeen now)
    {
        if (string.Equals(old.Sha256, now.Sha256, StringComparison.OrdinalIgnoreCase)) return null;
        if (now.SignatureStatus != "Valid")
            return old.SignatureStatus == "Valid"
                ? (ProgramChangeKind.SignatureLost, $"The file was signed by \"{old.Publisher ?? "an unnamed publisher"}\". The new file is {(now.SignatureStatus == "Invalid" ? "signed, but the signature is not valid" : "not signed")}.")
                : (ProgramChangeKind.UnsignedReplaced, "The file changed, and neither the old nor the new one is validly signed, so nothing shows that they come from the same maker.");
        return old.SignatureStatus == "Valid" && !string.Equals(old.Publisher, now.Publisher, StringComparison.Ordinal)
            ? (ProgramChangeKind.PublisherChanged, $"The publisher changed from \"{old.Publisher ?? "none"}\" to \"{now.Publisher ?? "none"}\".")
            : null;
    }
}
