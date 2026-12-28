using System.Collections.Concurrent;
using System.Security.AccessControl;
using System.Security.Principal;
using NetAuditor.Core.Assessment;
using NetAuditor.Core.Firewall;
using NetAuditor.Platform.Identity;

namespace NetAuditor.Platform.Firewall;

/// <summary>
/// File facts for program paths named in firewall rules: existence, signature (through
/// <see cref="FileIdentityReader"/>, which pins the file while it is verified) and whether a
/// non-administrative account may change the file or its folder. Read-only. Results are cached per path.
/// </summary>
public sealed class FileFactsProvider(FileIdentityReader identities) : IFileFacts
{
    // Rights that let an account replace or alter a file, or plant one in a folder.
    private const FileSystemRights WriteLike = FileSystemRights.WriteData | FileSystemRights.AppendData | FileSystemRights.Delete
        | FileSystemRights.DeleteSubdirectoriesAndFiles | FileSystemRights.ChangePermissions | FileSystemRights.TakeOwnership;

    private static readonly Func<string, string?> RuleEnvironment = ProgramPaths.WithoutPerUserVariables(Environment.GetEnvironmentVariable);

    private readonly ConcurrentDictionary<string, FileFacts?> _cache = new(StringComparer.OrdinalIgnoreCase);

    public FileFacts? Lookup(string path)
    {
        ArgumentException.ThrowIfNullOrEmpty(path);
        return _cache.GetOrAdd(path, Inspect);
    }

    /// <summary>
    /// Looks up many programs, a few at a time: most of the work is reading files. The rest of the computer stays usable,
    /// so at most half of the processors (and never more than four) are used.
    /// </summary>
    public void Prefetch(IEnumerable<string> paths, CancellationToken ct = default) =>
        Parallel.ForEach(paths.Where(p => !string.IsNullOrEmpty(p)).Distinct(StringComparer.OrdinalIgnoreCase),
            new ParallelOptions { MaxDegreeOfParallelism = Math.Clamp(Environment.ProcessorCount / 2, 1, 4), CancellationToken = ct },
            path => Lookup(path));

    private FileFacts? Inspect(string rulePath)
    {
        // Canonicalise first, then accept only local drive paths: nothing below touches a path by
        // name, so no network share (NTLM coercion) or link target is contacted, even elevated.
        // Per-user variables stay unresolved: the account this runs as (SYSTEM in the collector) has its own profile, and
        // looking there would report a file as missing that exists in the user's profile.
        string? expanded = ProgramPaths.Normalize(rulePath, RuleEnvironment);
        if (expanded is null || expanded.Contains('%', StringComparison.Ordinal)) return null;
        string full;
        try { full = Path.GetFullPath(expanded); }
        catch (Exception e) when (e is ArgumentException or NotSupportedException or PathTooLongException) { return null; }
        if (!Path.IsPathFullyQualified(expanded)) return new FileFacts(null, null, FileSignature.Unknown, "Not checked: relative path.");
        if (!FileIdentityReader.IsLocalDrivePath(full, out string? why)) return new FileFacts(null, null, FileSignature.Unknown, why);

        FileIdentity? identity;
        try { identity = identities.Read(full); }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException)
        {
            return new FileFacts(null, null, FileSignature.Unknown, e.Message);
        }

        // Exists only if the file was actually opened and hashed; "not checked" (a link, an open
        // failure) stays unknown and is not inspected further.
        if (identity is { Sha256: null }) return new FileFacts(null, null, FileSignature.Unknown, identity.SignatureDetail);
        bool exists = identity is not null;
        var signature = identity?.Signature switch
        {
            SignatureStatus.Valid => FileSignature.Valid,
            SignatureStatus.NotSigned => FileSignature.NotSigned,
            SignatureStatus.Invalid => FileSignature.Invalid,
            _ => FileSignature.Unknown,
        };
        return new FileFacts(exists, UserWritable(full, exists), signature, identity?.SignatureDetail);
    }

    /// <summary>
    /// True if an allow entry gives a non-administrative account write-like rights on the file or
    /// its folder. ACLs are read through link-free handles. Deny entries are not subtracted, so this
    /// can over-report; it never under-reports what the allow entries grant. Null if not readable.
    /// </summary>
    internal bool? UserWritable(string fullPath, bool fileExists)
    {
        if (fileExists)
        {
            var fileAcl = identities.ReadDacl(fullPath, directory: false, out _);
            if (fileAcl is null) return null;
            if (Grants(fileAcl)) return true;
        }
        string? folder = Path.GetDirectoryName(fullPath);
        if (folder is null) return null;
        var folderAcl = identities.ReadDacl(folder, directory: true, out _);
        return folderAcl is null ? null : Grants(folderAcl);
    }

    private static bool Grants(RawAcl acl)
    {
        foreach (var ace in acl)
        {
            if (ace is not CommonAce { AceQualifier: AceQualifier.AccessAllowed } allow) continue;
            if (allow.AceFlags.HasFlag(AceFlags.InheritOnly)) continue;
            if (((FileSystemRights)allow.AccessMask & WriteLike) == 0) continue;
            if (IsNonAdministrative(allow.SecurityIdentifier)) return true;
        }
        return false;
    }

    /// <summary>
    /// Every account except the known privileged ones. An allow-list of privileged SIDs fails
    /// safe: unfamiliar accounts (for example Entra ID users, S-1-12-1-…) count as non-administrative.
    /// </summary>
    internal static bool IsNonAdministrative(SecurityIdentifier sid)
    {
        ArgumentNullException.ThrowIfNull(sid);
        string value = sid.Value;
        if (PrivilegedSids.Contains(value)) return false;
        if (value.StartsWith("S-1-5-80-", StringComparison.Ordinal)) return false; // service SIDs, incl. TrustedInstaller
        if (value.StartsWith("S-1-5-21-", StringComparison.Ordinal))
        {
            string rid = value[(value.LastIndexOf('-') + 1)..];
            if (rid is "500" or "512" or "518" or "519") return false; // Administrator, Domain/Schema/Enterprise Admins
        }
        return true;
    }

    private static readonly HashSet<string> PrivilegedSids = new(StringComparer.OrdinalIgnoreCase)
    {
        "S-1-5-18",     // SYSTEM
        "S-1-5-32-544", // Administrators
        "S-1-3-0",      // CREATOR OWNER (placeholder; only meaningful when inherited)
        "S-1-3-1",      // CREATOR GROUP
    };
}
