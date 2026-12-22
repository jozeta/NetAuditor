using System.Collections.Concurrent;
using System.Security.AccessControl;
using System.Security.Principal;
using NetAuditor.Core.Assessment;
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

    private static readonly HashSet<string> BroadSids = new(StringComparer.OrdinalIgnoreCase)
    {
        "S-1-1-0",      // Everyone
        "S-1-5-11",     // Authenticated Users
        "S-1-5-32-545", // Users
        "S-1-5-4",      // INTERACTIVE
    };

    private readonly ConcurrentDictionary<string, FileFacts?> _cache = new(StringComparer.OrdinalIgnoreCase);

    public FileFacts? Lookup(string path)
    {
        ArgumentException.ThrowIfNullOrEmpty(path);
        return _cache.GetOrAdd(path, Inspect);
    }

    private FileFacts? Inspect(string rulePath)
    {
        string expanded = Environment.ExpandEnvironmentVariables(rulePath.Trim().Trim('"'));
        // Only plain local paths are inspected: anything else (relative, unexpanded, UNC) stays unknown.
        if (!Path.IsPathFullyQualified(expanded) || expanded.Contains('%', StringComparison.Ordinal) || expanded.StartsWith(@"\\", StringComparison.Ordinal))
            return null;

        FileIdentity? identity;
        try { identity = identities.Read(expanded); }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException)
        {
            return new FileFacts(null, null, FileSignature.Unknown, e.Message);
        }

        bool? exists = identity is not null ? true : File.Exists(expanded) ? null : false;
        var signature = identity?.Signature switch
        {
            SignatureStatus.Valid => FileSignature.Valid,
            SignatureStatus.NotSigned => FileSignature.NotSigned,
            SignatureStatus.Invalid => FileSignature.Invalid,
            _ => FileSignature.Unknown,
        };
        return new FileFacts(exists, UserWritable(expanded, exists == true), signature, identity?.SignatureDetail);
    }

    /// <summary>
    /// True if an allow entry gives a broad group or a user account write-like rights on the file or
    /// its folder. Deny entries are not subtracted, so this can over-report; it never under-reports
    /// what the allow entries grant. Null if the security descriptors could not be read.
    /// </summary>
    internal static bool? UserWritable(string path, bool fileExists)
    {
        try
        {
            if (fileExists && Grants(new FileInfo(path).GetAccessControl(AccessControlSections.Access))) return true;
            string? folder = Path.GetDirectoryName(path);
            if (folder is null || !Directory.Exists(folder)) return null;
            return Grants(new DirectoryInfo(folder).GetAccessControl(AccessControlSections.Access));
        }
        catch (Exception e) when (e is UnauthorizedAccessException or IOException or InvalidOperationException)
        {
            return null;
        }
    }

    private static bool Grants(FileSystemSecurity security)
    {
        foreach (FileSystemAccessRule rule in security.GetAccessRules(includeExplicit: true, includeInherited: true, typeof(SecurityIdentifier)))
        {
            if (rule.AccessControlType != AccessControlType.Allow || rule.PropagationFlags.HasFlag(PropagationFlags.InheritOnly)) continue;
            if ((rule.FileSystemRights & WriteLike) == 0) continue;
            if (IsNonAdministrative((SecurityIdentifier)rule.IdentityReference)) return true;
        }
        return false;
    }

    /// <summary>Broad groups, and local or domain accounts other than the built-in administrator groups.</summary>
    internal static bool IsNonAdministrative(SecurityIdentifier sid)
    {
        string value = sid.Value;
        if (BroadSids.Contains(value)) return true;
        if (!value.StartsWith("S-1-5-21-", StringComparison.Ordinal)) return false; // SYSTEM, Administrators, TrustedInstaller, …
        string rid = value[(value.LastIndexOf('-') + 1)..];
        return rid is not ("500" or "512" or "518" or "519"); // Administrator, Domain/Schema/Enterprise Admins
    }
}
