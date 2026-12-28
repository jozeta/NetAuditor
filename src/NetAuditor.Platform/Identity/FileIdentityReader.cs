using System.Collections.Concurrent;
using Microsoft.Win32.SafeHandles;
using NetAuditor.Platform.Processes;
using System.Diagnostics;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using static NetAuditor.Platform.Interop.NativeMethods;

namespace NetAuditor.Platform.Identity;

public enum SignatureStatus { NotChecked = 0, Valid = 1, NotSigned = 2, Invalid = 3, Error = 4 }

public enum SignatureKind { None = 0, Embedded = 1, Catalog = 2 }

/// <summary>Identity of an executable on disk. <see cref="SignatureDetail"/> explains anything other than Valid.</summary>
public sealed record FileIdentity(
    string Path,
    long Size,
    DateTime LastWriteUtc,
    string? Sha256,
    string? FileVersion,
    string? ProductName,
    SignatureStatus Signature,
    SignatureKind SignatureKind,
    string? Publisher,
    string? SignatureDetail,
    bool? PathMatchesRunningProcess = null,
    bool Pinned = true);

/// <summary>
/// Computes SHA-256, version info and Authenticode status (embedded or catalog signature).
/// <para>The file is opened once with <c>OBJ_DONT_REPARSE</c>: the kernel refuses the open if any
/// component of the path is a symbolic link, junction or other reparse point, so the check and the
/// open cannot be separated by a race. Only local fixed and removable drives are opened: the
/// collector runs as SYSTEM, and opening a network path would authenticate the computer account to
/// that server (NTLM coercion).</para>
/// <para>The handle denies writers and deletion while the file is hashed and its signature is
/// verified through that same handle, so a binary replaced at the same path is never reported with
/// the old result. Only the costlier version and signature checks are cached, by path and hash.</para>
/// Revocation is not checked online: WinVerifyTrust is restricted to cached URL retrieval so that
/// the app makes no network connections. That limitation is shown with each result.
/// </summary>
public sealed unsafe class FileIdentityReader
{
    private const int TRUST_E_NOSIGNATURE = unchecked((int)0x800B0100);
    private const int TRUST_E_SUBJECT_FORM_UNKNOWN = unchecked((int)0x800B0003);
    private const int TRUST_E_PROVIDER_UNKNOWN = unchecked((int)0x800B0001);
    private readonly ConcurrentDictionary<(string Path, string Sha256), (string? Version, string? Product, SignatureStatus Status, SignatureKind Kind, string? Publisher, string? Detail)> _cache = new();
    private readonly DevicePathConverter _devices = new();

    /// <summary>Larger files are not hashed: a sparse file of many terabytes takes no disk space but days to read.</summary>
    public const long DefaultMaxFileBytes = 2L * 1024 * 1024 * 1024;

    /// <summary>A UNICODE_STRING holds at most 32,767 characters; a longer length would wrap round and open another path.</summary>
    private const int MaxNtPathLength = 32_000;

    public long MaxFileBytes { get; init; } = DefaultMaxFileBytes;

    /// <summary>
    /// Returns null when the file does not exist. <paramref name="pathMatchesRunningProcess"/>, if
    /// given, is called while the file is pinned and should say whether the process being checked
    /// still reports this path as its image. The answer is recorded as a path match only, never as
    /// proof of content. It is not asked (and recorded as false) when the file could not be pinned.
    /// </summary>
    public FileIdentity? Read(string path, Func<string, bool>? pathMatchesRunningProcess = null, CancellationToken cancellation = default)
    {
        ArgumentException.ThrowIfNullOrEmpty(path);
        string full;
        try { full = Path.GetFullPath(path); }
        catch (Exception ex) when (ex is ArgumentException or NotSupportedException or PathTooLongException) { return null; }

        if (!IsLocalDrivePath(full, out string? why)) return NotChecked(full, why);
        string? device = _devices.DeviceForDrive(full[..2]);
        if (device is null) return NotChecked(full, "Not checked: the drive could not be mapped to a local volume.");

        int status = Open(device + full[2..], FILE_SHARE_READ, out var handle);
        bool pinned = true;
        if (status == STATUS_SHARING_VIOLATION)
        {
            // Someone holds the file open for writing. Hash it anyway, but the content may change
            // under us, so the result is never reported as Valid.
            pinned = false;
            status = Open(device + full[2..], FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, out handle);
        }
        if (status != 0) handle.Dispose();
        switch (status)
        {
            case 0: break;
            case STATUS_OPLOCK_BREAK_IN_PROGRESS: return NotChecked(full, "Not checked: another program holds a lock on the file.");
            case STATUS_OBJECT_NAME_NOT_FOUND or STATUS_OBJECT_PATH_NOT_FOUND or STATUS_NO_SUCH_FILE: return null;
            case STATUS_REPARSE_POINT_ENCOUNTERED: return NotChecked(full, "Not checked: the path contains a link (reparse point).");
            default: return NotChecked(full, $"Not checked: the file could not be opened (NTSTATUS 0x{status:X8}).");
        }

        using var stream = new FileStream(handle, FileAccess.Read, 1 << 16);
        long size = stream.Length;
        if (size > MaxFileBytes) return NotChecked(full, $"Not checked: the file is larger than {MaxFileBytes / (1024 * 1024)} MB.");
        if (Hash(stream, cancellation) is not { } sha) return NotChecked(full, $"Not checked: the file grew beyond {MaxFileBytes / (1024 * 1024)} MB while it was read.");
        DateTime lastWrite = File.GetLastWriteTimeUtc(handle);
        if (!pinned)
            return new FileIdentity(full, size, lastWrite, sha, null, null, SignatureStatus.Error, SignatureKind.None, null,
                "The file is open for writing by another program: the hash may not match what runs, and the signature was not checked.",
                PathMatchesRunningProcess: false, Pinned: false);

        bool? confirmed = pathMatchesRunningProcess?.Invoke(full);

        var r = _cache.GetOrAdd((full.ToUpperInvariant(), sha), _ => Inspect(full, stream));
        return new FileIdentity(full, size, lastWrite, sha, r.Version, r.Product, r.Status, r.Kind, r.Publisher, r.Detail, confirmed);
    }

    /// <summary>
    /// Reads the access control list of a file or folder through a handle opened like
    /// <see cref="Read"/>: local drives only, no link (reparse point) anywhere in the path. Never
    /// touches the path by name, so no network share or link target is ever contacted.
    /// </summary>
    /// <returns>The DACL; null with <paramref name="notFound"/> true if the object does not exist; null otherwise if it was not checked.</returns>
    public System.Security.AccessControl.RawAcl? ReadDacl(string path, bool directory, out bool notFound)
    {
        ArgumentException.ThrowIfNullOrEmpty(path);
        notFound = false;
        string full;
        try { full = Path.GetFullPath(path); }
        catch (Exception ex) when (ex is ArgumentException or NotSupportedException or PathTooLongException) { return null; }
        if (!IsLocalDrivePath(full, out _)) return null;
        string? device = _devices.DeviceForDrive(full[..2]);
        if (device is null) return null;

        // Keep the backslash of a drive root ("C:\\" -> device + "\\"), trim it elsewhere.
        string rest = full[2..];
        if (rest.Length > 1) rest = rest.TrimEnd('\\');
        string ntPath = device + rest;
        int status = Open(ntPath, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, out var handle,
            READ_CONTROL | FILE_READ_ATTRIBUTES | SYNCHRONIZE, directory ? FILE_DIRECTORY_FILE : FILE_NON_DIRECTORY_FILE);
        using (handle)
        {
            if (status is STATUS_OBJECT_NAME_NOT_FOUND or STATUS_OBJECT_PATH_NOT_FOUND or STATUS_NO_SUCH_FILE) { notFound = true; return null; }
            if (status != 0) return null;

            void* descriptor = null;
            void* dacl = null;
            if (GetSecurityInfo(handle.DangerousGetHandle(), SE_FILE_OBJECT, DACL_SECURITY_INFORMATION, null, null, &dacl, null, &descriptor) != 0)
                return null;
            try
            {
                var bytes = new ReadOnlySpan<byte>(descriptor, (int)GetSecurityDescriptorLength(descriptor)).ToArray();
                // A NULL DACL (none present) grants everyone full access: represent it as exactly that.
                return new System.Security.AccessControl.RawSecurityDescriptor(bytes, 0).DiscretionaryAcl ?? EveryoneFullControl();
            }
            finally { LocalFree((nint)descriptor); }
        }
    }

    /// <summary>The SHA-256 of the file, or null when it turns out larger than the limit (it can grow while it is read unpinned).</summary>
    private string? Hash(FileStream stream, CancellationToken cancellation)
    {
        using var sha = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
        var buffer = new byte[1 << 16];
        long total = 0;
        for (int n; (n = stream.Read(buffer)) > 0;)
        {
            cancellation.ThrowIfCancellationRequested();
            total += n;
            if (total > MaxFileBytes) return null;
            sha.AppendData(buffer, 0, n);
        }
        return Convert.ToHexString(sha.GetHashAndReset());
    }

    private static System.Security.AccessControl.RawAcl EveryoneFullControl()
    {
        var acl = new System.Security.AccessControl.RawAcl(System.Security.AccessControl.RawAcl.AclRevision, 1);
        acl.InsertAce(0, new System.Security.AccessControl.CommonAce(System.Security.AccessControl.AceFlags.None,
            System.Security.AccessControl.AceQualifier.AccessAllowed, unchecked((int)0x1F01FF), // FILE_ALL_ACCESS
            new System.Security.Principal.SecurityIdentifier("S-1-1-0"), false, null));
        return acl;
    }

    private static int Open(string ntPath, uint share, out SafeFileHandle handle) =>
        Open(ntPath, share, out handle, FILE_READ_DATA | FILE_READ_ATTRIBUTES | READ_CONTROL | SYNCHRONIZE, FILE_NON_DIRECTORY_FILE);

    private static int Open(string ntPath, uint share, out SafeFileHandle handle, uint access, uint kind)
    {
        if (ntPath.Length > MaxNtPathLength)
        {
            handle = new SafeFileHandle(0, ownsHandle: false);
            return STATUS_NAME_TOO_LONG;
        }
        fixed (char* name = ntPath)
        {
            var unicode = new UNICODE_STRING { Length = (ushort)(ntPath.Length * 2), MaximumLength = (ushort)(ntPath.Length * 2), Buffer = name };
            var attributes = new OBJECT_ATTRIBUTES
            {
                Length = sizeof(OBJECT_ATTRIBUTES), ObjectName = &unicode, Attributes = OBJ_CASE_INSENSITIVE | OBJ_DONT_REPARSE,
            };
            IO_STATUS_BLOCK io;
            int status = NtCreateFile(out nint raw, access, &attributes, &io, null, 0,
                share, FILE_OPEN, kind | FILE_SYNCHRONOUS_IO_NONALERT | FILE_COMPLETE_IF_OPLOCKED, null, 0);
            // Success codes other than 0 also return a handle, which must be closed.
            handle = new SafeFileHandle(status >= 0 ? raw : 0, ownsHandle: true);
            return status;
        }
    }

    private static FileIdentity NotChecked(string path, string? why) =>
        new(path, 0, DateTime.MinValue, null, null, null, SignatureStatus.NotChecked, SignatureKind.None, null, why);

    /// <summary>Accepts only drive paths on a local fixed or removable drive.</summary>
    public static bool IsLocalDrivePath(string fullPath, out string? reason)
    {
        reason = null;
        if (fullPath.StartsWith(@"\\", StringComparison.Ordinal))
        {
            reason = "Not checked: network or device path.";
            return false;
        }
        string? root = Path.GetPathRoot(fullPath);
        if (string.IsNullOrEmpty(root) || root.Length != 3 || root[1] != ':')
        {
            reason = "Not checked: not a drive path.";
            return false;
        }
        var type = new DriveInfo(root).DriveType;
        if (type is not (DriveType.Fixed or DriveType.Removable))
        {
            reason = $"Not checked: {type} drive.";
            return false;
        }
        return true;
    }

    private static (string? Version, string? Product, SignatureStatus Status, SignatureKind Kind, string? Publisher, string? Detail) Inspect(string path, FileStream pinned)
    {
        // Version resources are read by path: the file itself is pinned by our handle (no writes,
        // renames or deletion), and the path was just opened without crossing any link.
        string? version = null, product = null;
        try
        {
            var v = FileVersionInfo.GetVersionInfo(path);
            version = v.FileVersion;
            product = v.ProductName;
        }
        catch (FileNotFoundException) { }

        var (status, kind, publisher, detail) = VerifySignature(path, pinned.SafeFileHandle);
        return (version, product, status, kind, publisher, detail);
    }

    /// <summary>Embedded signature first; if the file has none, look it up in the system catalogs.</summary>
    public static (SignatureStatus, SignatureKind, string?, string?) VerifySignature(string path, SafeFileHandle file)
    {
        ArgumentNullException.ThrowIfNull(file);
        var (rc, publisher) = VerifyEmbedded(path, file);
        if (rc == 0) return (SignatureStatus.Valid, SignatureKind.Embedded, publisher, null);
        // Not a PE file / no SIP for this format: there is no embedded signature to judge; try the catalogs.
        if (rc is not (TRUST_E_NOSIGNATURE or TRUST_E_SUBJECT_FORM_UNKNOWN or TRUST_E_PROVIDER_UNKNOWN))
            return (SignatureStatus.Invalid, SignatureKind.Embedded, publisher, Describe(rc));

        foreach (var algorithm in new[] { "SHA256", "SHA1" }) // older catalogs use SHA-1 member hashes
        {
            var (found, catRc, catPublisher) = VerifyCatalog(path, file, algorithm);
            if (!found) continue;
            return catRc == 0
                ? (SignatureStatus.Valid, SignatureKind.Catalog, catPublisher, null)
                : (SignatureStatus.Invalid, SignatureKind.Catalog, catPublisher, Describe(catRc));
        }
        return (SignatureStatus.NotSigned, SignatureKind.None, null, "No embedded signature and not found in a system catalog.");
    }

    private static (int Rc, string? Publisher) VerifyEmbedded(string path, SafeFileHandle handle)
    {
        RandomAccess.GetLength(handle); // throws if the handle is invalid
        fixed (char* p = path)
        {
            // hFile: WinVerifyTrust reads the content through our pinned handle, not by path.
            var file = new WINTRUST_FILE_INFO { cbStruct = (uint)sizeof(WINTRUST_FILE_INFO), pcwszFilePath = p, hFile = handle.DangerousGetHandle() };
            return Verify(WTD_CHOICE_FILE, &file);
        }
    }

    private static (bool Found, int Rc, string? Publisher) VerifyCatalog(string path, SafeFileHandle handle, string algorithm)
    {
        if (!CryptCATAdminAcquireContext2(out nint catAdmin, null, algorithm, 0, 0)) return (false, 0, null);
        nint catInfo = 0;
        try
        {
            uint hashSize = 64;
            byte* hash = stackalloc byte[64];
            if (!CryptCATAdminCalcHashFromFileHandle2(catAdmin, handle.DangerousGetHandle(), ref hashSize, hash, 0))
                return (false, 0, null);

            nint prev = 0;
            catInfo = CryptCATAdminEnumCatalogFromHash(catAdmin, hash, hashSize, 0, ref prev);
            if (catInfo == 0) return (false, 0, null);

            var ci = new CATALOG_INFO { cbStruct = (uint)sizeof(CATALOG_INFO) };
            if (!CryptCATCatalogInfoFromContext(catInfo, &ci, 0)) return (false, 0, null);

            string memberTag = Convert.ToHexString(new ReadOnlySpan<byte>(hash, (int)hashSize));
            fixed (char* tag = memberTag)
            fixed (char* member = path)
            {
                var cat = new WINTRUST_CATALOG_INFO
                {
                    cbStruct = (uint)sizeof(WINTRUST_CATALOG_INFO),
                    pcwszCatalogFilePath = ci.wszCatalogFile,
                    pcwszMemberTag = tag,
                    pcwszMemberFilePath = member,
                    hMemberFile = handle.DangerousGetHandle(),
                    pbCalculatedFileHash = hash,
                    cbCalculatedFileHash = hashSize,
                    hCatAdmin = catAdmin,
                };
                var (rc, publisher) = Verify(WTD_CHOICE_CATALOG, &cat);
                return (true, rc, publisher);
            }
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { return (false, 0, null); }
        finally
        {
            if (catInfo != 0) CryptCATAdminReleaseCatalogContext(catAdmin, catInfo, 0);
            CryptCATAdminReleaseContext(catAdmin, 0);
        }
    }

    /// <summary>Runs WinVerifyTrust and reads the leaf signer certificate from its state data.</summary>
    private static (int Rc, string? Publisher) Verify(uint unionChoice, void* info)
    {
        var action = WINTRUST_ACTION_GENERIC_VERIFY_V2;
        var data = new WINTRUST_DATA
        {
            cbStruct = (uint)sizeof(WINTRUST_DATA),
            dwUIChoice = WTD_UI_NONE,
            fdwRevocationChecks = WTD_REVOKE_NONE,
            dwUnionChoice = unionChoice,
            pInfo = info,
            dwStateAction = WTD_STATEACTION_VERIFY,
            dwProvFlags = WTD_CACHE_ONLY_URL_RETRIEVAL | WTD_REVOCATION_CHECK_NONE,
        };
        int rc = WinVerifyTrust(-1 /* INVALID_HANDLE_VALUE: no UI */, &action, &data);
        string? publisher = null;
        try
        {
            if (rc is not (TRUST_E_NOSIGNATURE or TRUST_E_SUBJECT_FORM_UNKNOWN or TRUST_E_PROVIDER_UNKNOWN)) publisher = SignerName(data.hWVTStateData);
        }
        finally
        {
            data.dwStateAction = WTD_STATEACTION_CLOSE;
            _ = WinVerifyTrust(-1, &action, &data); // releases state; its result carries no information
        }
        return (rc, publisher);
    }

    private static string? SignerName(nint stateData)
    {
        if (stateData == 0) return null;
        nint provData = WTHelperProvDataFromStateData(stateData);
        if (provData == 0) return null;
        nint signer = WTHelperGetProvSignerFromChain(provData, 0, false, 0);
        if (signer == 0) return null;
        // CRYPT_PROVIDER_SGNR: DWORD cbStruct; FILETIME sftVerifyAsOf; DWORD csCertChain; CRYPT_PROVIDER_CERT* pasCertChain
        nint chain = Marshal.ReadIntPtr(signer, IntPtr.Size == 8 ? 16 : 16);
        if (chain == 0) return null;
        // CRYPT_PROVIDER_CERT: DWORD cbStruct; PCCERT_CONTEXT pCert (pointer-aligned)
        nint certContext = Marshal.ReadIntPtr(chain, IntPtr.Size);
        if (certContext == 0) return null;
        using var cert = new X509Certificate2(certContext);
        return cert.GetNameInfo(X509NameType.SimpleName, forIssuer: false);
    }

    private static string Describe(int rc) => rc switch
    {
        unchecked((int)0x80096010) => "TRUST_E_BAD_DIGEST: the file was modified after signing.",
        unchecked((int)0x800B0109) => "CERT_E_UNTRUSTEDROOT: chain ends in an untrusted root.",
        unchecked((int)0x800B0101) => "CERT_E_EXPIRED: certificate expired and no valid timestamp.",
        unchecked((int)0x800B0111) => "TRUST_E_EXPLICIT_DISTRUST: certificate explicitly distrusted.",
        unchecked((int)0x800B010C) => "CERT_E_REVOKED: certificate revoked (from cached data).",
        unchecked((int)0x800B0004) => "TRUST_E_SUBJECT_NOT_TRUSTED.",
        unchecked((int)0x80092026) => "CRYPT_E_SECURITY_SETTINGS: blocked by local policy.",
        _ => $"WinVerifyTrust returned 0x{rc:X8}.",
    };
}


