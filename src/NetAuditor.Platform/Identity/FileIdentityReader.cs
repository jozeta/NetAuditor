using System.Collections.Concurrent;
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
    string? SignatureDetail);

/// <summary>
/// Computes SHA-256, version info and Authenticode status (embedded or catalog signature).
/// Results are cached by (path, size, last write time), so a replaced binary is checked again.
/// Revocation is not checked online: WinVerifyTrust is restricted to cached URL retrieval so that
/// the app makes no network connections. That limitation is shown with each result.
/// </summary>
public sealed unsafe class FileIdentityReader
{
    private const int TRUST_E_NOSIGNATURE = unchecked((int)0x800B0100);
    private const int TRUST_E_SUBJECT_FORM_UNKNOWN = unchecked((int)0x800B0003);
    private const int TRUST_E_PROVIDER_UNKNOWN = unchecked((int)0x800B0001);
    private readonly ConcurrentDictionary<(string, long, DateTime), FileIdentity> _cache = new();

    public FileIdentity? Read(string path)
    {
        ArgumentException.ThrowIfNullOrEmpty(path);
        FileInfo info;
        try
        {
            info = new FileInfo(path);
            if (!info.Exists) return null;
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or ArgumentException or NotSupportedException)
        {
            return null;
        }

        var key = (info.FullName.ToUpperInvariant(), info.Length, info.LastWriteTimeUtc);
        return _cache.GetOrAdd(key, _ => Compute(info));
    }

    private static FileIdentity Compute(FileInfo info)
    {
        string? sha = null, version = null, product = null;
        try
        {
            using var stream = new FileStream(info.FullName, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete, 1 << 16);
            sha = Convert.ToHexString(SHA256.HashData(stream));
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { /* locked or protected: hash stays unknown */ }

        try
        {
            var v = FileVersionInfo.GetVersionInfo(info.FullName);
            version = v.FileVersion;
            product = v.ProductName;
        }
        catch (FileNotFoundException) { }

        var (status, kind, publisher, detail) = VerifySignature(info.FullName);
        return new FileIdentity(info.FullName, info.Length, info.LastWriteTimeUtc, sha, version, product, status, kind, publisher, detail);
    }

    /// <summary>Embedded signature first; if the file has none, look it up in the system catalogs.</summary>
    public static (SignatureStatus, SignatureKind, string?, string?) VerifySignature(string path)
    {
        var (rc, publisher) = VerifyEmbedded(path);
        if (rc == 0) return (SignatureStatus.Valid, SignatureKind.Embedded, publisher, null);
        // Not a PE file / no SIP for this format: there is no embedded signature to judge; try the catalogs.
        if (rc is not (TRUST_E_NOSIGNATURE or TRUST_E_SUBJECT_FORM_UNKNOWN or TRUST_E_PROVIDER_UNKNOWN))
            return (SignatureStatus.Invalid, SignatureKind.Embedded, publisher, Describe(rc));

        foreach (var algorithm in new[] { "SHA256", "SHA1" }) // older catalogs use SHA-1 member hashes
        {
            var (found, catRc, catPublisher) = VerifyCatalog(path, algorithm);
            if (!found) continue;
            return catRc == 0
                ? (SignatureStatus.Valid, SignatureKind.Catalog, catPublisher, null)
                : (SignatureStatus.Invalid, SignatureKind.Catalog, catPublisher, Describe(catRc));
        }
        return (SignatureStatus.NotSigned, SignatureKind.None, null, "No embedded signature and not found in a system catalog.");
    }

    private static (int Rc, string? Publisher) VerifyEmbedded(string path)
    {
        fixed (char* p = path)
        {
            var file = new WINTRUST_FILE_INFO { cbStruct = (uint)sizeof(WINTRUST_FILE_INFO), pcwszFilePath = p };
            return Verify(WTD_CHOICE_FILE, &file);
        }
    }

    private static (bool Found, int Rc, string? Publisher) VerifyCatalog(string path, string algorithm)
    {
        if (!CryptCATAdminAcquireContext2(out nint catAdmin, null, algorithm, 0, 0)) return (false, 0, null);
        nint catInfo = 0;
        try
        {
            using var stream = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);
            uint hashSize = 64;
            byte* hash = stackalloc byte[64];
            if (!CryptCATAdminCalcHashFromFileHandle2(catAdmin, stream.SafeFileHandle.DangerousGetHandle(), ref hashSize, hash, 0))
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


