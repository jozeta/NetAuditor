using System.Runtime.InteropServices;
using System.Runtime.Versioning;

// Load every native dependency from System32 only (no application-directory or PATH search):
// the collector runs elevated, so DLL search-order planting must not be possible.
[assembly: DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
[assembly: SupportedOSPlatform("windows10.0.22000")]

namespace NetAuditor.Platform.Interop;

/// <summary>
/// P/Invoke declarations. Read-only APIs only: nothing here can change firewall, WFP or audit
/// configuration (enforced by the architecture test).
/// </summary>
internal static unsafe partial class NativeMethods
{
    // ---- iphlpapi: socket tables ------------------------------------------------------------
    public const int AF_INET = 2, AF_INET6 = 23;
    public const int TCP_TABLE_OWNER_MODULE_ALL = 8;
    public const int UDP_TABLE_OWNER_MODULE = 2;
    public const int TCPIP_OWNER_MODULE_INFO_BASIC = 0;
    public const uint ERROR_INSUFFICIENT_BUFFER = 122;

    [LibraryImport("iphlpapi.dll")]
    public static partial uint GetExtendedTcpTable(void* table, ref int size, [MarshalAs(UnmanagedType.Bool)] bool sort, int af, int tableClass, int reserved);

    [LibraryImport("iphlpapi.dll")]
    public static partial uint GetExtendedUdpTable(void* table, ref int size, [MarshalAs(UnmanagedType.Bool)] bool sort, int af, int tableClass, int reserved);

    [LibraryImport("iphlpapi.dll")] public static partial uint GetOwnerModuleFromTcpEntry(MIB_TCPROW_OWNER_MODULE* row, int infoClass, void* buffer, ref int size);
    [LibraryImport("iphlpapi.dll")] public static partial uint GetOwnerModuleFromTcp6Entry(MIB_TCP6ROW_OWNER_MODULE* row, int infoClass, void* buffer, ref int size);
    [LibraryImport("iphlpapi.dll")] public static partial uint GetOwnerModuleFromUdpEntry(MIB_UDPROW_OWNER_MODULE* row, int infoClass, void* buffer, ref int size);
    [LibraryImport("iphlpapi.dll")] public static partial uint GetOwnerModuleFromUdp6Entry(MIB_UDP6ROW_OWNER_MODULE* row, int infoClass, void* buffer, ref int size);

    [StructLayout(LayoutKind.Sequential)]
    public struct MIB_TCPROW_OWNER_MODULE
    {
        public uint State, LocalAddr, LocalPort, RemoteAddr, RemotePort, OwningPid;
        public long CreateTimestamp;
        public fixed ulong OwningModuleInfo[16];
    }

    [StructLayout(LayoutKind.Sequential)]
    public struct MIB_TCP6ROW_OWNER_MODULE
    {
        public fixed byte LocalAddr[16];
        public uint LocalScopeId, LocalPort;
        public fixed byte RemoteAddr[16];
        public uint RemoteScopeId, RemotePort, State, OwningPid;
        public long CreateTimestamp;
        public fixed ulong OwningModuleInfo[16];
    }

    [StructLayout(LayoutKind.Sequential)]
    public struct MIB_UDPROW_OWNER_MODULE
    {
        public uint LocalAddr, LocalPort, OwningPid;
        public long CreateTimestamp;
        public int Flags;
        public fixed ulong OwningModuleInfo[16];
    }

    [StructLayout(LayoutKind.Sequential)]
    public struct MIB_UDP6ROW_OWNER_MODULE
    {
        public fixed byte LocalAddr[16];
        public uint LocalScopeId, LocalPort, OwningPid;
        public long CreateTimestamp;
        public int Flags;
        public fixed ulong OwningModuleInfo[16];
    }

    [StructLayout(LayoutKind.Sequential)]
    public struct TCPIP_OWNER_MODULE_BASIC_INFO
    {
        public char* ModuleName;
        public char* ModulePath;
    }

    // ---- kernel32: processes ---------------------------------------------------------------
    public const uint PROCESS_QUERY_LIMITED_INFORMATION = 0x1000;
    public const uint TH32CS_SNAPPROCESS = 0x2;

    [LibraryImport("kernel32.dll", SetLastError = true)]
    public static partial nint OpenProcess(uint access, [MarshalAs(UnmanagedType.Bool)] bool inherit, int pid);

    [LibraryImport("kernel32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    public static partial bool CloseHandle(nint handle);

    [LibraryImport("kernel32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    public static partial bool GetProcessTimes(nint process, out long creation, out long exit, out long kernel, out long user);

    [LibraryImport("kernel32.dll", EntryPoint = "QueryFullProcessImageNameW", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    public static partial bool QueryFullProcessImageName(nint process, uint flags, char* buffer, ref int size);

    [LibraryImport("kernel32.dll", SetLastError = true)]
    public static partial int GetPackageFamilyName(nint process, ref int length, char* buffer);

    [LibraryImport("kernel32.dll", SetLastError = true)]
    public static partial nint CreateToolhelp32Snapshot(uint flags, int pid);

    [LibraryImport("kernel32.dll", EntryPoint = "Process32FirstW", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    public static partial bool Process32First(nint snapshot, PROCESSENTRY32W* entry);

    [LibraryImport("kernel32.dll", EntryPoint = "Process32NextW", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    public static partial bool Process32Next(nint snapshot, PROCESSENTRY32W* entry);

    [StructLayout(LayoutKind.Sequential)]
    public struct PROCESSENTRY32W
    {
        public uint dwSize, cntUsage, th32ProcessID;
        public nuint th32DefaultHeapID;
        public uint th32ModuleID, cntThreads, th32ParentProcessID;
        public int pcPriClassBase;
        public uint dwFlags;
        public fixed char szExeFile[260];
    }

    [LibraryImport("kernel32.dll", EntryPoint = "QueryDosDeviceW", SetLastError = true, StringMarshalling = StringMarshalling.Utf16)]
    public static partial uint QueryDosDevice(string deviceName, char* targetPath, int max);

    [LibraryImport("kernel32.dll", EntryPoint = "GetNamedPipeServerProcessId", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    public static partial bool GetNamedPipeServerProcessId(nint pipe, out int serverProcessId);

    [LibraryImport("kernel32.dll", EntryPoint = "CreateNamedPipeW", SetLastError = true, StringMarshalling = StringMarshalling.Utf16)]
    public static partial nint CreateNamedPipe(string name, uint openMode, uint pipeMode, uint maxInstances, uint outBuffer, uint inBuffer, uint defaultTimeout, SECURITY_ATTRIBUTES* security);

    [StructLayout(LayoutKind.Sequential)]
    public struct SECURITY_ATTRIBUTES
    {
        public int nLength;
        public void* lpSecurityDescriptor;
        public int bInheritHandle;
    }

    public const uint PIPE_ACCESS_DUPLEX = 0x3;
    public const uint FILE_FLAG_OVERLAPPED = 0x40000000;
    public const uint FILE_FLAG_FIRST_PIPE_INSTANCE = 0x00080000;
    public const uint PIPE_TYPE_BYTE = 0x0, PIPE_READMODE_BYTE = 0x0, PIPE_WAIT = 0x0;
    public const uint PIPE_REJECT_REMOTE_CLIENTS = 0x8;

    // ---- advapi32: services ---------------------------------------------------------------
    public const uint SC_MANAGER_CONNECT = 0x1, SC_MANAGER_ENUMERATE_SERVICE = 0x4;
    public const int SC_ENUM_PROCESS_INFO = 0;
    public const uint SERVICE_TYPE_ALL = 0x3FF; // includes per-user services
    public const uint SERVICE_ACTIVE = 0x1;
    public const int ERROR_MORE_DATA = 234;

    [LibraryImport("advapi32.dll", EntryPoint = "OpenSCManagerW", SetLastError = true, StringMarshalling = StringMarshalling.Utf16)]
    public static partial nint OpenSCManager(string? machine, string? database, uint access);

    [LibraryImport("advapi32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    public static partial bool CloseServiceHandle(nint handle);

    [LibraryImport("advapi32.dll", EntryPoint = "EnumServicesStatusExW", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    public static partial bool EnumServicesStatusEx(nint scm, int infoLevel, uint serviceType, uint serviceState,
        byte* buffer, int bufSize, out int bytesNeeded, out int servicesReturned, ref int resumeHandle, char* groupName);

    [StructLayout(LayoutKind.Sequential)]
    public struct ENUM_SERVICE_STATUS_PROCESS
    {
        public char* lpServiceName;
        public char* lpDisplayName;
        public uint dwServiceType, dwCurrentState, dwControlsAccepted, dwWin32ExitCode,
                    dwServiceSpecificExitCode, dwCheckPoint, dwWaitHint, dwProcessId, dwServiceFlags;
    }

    // ---- wintrust: Authenticode ----------------------------------------------------------
    public static readonly Guid WINTRUST_ACTION_GENERIC_VERIFY_V2 = new("00AAC56B-CD44-11d0-8CC2-00C04FC295EE");
    public const uint WTD_UI_NONE = 2, WTD_REVOKE_NONE = 0;
    public const uint WTD_CHOICE_FILE = 1, WTD_CHOICE_CATALOG = 2;
    public const uint WTD_STATEACTION_VERIFY = 1, WTD_STATEACTION_CLOSE = 2;
    // Never fetch CRLs/OCSP/AIA from the network: the app makes no internet connections by default.
    public const uint WTD_CACHE_ONLY_URL_RETRIEVAL = 0x1000;
    public const uint WTD_REVOCATION_CHECK_NONE = 0x10;

    [StructLayout(LayoutKind.Sequential)]
    public struct WINTRUST_FILE_INFO
    {
        public uint cbStruct;
        public char* pcwszFilePath;
        public nint hFile;
        public Guid* pgKnownSubject;
    }

    [StructLayout(LayoutKind.Sequential)]
    public struct WINTRUST_CATALOG_INFO
    {
        public uint cbStruct;
        public uint dwCatalogVersion;
        public char* pcwszCatalogFilePath;
        public char* pcwszMemberTag;
        public char* pcwszMemberFilePath;
        public nint hMemberFile;
        public byte* pbCalculatedFileHash;
        public uint cbCalculatedFileHash;
        public void* pcCatalogContext;
        public nint hCatAdmin;
    }

    [StructLayout(LayoutKind.Sequential)]
    public struct WINTRUST_DATA
    {
        public uint cbStruct;
        public void* pPolicyCallbackData;
        public void* pSIPClientData;
        public uint dwUIChoice;
        public uint fdwRevocationChecks;
        public uint dwUnionChoice;
        public void* pInfo;
        public uint dwStateAction;
        public nint hWVTStateData;
        public char* pwszURLReference;
        public uint dwProvFlags;
        public uint dwUIContext;
        public void* pSignatureSettings;
    }

    [LibraryImport("wintrust.dll")]
    public static partial int WinVerifyTrust(nint hwnd, Guid* action, WINTRUST_DATA* data);

    [LibraryImport("wintrust.dll")]
    public static partial nint WTHelperProvDataFromStateData(nint stateData);

    [LibraryImport("wintrust.dll")]
    public static partial nint WTHelperGetProvSignerFromChain(nint provData, uint signerIndex, [MarshalAs(UnmanagedType.Bool)] bool counterSigner, uint counterSignerIndex);

    [LibraryImport("wintrust.dll", SetLastError = true, StringMarshalling = StringMarshalling.Utf16)]
    [return: MarshalAs(UnmanagedType.Bool)]
    public static partial bool CryptCATAdminAcquireContext2(out nint catAdmin, Guid* subsystem, string hashAlgorithm, nint strongHashPolicy, uint flags);

    [LibraryImport("wintrust.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    public static partial bool CryptCATAdminCalcHashFromFileHandle2(nint catAdmin, nint file, ref uint hashSize, byte* hash, uint flags);

    [LibraryImport("wintrust.dll", SetLastError = true)]
    public static partial nint CryptCATAdminEnumCatalogFromHash(nint catAdmin, byte* hash, uint hashSize, uint flags, ref nint prevCatInfo);

    [LibraryImport("wintrust.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    public static partial bool CryptCATCatalogInfoFromContext(nint catInfo, CATALOG_INFO* info, uint flags);

    [LibraryImport("wintrust.dll")]
    [return: MarshalAs(UnmanagedType.Bool)]
    public static partial bool CryptCATAdminReleaseCatalogContext(nint catAdmin, nint catInfo, uint flags);

    [LibraryImport("wintrust.dll")]
    [return: MarshalAs(UnmanagedType.Bool)]
    public static partial bool CryptCATAdminReleaseContext(nint catAdmin, uint flags);

    [StructLayout(LayoutKind.Sequential)]
    public struct CATALOG_INFO
    {
        public uint cbStruct;
        public fixed char wszCatalogFile[260];
    }

    public static string? PtrToString(char* p) => p == null ? null : new string(p);
}
