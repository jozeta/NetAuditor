using System.Security.Principal;
using Microsoft.Win32.SafeHandles;
using NetAuditor.Core.Model;
using NetAuditor.Core.Processes;
using static NetAuditor.Platform.Interop.NativeMethods;

namespace NetAuditor.Platform.Processes;

/// <summary>
/// Reads process details through the documented, read-only APIs: creation time, image path,
/// user SID and package family. Command lines are deliberately not read (they can contain secrets).
/// </summary>
public static unsafe class ProcessInspector
{
    private const int APPMODEL_ERROR_NO_PACKAGE = 15700;

    /// <summary>System boot time, used as the creation time of the Idle (0) and System (4) processes.</summary>
    public static DateTime BootTimeUtc { get; } = DateTime.UtcNow - TimeSpan.FromMilliseconds(Environment.TickCount64);

    /// <summary>All running processes with their parent PID (Toolhelp snapshot).</summary>
    public static IReadOnlyList<(int Pid, int ParentPid, string ExeName)> Snapshot()
    {
        var result = new List<(int, int, string)>(512);
        nint snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
        if (snap == -1) throw new System.ComponentModel.Win32Exception();
        try
        {
            var entry = new PROCESSENTRY32W { dwSize = (uint)sizeof(PROCESSENTRY32W) };
            for (bool ok = Process32First(snap, &entry); ok; ok = Process32Next(snap, &entry))
                result.Add(((int)entry.th32ProcessID, (int)entry.th32ParentProcessID, new string(entry.szExeFile)));
        }
        finally { CloseHandle(snap); }
        return result;
    }

    /// <summary>
    /// Builds a <see cref="ProcessRecord"/> for a running process. Fields that cannot be read
    /// (protected processes, or the process exited) are left null rather than guessed.
    /// Returns null only if even the creation time is unavailable, because then the identity key
    /// (PID, start time) cannot be formed.
    /// </summary>
    public static ProcessRecord? Inspect(int pid, int parentPid, bool startedBeforeCollector, string? fallbackImageName = null)
    {
        if (pid is 0 or 4)
            return new ProcessRecord
            {
                Key = new ProcessKey(pid, BootTimeUtc),
                ImagePath = pid == 4 ? "System" : "System Idle Process",
                ParentPid = 0,
                UserSid = "S-1-5-18",
                StartedBeforeCollector = startedBeforeCollector,
            };

        nint h = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid);
        if (h == 0) return null;
        try
        {
            if (!GetProcessTimes(h, out long creation, out _, out _, out _)) return null;
            return new ProcessRecord
            {
                Key = new ProcessKey(pid, DateTime.FromFileTimeUtc(creation)),
                ImagePath = ImagePath(h) ?? fallbackImageName,
                ParentPid = parentPid,
                UserSid = UserSid(h),
                PackageFamilyName = PackageFamily(h),
                StartedBeforeCollector = startedBeforeCollector,
            };
        }
        finally { CloseHandle(h); }
    }

    /// <summary>
    /// Image path of the process <paramref name="pid"/>, but only if it is the instance that started
    /// at <paramref name="createTimeUtc"/> (PIDs are reused). Null if the process has exited or differs.
    /// This is a path, not a file object: it does not prove that the file now at this path is the
    /// one the process runs (it could have been renamed away and replaced).
    /// </summary>
    public static string? ImagePathIfSameInstance(int pid, DateTime createTimeUtc, TimeSpan tolerance)
    {
        nint h = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid);
        if (h == 0) return null;
        try
        {
            if (!GetProcessTimes(h, out long creation, out long exit, out _, out _)) return null;
            if (exit != 0) return null; // exited: its image is no longer pinned by the kernel
            if ((DateTime.FromFileTimeUtc(creation) - createTimeUtc).Duration() > tolerance) return null;
            return ImagePath(h);
        }
        finally { CloseHandle(h); }
    }

    /// <summary>Full Win32 path of the running image of the process behind <paramref name="pid"/>.</summary>
    public static string? ImagePath(int pid)
    {
        nint h = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid);
        if (h == 0) return null;
        try { return ImagePath(h); } finally { CloseHandle(h); }
    }

    private static string? ImagePath(nint process)
    {
        char* buffer = stackalloc char[1024];
        int size = 1024;
        return QueryFullProcessImageName(process, 0, buffer, ref size) ? new string(buffer, 0, size) : null;
    }

    private static string? UserSid(nint process)
    {
        try
        {
            // OpenProcessToken through the managed wrapper; TOKEN_QUERY is enough.
            if (!OpenProcessTokenQuery(process, out var token)) return null;
            using (token)
            using (var identity = new WindowsIdentity(token.DangerousGetHandle()))
                return identity.User?.Value;
        }
        catch (Exception ex) when (ex is UnauthorizedAccessException or System.Security.SecurityException or ArgumentException)
        {
            return null; // token not accessible: left unknown, never guessed
        }
    }

    private static string? PackageFamily(nint process)
    {
        int length = 0;
        int rc = GetPackageFamilyName(process, ref length, null);
        if (rc == APPMODEL_ERROR_NO_PACKAGE || length == 0) return null;
        char* buffer = stackalloc char[length];
        return GetPackageFamilyName(process, ref length, buffer) == 0 ? new string(buffer, 0, Math.Max(0, length - 1)) : null;
    }

    [System.Runtime.InteropServices.DllImport("advapi32.dll", SetLastError = true)]
    [return: System.Runtime.InteropServices.MarshalAs(System.Runtime.InteropServices.UnmanagedType.Bool)]
    private static extern bool OpenProcessToken(nint process, uint access, out SafeAccessTokenHandle token);

    private static bool OpenProcessTokenQuery(nint process, out SafeAccessTokenHandle token)
    {
        const uint TOKEN_QUERY = 0x0008;
        return OpenProcessToken(process, TOKEN_QUERY, out token);
    }
}
