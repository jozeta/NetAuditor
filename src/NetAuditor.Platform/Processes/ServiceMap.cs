using System.ComponentModel;
using System.Runtime.InteropServices;
using static NetAuditor.Platform.Interop.NativeMethods;

namespace NetAuditor.Platform.Processes;

/// <summary>
/// Running services per process ID, from the service control manager (EnumServicesStatusEx).
/// Includes per-user service instances (e.g. CDPUserSvc_1a2b3c). Read-only; works unelevated.
/// </summary>
public static unsafe class ServiceMap
{
    public static IReadOnlyDictionary<int, IReadOnlyList<string>> Read()
    {
        nint scm = OpenSCManager(null, null, SC_MANAGER_CONNECT | SC_MANAGER_ENUMERATE_SERVICE);
        if (scm == 0) throw new Win32Exception(Marshal.GetLastPInvokeError(), "Opening the service control manager failed.");
        try
        {
            var byPid = new Dictionary<int, List<string>>();
            int resume = 0;
            int size = 64 * 1024;
            while (true)
            {
                var buffer = (byte*)NativeMemory.Alloc((nuint)size);
                try
                {
                    bool ok = EnumServicesStatusEx(scm, SC_ENUM_PROCESS_INFO, SERVICE_TYPE_ALL, SERVICE_ACTIVE,
                        buffer, size, out int needed, out int returned, ref resume, null);
                    int error = ok ? 0 : Marshal.GetLastPInvokeError();
                    if (!ok && error != ERROR_MORE_DATA) throw new Win32Exception(error, "Enumerating services failed.");

                    var entries = (ENUM_SERVICE_STATUS_PROCESS*)buffer;
                    for (int i = 0; i < returned; i++)
                    {
                        int pid = (int)entries[i].dwProcessId;
                        if (pid == 0) continue;
                        if (!byPid.TryGetValue(pid, out var list)) byPid[pid] = list = new List<string>(1);
                        list.Add(new string(entries[i].lpServiceName));
                    }
                    if (ok) break;
                    size = Math.Max(size, needed + 4096);
                }
                finally { NativeMemory.Free(buffer); }
            }
            return byPid.ToDictionary(kv => kv.Key, kv => (IReadOnlyList<string>)kv.Value);
        }
        finally { CloseServiceHandle(scm); }
    }
}
