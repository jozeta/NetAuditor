// THROWAWAY Phase 0 spike: GetExtendedTcpTable/GetExtendedUdpTable with owner PID and owner
// module (service tag), compared with netstat. Read-only.
using System.Diagnostics;
using System.Net;
using System.Runtime.InteropServices;

static class Native
{
    public const int AF_INET = 2, AF_INET6 = 23;
    public const int TCP_TABLE_OWNER_MODULE_ALL = 8;
    public const int UDP_TABLE_OWNER_MODULE = 2;

    [DllImport("iphlpapi.dll")]
    public static extern uint GetExtendedTcpTable(IntPtr table, ref int size, bool sort, int af, int tableClass, int reserved);
    [DllImport("iphlpapi.dll")]
    public static extern uint GetExtendedUdpTable(IntPtr table, ref int size, bool sort, int af, int tableClass, int reserved);
    [DllImport("iphlpapi.dll")]
    public static extern uint GetOwnerModuleFromTcpEntry(IntPtr row, int infoClass, IntPtr buffer, ref int size);

    [StructLayout(LayoutKind.Sequential)]
    public struct MIB_TCPROW_OWNER_MODULE
    {
        public uint State, LocalAddr, LocalPort, RemoteAddr, RemotePort, OwningPid;
        public long CreateTimestamp;
        [MarshalAs(UnmanagedType.ByValArray, SizeConst = 16)] public ulong[] OwningModuleInfo;
    }

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    public struct TCPIP_OWNER_MODULE_BASIC_INFO { public IntPtr pModuleName; public IntPtr pModulePath; }
}

static class Program
{
    static void Main()
    {
        var rows = ReadTcp4();
        Console.WriteLine($"TCPv4 rows: {rows.Count}");
        int withService = 0, moduleErrors = 0;
        var serviceSamples = new List<string>();
        var procNames = new Dictionary<uint, string>();
        foreach (var (row, rowPtrCopy) in rows)
        {
            string proc = procNames.TryGetValue(row.OwningPid, out var n) ? n
                : procNames[row.OwningPid] = SafeProcessName(row.OwningPid);
            var (module, err) = OwnerModule(rowPtrCopy);
            Marshal.FreeHGlobal(rowPtrCopy);
            if (err != 0) moduleErrors++;
            if (proc == "svchost" && module != null)
            {
                withService++;
                if (serviceSamples.Count < 8) serviceSamples.Add($"pid {row.OwningPid} svchost -> module '{module}' port {Port(row.LocalPort)} state {row.State}");
            }
        }
        Console.WriteLine($"svchost rows resolved to a service/module name: {withService}; GetOwnerModuleFromTcpEntry errors: {moduleErrors}");
        serviceSamples.ForEach(s => Console.WriteLine("  " + s));
        Console.WriteLine($"TCPv6 rows: {CountTable(true, Native.AF_INET6)}  UDPv4 rows: {CountTable(false, Native.AF_INET)}  UDPv6 rows: {CountTable(false, Native.AF_INET6)}");

        // Compare with netstat -ano (TCP+UDP, v4+v6).
        // Absolute System32 path: this probe may run elevated, so never resolve executables through the search path.
        var psi = new ProcessStartInfo(Path.Combine(Environment.SystemDirectory, "netstat.exe"), "-ano")
            { RedirectStandardOutput = true, UseShellExecute = false, WorkingDirectory = Environment.SystemDirectory };
        var lines = Process.Start(psi)!.StandardOutput.ReadToEnd().Split('\n').Select(l => l.Trim());
        int nTcp = lines.Count(l => l.StartsWith("TCP")), nUdp = lines.Count(l => l.StartsWith("UDP"));
        Console.WriteLine($"netstat -ano: TCP {nTcp}, UDP {nUdp} (taken a moment later; small drift expected)");
    }

    static string SafeProcessName(uint pid)
    {
        try { return Process.GetProcessById((int)pid).ProcessName; } catch { return "?"; }
    }

    static int Port(uint p) => (int)(((p & 0xFF) << 8) | ((p >> 8) & 0xFF));

    static List<(Native.MIB_TCPROW_OWNER_MODULE, IntPtr)> ReadTcp4()
    {
        int size = 0;
        Native.GetExtendedTcpTable(IntPtr.Zero, ref size, false, Native.AF_INET, Native.TCP_TABLE_OWNER_MODULE_ALL, 0);
        var buf = Marshal.AllocHGlobal(size);
        try
        {
            uint rc = Native.GetExtendedTcpTable(buf, ref size, false, Native.AF_INET, Native.TCP_TABLE_OWNER_MODULE_ALL, 0);
            if (rc != 0) throw new InvalidOperationException($"GetExtendedTcpTable failed {rc}");
            int count = Marshal.ReadInt32(buf);
            int rowSize = Marshal.SizeOf<Native.MIB_TCPROW_OWNER_MODULE>();
            // Rows start after dwNumEntries, aligned to 8 bytes (row contains LARGE_INTEGER).
            var first = buf + 8;
            var list = new List<(Native.MIB_TCPROW_OWNER_MODULE, IntPtr)>();
            for (int i = 0; i < count; i++)
            {
                var p = first + i * rowSize;
                var copy = Marshal.AllocHGlobal(rowSize);
                unsafe { Buffer.MemoryCopy((void*)p, (void*)copy, rowSize, rowSize); }
                list.Add((Marshal.PtrToStructure<Native.MIB_TCPROW_OWNER_MODULE>(p), copy));
            }
            return list;
        }
        finally { Marshal.FreeHGlobal(buf); }
    }

    static (string?, uint) OwnerModule(IntPtr row)
    {
        int size = 0;
        Native.GetOwnerModuleFromTcpEntry(row, 0, IntPtr.Zero, ref size);
        if (size == 0) return (null, 1);
        var buf = Marshal.AllocHGlobal(size);
        try
        {
            uint rc = Native.GetOwnerModuleFromTcpEntry(row, 0, buf, ref size);
            if (rc != 0) return (null, rc);
            var info = Marshal.PtrToStructure<Native.TCPIP_OWNER_MODULE_BASIC_INFO>(buf);
            return (Marshal.PtrToStringUni(info.pModuleName), 0);
        }
        finally { Marshal.FreeHGlobal(buf); }
    }

    static int CountTable(bool tcp, int af)
    {
        int size = 0;
        if (tcp) Native.GetExtendedTcpTable(IntPtr.Zero, ref size, false, af, Native.TCP_TABLE_OWNER_MODULE_ALL, 0);
        else Native.GetExtendedUdpTable(IntPtr.Zero, ref size, false, af, Native.UDP_TABLE_OWNER_MODULE, 0);
        var buf = Marshal.AllocHGlobal(size);
        try
        {
            uint rc = tcp ? Native.GetExtendedTcpTable(buf, ref size, false, af, Native.TCP_TABLE_OWNER_MODULE_ALL, 0)
                          : Native.GetExtendedUdpTable(buf, ref size, false, af, Native.UDP_TABLE_OWNER_MODULE, 0);
            return rc == 0 ? Marshal.ReadInt32(buf) : -(int)rc;
        }
        finally { Marshal.FreeHGlobal(buf); }
    }
}
