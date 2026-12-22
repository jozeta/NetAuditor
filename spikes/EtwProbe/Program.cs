// THROWAWAY Phase 0 spike (read-only, needs admin): verifies
//  1. Kernel-Network byte counts and PID attribution (payload PID vs header PID) against a known-size download
//  2. DNS-Client answer correlation to connections
//  3. Whether WinINet / WinHTTP ETW payloads expose URL paths and query strings
//  4. Short-lived process capture via Kernel-Process
// It creates one real-time ETW session (removed on exit) and changes no system setting.
using System.Collections.Concurrent;
using System.Diagnostics;
using System.Net;
using System.Runtime.InteropServices;
using Microsoft.Diagnostics.Tracing;
using Microsoft.Diagnostics.Tracing.Session;

const string SessionName = "NetAuditor-Phase0-Probe";
const string Marker = "netauditor-probe-path";
const string Secret = "secret123";
const long DownloadBytes = 10_000_000;

int seconds = args.Length > 0 ? int.Parse(args[0]) : 45;
int selfPid = Environment.ProcessId;

var stats = new ConcurrentDictionary<string, long>();
void Inc(string k, long by = 1) => stats.AddOrUpdate(k, by, (_, v) => v + by);

var bytesByPidAndRemote = new ConcurrentDictionary<(int pid, string raddr), (long sent, long recv)>();
var dnsAnswers = new ConcurrentBag<(int pid, string name, string results, DateTime t)>();
var urlHits = new ConcurrentBag<string>();
var processStarts = new ConcurrentDictionary<int, string>();
var connects = new ConcurrentBag<(int pid, string raddr, int rport, DateTime t)>();
var sampleNames = new ConcurrentDictionary<string, string>();

using var session = new TraceEventSession(SessionName) { StopOnDispose = true };
session.EnableProvider("Microsoft-Windows-Kernel-Network", TraceEventLevel.Verbose, ulong.MaxValue);
session.EnableProvider("Microsoft-Windows-DNS-Client", TraceEventLevel.Verbose, ulong.MaxValue);
session.EnableProvider("Microsoft-Windows-WinINet", TraceEventLevel.Verbose, ulong.MaxValue);
session.EnableProvider("Microsoft-Windows-WinHttp", TraceEventLevel.Verbose, ulong.MaxValue);
session.EnableProvider("Microsoft-Windows-Kernel-Process", TraceEventLevel.Informational, 0x10); // WINEVENT_KEYWORD_PROCESS

session.Source.Dynamic.All += e =>
{
    try { Handle(e); } catch (Exception ex) { Inc("handler-exception:" + ex.GetType().Name); }
};

void Handle(TraceEvent e)
{
    string prov = e.ProviderName;
    Inc($"events:{prov}");
    sampleNames.TryAdd($"{prov}/{(int)e.ID}", e.EventName + " [" + string.Join(",", e.PayloadNames) + "]");

    if (prov == "Microsoft-Windows-Kernel-Network")
    {
        if (!e.PayloadNames.Contains("PID")) return;
        int payloadPid = Convert.ToInt32(e.PayloadByName("PID"));
        if (payloadPid != e.ProcessID) Inc("kn:header-pid-differs-from-payload-pid"); else Inc("kn:header-pid-equals-payload-pid");
        string daddr = e.PayloadByName("daddr")?.ToString() ?? "?";
        string saddr = e.PayloadByName("saddr")?.ToString() ?? "?";
        long size = e.PayloadNames.Contains("size") ? Convert.ToInt64(e.PayloadByName("size")) : 0;
        string name = e.EventName ?? "";
        bool recv = name.Contains("recv", StringComparison.OrdinalIgnoreCase) || name.Contains("Datareceived", StringComparison.OrdinalIgnoreCase);
        bool send = name.Contains("send", StringComparison.OrdinalIgnoreCase) || name.Contains("Datasent", StringComparison.OrdinalIgnoreCase);
        // For received data the remote end is the *source* address.
        string remote = recv ? saddr : daddr;
        if (recv || send)
        {
            bytesByPidAndRemote.AddOrUpdate((payloadPid, remote),
                _ => recv ? (0, size) : (size, 0),
                (_, v) => recv ? (v.sent, v.recv + size) : (v.sent + size, v.recv));
        }
        if (name.Contains("connect", StringComparison.OrdinalIgnoreCase) && !name.Contains("disconnect", StringComparison.OrdinalIgnoreCase))
            connects.Add((payloadPid, daddr, Convert.ToInt32(e.PayloadByName("dport") ?? 0), e.TimeStamp));
    }
    else if (prov == "Microsoft-Windows-DNS-Client")
    {
        if (e.PayloadNames.Contains("QueryResults") && e.PayloadNames.Contains("QueryName"))
            dnsAnswers.Add((e.ProcessID, e.PayloadByName("QueryName")?.ToString() ?? "", e.PayloadByName("QueryResults")?.ToString() ?? "", e.TimeStamp));
    }
    else if (prov is "Microsoft-Windows-WinINet" or "Microsoft-Windows-WinHttp")
    {
        foreach (var pn in e.PayloadNames)
        {
            var v = e.PayloadByName(pn)?.ToString() ?? "";
            if (v.Contains(Marker, StringComparison.OrdinalIgnoreCase))
                urlHits.Add($"{prov} id={(int)e.ID} {e.EventName} field={pn} containsQuery={v.Contains(Secret)} value={Trunc(v, 160)}");
        }
    }
    else if (prov == "Microsoft-Windows-Kernel-Process" && e.PayloadNames.Contains("ImageName"))
    {
        processStarts[Convert.ToInt32(e.PayloadByName("ProcessID"))] = e.PayloadByName("ImageName")?.ToString() ?? "";
    }
}

static string Trunc(string s, int n) => s.Length <= n ? s : s[..n] + "…";

var processing = Task.Run(() => session.Source.Process());
await Task.Delay(3000); // let the session settle

// --- Test traffic (all generated by this probe) -----------------------------------------
var sw = Stopwatch.StartNew();
long downloaded = 0;
string? downloadIp = null;
try
{
    using var http = new HttpClient();
    using var resp = await http.GetAsync($"https://speed.cloudflare.com/__down?bytes={DownloadBytes}", HttpCompletionOption.ResponseHeadersRead);
    await using var s = await resp.Content.ReadAsStreamAsync();
    var buf = new byte[81920]; int n;
    while ((n = await s.ReadAsync(buf)) > 0) downloaded += n;
    downloadIp = string.Join(",", (await Dns.GetHostAddressesAsync("speed.cloudflare.com")).Select(a => a.ToString()));
}
catch (Exception ex) { Console.WriteLine("download failed: " + ex.Message); }
Console.WriteLine($"HttpClient download: {downloaded} body bytes in {sw.ElapsedMilliseconds} ms (resolver says speed.cloudflare.com = {downloadIp})");

Console.WriteLine("WinINet request: " + WinInetGet($"https://example.com/{Marker}/wininet?probe={Secret}"));
Console.WriteLine("WinHTTP request: " + WinHttpGet("example.com", $"/{Marker}/winhttp?probe={Secret}"));

// Short-lived process doing one request, then exiting.
// Absolute System32 path: this probe runs elevated, so never resolve executables through the search path.
var curl = Process.Start(new ProcessStartInfo(Path.Combine(Environment.SystemDirectory, "curl.exe"), "-s -o NUL https://example.com/")
    { UseShellExecute = false, WorkingDirectory = Environment.SystemDirectory })!;
curl.WaitForExit();
int curlPid = curl.Id;
Console.WriteLine($"short-lived curl.exe pid={curlPid} exit={curl.ExitCode}");

await Task.Delay(TimeSpan.FromSeconds(Math.Max(5, seconds - (int)sw.Elapsed.TotalSeconds)));
int eventsLost = session.EventsLost; // must be read while the session still exists
session.Stop();
await processing;

// --- Report --------------------------------------------------------------------------------
Console.WriteLine($"\nETW session events lost: {eventsLost}");
foreach (var kv in stats.OrderBy(k => k.Key)) Console.WriteLine($"  {kv.Key}: {kv.Value}");

Console.WriteLine("\nEvent shapes seen (provider/id -> name [payload]):");
foreach (var kv in sampleNames.OrderBy(k => k.Key).Where(k => !k.Key.StartsWith("Microsoft-Windows-WinINet") && !k.Key.StartsWith("Microsoft-Windows-WinHttp")).Take(40))
    Console.WriteLine($"  {kv.Key}: {Trunc(kv.Value, 140)}");
Console.WriteLine($"  (+{sampleNames.Count(k => k.Key.Contains("WinINet"))} WinINet and {sampleNames.Count(k => k.Key.Contains("WinHttp"))} WinHTTP event shapes)");

Console.WriteLine($"\nBytes attributed to this probe (pid {selfPid}) by remote address:");
foreach (var kv in bytesByPidAndRemote.Where(k => k.Key.pid == selfPid).OrderByDescending(k => k.Value.recv))
    Console.WriteLine($"  {kv.Key.raddr}: sent {kv.Value.sent}, recv {kv.Value.recv}");
long recvTotal = bytesByPidAndRemote.Where(k => k.Key.pid == selfPid).Sum(k => k.Value.recv);
Console.WriteLine($"  total recv {recvTotal} vs HTTP body {downloaded}: ETW/body = {(downloaded > 0 ? (double)recvTotal / downloaded : 0):F4} (TLS+HTTP overhead expected, a few %)");

Console.WriteLine("\nDNS answers seen for speed.cloudflare.com / example.com (pid in header):");
foreach (var d in dnsAnswers.Where(d => d.name.Contains("cloudflare") || d.name.Contains("example.com")).Take(10))
    Console.WriteLine($"  pid {d.pid} {d.name} -> {Trunc(d.results, 120)}");
// Correlate: does each connect by this probe go to an address that a DNS answer contained?
var probeConnects = connects.Where(c => c.pid == selfPid).ToList();
int correlated = probeConnects.Count(c => dnsAnswers.Any(d => d.results.Contains(c.raddr)));
Console.WriteLine($"  probe TCP connects: {probeConnects.Count}, of which remote address appears in an observed DNS answer: {correlated}");
Console.WriteLine($"  DNS answers whose header PID == probe pid: {dnsAnswers.Count(d => d.pid == selfPid)} (else answered in Dnscache svchost context)");

Console.WriteLine("\nURL visibility (marker in WinINet/WinHTTP payloads):");
if (urlHits.IsEmpty) Console.WriteLine("  NONE: no payload contained the URL path");
foreach (var h in urlHits.Distinct().Take(12)) Console.WriteLine("  " + h);

Console.WriteLine("\nShort-lived process capture:");
Console.WriteLine($"  Kernel-Process start seen for curl pid {curlPid}: {processStarts.TryGetValue(curlPid, out var img)} {img}");
var curlBytes = bytesByPidAndRemote.Where(k => k.Key.pid == curlPid).Sum(k => k.Value.recv);
Console.WriteLine($"  Kernel-Network recv bytes attributed to curl pid: {curlBytes}");
Console.WriteLine($"  Process starts captured during run: {processStarts.Count}");

// --- helpers: minimal WinINet / WinHTTP GETs ------------------------------------------------
static string WinInetGet(string url)
{
    var h = Win.InternetOpenW("NetAuditorProbe", 0, null, null, 0);
    if (h == IntPtr.Zero) return "InternetOpen failed " + Marshal.GetLastWin32Error();
    try
    {
        var r = Win.InternetOpenUrlW(h, url, null, 0, 0x80000000 | 0x04000000, IntPtr.Zero); // RELOAD | NO_CACHE_WRITE
        if (r == IntPtr.Zero) return "InternetOpenUrl failed " + Marshal.GetLastWin32Error();
        var buf = new byte[8192]; long total = 0;
        while (Win.InternetReadFile(r, buf, buf.Length, out int read) && read > 0) total += read;
        Win.InternetCloseHandle(r);
        return $"ok, {total} bytes";
    }
    finally { Win.InternetCloseHandle(h); }
}

static string WinHttpGet(string host, string path)
{
    var s = Win.WinHttpOpen("NetAuditorProbe", 4 /*AUTOMATIC_PROXY*/, null, null, 0);
    if (s == IntPtr.Zero) return "WinHttpOpen failed " + Marshal.GetLastWin32Error();
    var c = Win.WinHttpConnect(s, host, 443, 0);
    var r = Win.WinHttpOpenRequest(c, "GET", path, null, null, IntPtr.Zero, 0x00800000 /*SECURE*/);
    bool ok = Win.WinHttpSendRequest(r, IntPtr.Zero, 0, IntPtr.Zero, 0, 0, IntPtr.Zero) && Win.WinHttpReceiveResponse(r, IntPtr.Zero);
    string result = ok ? "ok" : "failed " + Marshal.GetLastWin32Error();
    Win.WinHttpCloseHandle(r); Win.WinHttpCloseHandle(c); Win.WinHttpCloseHandle(s);
    return result;
}

static class Win
{
    [DllImport("wininet.dll", CharSet = CharSet.Unicode, SetLastError = true)] public static extern IntPtr InternetOpenW(string agent, int access, string? proxy, string? bypass, int flags);
    [DllImport("wininet.dll", CharSet = CharSet.Unicode, SetLastError = true)] public static extern IntPtr InternetOpenUrlW(IntPtr h, string url, string? headers, int hlen, uint flags, IntPtr ctx);
    [DllImport("wininet.dll", SetLastError = true)] public static extern bool InternetReadFile(IntPtr h, byte[] buf, int size, out int read);
    [DllImport("wininet.dll")] public static extern bool InternetCloseHandle(IntPtr h);
    [DllImport("winhttp.dll", CharSet = CharSet.Unicode, SetLastError = true)] public static extern IntPtr WinHttpOpen(string agent, int access, string? proxy, string? bypass, int flags);
    [DllImport("winhttp.dll", CharSet = CharSet.Unicode, SetLastError = true)] public static extern IntPtr WinHttpConnect(IntPtr s, string host, short port, int reserved);
    [DllImport("winhttp.dll", CharSet = CharSet.Unicode, SetLastError = true)] public static extern IntPtr WinHttpOpenRequest(IntPtr c, string verb, string path, string? version, string? referrer, IntPtr accept, int flags);
    [DllImport("winhttp.dll", SetLastError = true)] public static extern bool WinHttpSendRequest(IntPtr r, IntPtr headers, int hlen, IntPtr opt, int olen, int total, IntPtr ctx);
    [DllImport("winhttp.dll", SetLastError = true)] public static extern bool WinHttpReceiveResponse(IntPtr r, IntPtr reserved);
    [DllImport("winhttp.dll")] public static extern bool WinHttpCloseHandle(IntPtr h);
}
