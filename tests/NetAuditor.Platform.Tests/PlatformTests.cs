using System.Diagnostics;
using System.Net;
using System.Net.Sockets;
using System.Security.Principal;
using NetAuditor.Core.Model;
using NetAuditor.Core.Processes;
using NetAuditor.Platform.Identity;
using NetAuditor.Platform.Processes;
using NetAuditor.Platform.Sockets;

namespace NetAuditor.Platform.Tests;

// Read-only integration tests against the real Windows APIs. They run unelevated and change nothing.

public class SocketTableTests
{
    [Fact]
    public void Lists_a_listener_we_open_with_our_pid()
    {
        var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        try
        {
            int port = ((IPEndPoint)listener.LocalEndpoint).Port;
            var sockets = SocketTableReader.Read();
            var mine = Assert.Single(sockets, s => s.Protocol == TransportProtocol.Tcp && s.LocalPort == port && s.TcpState == TcpSocketState.Listen);
            Assert.Equal(Environment.ProcessId, mine.Pid);
            Assert.NotNull(mine.CreatedUtc);
        }
        finally { listener.Stop(); }
    }

    [Fact]
    public void Established_connection_has_both_ends_and_correct_ports()
    {
        var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        try
        {
            int port = ((IPEndPoint)listener.LocalEndpoint).Port;
            using var client = new TcpClient();
            client.Connect(IPAddress.Loopback, port);
            using var accepted = listener.AcceptTcpClient();
            int clientPort = ((IPEndPoint)client.Client.LocalEndPoint!).Port;

            var row = Assert.Single(SocketTableReader.Read(), s => s.LocalPort == clientPort && s.RemotePort == port);
            Assert.Equal(TcpSocketState.Established, row.TcpState);
            Assert.Equal(IPAddress.Loopback, row.RemoteAddress);
        }
        finally { listener.Stop(); }
    }

    [Fact]
    public void Owner_module_names_a_service_inside_a_shared_svchost()
    {
        var services = ServiceMap.Read();
        var sockets = SocketTableReader.Read(pid => services.TryGetValue(pid, out var s) && s.Count > 1);
        // TCP 135 exists on every Windows installation. RpcEptMapper and RpcSs share its process, and which of
        // the two Windows tags the socket with differs between boots.
        var rpc = sockets.FirstOrDefault(s => s.Protocol == TransportProtocol.Tcp && s.LocalPort == 135 && s.TcpState == TcpSocketState.Listen);
        Assert.NotNull(rpc);
        var attribution = ServiceAttribution.Resolve(services.TryGetValue(rpc.Pid, out var hosted) ? hosted : [], rpc.OwnerModule);
        Assert.Equal(ServiceAttributionKind.Exact, attribution.Kind);
        Assert.Contains(attribution.Services.Single(), new[] { "RpcEptMapper", "RpcSs" });
    }
}

public class ProcessTests
{
    [Fact]
    public void Inspect_current_process()
    {
        var me = Process.GetCurrentProcess();
        var record = ProcessInspector.Inspect(me.Id, 0, startedBeforeCollector: false);
        Assert.NotNull(record);
        Assert.Equal(Environment.ProcessPath, record.ImagePath, ignoreCase: true);
        Assert.Equal(WindowsIdentity.GetCurrent().User!.Value, record.UserSid);
        Assert.True((record.Key.CreateTimeUtc - me.StartTime.ToUniversalTime()).Duration() < TimeSpan.FromSeconds(1));
    }

    [Fact]
    public void Snapshot_contains_current_process_with_parent()
    {
        var me = Assert.Single(ProcessInspector.Snapshot(), p => p.Pid == Environment.ProcessId);
        Assert.NotEqual(0, me.ParentPid);
    }

    [Fact]
    public void Service_map_contains_EventLog() =>
        Assert.Contains(ServiceMap.Read().Values, list => list.Contains("EventLog", StringComparer.OrdinalIgnoreCase));

    [Fact]
    public unsafe void Device_paths_convert_to_drive_letters()
    {
        string windows = Environment.GetFolderPath(Environment.SpecialFolder.Windows); // C:\WINDOWS
        string drive = windows[..2];
        char* buffer = stackalloc char[512];
        uint n = NativeDosDevice.QueryDosDevice(drive, buffer, 512);
        Assert.True(n > 0);
        string device = new(buffer);
        Assert.Equal(windows + @"\notepad.exe", new DevicePathConverter().Convert(device + windows[2..] + @"\notepad.exe"), ignoreCase: true);
        Assert.Equal(@"C:\already\win32.exe", new DevicePathConverter().Convert(@"C:\already\win32.exe"));
    }
}

public class FileIdentityTests
{
    private static readonly string Cmd = Path.Combine(Environment.SystemDirectory, "cmd.exe");

    [Fact]
    public void Windows_binary_is_valid_and_published_by_Microsoft()
    {
        var id = new FileIdentityReader().Read(Cmd, cancellation: TestContext.Current.CancellationToken)!;
        Assert.Equal(SignatureStatus.Valid, id.Signature);
        Assert.Contains("Microsoft", id.Publisher, StringComparison.OrdinalIgnoreCase);
        Assert.Equal(64, id.Sha256!.Length);
        Assert.False(string.IsNullOrEmpty(id.FileVersion));
    }

    [Fact]
    public void Unsigned_file_is_reported_as_not_signed()
    {
        string path = Path.Combine(Path.GetTempPath(), $"na-unsigned-{Guid.NewGuid():N}.exe");
        File.WriteAllBytes(path, new byte[4096]);
        try
        {
            var id = new FileIdentityReader().Read(path, cancellation: TestContext.Current.CancellationToken)!;
            Assert.Equal(SignatureStatus.NotSigned, id.Signature);
            Assert.Null(id.Publisher);
        }
        finally { File.Delete(path); }
    }

    [Fact]
    public void Modified_signed_file_is_invalid()
    {
        // dotnet.exe carries an embedded Authenticode signature; flip one byte inside the signed area.
        string source = Environment.ProcessPath!.EndsWith("dotnet.exe", StringComparison.OrdinalIgnoreCase)
            ? Environment.ProcessPath
            : Path.Combine(Path.GetDirectoryName(typeof(object).Assembly.Location)!, "..", "..", "..", "dotnet.exe");
        source = Path.GetFullPath(source);
        Assert.True(File.Exists(source), $"expected a signed dotnet.exe at {source}");
        Assert.Equal(SignatureStatus.Valid, new FileIdentityReader().Read(source, cancellation: TestContext.Current.CancellationToken)!.Signature);

        string copy = Path.Combine(Path.GetTempPath(), $"na-tampered-{Guid.NewGuid():N}.exe");
        var bytes = File.ReadAllBytes(source);
        bytes[bytes.Length / 4] ^= 0xFF;
        File.WriteAllBytes(copy, bytes);
        try
        {
            var id = new FileIdentityReader().Read(copy, cancellation: TestContext.Current.CancellationToken)!;
            Assert.Equal(SignatureStatus.Invalid, id.Signature);
            Assert.Contains("BAD_DIGEST", id.SignatureDetail, StringComparison.Ordinal);
        }
        finally { File.Delete(copy); }
    }

    [Fact]
    public void Unsigned_PE_executable_is_reported_as_not_signed()
    {
        // The test host apphost is a real PE built locally and never signed.
        string host = Path.Combine(AppContext.BaseDirectory, "NetAuditor.Platform.Tests.exe");
        Assert.True(File.Exists(host));
        Assert.Equal(SignatureStatus.NotSigned, new FileIdentityReader().Read(host, cancellation: TestContext.Current.CancellationToken)!.Signature);
    }

    [Fact]
    public void Network_path_is_never_opened()
    {
        // Opening a UNC path as SYSTEM would authenticate the computer account to that server.
        var id = new FileIdentityReader().Read(@"\\192.0.2.1\share\app.exe", cancellation: TestContext.Current.CancellationToken)!;
        Assert.Equal(SignatureStatus.NotChecked, id.Signature);
        Assert.Null(id.Sha256);
        Assert.Contains("network", id.SignatureDetail, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public void Path_through_a_junction_is_not_opened()
    {
        string root = Path.Combine(Path.GetTempPath(), "na-junction-" + Guid.NewGuid().ToString("N"));
        string target = Path.Combine(root, "target"), link = Path.Combine(root, "link");
        Directory.CreateDirectory(target);
        File.Copy(Path.Combine(Environment.SystemDirectory, "cmd.exe"), Path.Combine(target, "x.exe"));
        try
        {
            // Junctions need no special privilege, unlike symbolic links.
            var psi = new ProcessStartInfo(Path.Combine(Environment.SystemDirectory, "cmd.exe"), $"/c mklink /J \"{link}\" \"{target}\"")
            { UseShellExecute = false, CreateNoWindow = true, WorkingDirectory = Environment.SystemDirectory, RedirectStandardOutput = true };
            using (var p = Process.Start(psi)!) p.WaitForExit();
            Assert.True(Directory.Exists(link));
            var id = new FileIdentityReader().Read(Path.Combine(link, "x.exe"), cancellation: TestContext.Current.CancellationToken)!;
            Assert.Equal(SignatureStatus.NotChecked, id.Signature);
            Assert.Contains("link", id.SignatureDetail, StringComparison.OrdinalIgnoreCase);
        }
        finally
        {
            if (Directory.Exists(link)) Directory.Delete(link); // removes the junction, not the target
            Directory.Delete(root, recursive: true);
        }
    }

    [Fact]
    public void Replaced_binary_at_the_same_path_gets_a_new_identity()
    {
        string path = Path.Combine(Path.GetTempPath(), $"na-replace-{Guid.NewGuid():N}.exe");
        var reader = new FileIdentityReader();
        try
        {
            File.Copy(Path.Combine(Environment.SystemDirectory, "cmd.exe"), path);
            var first = reader.Read(path, cancellation: TestContext.Current.CancellationToken)!;
            var stamp = File.GetLastWriteTimeUtc(path);
            var bytes = File.ReadAllBytes(path);
            bytes[bytes.Length / 2] ^= 0xFF; // same size, same timestamp: only the content differs
            File.WriteAllBytes(path, bytes);
            File.SetLastWriteTimeUtc(path, stamp);
            var second = reader.Read(path, cancellation: TestContext.Current.CancellationToken)!;
            Assert.NotEqual(first.Sha256, second.Sha256);
        }
        finally { File.Delete(path); }
    }

    [Fact]
    public void File_open_for_writing_is_hashed_but_never_reported_valid()
    {
        string path = Path.Combine(Path.GetTempPath(), $"na-writing-{Guid.NewGuid():N}.exe");
        File.Copy(Path.Combine(Environment.SystemDirectory, "cmd.exe"), path);
        try
        {
            using (var writer = new FileStream(path, FileMode.Open, FileAccess.ReadWrite, FileShare.ReadWrite | FileShare.Delete))
            {
                var id = new FileIdentityReader().Read(path, cancellation: TestContext.Current.CancellationToken)!;
                Assert.Equal(SignatureStatus.Error, id.Signature);
                Assert.NotNull(id.Sha256);
            }
        }
        finally { File.Delete(path); }
    }

    [Fact]
    public void Path_match_is_checked_only_for_the_same_process_instance()
    {
        using var me = Process.GetCurrentProcess();
        var start = me.StartTime.ToUniversalTime();
        var tolerance = TimeSpan.FromMilliseconds(50);
        string image = ProcessInspector.ImagePathIfSameInstance(me.Id, start, tolerance)!;
        Assert.Equal(Environment.ProcessPath, image, ignoreCase: true);
        Assert.Null(ProcessInspector.ImagePathIfSameInstance(me.Id, start.AddSeconds(-10), tolerance)); // a reused PID

        var id = new FileIdentityReader().Read(image, pinned => string.Equals(pinned, image, StringComparison.OrdinalIgnoreCase), TestContext.Current.CancellationToken)!;
        Assert.True(id.PathMatchesRunningProcess);
    }

    [Fact]
    public void A_file_above_the_size_limit_is_reported_as_not_checked()
    {
        string path = Path.Combine(Path.GetTempPath(), "na-size-" + Guid.NewGuid().ToString("N") + ".exe");
        File.WriteAllBytes(path, new byte[2 * 1024 * 1024]);
        try
        {
            var small = new FileIdentityReader { MaxFileBytes = 1024 * 1024 }.Read(path, cancellation: TestContext.Current.CancellationToken)!;
            Assert.True(string.IsNullOrEmpty(small.Sha256));
            Assert.Contains("larger than 1 MB", small.SignatureDetail, StringComparison.Ordinal);
            Assert.NotEqual(SignatureStatus.Valid, small.Signature);
        }
        finally { File.Delete(path); }
    }

    [Fact]
    public void Missing_file_returns_null() => Assert.Null(new FileIdentityReader().Read(@"C:\does\not\exist.exe", cancellation: TestContext.Current.CancellationToken));
}

internal static unsafe partial class NativeDosDevice
{
    [System.Runtime.InteropServices.LibraryImport("kernel32.dll", EntryPoint = "QueryDosDeviceW", StringMarshalling = System.Runtime.InteropServices.StringMarshalling.Utf16)]
    public static partial uint QueryDosDevice(string deviceName, char* targetPath, int max);
}

