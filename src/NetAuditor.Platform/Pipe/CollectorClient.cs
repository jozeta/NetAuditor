using System.IO.Pipes;
using System.Security.Principal;
using System.Text.Json;
using NetAuditor.Core;
using NetAuditor.Core.Pipe;
using NetAuditor.Platform.Processes;

namespace NetAuditor.Platform.Pipe;

/// <summary>Client for the collector's read-only pipe.</summary>
public sealed partial class CollectorClient : IDisposable
{
    private const string ExpectedServerImage = ProductInfo.Name + ".Collector.exe";
    private readonly NamedPipeClientStream _pipe;

    private CollectorClient(NamedPipeClientStream pipe) => _pipe = pipe;

    public static CollectorClient Connect(string pipeName, TimeSpan timeout)
    {
        // Request only read/write-data rights (the server grants no more) and allow the server to
        // identify, never impersonate, the caller.
        var pipe = new NamedPipeClientStream(".", pipeName,
            PipeAccessRights.ReadData | PipeAccessRights.WriteData | PipeAccessRights.ReadAttributes | PipeAccessRights.ReadPermissions | PipeAccessRights.Synchronize,
            PipeOptions.Asynchronous, TokenImpersonationLevel.Identification, HandleInheritability.None);
        try
        {
            pipe.Connect((int)timeout.TotalMilliseconds);
            VerifyServer(pipe);
            return new CollectorClient(pipe);
        }
        catch
        {
            pipe.Dispose();
            throw;
        }
    }

    /// <summary>
    /// Refuses to talk to a pipe server that is not the collector. If the collector is not running,
    /// another local process could create a pipe with the same name and feed false data.
    /// The decisive check is the pipe's owner: a pipe created by SYSTEM or an elevated administrator
    /// is owned by SYSTEM or Administrators, which a standard user cannot forge. The server process
    /// is checked as well, to catch an unrelated elevated program: it must be the process the Service
    /// Control Manager reports for the collector service (any user may ask), or, for a collector run in
    /// a console during development, a process whose image is the collector. A standard user may not
    /// open a SYSTEM service's process, so the image alone cannot be read for the installed service.
    /// </summary>
    private static void VerifyServer(NamedPipeClientStream pipe)
    {
        var owner = pipe.GetAccessControl().GetOwner(typeof(SecurityIdentifier)) as SecurityIdentifier;
        if (owner is null || !(owner.IsWellKnown(WellKnownSidType.LocalSystemSid) || owner.IsWellKnown(WellKnownSidType.BuiltinAdministratorsSid)))
            throw new IOException($"The pipe is owned by {owner?.Value ?? "unknown"}, not by SYSTEM or Administrators; refusing to use it.");

        if (!NativePipe.GetNamedPipeServerProcessId(pipe.SafePipeHandle.DangerousGetHandle(), out int serverPid))
            throw new IOException("Could not identify the pipe server process.");
        if (ServiceControl.ProcessId(ProductInfo.CollectorServiceName) == serverPid) return;
        string? image = ProcessInspector.ImagePath(serverPid);
        if (image is null || !string.Equals(Path.GetFileName(image), ExpectedServerImage, StringComparison.OrdinalIgnoreCase))
            throw new IOException($"The pipe is served by an unexpected process ({image ?? $"pid {serverPid}"}); refusing to use it.");
    }

    public async Task<JsonElement> QueryAsync(string verb, Dictionary<string, string> args, CancellationToken ct)
    {
        var request = JsonSerializer.SerializeToUtf8Bytes(new PipeRequest(ProductInfo.PipeProtocolVersion, verb, args), PipeJson.Options);
        await PipeFraming.WriteAsync(_pipe, request, PipeFraming.MaxRequestBytes, ct);
        var raw = await PipeFraming.ReadAsync(_pipe, PipeFraming.MaxResponseBytes, ct)
                  ?? throw new IOException("The collector closed the connection.");
        var response = JsonSerializer.Deserialize<PipeResponse>(raw, PipeJson.Options)
                       ?? throw new IOException("Empty response.");
        if (!response.Ok) throw new InvalidOperationException(response.Error ?? "The collector returned an error.");
        return response.Data ?? default;
    }

    public void Dispose() => _pipe.Dispose();

    /// <summary>Asks the Service Control Manager which process runs a service, with query-status rights only.</summary>
    internal static partial class ServiceControl
    {
        private const uint ScManagerConnect = 0x0001;
        private const uint ServiceQueryStatus = 0x0004;
        private const int ScStatusProcessInfo = 0;
        private const uint ServiceRunning = 4;

        /// <summary>The process ID of the running service, or null if it is not installed, not running, or cannot be queried.</summary>
        public static int? ProcessId(string serviceName)
        {
            nint manager = OpenSCManagerW(null, null, ScManagerConnect);
            if (manager == 0) return null;
            try
            {
                nint service = OpenServiceW(manager, serviceName, ServiceQueryStatus);
                if (service == 0) return null;
                try
                {
                    if (!QueryServiceStatusEx(service, ScStatusProcessInfo, out var status, (uint)System.Runtime.InteropServices.Marshal.SizeOf<ServiceStatusProcess>(), out _)) return null;
                    return status.CurrentState == ServiceRunning && status.ProcessId != 0 ? (int)status.ProcessId : null;
                }
                finally { CloseServiceHandle(service); }
            }
            finally { CloseServiceHandle(manager); }
        }

        [System.Runtime.InteropServices.StructLayout(System.Runtime.InteropServices.LayoutKind.Sequential)]
        private struct ServiceStatusProcess
        {
            public uint ServiceType, CurrentState, ControlsAccepted, Win32ExitCode, ServiceSpecificExitCode, CheckPoint, WaitHint, ProcessId, ServiceFlags;
        }

        [System.Runtime.InteropServices.LibraryImport("advapi32.dll", SetLastError = true, StringMarshalling = System.Runtime.InteropServices.StringMarshalling.Utf16)]
        private static partial nint OpenSCManagerW(string? machineName, string? databaseName, uint desiredAccess);

        [System.Runtime.InteropServices.LibraryImport("advapi32.dll", SetLastError = true, StringMarshalling = System.Runtime.InteropServices.StringMarshalling.Utf16)]
        private static partial nint OpenServiceW(nint manager, string serviceName, uint desiredAccess);

        [System.Runtime.InteropServices.LibraryImport("advapi32.dll", SetLastError = true)]
        [return: System.Runtime.InteropServices.MarshalAs(System.Runtime.InteropServices.UnmanagedType.Bool)]
        private static partial bool QueryServiceStatusEx(nint service, int infoLevel, out ServiceStatusProcess buffer, uint bufferSize, out uint bytesNeeded);

        [System.Runtime.InteropServices.LibraryImport("advapi32.dll", SetLastError = true)]
        [return: System.Runtime.InteropServices.MarshalAs(System.Runtime.InteropServices.UnmanagedType.Bool)]
        private static partial bool CloseServiceHandle(nint handle);
    }

    private static partial class NativePipe
    {
        [System.Runtime.InteropServices.LibraryImport("kernel32.dll", SetLastError = true)]
        [return: System.Runtime.InteropServices.MarshalAs(System.Runtime.InteropServices.UnmanagedType.Bool)]
        public static partial bool GetNamedPipeServerProcessId(nint pipe, out int serverProcessId);
    }
}

