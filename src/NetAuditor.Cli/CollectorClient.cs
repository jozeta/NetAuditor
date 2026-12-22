using System.IO.Pipes;
using System.Security.Principal;
using System.Text.Json;
using NetAuditor.Core;
using NetAuditor.Core.Pipe;
using NetAuditor.Platform.Processes;

namespace NetAuditor.Cli;

/// <summary>Client for the collector's read-only pipe.</summary>
internal sealed partial class CollectorClient : IDisposable
{
    private const string ExpectedServerImage = "NetAuditor.Collector.exe";
    private readonly NamedPipeClientStream _pipe;

    private CollectorClient(NamedPipeClientStream pipe) => _pipe = pipe;

    public static CollectorClient Connect(string pipeName, TimeSpan timeout)
    {
        // Request only read/write-data rights (the server grants no more) and allow the server to
        // identify, never impersonate, the caller.
        var pipe = new NamedPipeClientStream(".", pipeName,
            PipeAccessRights.ReadData | PipeAccessRights.WriteData | PipeAccessRights.ReadAttributes | PipeAccessRights.Synchronize,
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
    /// Refuses to talk to a pipe server that is not the collector executable. If the collector is
    /// not running, another local process could create a pipe with the same name and feed false data.
    /// </summary>
    private static void VerifyServer(NamedPipeClientStream pipe)
    {
        if (!NativePipe.GetNamedPipeServerProcessId(pipe.SafePipeHandle.DangerousGetHandle(), out int serverPid))
            throw new IOException("Could not identify the pipe server process.");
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

    private static partial class NativePipe
    {
        [System.Runtime.InteropServices.LibraryImport("kernel32.dll", SetLastError = true)]
        [return: System.Runtime.InteropServices.MarshalAs(System.Runtime.InteropServices.UnmanagedType.Bool)]
        public static partial bool GetNamedPipeServerProcessId(nint pipe, out int serverProcessId);
    }
}

