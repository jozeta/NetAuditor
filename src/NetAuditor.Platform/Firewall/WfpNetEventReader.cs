using System.Buffers.Binary;
using System.Collections.Immutable;
using System.ComponentModel;
using System.Net;
using System.Runtime.InteropServices;
using NetAuditor.Core.Usage;
using NetAuditor.Platform.Processes;

namespace NetAuditor.Platform.Firewall;

/// <summary>
/// Reads WFP classify-drop net events, which Windows collects by default, through the read-only
/// enumeration API (<c>FwpmNetEventEnum0</c>). Nothing here changes the engine options: collection
/// of allow events stays off (see docs/phase0-feasibility.md §3).
/// The drop's filter ID is resolved to the filter's display name and provider immediately, because
/// filter IDs change; only the name is stored. Needs administrator rights.
/// </summary>
public sealed unsafe partial class WfpNetEventReader : IDisposable
{
    private nint _engine;
    private readonly DevicePathConverter _paths = new();
    private readonly Dictionary<ushort, string?> _layers = [];
    private readonly Dictionary<Guid, string?> _providers = [];

    /// <exception cref="Win32Exception">The engine could not be opened (e.g. access denied when not elevated).</exception>
    public WfpNetEventReader()
    {
        nint handle;
        uint rc = FwpmEngineOpen0(null, RPC_C_AUTHN_WINNT, null, null, &handle);
        if (rc != 0) throw new Win32Exception((int)rc, $"FwpmEngineOpen0 failed (0x{rc:X8}).");
        _engine = handle;
    }

    /// <summary>Drop events with a time stamp in (<paramref name="afterUtc"/>, <paramref name="untilUtc"/>].</summary>
    public IReadOnlyList<BlockedEvent> ReadDrops(DateTime afterUtc, DateTime untilUtc, int max = 10_000)
    {
        ObjectDisposedException.ThrowIf(_engine == 0, this);
        var template = new FWPM_NET_EVENT_ENUM_TEMPLATE0
        {
            startTime = afterUtc.AddTicks(1).ToFileTimeUtc(),
            endTime = untilUtc.ToFileTimeUtc(),
        };
        nint enumHandle;
        uint rc = FwpmNetEventCreateEnumHandle0(_engine, &template, &enumHandle);
        if (rc != 0) throw new Win32Exception((int)rc, $"FwpmNetEventCreateEnumHandle0 failed (0x{rc:X8}).");
        var result = new List<BlockedEvent>();
        try
        {
            while (result.Count < max)
            {
                FWPM_NET_EVENT0** entries;
                uint count;
                rc = FwpmNetEventEnum0(_engine, enumHandle, 500, &entries, &count);
                if (rc != 0) throw new Win32Exception((int)rc, $"FwpmNetEventEnum0 failed (0x{rc:X8}).");
                try
                {
                    for (uint i = 0; i < count; i++)
                        if (Decode(entries[i]) is { } e) result.Add(e);
                }
                finally { FwpmFreeMemory0((void**)&entries); }
                if (count < 500) break;
            }
        }
        finally { _ = FwpmNetEventDestroyEnumHandle0(_engine, enumHandle); }
        return result;
    }

    private BlockedEvent? Decode(FWPM_NET_EVENT0* e)
    {
        if (e->type != FWPM_NET_EVENT_TYPE_CLASSIFY_DROP || e->classifyDrop is null) return null;
        FWPM_NET_EVENT_HEADER0* h = &e->header; // unmanaged memory: no pinning needed
        bool v6 = (h->flags & FLAG_IP_VERSION_SET) != 0 && h->ipVersion == 1;
        string? name = null, provider = null;
        FWPM_FILTER0* filter;
        if (FwpmFilterGetById0(_engine, e->classifyDrop->filterId, &filter) == 0)
        {
            try
            {
                name = Str(filter->displayName);
                if (filter->providerKey is not null) provider = Provider(*filter->providerKey);
            }
            finally { FwpmFreeMemory0((void**)&filter); }
        }
        string? layer = Layer(e->classifyDrop->layerId);
        return new BlockedEvent
        {
            TimeUtc = DateTime.FromFileTimeUtc(h->timeStamp),
            Source = BlockSource.WfpNetEvent,
            Direction = BlockAttributor.DirectionFromLayer(layer),
            Protocol = (h->flags & FLAG_IP_PROTOCOL_SET) != 0 ? h->ipProtocol : null,
            LocalAddress = (h->flags & FLAG_LOCAL_ADDR_SET) != 0 ? Address(h->localAddr, v6) : null,
            RemoteAddress = (h->flags & FLAG_REMOTE_ADDR_SET) != 0 ? Address(h->remoteAddr, v6) : null,
            LocalPort = (h->flags & FLAG_LOCAL_PORT_SET) != 0 ? h->localPort : null,
            RemotePort = (h->flags & FLAG_REMOTE_PORT_SET) != 0 ? h->remotePort : null,
            AppPath = (h->flags & FLAG_APP_ID_SET) != 0 ? AppPath(h->appIdSize, h->appIdData) : null,
            UserSid = (h->flags & FLAG_USER_ID_SET) != 0 && h->userId != 0 ? Sid(h->userId) : null,
            FilterName = name,
            FilterProvider = provider,
            Layer = layer,
        };
    }

    /// <summary>IPv4 addresses in net events are in host byte order.</summary>
    private static IPAddress Address(byte* bytes16, bool v6) => v6
        ? new IPAddress(new ReadOnlySpan<byte>(bytes16, 16))
        : new IPAddress(BinaryPrimitives.ReverseEndianness(*(uint*)bytes16) & 0xFFFFFFFFL);

    private string? AppPath(uint size, byte* data)
    {
        if (data is null || size < 2) return null;
        var text = new string((char*)data, 0, (int)(size / 2)).TrimEnd('\0');
        return text.Length == 0 ? null : _paths.Convert(text);
    }

    private static string? Sid(nint sid)
    {
        try { return new System.Security.Principal.SecurityIdentifier(sid).Value; }
        catch (ArgumentException) { return null; }
    }

    private string? Layer(ushort id)
    {
        if (_layers.TryGetValue(id, out var cached)) return cached;
        string? name = null;
        FWPM_LAYER0* layer;
        if (FwpmLayerGetById0(_engine, id, &layer) == 0)
        {
            try { name = Str(layer->displayName); }
            finally { FwpmFreeMemory0((void**)&layer); }
        }
        return _layers[id] = name;
    }

    private string? Provider(Guid key)
    {
        if (_providers.TryGetValue(key, out var cached)) return cached;
        string? name = null;
        FWPM_PROVIDER0* p;
        if (FwpmProviderGetByKey0(_engine, &key, &p) == 0)
        {
            try { name = Str(p->displayName); }
            finally { FwpmFreeMemory0((void**)&p); }
        }
        return _providers[key] = name;
    }

    private static string? Str(char* p) => p is null ? null : new string(p);

    public void Dispose()
    {
        if (_engine != 0) { _ = FwpmEngineClose0(_engine); _engine = 0; }
    }

    // ---- interop (fwpuclnt.dll, read-only functions only) ----------------------------------

    private const uint RPC_C_AUTHN_WINNT = 10;
    private const int FWPM_NET_EVENT_TYPE_CLASSIFY_DROP = 3;
    private const uint FLAG_IP_PROTOCOL_SET = 0x1, FLAG_LOCAL_ADDR_SET = 0x2, FLAG_REMOTE_ADDR_SET = 0x4, FLAG_LOCAL_PORT_SET = 0x8,
        FLAG_REMOTE_PORT_SET = 0x10, FLAG_APP_ID_SET = 0x20, FLAG_USER_ID_SET = 0x40, FLAG_IP_VERSION_SET = 0x100;

    [StructLayout(LayoutKind.Sequential)]
    private struct FWPM_NET_EVENT_ENUM_TEMPLATE0
    {
        public long startTime;   // FILETIME
        public long endTime;     // FILETIME
        public uint numFilterConditions;
        public void* filterCondition;
    }

    // FWPM_NET_EVENT_HEADER0 (x64 and ARM64 layout: 88 bytes).
    [StructLayout(LayoutKind.Explicit, Size = 88)]
    private struct FWPM_NET_EVENT_HEADER0
    {
        [FieldOffset(0)] public long timeStamp;
        [FieldOffset(8)] public uint flags;
        [FieldOffset(12)] public int ipVersion;
        [FieldOffset(16)] public byte ipProtocol;
        [FieldOffset(20)] public fixed byte localAddr[16];
        [FieldOffset(36)] public fixed byte remoteAddr[16];
        [FieldOffset(52)] public ushort localPort;
        [FieldOffset(54)] public ushort remotePort;
        [FieldOffset(56)] public uint scopeId;
        [FieldOffset(64)] public uint appIdSize;
        [FieldOffset(72)] public byte* appIdData;
        [FieldOffset(80)] public nint userId;
    }

    [StructLayout(LayoutKind.Explicit, Size = 104)]
    private struct FWPM_NET_EVENT0
    {
        [FieldOffset(0)] public FWPM_NET_EVENT_HEADER0 header;
        [FieldOffset(88)] public int type;
        [FieldOffset(96)] public FWPM_NET_EVENT_CLASSIFY_DROP0* classifyDrop;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct FWPM_NET_EVENT_CLASSIFY_DROP0
    {
        public ulong filterId;
        public ushort layerId;
    }

    // Only the leading fields that are read are declared.
    [StructLayout(LayoutKind.Explicit)]
    private struct FWPM_FILTER0
    {
        [FieldOffset(16)] public char* displayName;
        [FieldOffset(40)] public Guid* providerKey;
    }

    [StructLayout(LayoutKind.Explicit)]
    private struct FWPM_LAYER0 { [FieldOffset(16)] public char* displayName; }

    [StructLayout(LayoutKind.Explicit)]
    private struct FWPM_PROVIDER0 { [FieldOffset(16)] public char* displayName; }

    [LibraryImport("fwpuclnt.dll", StringMarshalling = StringMarshalling.Utf16)]
    private static partial uint FwpmEngineOpen0(string? serverName, uint authnService, void* authIdentity, void* session, nint* engineHandle);

    [LibraryImport("fwpuclnt.dll")] private static partial uint FwpmEngineClose0(nint engineHandle);
    [LibraryImport("fwpuclnt.dll")] private static partial uint FwpmNetEventCreateEnumHandle0(nint engine, FWPM_NET_EVENT_ENUM_TEMPLATE0* template, nint* enumHandle);
    [LibraryImport("fwpuclnt.dll")] private static partial uint FwpmNetEventEnum0(nint engine, nint enumHandle, uint requested, FWPM_NET_EVENT0*** entries, uint* returned);
    [LibraryImport("fwpuclnt.dll")] private static partial uint FwpmNetEventDestroyEnumHandle0(nint engine, nint enumHandle);
    [LibraryImport("fwpuclnt.dll")] private static partial uint FwpmFilterGetById0(nint engine, ulong id, FWPM_FILTER0** filter);
    [LibraryImport("fwpuclnt.dll")] private static partial uint FwpmLayerGetById0(nint engine, ushort id, FWPM_LAYER0** layer);
    [LibraryImport("fwpuclnt.dll")] private static partial uint FwpmProviderGetByKey0(nint engine, Guid* key, FWPM_PROVIDER0** provider);
    [LibraryImport("fwpuclnt.dll")] private static partial void FwpmFreeMemory0(void** p);
}
