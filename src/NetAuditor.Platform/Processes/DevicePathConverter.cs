using static NetAuditor.Platform.Interop.NativeMethods;

namespace NetAuditor.Platform.Processes;

/// <summary>
/// Converts NT device paths (\Device\HarddiskVolume3\Windows\…), as reported by the
/// Kernel-Process ETW provider, to Win32 drive paths (C:\Windows\…).
/// The drive mapping is read once and refreshed on a miss.
/// </summary>
public sealed unsafe class DevicePathConverter
{
    private Dictionary<string, string> _deviceToDrive = Load();
    private DateTime _loadedUtc = DateTime.UtcNow;

    public string Convert(string path)
    {
        ArgumentNullException.ThrowIfNull(path);
        if (!path.StartsWith(@"\Device\", StringComparison.OrdinalIgnoreCase)) return path;
        var converted = TryConvert(path);
        if (converted is null && DateTime.UtcNow - _loadedUtc > TimeSpan.FromSeconds(30))
        {
            _deviceToDrive = Load(); // a volume may have been mounted since
            _loadedUtc = DateTime.UtcNow;
            converted = TryConvert(path);
        }
        return converted ?? path; // keep the device path rather than inventing a drive letter
    }

    /// <summary>NT device path for a drive ("C:" → \Device\HarddiskVolume3), or null.</summary>
    public string? DeviceForDrive(string drive)
    {
        foreach (var (device, letter) in _deviceToDrive)
            if (string.Equals(letter, drive, StringComparison.OrdinalIgnoreCase)) return device;
        _deviceToDrive = Load();
        _loadedUtc = DateTime.UtcNow;
        foreach (var (device, letter) in _deviceToDrive)
            if (string.Equals(letter, drive, StringComparison.OrdinalIgnoreCase)) return device;
        return null;
    }

    private string? TryConvert(string path)
    {
        foreach (var (device, drive) in _deviceToDrive)
        {
            if (path.Length > device.Length && path[device.Length] == '\\' &&
                path.StartsWith(device, StringComparison.OrdinalIgnoreCase))
                return drive + path[device.Length..];
        }
        return null;
    }

    private static Dictionary<string, string> Load()
    {
        var map = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        char* buffer = stackalloc char[1024];
        foreach (var drive in Environment.GetLogicalDrives())
        {
            string letter = drive[..2]; // "C:"
            uint n = QueryDosDevice(letter, buffer, 1024);
            if (n > 0) map[new string(buffer)] = letter;
        }
        return map;
    }
}
