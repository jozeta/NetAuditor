using System.Globalization;
using System.Net;

namespace NetAuditor.App.ViewModels;

/// <summary>Display formatting. Times are shown in local time; everything is stored and compared in UTC.</summary>
public static class Format
{
    public static string Bytes(long bytes)
    {
        string[] units = ["B", "KB", "MB", "GB", "TB"];
        double value = bytes;
        int unit = 0;
        while (value >= 1024 && unit < units.Length - 1) { value /= 1024; unit++; }
        return unit == 0 ? $"{bytes} B" : value.ToString(value < 10 ? "0.0" : "0", CultureInfo.CurrentCulture) + " " + units[unit];
    }

    public static string Time(DateTime utc)
    {
        var local = utc.ToLocalTime();
        return local.Date == DateTime.Today ? local.ToString("T", CultureInfo.CurrentCulture) : local.ToString("g", CultureInfo.CurrentCulture);
    }

    public static string TimeOrNever(DateTime? utc) => utc is { } t ? Time(t) : "never";

    public static string Count(long n) => n.ToString("N0", CultureInfo.CurrentCulture);

    /// <summary>Splits "1.2.3.4:443" or "[::1]:443" into address and port.</summary>
    public static (IPAddress? Address, int Port) Endpoint(string? endpoint)
    {
        if (string.IsNullOrEmpty(endpoint)) return (null, 0);
        int colon = endpoint.LastIndexOf(':');
        if (colon <= 0) return (null, 0);
        string host = endpoint[..colon].Trim('[', ']');
        int.TryParse(endpoint[(colon + 1)..], NumberStyles.None, CultureInfo.InvariantCulture, out int port);
        return (IPAddress.TryParse(host, out var a) ? a : null, port);
    }

    public static string FileName(string? path) => string.IsNullOrEmpty(path) ? "(unknown program)" : Path.GetFileName(path) is { Length: > 0 } f ? f : path;
}
