using System.Text.Json;
using NetAuditor.Core;

namespace NetAuditor.App.Services;

/// <summary>
/// Per-user app settings in %LOCALAPPDATA%\NetAuditor\app-settings.json. Nothing here leaves the computer.
/// A damaged file is reported and replaced by defaults, never silently half-read.
/// </summary>
public sealed class AppSettings
{
    public string Theme { get; set; } = "System";
    public bool KeepRunningInNotificationArea { get; set; } = true;
    /// <summary>One quiet notification the first time a program is seen blocked (never a prompt).</summary>
    public bool NotifyNewlyBlockedPrograms { get; set; } = true;
    public int MaxConnections { get; set; } = 50_000;
    public DateTime? LastVisitUtc { get; set; }
    /// <summary>ISO country code where map lines start; null = the Windows region setting.</summary>
    public string? HomeCountry { get; set; }

    public static string Directory => Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), ProductInfo.Name);
    private static string FilePath => Path.Combine(Directory, "app-settings.json");

    /// <summary>Set when the settings file existed but could not be read; shown once in the status bar.</summary>
    public string? LoadProblem { get; private set; }

    private static readonly JsonSerializerOptions Options = new(JsonSerializerDefaults.Web) { WriteIndented = true };

    public static AppSettings Load()
    {
        try
        {
            if (!File.Exists(FilePath)) return new AppSettings();
            var settings = JsonSerializer.Deserialize<AppSettings>(File.ReadAllText(FilePath), Options) ?? new AppSettings();
            settings.MaxConnections = Math.Clamp(settings.MaxConnections, 1000, 200_000);
            return settings;
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException or JsonException)
        {
            return new AppSettings { LoadProblem = $"Settings could not be read ({e.Message}); defaults are used." };
        }
    }

    /// <summary>Returns an error message, or null when saved.</summary>
    public string? Save()
    {
        try
        {
            System.IO.Directory.CreateDirectory(Directory);
            string temp = FilePath + ".tmp";
            File.WriteAllText(temp, JsonSerializer.Serialize(this, Options));
            File.Move(temp, FilePath, overwrite: true);
            return null;
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException)
        {
            return $"Settings could not be saved: {e.Message}";
        }
    }
}
