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
    /// <summary>One quiet notification when an allowed program's file changes in a way a signed update does not.</summary>
    public bool NotifyProgramChanges { get; set; } = true;
    public DateTime? LastProgramChangeNotifiedUtc { get; set; }
    /// <summary>One quiet notification a week that the weekly summary is ready. Off unless the user turns it on.</summary>
    public bool NotifyWeeklySummary { get; set; }
    public DateTime? LastWeeklySummaryUtc { get; set; }
    /// <summary>"en" or "sv" (fixed texts only; see Localizer).</summary>
    public string Language { get; set; } = "en";
    public int MaxConnections { get; set; } = 50_000;
    public DateTime? LastVisitUtc { get; set; }
    /// <summary>ISO country code where map lines start; null = the Windows region setting.</summary>
    public string? HomeCountry { get; set; }

    public static string Directory => Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), ProductInfo.Name);
    private static string FilePath => Path.Combine(Directory, "app-settings.json");

    /// <summary>Set when the settings file existed but could not be read; shown once in the status bar.</summary>
    public string? LoadProblem { get; private set; }

    // The file is there but could not be opened: saving would replace the user's settings with defaults.
    private bool _keepFile;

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
        catch (JsonException e)
        {
            return new AppSettings { LoadProblem = $"Settings could not be read ({e.Message}); defaults are used." };
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException)
        {
            return new AppSettings { _keepFile = true, LoadProblem = $"Settings could not be opened ({e.Message}). Defaults are used, and changes are not saved until the app is started again." };
        }
    }

    /// <summary>Returns an error message, or null when saved.</summary>
    public string? Save()
    {
        if (_keepFile) return "Settings are not saved: the settings file could not be opened when the app started. Start the app again.";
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
