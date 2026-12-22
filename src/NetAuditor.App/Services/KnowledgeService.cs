using NetAuditor.Core.Views;

namespace NetAuditor.App.Services;

/// <summary>
/// Loads the knowledge file: the user's copy in %LOCALAPPDATA%\NetAuditor\knowledge.json if there is
/// one (that is the editable file), otherwise the copy shipped next to the app.
/// </summary>
public sealed class KnowledgeService
{
    public static string ShippedPath => Path.Combine(AppContext.BaseDirectory, "knowledge.json");
    public static string UserPath => Path.Combine(AppSettings.Directory, "knowledge.json");

    public KnowledgeBase Knowledge { get; private set; } = KnowledgeBase.Empty;
    public string Source { get; private set; } = "none";
    public string? Problem { get; private set; }

    public void Reload()
    {
        foreach (var path in new[] { UserPath, ShippedPath })
        {
            if (!File.Exists(path)) continue;
            try
            {
                Knowledge = KnowledgeBase.Load(File.ReadAllText(path));
                Source = path;
                Problem = null;
                return;
            }
            catch (Exception e) when (e is IOException or UnauthorizedAccessException or FormatException)
            {
                // A broken user copy is reported, and the shipped file is used instead.
                Problem = $"{path}: {e.Message}";
            }
        }
        Knowledge = KnowledgeBase.Empty;
        Source = "none";
    }

    /// <summary>Copies the shipped file to the user location (if not there yet) and returns the user path.</summary>
    public static string EnsureUserCopy()
    {
        Directory.CreateDirectory(AppSettings.Directory);
        if (!File.Exists(UserPath)) File.Copy(ShippedPath, UserPath);
        return UserPath;
    }
}
