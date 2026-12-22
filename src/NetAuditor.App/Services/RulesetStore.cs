using NetAuditor.Core;
using NetAuditor.Core.Ruleset;

namespace NetAuditor.App.Services;

/// <summary>
/// Keeps the ruleset project between sessions in the user's local application data (the workflow can pause for
/// weeks). It holds decisions and selections only; nothing in it changes the firewall.
/// </summary>
public static class RulesetStore
{
    public static string FilePath =>
        Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), ProductInfo.Name, "ruleset.json");

    // Synthetic data keeps the project in memory only, so it never touches the real file.
    private static RulesetProject? _synthetic;

    /// <summary>Loads the current project, applies <paramref name="change"/> and saves it: pages never overwrite each other's parts.</summary>
    public static RulesetProject Update(Func<RulesetProject, RulesetProject> change)
    {
        ArgumentNullException.ThrowIfNull(change);
        var updated = change(Load(out _));
        Save(updated);
        return updated;
    }

    /// <summary>The saved project, or a new one. A damaged file is kept aside and reported, never silently replaced.</summary>
    public static RulesetProject Load(out string? problem)
    {
        problem = null;
        if (App.IsSynthetic) return _synthetic ?? new RulesetProject { CreatedUtc = DateTime.UtcNow };
        if (!File.Exists(FilePath)) return new RulesetProject { CreatedUtc = DateTime.UtcNow };
        try
        {
            if (new FileInfo(FilePath).Length > RulesetProject.MaxBytes) throw new InvalidDataException("The ruleset project is too large.");
            return RulesetProject.Parse(File.ReadAllText(FilePath));
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException or InvalidDataException)
        {
            string aside = FilePath + ".damaged-" + DateTime.Now.ToString("yyyyMMdd-HHmmss", System.Globalization.CultureInfo.InvariantCulture);
            try { File.Move(FilePath, aside); problem = $"The saved ruleset project could not be read ({e.Message}). It was kept as {aside}; a new project was started."; }
            catch (Exception m) when (m is IOException or UnauthorizedAccessException) { problem = $"The saved ruleset project could not be read: {e.Message}"; }
            return new RulesetProject { CreatedUtc = DateTime.UtcNow };
        }
    }

    /// <summary>Saves atomically. Synthetic data is never saved over the real project.</summary>
    public static void Save(RulesetProject project)
    {
        ArgumentNullException.ThrowIfNull(project);
        if (App.IsSynthetic) { _synthetic = project; return; }
        Directory.CreateDirectory(Path.GetDirectoryName(FilePath)!);
        string temp = FilePath + ".tmp";
        File.WriteAllText(temp, project.ToJson(), new System.Text.UTF8Encoding(false));
        File.Move(temp, FilePath, overwrite: true);
    }
}
