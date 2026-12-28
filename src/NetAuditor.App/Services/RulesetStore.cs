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
        var updated = change(Load());
        Save(updated);
        return updated;
    }

    // A damaged file is found once, by whichever page reads first. The report waits for a page that shows it.
    private static string? _unreported;

    /// <summary>As <see cref="Load(out string?)"/>, for a caller that cannot show a problem.</summary>
    public static RulesetProject Load() => Read(ref _unreported);

    public static RulesetProject Load(out string? problem)
    {
        var project = Read(ref _unreported);
        (problem, _unreported) = (_unreported, null);
        return project;
    }

    /// <summary>The saved project, or a new one. A damaged file is kept aside and reported, never silently replaced.</summary>
    /// <exception cref="IOException">The file exists but cannot be read now (for example open in another program). Nothing may be saved then.</exception>
    private static RulesetProject Read(ref string? problem)
    {
        if (App.IsSynthetic) return _synthetic ?? new RulesetProject { CreatedUtc = DateTime.UtcNow };
        if (!File.Exists(FilePath)) return new RulesetProject { CreatedUtc = DateTime.UtcNow };
        try
        {
            if (new FileInfo(FilePath).Length > RulesetProject.MaxBytes) throw new InvalidDataException("The ruleset project is too large.");
            return RulesetProject.Parse(File.ReadAllText(FilePath));
        }
        catch (InvalidDataException e)
        {
            string aside = FilePath + ".damaged-" + DateTime.Now.ToString("yyyyMMdd-HHmmss", System.Globalization.CultureInfo.InvariantCulture);
            // If it cannot be moved the error goes to the caller: the file must not be overwritten.
            File.Move(FilePath, aside);
            problem = $"The saved ruleset project could not be read ({e.Message}). It was kept as {aside}; a new project was started.";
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
