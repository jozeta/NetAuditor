using NetAuditor.Core;
using NetAuditor.Core.Builder;

namespace NetAuditor.App.Services;

/// <summary>
/// Keeps the rules-builder plan between sessions in the user's local application data. It holds the user's
/// planned rules only; nothing in it changes the firewall. Synthetic data keeps its plan in memory.
/// </summary>
public static class BuilderStore
{
    private const long MaxBytes = 4 * 1024 * 1024;

    public static string FilePath =>
        Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), ProductInfo.Name, "rules-builder.json");

    private static BuilderPlan? _synthetic;

    /// <summary>The saved plan, or an empty one. A damaged file is kept aside and reported, never silently replaced.</summary>
    /// <exception cref="IOException">The file exists but cannot be read now (for example open in another program). Nothing may be saved then.</exception>
    public static BuilderPlan Load(out string? problem)
    {
        problem = null;
        if (App.IsSynthetic) return _synthetic ?? new BuilderPlan();
        if (!File.Exists(FilePath)) return new BuilderPlan();
        try
        {
            if (new FileInfo(FilePath).Length > MaxBytes) throw new InvalidDataException("The saved plan is too large.");
            return BuilderPlanner.ParsePlan(File.ReadAllText(FilePath));
        }
        catch (InvalidDataException e)
        {
            string aside = FilePath + ".damaged-" + DateTime.Now.ToString("yyyyMMdd-HHmmss", System.Globalization.CultureInfo.InvariantCulture);
            // If it cannot be moved the error goes to the caller: the file must not be overwritten.
            File.Move(FilePath, aside);
            problem = $"The saved rules-builder plan could not be read ({e.Message}). It was kept as {aside}; a new plan was started.";
            return new BuilderPlan();
        }
    }

    /// <summary>Saves atomically. Synthetic data is never saved over the real plan.</summary>
    public static void Save(BuilderPlan plan)
    {
        ArgumentNullException.ThrowIfNull(plan);
        if (App.IsSynthetic) { _synthetic = plan; return; }
        Directory.CreateDirectory(Path.GetDirectoryName(FilePath)!);
        string temp = FilePath + ".tmp";
        File.WriteAllText(temp, BuilderPlanner.PlanToJson(plan), new System.Text.UTF8Encoding(false));
        File.Move(temp, FilePath, overwrite: true);
    }
}
