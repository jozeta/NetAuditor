using System.Globalization;
using Microsoft.UI.Xaml;
using NetAuditor.App.Services;
using NetAuditor.App.ViewModels;
using NetAuditor.Core;

namespace NetAuditor.App;

/// <summary>
/// The unelevated user interface. It reads the collector over the read-only pipe and contains no
/// code that changes the firewall. Command line:
///   --synthetic N   show N made-up connections instead of collector data (for list validation)
///   --language sv   show the fixed texts in Swedish for this run, whatever the setting
///   --pipe NAME     read another collector pipe (development)
/// </summary>
public partial class App : Application
{
    private MainWindow? _window;

    public App()
    {
        InitializeComponent();
        UnhandledException += (_, e) => LogError(e.Exception);
        if (Environment.GetEnvironmentVariable("NETAUDITOR_TRACE_EXCEPTIONS") == "1")
            AppDomain.CurrentDomain.FirstChanceException += (_, e) => LogError(e.Exception); // diagnostics only
    }

    /// <summary>
    /// Runs UI work started from an event handler (async void). An unexpected error is logged and
    /// shown in the status bar instead of ending the app; it is never silently dropped.
    /// </summary>
    public static async Task Guard(Func<Task> work)
    {
        ArgumentNullException.ThrowIfNull(work);
        try { await work(); }
        catch (Exception e) when (e is not OutOfMemoryException)
        {
            LogError(e);
            MainWindow.Instance?.SetStatus($"Unexpected error: {e.Message} (details in {ErrorLogPath})");
        }
    }

    public static string ErrorLogPath => Path.Combine(AppSettings.Directory, "app-errors.log");

    /// <summary>
    /// Writes an unexpected error to %LOCALAPPDATA%\NetAuditor\app-errors.log (local only, never sent).
    /// The error is not swallowed: the app still ends, but the cause is on record.
    /// </summary>
    public static void LogError(Exception? e)
    {
        try
        {
            Directory.CreateDirectory(AppSettings.Directory);
            File.AppendAllText(ErrorLogPath, $"{DateTime.UtcNow:O} {e}{Environment.NewLine}{Environment.NewLine}");
        }
        catch (IOException) { /* nothing more can be done while crashing */ }
        catch (UnauthorizedAccessException) { }
    }

    public static IAuditorData Data { get; private set; } = null!;
    public static AppSettings Settings { get; private set; } = new();
    public static KnowledgeService Knowledge { get; } = new();
    public static DetailsService Details { get; } = new();
    /// <summary>Hands reviewed change sets to RuleHelper and reads the change history.</summary>
    public static Services.ChangeService Changes { get; } = new();
    public static LocationService Locations { get; } = new();
    public static ConnectionCache Connections { get; } = new();
    /// <summary>The previous visit, read once at start so "new since your last visit" stays stable during this one.</summary>
    public static DateTime PreviousVisitUtc { get; private set; }
    public static bool IsSynthetic { get; private set; }

    protected override async void OnLaunched(LaunchActivatedEventArgs args)
    {
        var argv = Environment.GetCommandLineArgs();
        // One instance per user: two would overwrite each other's settings and plans. Test runs may stand beside it.
        if (Option(argv, "--synthetic") is null && Option(argv, "--pipe") is null && await HandOverAsync()) return;
        Settings = AppSettings.Load();
        Localization.Localizer.Load(Option(argv, "--language") ?? Settings.Language);
        PreviousVisitUtc = Settings.LastVisitUtc ?? DateTime.UtcNow.AddDays(-1);
        Knowledge.Reload();

        int synthetic = Option(argv, "--synthetic") is { } n && int.TryParse(n, NumberStyles.None, CultureInfo.InvariantCulture, out int count) ? count : 0;
        IsSynthetic = synthetic > 0;
        Data = IsSynthetic ? new SyntheticData(synthetic) : new CollectorData(Option(argv, "--pipe") ?? ProductInfo.PipeName);
        // Location data: the user's imported files, or made-up locations for synthetic data.
        if (IsSynthetic) Locations.UseSynthetic(); else Locations.Load();

        _window = new MainWindow();
        _window.Activate();
    }

    /// <summary>If the app already runs, brings its window forward and ends this process.</summary>
    private static async Task<bool> HandOverAsync()
    {
        try
        {
            var first = Microsoft.Windows.AppLifecycle.AppInstance.FindOrRegisterForKey(ProductInfo.Name + "-app");
            if (first.IsCurrent)
            {
                var queue = Microsoft.UI.Dispatching.DispatcherQueue.GetForCurrentThread();
                first.Activated += (_, _) => queue.TryEnqueue(() => MainWindow.Instance?.ShowFromTray());
                return false;
            }
            await first.RedirectActivationToAsync(Microsoft.Windows.AppLifecycle.AppInstance.GetCurrent().GetActivatedEventArgs());
            Environment.Exit(0);
            return true;
        }
        catch (System.Runtime.InteropServices.COMException e)
        {
            LogError(e); // a second window is better than none
            return false;
        }
    }

    /// <summary>Records this visit (for "new since your last visit") on exit. Synthetic runs leave it alone.</summary>
    public static void SaveVisit()
    {
        if (IsSynthetic) return;
        Settings.LastVisitUtc = DateTime.UtcNow;
        _ = Settings.Save();
    }

    private static string? Option(string[] argv, string name)
    {
        int i = Array.FindIndex(argv, a => a.Equals(name, StringComparison.OrdinalIgnoreCase));
        return i >= 0 && i + 1 < argv.Length ? argv[i + 1] : null;
    }
}
