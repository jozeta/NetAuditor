using System.Diagnostics;
using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;
using NetAuditor.App.Services;
using NetAuditor.App.ViewModels;
using NetAuditor.Core;

namespace NetAuditor.App.Pages;

public sealed partial class SettingsPage : Page, IAppPage
{
    private bool _ready;

    public SettingsPage()
    {
        InitializeComponent();
        Localization.Localizer.Apply(Content);
        ThemeButtons.SelectedIndex = App.Settings.Theme switch { "Light" => 1, "Dark" => 2, _ => 0 };
        TrayToggle.IsOn = App.Settings.KeepRunningInNotificationArea;
        LanguageBox.SelectedIndex = App.Settings.Language == "sv" ? 1 : 0;
        ProgramChangeToggle.IsOn = App.Settings.NotifyProgramChanges;
        WeeklyToggle.IsOn = App.Settings.NotifyWeeklySummary;
        MaxConnectionsBox.Value = App.Settings.MaxConnections;
        ShowKnowledge();
        ShowLocation();
        var countries = MapData.Overview.Countries.Where(c => c.Code.Length > 0).OrderBy(c => c.Name, StringComparer.CurrentCultureIgnoreCase)
            .Select(c => new HomeChoice(c.Code, $"{c.Name} ({c.Code})")).ToList();
        countries.Insert(0, new HomeChoice("", "Use the Windows region setting"));
        HomeBox.ItemsSource = countries;
        HomeBox.SelectedIndex = Math.Max(0, countries.FindIndex(c => c.Code == (App.Settings.HomeCountry ?? "")));
        PrivacyText.Text = $"Everything stays on this computer. {ProductInfo.Name} sends no telemetry and has no internet features turned on. " +
            $"App settings: {AppSettings.Directory}. Connection history is kept by the collector in {ProductInfo.DataDirectory} (readable by administrators only).";
        AboutText.Text = $"{ProductInfo.Name} {typeof(App).Assembly.GetName().Version} · reading from the {App.Data.SourceName}.\n" +
            $"This window runs without administrator rights and cannot change the firewall. Changes are made only by the rule helper, after you review and confirm them.";
        _ready = true;
    }

    public Task RefreshAsync() => Task.CompletedTask;
    public void FocusSearch() => ThemeButtons.Focus(FocusState.Keyboard);

    /// <summary>An entry in the "your country" list.</summary>
    public sealed record HomeChoice(string Code, string Name);

    private void ShowLocation()
    {
        var l = App.Locations;
        string state = l.IsSynthetic ? "Made-up locations are used for the synthetic data."
            : l.Databases.Count == 0 ? $"No location file is imported. Files are kept in {LocationService.Directory}."
            : "In use:\n" + string.Join("\n", l.Databases.Select(d => $"• {d.Kind}: {d.Description}, {Format.Bytes(d.Bytes)}")) +
              (l.Databases.Any(d => DateTime.UtcNow - d.BuildDateUtc > TimeSpan.FromDays(62)) ? "\nA file is more than two months old: a newer one gives better estimates." : "");
        LocationText.Text = state + (l.Problems.Count > 0 ? "\nProblems: " + string.Join("; ", l.Problems) : "");
        Attribution.Visibility = l.RequiresAttribution ? Visibility.Visible : Visibility.Collapsed;
        RemoveLocationButton.IsEnabled = !l.IsSynthetic && l.Databases.Count > 0;
        ImportButton.IsEnabled = !l.IsSynthetic;
    }

    /// <summary>
    /// Clear-History.ps1 from the install folder. Only a copy under Program Files is used: that folder is writable
    /// by administrators only, so nobody can swap the script that is about to run elevated.
    /// </summary>
    private static string? ClearHistoryScript()
    {
        string script = Path.GetFullPath(Path.Combine(AppContext.BaseDirectory, "..", "Clear-History.ps1"));
        string programFiles = Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles) + Path.DirectorySeparatorChar;
        return script.StartsWith(programFiles, StringComparison.OrdinalIgnoreCase) && File.Exists(script) ? script : null;
    }

    private async void OnClearHistory(object sender, RoutedEventArgs e) => await App.Guard(async () =>
    {
        if (ClearHistoryScript() is not { } script)
        {
            ClearHistoryText.Text = "Available in an installed copy. Otherwise run installer\\Clear-History.ps1 as administrator.";
            return;
        }
        var dialog = new ContentDialog
        {
            Title = "Clear history?",
            Content = "This deletes every observed connection, DNS name, process and rule-usage record. Rule usage, "
                + "New since and the ruleset proposal start again from nothing. Firewall backups and change records are kept, "
                + "and the firewall itself does not change.\n\nWindows asks for administrator approval; a window shows what is deleted.",
            PrimaryButtonText = "Clear history", CloseButtonText = "Cancel", DefaultButton = ContentDialogButton.Close, XamlRoot = XamlRoot,
        };
        if (await dialog.ShowAsync() != ContentDialogResult.Primary) return;
        try
        {
            // ShellExecute with "runas" is the documented way to ask for elevation. PowerShell by absolute path.
            var psi = new System.Diagnostics.ProcessStartInfo(Path.Combine(Environment.SystemDirectory, @"WindowsPowerShell\v1.0\powershell.exe"))
            {
                UseShellExecute = true, Verb = "runas", WorkingDirectory = Path.GetDirectoryName(script)!,
                Arguments = $"-NoProfile -ExecutionPolicy Bypass -File \"{script}\" -Force",
            };
            using var process = System.Diagnostics.Process.Start(psi) ?? throw new System.ComponentModel.Win32Exception("PowerShell did not start.");
            await process.WaitForExitAsync();
            ClearHistoryText.Text = process.ExitCode == 0 ? "History cleared. The collector started a new history." : $"Clearing the history failed (exit code {process.ExitCode}).";
            App.Connections.Invalidate();
        }
        catch (System.ComponentModel.Win32Exception ex) when (ex.NativeErrorCode == 1223)
        {
            ClearHistoryText.Text = "Not cleared: the administrator approval was declined.";
        }
    });

    private async void OnImportLocation(object sender, RoutedEventArgs e) => await App.Guard(async () =>
    {
        var path = await Pickers.OpenFileAsync(".mmdb", ".gz");
        if (path is null) return;
        string fileName = Path.GetFileName(path);
        ImportButton.IsEnabled = false;
        LocationText.Text = $"Checking and importing {fileName}…";
        try
        {
            var info = await App.Locations.ImportAsync(path);
            App.Connections.Invalidate();
            ShowLocation();
            LocationText.Text = $"Imported {fileName} as the {info.Kind} database ({info.Description}).\n" + LocationText.Text;
        }
        catch (Exception ex) when (ex is InvalidDataException or IOException or UnauthorizedAccessException)
        {
            ShowLocation();
            LocationText.Text = $"{fileName} was not imported: {ex.Message}\n" + LocationText.Text;
        }
    });

    private async void OnOpenDownloadPage(object sender, RoutedEventArgs e) =>
        await App.Guard(async () => { await Windows.System.Launcher.LaunchUriAsync(NetAuditor.Platform.Geo.MmdbLocationLookup.DownloadPage); });

    private void OnRemoveLocation(object sender, RoutedEventArgs e)
    {
        try { App.Locations.RemoveAll(); App.Connections.Invalidate(); }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { SaveProblem.Text = $"The location files could not be removed: {ex.Message}"; }
        ShowLocation();
    }

    private void OnHomeChanged(object sender, SelectionChangedEventArgs e)
    {
        if (!_ready || HomeBox.SelectedItem is not HomeChoice choice) return;
        App.Settings.HomeCountry = choice.Code.Length == 0 ? null : choice.Code;
        Save();
    }

    private void ShowKnowledge() => KnowledgeText.Text = $"In use: {App.Knowledge.Source}" + (App.Knowledge.Problem is { } p ? $"\nProblem: {p}" : "") +
        $"\nYour copy: {KnowledgeService.UserPath}";

    private void Save() => SaveProblem.Text = App.Settings.Save() ?? "";

    private void OnThemeChanged(object sender, SelectionChangedEventArgs e)
    {
        if (!_ready || ThemeButtons.SelectedItem is not string theme) return;
        App.Settings.Theme = theme;
        MainWindow.Instance?.ApplyTheme(theme);
        Save();
    }

    private void OnTrayToggled(object sender, RoutedEventArgs e)
    {
        if (!_ready) return;
        App.Settings.KeepRunningInNotificationArea = TrayToggle.IsOn;
        Save();
    }

    private void OnLanguageChanged(object sender, SelectionChangedEventArgs e)
    {
        if (!_ready || (LanguageBox.SelectedItem as ComboBoxItem)?.Tag is not string language) return;
        App.Settings.Language = language;
        Save();
    }

    private void OnNotifyToggled(object sender, RoutedEventArgs e)
    {
        if (!_ready) return;
        App.Settings.NotifyProgramChanges = ProgramChangeToggle.IsOn;
        // The first notification comes a week after it was turned on, not at once.
        if (WeeklyToggle.IsOn && !App.Settings.NotifyWeeklySummary) App.Settings.LastWeeklySummaryUtc = DateTime.UtcNow;
        App.Settings.NotifyWeeklySummary = WeeklyToggle.IsOn;
        Save();
    }

    private void OnMaxChanged(NumberBox sender, NumberBoxValueChangedEventArgs args)
    {
        if (!_ready || double.IsNaN(args.NewValue)) return;
        App.Settings.MaxConnections = (int)Math.Clamp(args.NewValue, 1000, 200_000);
        Save();
    }

    private void OnEditKnowledge(object sender, RoutedEventArgs e)
    {
        try
        {
            string path = KnowledgeService.EnsureUserCopy();
            // Notepad by absolute path; never resolved through PATH.
            using var _ = Process.Start(new ProcessStartInfo(Path.Combine(Environment.SystemDirectory, "notepad.exe"))
            {
                ArgumentList = { path },
                UseShellExecute = false,
                WorkingDirectory = Environment.SystemDirectory,
            });
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or System.ComponentModel.Win32Exception)
        {
            SaveProblem.Text = $"The knowledge file could not be opened: {ex.Message}";
        }
    }

    private void OnReloadKnowledge(object sender, RoutedEventArgs e)
    {
        App.Knowledge.Reload();
        ShowKnowledge();
    }
}
