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
        ThemeButtons.SelectedIndex = App.Settings.Theme switch { "Light" => 1, "Dark" => 2, _ => 0 };
        TrayToggle.IsOn = App.Settings.KeepRunningInNotificationArea;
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

    private async void OnImportLocation(object sender, RoutedEventArgs e) => await App.Guard(async () =>
    {
        var picker = new Windows.Storage.Pickers.FileOpenPicker { SuggestedStartLocation = Windows.Storage.Pickers.PickerLocationId.Downloads };
        picker.FileTypeFilter.Add(".mmdb");
        picker.FileTypeFilter.Add(".gz");
        // Unpackaged app: the picker needs the owner window.
        WinRT.Interop.InitializeWithWindow.Initialize(picker, WinRT.Interop.WindowNative.GetWindowHandle(MainWindow.Instance));
        var file = await picker.PickSingleFileAsync();
        if (file is null) return;
        ImportButton.IsEnabled = false;
        LocationText.Text = $"Checking and importing {file.Name}…";
        try
        {
            var info = await App.Locations.ImportAsync(file.Path);
            App.Connections.Invalidate();
            ShowLocation();
            LocationText.Text = $"Imported {file.Name} as the {info.Kind} database ({info.Description}).\n" + LocationText.Text;
        }
        catch (Exception ex) when (ex is InvalidDataException or IOException or UnauthorizedAccessException)
        {
            ShowLocation();
            LocationText.Text = $"{file.Name} was not imported: {ex.Message}\n" + LocationText.Text;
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
