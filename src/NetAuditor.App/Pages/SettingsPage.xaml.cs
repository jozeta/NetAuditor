using System.Diagnostics;
using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;
using NetAuditor.App.Services;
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
        PrivacyText.Text = $"Everything stays on this computer. {ProductInfo.Name} sends no telemetry and has no internet features turned on. " +
            $"App settings: {AppSettings.Directory}. Connection history is kept by the collector in {ProductInfo.DataDirectory} (readable by administrators only).";
        AboutText.Text = $"{ProductInfo.Name} {typeof(App).Assembly.GetName().Version} · reading from the {App.Data.SourceName}.\n" +
            $"This window runs without administrator rights and cannot change the firewall. Changes are made only by the rule helper, after you review and confirm them.";
        _ready = true;
    }

    public Task RefreshAsync() => Task.CompletedTask;
    public void FocusSearch() => ThemeButtons.Focus(FocusState.Keyboard);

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
