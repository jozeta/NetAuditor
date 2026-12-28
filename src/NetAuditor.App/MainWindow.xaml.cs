using System.ComponentModel;
using Microsoft.UI.Windowing;
using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;
using Microsoft.UI.Xaml.Input;
using NetAuditor.App.Pages;
using NetAuditor.App.ViewModels;
using NetAuditor.Core;

namespace NetAuditor.App;

/// <summary>Pages the main window can refresh and search (F5, Ctrl+F).</summary>
public interface IAppPage
{
    Task RefreshAsync();
    void FocusSearch();
}

// The window lives as long as the app; the icon is disposed in ExitApp, the only way out.
[System.Diagnostics.CodeAnalysis.SuppressMessage("Design", "CA1001", Justification = "Disposed in ExitApp when the app ends.")]
public sealed partial class MainWindow : Window
{
    private static readonly Dictionary<string, Type> PageTypes = new()
    {
        ["overview"] = typeof(OverviewPage),
        ["connections"] = typeof(ConnectionsPage),
        ["map"] = typeof(MapPage),
        ["rules"] = typeof(RulesPage),
        ["assessment"] = typeof(AssessmentPage),
        ["exposure"] = typeof(ExposurePage),
        ["blocked"] = typeof(BlockedPage),
        ["coverage"] = typeof(CoveragePage),
        ["builder"] = typeof(BuilderPage),
        ["ruleset"] = typeof(RulesetPage),
        ["rulesbuilder"] = typeof(RulesBuilderPage),
        ["changes"] = typeof(ChangesPage),
        ["weekly"] = typeof(WeeklyPage),
        ["cleanup"] = typeof(CleanupPage),
        ["compare"] = typeof(ComparePage),
        ["settings"] = typeof(SettingsPage),
    };

    private readonly NotificationAreaIcon? _trayIcon;
    private DispatcherTimer? _blockedTimer;
    private bool _exiting;

    public MainWindow()
    {
        InitializeComponent();
        Localization.Localizer.Apply(Content);
        Instance = this;
        Title = ProductInfo.Name + (App.IsSynthetic ? " — synthetic data" : "");
        TitleText.Text = Title;
        ExtendsContentIntoTitleBar = true;
        SetTitleBar(TitleBar);
        AppWindow.SetIcon(Path.Combine(AppContext.BaseDirectory, "Assets", "NetAuditor.ico"));
        AppWindow.Resize(new Windows.Graphics.SizeInt32(1400, 900));
        ApplyTheme(App.Settings.Theme);

        Details.PropertyChanged += OnDetailsChanged;
        RankedList.ItemClicked += (_, item) => App.Details.Current?.RankedClicked?.Invoke(item);
        ShowDetails(null);
        SetStatus(App.Settings.LoadProblem ?? (App.Knowledge.Problem is { } p ? $"Knowledge file problem: {p}" : $"Reading from the {App.Data.SourceName}."));

        try
        {
            _trayIcon = new NotificationAreaIcon(this, ProductInfo.Name, Path.Combine(AppContext.BaseDirectory, "Assets", "NetAuditor.ico"));
            _trayIcon.OpenRequested += (_, _) => ShowFromTray();
            _trayIcon.ExitRequested += (_, _) => ExitApp();
            if (!App.IsSynthetic)
            {
                _blockedTimer = new DispatcherTimer { Interval = TimeSpan.FromMinutes(15) };
                _blockedTimer.Tick += async (_, _) => { await App.Guard(NotifyNewlyBlockedAsync); await App.Guard(NotifyReviewAsync); };
                _blockedTimer.Start();
            }
        }
        catch (InvalidOperationException e)
        {
            // Without the icon, closing the window simply exits.
            _blockedTimer = null;
            _trayIcon = null;
            SetStatus($"The notification area icon could not be created: {e.Message}");
        }

        AppWindow.Closing += OnClosing;
        Nav.SelectedItem = Nav.MenuItems[0];
    }

    public static MainWindow? Instance { get; private set; }

    public DetailsService Details { get; } = App.Details;

    public void SetStatus(string text) => StatusText.Text = text;

    public void ApplyTheme(string theme) => Root.RequestedTheme = theme switch
    {
        "Light" => ElementTheme.Light,
        "Dark" => ElementTheme.Dark,
        _ => ElementTheme.Default,
    };

    /// <summary>Opens a page, optionally with a parameter (e.g. a search for Connections).</summary>
    public void Navigate(string tag, object? parameter = null)
    {
        var item = Nav.MenuItems.OfType<NavigationViewItem>().FirstOrDefault(i => (string)i.Tag == tag);
        if (item is not null && !ReferenceEquals(Nav.SelectedItem, item))
        {
            _pendingParameter = parameter;
            Nav.SelectedItem = item;
        }
        else if (ContentFrame.Content is BuilderPage builder && parameter is not null)
        {
            builder.Open(parameter);
        }
        else if (ContentFrame.Content is ConnectionsPage page && parameter is string query)
        {
            page.SetQuery(query);
        }
    }

    private object? _pendingParameter;

    /// <summary>
    /// Once per program: a quiet notification that it was blocked, unless the user marked it as intended.
    /// Only after default-deny is in place does this matter; it reads the Blocked list and changes nothing.
    /// </summary>
    private async Task NotifyNewlyBlockedAsync()
    {
        if (_trayIcon is null || !App.Settings.NotifyNewlyBlockedPrograms) return;
        try
        {
            var rows = await App.Data.BlockedAsync(TimeSpan.FromMinutes(30), CancellationToken.None);
            var project = Services.RulesetStore.Load();
            var intended = new HashSet<string>(project.IntentionallyBlocked, StringComparer.Ordinal);
            var known = new HashSet<string>(project.NotifiedBlockedApps, StringComparer.OrdinalIgnoreCase);
            var fresh = rows.Where(r => !string.IsNullOrEmpty(r.AppPath) && !known.Contains(r.AppPath!)
                    && !intended.Contains(NetAuditor.Core.Ruleset.RulesetProject.BlockedKey(r.AppPath, r.Direction, r.Protocol, r.RemoteEndpoint)))
                .Select(r => r.AppPath!).Distinct(StringComparer.OrdinalIgnoreCase).ToList();
            if (fresh.Count == 0) return;
            Services.RulesetStore.Update(p => p with { NotifiedBlockedApps = [.. p.NotifiedBlockedApps.Concat(fresh).Distinct(StringComparer.OrdinalIgnoreCase)] });
            string names = string.Join(", ", fresh.Take(3).Select(ViewModels.Format.FileName)) + (fresh.Count > 3 ? $" and {fresh.Count - 3} more" : "");
            _trayIcon.Notify("Blocked by the firewall", $"Traffic of {names} was blocked. See the Blocked page.");
        }
        catch (Exception e) when (e is Services.DataUnavailableException or IOException or UnauthorizedAccessException)
        {
            // The collector may be stopped; the Coverage page reports that. Try again at the next tick.
        }
    }

    /// <summary>
    /// Quiet notifications about the review pages: a suspicious change of an allowed program's file (once per change),
    /// and, if the user turned it on, once a week that the summary is ready.
    /// </summary>
    private async Task NotifyReviewAsync()
    {
        if (_trayIcon is null) return;
        try
        {
            if (App.Settings.NotifyProgramChanges)
            {
                var changes = await App.Data.ProgramChangesAsync(TimeSpan.FromDays(7), CancellationToken.None);
                var last = App.Settings.LastProgramChangeNotifiedUtc ?? DateTime.MinValue;
                var fresh = changes.Where(c => c.SeenUtc > last).ToList();
                if (fresh.Count > 0)
                {
                    App.Settings.LastProgramChangeNotifiedUtc = fresh.Max(c => c.SeenUtc);
                    App.Settings.Save();
                    string names = string.Join(", ", fresh.Select(c => ViewModels.Format.FileName(c.Program)).Distinct(StringComparer.OrdinalIgnoreCase).Take(3));
                    _trayIcon.Notify("An allowed program changed", $"The file of {names} was replaced in a way a normal update is not. See This week.");
                    return; // one notification at a time
                }
            }
            if (App.Settings.NotifyWeeklySummary && DateTime.UtcNow - (App.Settings.LastWeeklySummaryUtc ?? DateTime.MinValue) >= TimeSpan.FromDays(7))
            {
                var summary = await WeeklyPage.LoadAsync(CancellationToken.None);
                App.Settings.LastWeeklySummaryUtc = DateTime.UtcNow;
                App.Settings.Save();
                _trayIcon.Notify("Your weekly summary", summary.Headline + ". See This week.");
            }
        }
        catch (Services.DataUnavailableException)
        {
            // The collector may be stopped; the Coverage page reports that. Try again at the next tick.
        }
    }

    private void OnNavSelectionChanged(NavigationView sender, NavigationViewSelectionChangedEventArgs args)
    {
        string tag = args.IsSettingsSelected ? "settings" : (args.SelectedItem as NavigationViewItem)?.Tag as string ?? "overview";
        if (PageTypes.TryGetValue(tag, out var type))
        {
            try
            {
                ContentFrame.Navigate(type, _pendingParameter);
            }
            catch (Exception e) when (e is not OutOfMemoryException)
            {
                // A page that cannot be built is reported, not a reason to end the app.
                App.LogError(e);
                SetStatus($"The page could not be opened: {e.Message} (details in {App.ErrorLogPath})");
            }
            _pendingParameter = null;
            App.Details.Show(null);
        }
    }

    private void OnDetailsChanged(object? sender, PropertyChangedEventArgs e)
    {
        if (e.PropertyName == nameof(DetailsService.Current)) ShowDetails(App.Details.Current);
    }

    private void ShowDetails(DetailsModel? model)
    {
        bool has = model is not null;
        DetailsEmpty.Visibility = has ? Visibility.Collapsed : Visibility.Visible;
        DetailsTitle.Text = model?.Title ?? "";
        DetailsSubtitle.Text = model?.Subtitle ?? "";
        DetailsTitle.Visibility = DetailsSubtitle.Visibility = has ? Visibility.Visible : Visibility.Collapsed;
        bool timeline = model?.Timeline is { Count: > 0 };
        TimelinePanel.Visibility = timeline ? Visibility.Visible : Visibility.Collapsed;
        if (timeline)
        {
            TimelineLabel.Text = model!.TimelineLabel ?? "";
            Timeline.SetData(model.Timeline!, model.TimelineLabel ?? "Timeline", v => v.ToString("0", System.Globalization.CultureInfo.CurrentCulture), d => d.ToString("d", System.Globalization.CultureInfo.CurrentCulture));
        }
        bool ranked = model?.Ranked is { Count: > 0 };
        RankedPanel.Visibility = ranked ? Visibility.Visible : Visibility.Collapsed;
        if (ranked)
        {
            RankedTitle.Text = model!.RankedTitle ?? "";
            RankedBasis.Text = model.RankedBasis ?? "";
            RankedBasis.Visibility = string.IsNullOrEmpty(model.RankedBasis) ? Visibility.Collapsed : Visibility.Visible;
            RankedList.SetData(model.Ranked!, model.RankedTitle ?? "Ranked list");
        }
        ActionsPanel.Children.Clear();
        foreach (var action in model?.Actions ?? [])
        {
            var button = new Button { Content = action.Label, HorizontalAlignment = HorizontalAlignment.Stretch, HorizontalContentAlignment = HorizontalAlignment.Left };
            Microsoft.UI.Xaml.Automation.AutomationProperties.SetName(button, action.Label);
            if (action.Help is { } help) { ToolTipService.SetToolTip(button, help); Microsoft.UI.Xaml.Automation.AutomationProperties.SetHelpText(button, help); }
            button.Click += (_, _) => action.Invoke();
            ActionsPanel.Children.Add(button);
        }
        ActionsPanel.Visibility = ActionsPanel.Children.Count > 0 ? Visibility.Visible : Visibility.Collapsed;
        if (has && DetailsPane.Visibility == Visibility.Collapsed) ShowDetailsButton.Content = "Show details (updated)";
    }

    private void ToggleDetails()
    {
        bool show = DetailsPane.Visibility == Visibility.Collapsed;
        DetailsPane.Visibility = show ? Visibility.Visible : Visibility.Collapsed;
        DetailsColumn.Width = show ? new GridLength(380) : new GridLength(0);
        ShowDetailsButton.Visibility = show ? Visibility.Collapsed : Visibility.Visible;
        ShowDetailsButton.Content = "Show details";
    }

    private void OnToggleDetails(KeyboardAccelerator sender, KeyboardAcceleratorInvokedEventArgs args) { ToggleDetails(); args.Handled = true; }
    private void OnToggleDetailsClick(object sender, RoutedEventArgs e) => ToggleDetails();

    private void OnFocusSearch(KeyboardAccelerator sender, KeyboardAcceleratorInvokedEventArgs args)
    {
        (ContentFrame.Content as IAppPage)?.FocusSearch();
        args.Handled = true;
    }

    private async void OnRefresh(KeyboardAccelerator sender, KeyboardAcceleratorInvokedEventArgs args)
    {
        args.Handled = true;
        if (ContentFrame.Content is IAppPage page) await App.Guard(page.RefreshAsync);
    }

    private void OnNavigateKey(KeyboardAccelerator sender, KeyboardAcceleratorInvokedEventArgs args)
    {
        // Ctrl+1…9 then Ctrl+0 select the page items in order (separators are skipped).
        var pages = Nav.MenuItems.OfType<NavigationViewItem>().ToList();
        int index = sender.Key == Windows.System.VirtualKey.Number0 ? 9 : sender.Key - Windows.System.VirtualKey.Number1;
        if (index >= 0 && index < pages.Count) Nav.SelectedItem = pages[index];
        args.Handled = true;
    }

    private void OnClosing(AppWindow sender, AppWindowClosingEventArgs args)
    {
        if (!_exiting && _trayIcon is not null && App.Settings.KeepRunningInNotificationArea)
        {
            // Keep running in the notification area; Exit is on the icon's menu.
            args.Cancel = true;
            AppWindow.Hide();
            return;
        }
        ExitApp();
    }

    /// <summary>Brings the window back, from the notification area or when the app is started a second time.</summary>
    public void ShowFromTray()
    {
        AppWindow.Show();
        Activate();
    }

    private void ExitApp()
    {
        if (_exiting) return;
        _exiting = true;
        App.SaveVisit();
        _blockedTimer?.Stop();
        _trayIcon?.Dispose();
        Application.Current.Exit();
    }
}
