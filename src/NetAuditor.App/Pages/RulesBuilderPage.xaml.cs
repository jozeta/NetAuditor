using System.Collections.Immutable;
using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;
using Microsoft.UI.Xaml.Navigation;
using NetAuditor.App.Controls;
using NetAuditor.App.Services;
using NetAuditor.App.ViewModels;
using NetAuditor.Core;
using NetAuditor.Core.Builder;
using NetAuditor.Core.Firewall;
using NetAuditor.Core.Pipe;
using NetAuditor.Core.Planning;
using NetAuditor.Scripting;

namespace NetAuditor.App.Pages;

/// <summary>
/// Rules builder: the user picks apps from the observed traffic, allows or blocks them (by scope or subnet), and
/// sees after every change what the plan would do to the recorded connections. Building and replaying change
/// nothing; the result leaves the app only as a PowerShell script the user saves and runs.
/// </summary>
public sealed partial class RulesBuilderPage : Page, IAppPage
{
    private const int MaxUndo = 50;

    private const int MaxExistingShown = 60;

    private BuilderContextInfo? _context;
    private Dictionary<string, BuilderExistingRule> _existing = new(StringComparer.OrdinalIgnoreCase);
    private List<BuilderAppItem> _items = [];
    private BuilderPlan _plan = new();
    private readonly Stack<BuilderPlan> _undo = new();
    private BuilderEffect? _effect;
    private string? _pendingChange;
    private int _simulation;
    private bool _loaded;

    public RulesBuilderPage()
    {
        InitializeComponent();
        Localization.Localizer.Apply(Content);
        NavigationCacheMode = NavigationCacheMode.Required;
    }

    protected override async void OnNavigatedTo(NavigationEventArgs e)
    {
        base.OnNavigatedTo(e);
        _shown = true;
        if (!_loaded) await App.Guard(RefreshAsync);
    }

    protected override void OnNavigatedFrom(NavigationEventArgs e)
    {
        base.OnNavigatedFrom(e);
        _shown = false;
    }

    private bool _shown; // the page is cached, so a replay can finish while another page owns the details pane

    public void FocusSearch() => SearchBox.Focus(FocusState.Keyboard);

    private async void OnRefreshClick(object sender, RoutedEventArgs e) => await App.Guard(RefreshAsync);

    public async Task RefreshAsync()
    {
        Busy.IsActive = true;
        try
        {
            if (!_loaded)
            {
                _plan = BuilderStore.Load(out var problem);
                if (problem is not null) Show(InfoBarSeverity.Warning, "Saved plan", problem);
                ShowDefaults();
                _loaded = true;
            }
            _context = await App.Data.BuilderContextAsync(CancellationToken.None);
            _items = [.. _context.Apps.Select(a => new BuilderAppItem(a))];
            _existing = _context.ExistingRules.GroupBy(r => r.Id, StringComparer.OrdinalIgnoreCase).ToDictionary(g => g.Key, g => g.First(), StringComparer.OrdinalIgnoreCase);
            AppsTitle.Text = $"Apps ({Format.Count(_context.Apps.Count)}{(_context.AppsTruncated ? "+" : "")}, last {_context.Days} days)";
            ApplyFilter();
            RenderPlan();
            await SimulateAsync();
        }
        catch (DataUnavailableException ex)
        {
            Show(InfoBarSeverity.Error, "The apps could not be read", ex.Message);
        }
        finally { Busy.IsActive = false; }
    }

    // ---- App list ---------------------------------------------------------------------------------

    private void OnSearchChanged(object sender, TextChangedEventArgs e) => ApplyFilter();
    private void OnFilterChanged(object sender, SelectionChangedEventArgs e) => ApplyFilter();

    private void ApplyFilter()
    {
        if (AppList is null) return;
        string text = SearchBox.Text.Trim();
        string filter = (FilterBox.SelectedItem as ComboBoxItem)?.Tag as string ?? "all";
        var selected = (AppList.SelectedItem as BuilderAppItem)?.App.Key;
        var shown = _items.Where(i =>
            (text.Length == 0 || i.Title.Contains(text, StringComparison.OrdinalIgnoreCase) || (i.App.Program?.Contains(text, StringComparison.OrdinalIgnoreCase) ?? false))
            && filter switch
            {
                "internet" => i.App.InternetConnections > 0,
                "local" => i.App.LocalConnections > 0,
                "inbound" => i.App.Inbound > 0,
                "norule" => i.RuleCount == 0,
                "broken" => i.Effect is { NewlyBlocked: > 0 },
                "concerns" => i.App.Concerns.Count > 0,
                _ => true,
            }).ToList();
        AppList.ItemsSource = shown;
        if (selected is not null) AppList.SelectedItem = shown.FirstOrDefault(i => i.App.Key == selected);
    }

    private BuilderAppItem? Selected => AppList.SelectedItem as BuilderAppItem;

    private void OnAppSelected(object sender, SelectionChangedEventArgs e)
    {
        if (Selected is not { } item) return;
        var a = item.App;
        AppTitle.Text = a.Label;
        AppFacts.Text = string.Join("\n", new[]
        {
            a.Program ?? "The program is not known.",
            a.Service is { Length: > 0 } s ? $"Service: {s}" : null,
            a.SignatureStatus is { } sig ? $"Signature: {sig}{(a.Publisher is { } p ? $", {p}" : "")}" : null,
            $"{Format.Count(a.Connections)} connections: {Format.Count(a.InternetConnections)} to the internet, {Format.Count(a.LocalConnections)} on the local network"
                + (a.ThisComputerConnections > 0 ? $", {Format.Count(a.ThisComputerConnections)} within this computer" : "")
                + (a.Inbound > 0 ? $"; {Format.Count(a.Inbound)} inbound" : "") + ".",
            a.RemotePorts.Count > 0 ? $"Remote ports: {string.Join(", ", a.RemotePorts.Take(12))}{(a.RemotePorts.Count > 12 ? "…" : "")}" : null,
            a.LocalPorts.Count > 0 ? $"Listens on local ports: {string.Join(", ", a.LocalPorts.Take(12))}" : null,
            $"Seen {Format.TimeOrNever(a.FirstSeenUtc)} to {Format.TimeOrNever(a.LastSeenUtc)} (Observed).",
        }.Where(l => l is not null));
        ConcernsPanel.Children.Clear();
        foreach (var c in a.Concerns)
            ConcernsPanel.Children.Add(new InfoBar { Severity = InfoBarSeverity.Warning, IsOpen = true, IsClosable = false, Message = c });
        ConcernsPanel.Visibility = a.Concerns.Count > 0 ? Visibility.Visible : Visibility.Collapsed;
        SubnetsTitle.Text = $"Where it connected ({a.Subnets.Count} subnet{(a.Subnets.Count == 1 ? "" : "s")}{(a.Subnets.Count >= BuilderInventory.MaxSubnets ? ", busiest shown" : "")})";
        SubnetList.ItemsSource = a.Subnets.Select(s => new SubnetItem(s)).ToList();
        DirectionBox.SelectedIndex = a.Outbound == 0 && a.Inbound > 0 ? 1 : 0;
        BuildPanel.Visibility = Visibility.Visible;
        RenderAppRules();
        ShowAppDetails(item);
    }

    /// <summary>The shared details panel: how the plan leaves this app, with examples.</summary>
    private void ShowAppDetails(BuilderAppItem item)
    {
        var a = item.App;
        var e = item.Effect;
        var sections = new List<DetailSection>();
        if (e is not null)
        {
            sections.Add(new("With the plan",
                $"Allowed: {Format.Count(e.AllowedPlanned)} (today {Format.Count(e.AllowedNow)})\nBlocked: {Format.Count(e.BlockedPlanned)} (today {Format.Count(e.BlockedNow)})\nNot known: {Format.Count(e.UnknownPlanned)}",
                "Evaluated: the recorded connections replayed against the plan."));
            if (e.NewlyBlockedExamples.Count > 0)
                sections.Add(new($"Would stop working ({Format.Count(e.NewlyBlocked)})", string.Join("\n", e.NewlyBlockedExamples), "Examples of connections allowed today and blocked by the plan."));
            if (e.NewlyAllowedExamples.Count > 0)
                sections.Add(new($"Newly allowed ({Format.Count(e.NewlyAllowed)})", string.Join("\n", e.NewlyAllowedExamples)));
        }
        var rules = _plan.Rules.Where(r => r.AppKey == a.Key).ToList();
        if (rules.Count > 0) sections.Add(new("Rules for this app", string.Join("\n", rules.Select(r => (r.Enabled ? "" : "[off] ") + BuilderPlanner.Describe(r)))));
        if (a.Concerns.Count > 0) sections.Add(new("Worth a closer look", string.Join("\n", a.Concerns)));
        App.Details.Show(new DetailsModel
        {
            Title = a.Label,
            Subtitle = $"{Format.Count(a.Connections)} connections · {Format.Count(a.InternetConnections)} internet · {Format.Count(a.LocalConnections)} local",
            Sections = sections,
        });
    }

    // ---- Building rules ---------------------------------------------------------------------------

    private void OnQuickRule(object sender, RoutedEventArgs e)
    {
        if (Selected is not { } item || (sender as Button)?.Tag is not string tag) return;
        var a = item.App;
        var action = tag.StartsWith("block", StringComparison.Ordinal) ? RuleAction.Block : RuleAction.Allow;
        if (tag == "allow-observed")
        {
            var outbound = a.Subnets.Where(s => s.Direction == RuleDirection.Outbound).ToList();
            if (outbound.Count == 0) { Show(InfoBarSeverity.Informational, "Nothing to allow", $"{a.Label} made no outbound connection to a remote address."); return; }
            var ports = a.RemotePorts.Count is > 0 and <= 10 ? a.RemotePorts.Select(p => p.ToString(System.Globalization.CultureInfo.InvariantCulture)).ToImmutableArray() : [];
            var rule = Base(a, RuleAction.Allow) with
            {
                Direction = RuleDirection.Outbound, Scope = BuilderScope.Destinations, Destinations = [.. outbound.Select(s => s.Network)],
                Protocol = "Any", Ports = ports,
                Note = $"as observed: {outbound.Count} subnet(s)" + (ports.IsEmpty ? ", any port" : "") + (a.Subnets.Count >= BuilderInventory.MaxSubnets ? ", the busiest only" : ""),
            };
            AddRules([rule], $"Added \"{BuilderPlanner.Describe(rule)}\"");
            return;
        }
        if (Options(out var direction, out var protocol, out var portList, out var profiles) is { } problem) { Show(InfoBarSeverity.Error, "Check the options", problem); return; }
        var scope = tag.EndsWith("internet", StringComparison.Ordinal) ? BuilderScope.Internet
            : tag.EndsWith("local", StringComparison.Ordinal) ? BuilderScope.LocalNetwork : BuilderScope.Everywhere;
        var built = Base(a, action) with { Direction = direction, Scope = scope, Protocol = protocol, Ports = portList, Profiles = profiles };
        AddRules([built], $"Added \"{BuilderPlanner.Describe(built)}\"");
    }

    private void OnSubnetRule(object sender, RoutedEventArgs e)
    {
        if (Selected is not { } item || (sender as Button)?.Tag is not string tag) return;
        var chosen = SubnetList.SelectedItems.OfType<SubnetItem>().Select(s => s.Subnet).ToList();
        if (chosen.Count == 0) { Show(InfoBarSeverity.Informational, "No subnet selected", "Select one or more subnets in the list first."); return; }
        if (Options(out _, out var protocol, out var portList, out var profiles) is { } problem) { Show(InfoBarSeverity.Error, "Check the options", problem); return; }
        var action = tag == "allow" ? RuleAction.Allow : RuleAction.Block;
        // One rule per direction: a subnet seen inbound needs an inbound rule.
        var rules = chosen.GroupBy(s => s.Direction).Select(g =>
        {
            var rule = (tag == "block-all"
                ? new BuilderRule { Id = RuleDraft.NewId(), AppLabel = "every app", Action = RuleAction.Block }
                : Base(item.App, action)) with
            {
                Direction = g.Key, Scope = BuilderScope.Destinations, Destinations = [.. g.Select(s => s.Network)],
                Protocol = protocol, Ports = portList, Profiles = profiles,
            };
            return rule;
        }).ToList();
        AddRules(rules, rules.Count == 1 ? $"Added \"{BuilderPlanner.Describe(rules[0])}\"" : $"Added {rules.Count} rules for the selected subnets");
    }

    private static BuilderRule Base(BuilderApp a, RuleAction action) => new()
    {
        Id = RuleDraft.NewId(), AppKey = a.Key, Program = a.Program, Service = a.Service, PackageSid = a.PackageSid,
        PathUnverified = a.PathUnverified, AppLabel = a.Label, Action = action,
    };

    /// <summary>Reads the options; returns a problem to show, or null.</summary>
    private string? Options(out RuleDirection direction, out string protocol, out ImmutableArray<string> ports, out FirewallProfiles profiles)
    {
        direction = DirectionBox.SelectedIndex == 1 ? RuleDirection.Inbound : RuleDirection.Outbound;
        protocol = (ProtocolBox.SelectedItem as ComboBoxItem)?.Content as string ?? "Any";
        ports = [.. PortsBox.Text.Split([',', ' ', ';'], StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries)];
        profiles = (DomainBox.IsChecked == true ? FirewallProfiles.Domain : 0) | (PrivateBox.IsChecked == true ? FirewallProfiles.Private : 0)
                   | (PublicBox.IsChecked == true ? FirewallProfiles.Public : 0);
        if (profiles == FirewallProfiles.None) return "Choose at least one profile.";
        try { PortSet.Parse(ports); }
        catch (FormatException ex) { return "The ports are not valid: " + ex.Message; }
        return null;
    }

    /// <summary>Checks the rules, adds them to the plan, saves it and replays the traffic.</summary>
    private void AddRules(List<BuilderRule> rules, string description)
    {
        var warnings = new List<string>();
        foreach (var rule in rules)
        {
            var problems = BuilderPlanner.Validate(rule);
            if (problems.FirstOrDefault(p => p.IsError) is { } error) { Show(InfoBarSeverity.Error, "The rule was not added", error.Text); return; }
            warnings.AddRange(problems.Select(p => p.Text));
            if (_plan.Rules.Any(r => SameIntent(r, rule))) { Show(InfoBarSeverity.Informational, "Already in the plan", $"\"{BuilderPlanner.Describe(rule)}\" is already in the plan."); return; }
        }
        if (_plan.Rules.Length + rules.Count > BuilderPlanner.MaxRules) { Show(InfoBarSeverity.Error, "The plan is full", $"A plan holds at most {BuilderPlanner.MaxRules} rules."); return; }
        Change(_plan with { Rules = [.. _plan.Rules, .. rules] }, description);
        if (warnings.Count > 0) Show(InfoBarSeverity.Warning, "Added, with a warning", string.Join(" ", warnings.Distinct()));
        else Message.IsOpen = false;
    }

    private static bool SameIntent(BuilderRule a, BuilderRule b) =>
        a.AppKey == b.AppKey && a.Program == b.Program && a.Service == b.Service && a.Action == b.Action && a.Direction == b.Direction && a.Scope == b.Scope
        && a.Protocol.Equals(b.Protocol, StringComparison.OrdinalIgnoreCase) && a.Profiles == b.Profiles
        && a.Destinations.SequenceEqual(b.Destinations, StringComparer.OrdinalIgnoreCase) && a.Ports.SequenceEqual(b.Ports, StringComparer.Ordinal);

    /// <summary>Every change goes through here: undo point, save, redraw, replay.</summary>
    private void Change(BuilderPlan plan, string description)
    {
        _undo.Push(_plan);
        while (_undo.Count > MaxUndo) { var keep = _undo.Reverse().Skip(1).ToList(); _undo.Clear(); foreach (var p in keep) _undo.Push(p); }
        _plan = plan;
        _pendingChange = description;
        Persist();
        RenderPlan();
        _ = App.Guard(SimulateAsync);
    }

    private void Persist()
    {
        // Not loaded means the saved plan could not be opened: saving would replace it.
        if (!_loaded) { Show(InfoBarSeverity.Warning, "The plan was not saved", "The saved plan could not be opened. Refresh the page (F5) and try again."); return; }
        try { BuilderStore.Save(_plan); }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { Show(InfoBarSeverity.Warning, "The plan was not saved", ex.Message); }
    }

    private void OnUndo(object sender, RoutedEventArgs e)
    {
        if (_undo.Count == 0) return;
        _plan = _undo.Pop();
        _pendingChange = "Undone";
        Persist();
        ShowDefaults();
        RenderPlan();
        _ = App.Guard(SimulateAsync);
    }

    private async void OnClear(object sender, RoutedEventArgs e) => await App.Guard(async () =>
    {
        var dialog = new ContentDialog
        {
            Title = "Clear the plan?", Content = "Every rule, turned-off existing rule and default-action choice in the plan is removed. Undo brings them back.",
            PrimaryButtonText = "Clear", CloseButtonText = "Cancel", DefaultButton = ContentDialogButton.Close, XamlRoot = XamlRoot,
        };
        if (await dialog.ShowAsync() != ContentDialogResult.Primary) return;
        Change(new BuilderPlan(), "Cleared the plan");
        ShowDefaults();
    });

    private void OnDefaultsChanged(object sender, RoutedEventArgs e)
    {
        static FirewallProfiles Of(CheckBox d, CheckBox p, CheckBox u) =>
            (d.IsChecked == true ? FirewallProfiles.Domain : 0) | (p.IsChecked == true ? FirewallProfiles.Private : 0) | (u.IsChecked == true ? FirewallProfiles.Public : 0);
        var plan = _plan with
        {
            DefaultDenyOutbound = Of(DenyOutDomain, DenyOutPrivate, DenyOutPublic),
            DefaultDenyInbound = Of(DenyInDomain, DenyInPrivate, DenyInPublic),
        };
        if (plan == _plan) return;
        Change(plan, "Changed the default actions");
    }

    private void ShowDefaults()
    {
        DenyOutDomain.IsChecked = _plan.DefaultDenyOutbound.HasFlag(FirewallProfiles.Domain);
        DenyOutPrivate.IsChecked = _plan.DefaultDenyOutbound.HasFlag(FirewallProfiles.Private);
        DenyOutPublic.IsChecked = _plan.DefaultDenyOutbound.HasFlag(FirewallProfiles.Public);
        DenyInDomain.IsChecked = _plan.DefaultDenyInbound.HasFlag(FirewallProfiles.Domain);
        DenyInPrivate.IsChecked = _plan.DefaultDenyInbound.HasFlag(FirewallProfiles.Private);
        DenyInPublic.IsChecked = _plan.DefaultDenyInbound.HasFlag(FirewallProfiles.Public);
    }

    // ---- The plan ---------------------------------------------------------------------------------

    private void RenderPlan()
    {
        PlanPanel.Children.Clear();
        int enabled = _plan.Rules.Count(r => r.Enabled);
        PlanTitle.Text = $"Rules in the plan ({_plan.Rules.Length}{(enabled < _plan.Rules.Length ? $", {enabled} on" : "")})";
        var effects = _effect?.Rules.ToDictionary(r => r.RuleId, StringComparer.Ordinal) ?? [];
        foreach (var rule in _plan.Rules) PlanPanel.Children.Add(RuleRow(rule, effects.GetValueOrDefault(rule.Id)));

        var counts = _plan.Rules.Where(r => r.AppKey is not null).GroupBy(r => r.AppKey!).ToDictionary(g => g.Key, g => g.Count(), StringComparer.Ordinal);
        foreach (var item in _items) item.SetRuleCount(counts.GetValueOrDefault(item.App.Key));
        TurnedOffPanel.Children.Clear();
        TurnedOffTitle.Text = $"Existing rules turned off ({_plan.TurnOffRuleIds.Length})";
        TurnedOffTitle.Visibility = _plan.TurnOffRuleIds.IsEmpty ? Visibility.Collapsed : Visibility.Visible;
        foreach (var id in _plan.TurnOffRuleIds) TurnedOffPanel.Children.Add(ExistingRow(_existing.GetValueOrDefault(id), id));
        PlanEmpty.Visibility = _plan.Rules.IsEmpty && _plan.TurnOffRuleIds.IsEmpty ? Visibility.Visible : Visibility.Collapsed;

        bool anything = enabled > 0 || _plan.DefaultDenyInbound != 0 || _plan.DefaultDenyOutbound != 0 || !_plan.TurnOffRuleIds.IsEmpty;
        UndoButton.IsEnabled = _undo.Count > 0;
        ClearButton.IsEnabled = !_plan.Rules.IsEmpty || anything;
        ExportButton.IsEnabled = anything;
        RenderAppRules();
        RenderExisting();
    }

    private Grid RuleRow(BuilderRule rule, BuilderRuleEffect? effect)
    {
        var row = new Grid { ColumnSpacing = 10, Padding = new Thickness(0, 4, 0, 4), Opacity = rule.Enabled ? 1 : 0.55 };
        row.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });
        row.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
        row.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });
        row.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });
        bool allow = rule.Action == RuleAction.Allow;
        var pill = new StatusPill { Text = allow ? "Allow" : "Block", Status = allow ? "StatusGood" : "StatusCritical", Glyph = allow ? "\uE73E" : "\uE711", VerticalAlignment = VerticalAlignment.Top };
        row.Children.Add(pill);

        var text = new StackPanel { Spacing = 2 };
        var title = new HyperlinkButton { Content = BuilderPlanner.Describe(rule), Padding = new Thickness(0), FontWeight = Microsoft.UI.Text.FontWeights.SemiBold };
        ToolTipService.SetToolTip(title, "Show this app");
        title.Click += (_, _) => SelectApp(rule.AppKey);
        text.Children.Add(title);
        string effectText = !rule.Enabled ? "Switched off: not simulated and not exported."
            : effect is null ? "Replaying…"
            : effect.Matches == 0 ? "Matches no recorded connection. It may still be needed for traffic that did not occur."
            : effect.Decides == 0 ? $"Matches {Format.Count(effect.Matches)} connection{(effect.Matches == 1 ? "" : "s")}, but another rule decides all of them{(rule.Action == RuleAction.Allow ? " (a block rule wins over an allow rule)" : "")}."
            : $"Decides {Format.Count(effect.Decides)} connection{(effect.Decides == 1 ? "" : "s")}" + (effect.Matches > effect.Decides ? $"; matches {Format.Count(effect.Matches)} (another rule decides the rest)" : "") + ".";
        string scope = rule.Scope == BuilderScope.Destinations ? string.Join(", ", rule.Destinations.Take(4)) + (rule.Destinations.Length > 4 ? $" and {rule.Destinations.Length - 4} more" : "") : "";
        string profiles = rule.Profiles == FirewallProfiles.All ? "" : $"Profiles: {rule.Profiles}. ";
        text.Children.Add(new TextBlock { Text = $"{profiles}{(scope.Length > 0 ? scope + ". " : "")}{effectText}", TextWrapping = TextWrapping.Wrap, Style = (Style)Application.Current.Resources["CaptionTextBlockStyle"], Opacity = 0.85 });
        foreach (var warning in BuilderPlanner.Validate(rule).Where(p => !p.IsError))
            text.Children.Add(new TextBlock { Text = "⚠ " + warning.Text, TextWrapping = TextWrapping.Wrap, Style = (Style)Application.Current.Resources["CaptionTextBlockStyle"], Foreground = (Microsoft.UI.Xaml.Media.Brush)Application.Current.Resources["StatusWarningTextBrush"] });
        Grid.SetColumn(text, 1);
        row.Children.Add(text);

        var toggle = new ToggleSwitch { IsOn = rule.Enabled, OnContent = "On", OffContent = "Off", MinWidth = 0, VerticalAlignment = VerticalAlignment.Top };
        Microsoft.UI.Xaml.Automation.AutomationProperties.SetName(toggle, "Rule on: " + BuilderPlanner.Describe(rule));
        toggle.Toggled += (_, _) =>
        {
            if (toggle.IsOn == rule.Enabled) return;
            Change(_plan with { Rules = [.. _plan.Rules.Select(r => r.Id == rule.Id ? r with { Enabled = toggle.IsOn } : r)] },
                $"{(toggle.IsOn ? "Switched on" : "Switched off")} \"{BuilderPlanner.Describe(rule)}\"");
        };
        Grid.SetColumn(toggle, 2);
        row.Children.Add(toggle);

        var remove = new Button { Content = new FontIcon { Glyph = "\uE74D", FontSize = 14 }, VerticalAlignment = VerticalAlignment.Top };
        Microsoft.UI.Xaml.Automation.AutomationProperties.SetName(remove, "Remove: " + BuilderPlanner.Describe(rule));
        ToolTipService.SetToolTip(remove, "Remove this rule from the plan");
        remove.Click += (_, _) => Change(_plan with { Rules = [.. _plan.Rules.Where(r => r.Id != rule.Id)] }, $"Removed \"{BuilderPlanner.Describe(rule)}\"");
        Grid.SetColumn(remove, 3);
        row.Children.Add(remove);
        return row;
    }

    private void SelectApp(string? key)
    {
        if (key is null) return;
        if (!((IEnumerable<BuilderAppItem>)AppList.ItemsSource).Any(i => i.App.Key == key))
        {
            SearchBox.Text = "";
            FilterBox.SelectedIndex = 0;
            ApplyFilter();
        }
        AppList.SelectedItem = ((IEnumerable<BuilderAppItem>)AppList.ItemsSource).FirstOrDefault(i => i.App.Key == key);
        if (AppList.SelectedItem is not null) AppList.ScrollIntoView(AppList.SelectedItem);
    }

    // ---- Existing rules ---------------------------------------------------------------------------

    private void OnExistingSearch(object sender, RoutedEventArgs e) => RenderExisting();

    /// <summary>The existing rules that decide or match the selected app's recorded connections.</summary>
    private void RenderAppRules()
    {
        AppRulesPanel.Children.Clear();
        if (Selected is not { } item) return;
        var rules = _existing.Values.Where(r => r.AppKeys.Contains(item.App.Key, StringComparer.Ordinal))
            .OrderByDescending(r => r.DecidesToday).Take(12).ToList();
        foreach (var r in rules) AppRulesPanel.Children.Add(ExistingRow(r, r.Id));
        AppRulesEmpty.Visibility = rules.Count == 0 ? Visibility.Visible : Visibility.Collapsed;
    }

    private void RenderExisting()
    {
        if (ExistingPanel is null || _context is null) return;
        ExistingPanel.Children.Clear();
        string text = ExistingSearch.Text.Trim();
        bool usedOnly = ExistingUsedOnly.IsChecked == true;
        var shown = _context.ExistingRules.Where(r =>
            (!usedOnly || r.MatchesToday > 0)
            && (text.Length == 0 || r.DisplayName.Contains(text, StringComparison.OrdinalIgnoreCase)
                || (r.Program?.Contains(text, StringComparison.OrdinalIgnoreCase) ?? false)
                || (r.Service?.Contains(text, StringComparison.OrdinalIgnoreCase) ?? false))).ToList();
        foreach (var r in shown.Take(MaxExistingShown)) ExistingPanel.Children.Add(ExistingRow(r, r.Id));
        ExistingTitle.Text = $"Existing rules ({Format.Count(_context.ExistingRules.Count)}{(_context.ExistingRulesTruncated ? "+" : "")} enabled)";
        ExistingMore.Text = shown.Count > MaxExistingShown ? $"{Format.Count(shown.Count - MaxExistingShown)} more: search to narrow the list."
            : shown.Count == 0 ? "No rule matches." : "";
    }

    /// <summary>One existing rule with what it does today and a switch to turn it off in the plan.</summary>
    private Grid ExistingRow(BuilderExistingRule? rule, string id)
    {
        bool off = _plan.TurnOffRuleIds.Contains(id, StringComparer.OrdinalIgnoreCase);
        var row = new Grid { ColumnSpacing = 10, Padding = new Thickness(0, 3, 0, 3), Opacity = off ? 0.6 : 1 };
        row.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });
        row.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
        row.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });
        bool allow = rule?.Action != RuleAction.Block;
        row.Children.Add(new StatusPill
        {
            Text = rule is null ? "Rule" : rule.Action == RuleAction.Block ? "Block" : rule.Action == RuleAction.AllowBypass ? "Bypass" : "Allow",
            Status = rule is null ? "StatusNeutral" : allow ? "StatusGood" : "StatusCritical",
            Glyph = rule is null ? null : allow ? "\uE73E" : "\uE711", VerticalAlignment = VerticalAlignment.Top,
        });
        var text = new StackPanel { Spacing = 1 };
        var caption = (Style)Application.Current.Resources["CaptionTextBlockStyle"];
        text.Children.Add(new TextBlock
        {
            Text = (off ? "Turned off: " : "") + (rule?.DisplayName ?? id), TextWrapping = TextWrapping.Wrap,
            FontWeight = Microsoft.UI.Text.FontWeights.SemiBold, TextDecorations = off ? Windows.UI.Text.TextDecorations.Strikethrough : Windows.UI.Text.TextDecorations.None,
        });
        string detail = rule is null
            ? "This rule is not among today's enabled rules (it was removed, switched off or is beyond the list)."
            : $"{rule.Direction} · {(rule.Program is { } p ? Format.FileName(p) : "any program")}{(rule.Service is { Length: > 0 } sv ? $" ({sv})" : "")} · "
              + (rule.DecidesToday > 0 ? $"decides {Format.Count(rule.DecidesToday)} recorded connections today" : rule.MatchesToday > 0 ? $"matches {Format.Count(rule.MatchesToday)} connections, decides none" : "matched no recorded connection")
              + (rule.CreatedByApp ? " · created by this app" : "")
              + (rule.CanTurnOff ? "" : $" · from {rule.Origin}: only the administrator can change it");
        var detailText = new TextBlock { Text = detail, TextWrapping = TextWrapping.Wrap, Style = caption, Opacity = 0.85 };
        if (rule is not null) ToolTipService.SetToolTip(detailText, rule.Summary);
        text.Children.Add(detailText);
        Grid.SetColumn(text, 1);
        row.Children.Add(text);

        string name = rule?.DisplayName ?? id;
        var button = new Button
        {
            Content = off ? "Turn on again" : "Turn off in plan", VerticalAlignment = VerticalAlignment.Top,
            IsEnabled = off || rule is { CanTurnOff: true },
        };
        Microsoft.UI.Xaml.Automation.AutomationProperties.SetName(button, (off ? "Turn on again: " : "Turn off in plan: ") + name);
        ToolTipService.SetToolTip(button, off ? "Keep this rule as it is" : rule is { CanTurnOff: false }
            ? "Group Policy and MDM rules can only be changed by the administrator."
            : "See what happens without this rule. The export switches it off (it does not delete it).");
        button.Click += (_, _) => Change(off
            ? _plan with { TurnOffRuleIds = [.. _plan.TurnOffRuleIds.Where(x => !x.Equals(id, StringComparison.OrdinalIgnoreCase))] }
            : _plan with { TurnOffRuleIds = [.. _plan.TurnOffRuleIds, id] },
            $"{(off ? "Turned on again" : "Turned off")} \"{name}\"");
        Grid.SetColumn(button, 2);
        row.Children.Add(button);
        return row;
    }

    // ---- Replay -----------------------------------------------------------------------------------

    private async Task SimulateAsync()
    {
        if (_context is null) return;
        int version = ++_simulation;
        Simulating.IsActive = true;
        try
        {
            var effect = await App.Data.BuilderSimulateAsync(_plan, CancellationToken.None);
            if (version != _simulation) return; // a newer change is already being replayed
            var previous = _effect;
            _effect = effect;
            RenderEffect(effect, previous);
        }
        catch (DataUnavailableException ex)
        {
            if (version == _simulation) Show(InfoBarSeverity.Error, "The traffic could not be replayed", ex.Message);
        }
        finally { if (version == _simulation) Simulating.IsActive = false; }
    }

    private void RenderEffect(BuilderEffect e, BuilderEffect? previous)
    {
        KpiAllowed.Text = Format.Count(e.AllowedPlanned);
        KpiBroken.Text = Format.Count(e.NewlyBlocked);
        KpiFixed.Text = Format.Count(e.NewlyAllowed);
        KpiUnknown.Text = Format.Count(e.UnknownPlanned);
        KpiAllowedDelta.Text = previous is null ? $"today {Format.Count(e.AllowedNow)}" : Delta(e.AllowedPlanned - previous.AllowedPlanned, "since the last change");
        KpiBrokenDelta.Text = previous is null ? "" : Delta(e.NewlyBlocked - previous.NewlyBlocked, "since the last change");

        if (_pendingChange is not null && previous is not null)
        {
            long allowed = e.AllowedPlanned - previous.AllowedPlanned, broken = e.NewlyBlocked - previous.NewlyBlocked;
            LastChange.Text = $"{_pendingChange}: " + (allowed == 0 && broken == 0
                ? "no recorded connection changes."
                : $"{Signed(allowed)} allowed, {Signed(broken)} that would stop working.");
            LastChange.Visibility = Visibility.Visible;
        }
        _pendingChange = null;

        static IReadOnlyList<BarSegment> Parts(long allowed, long blocked, long unknown) =>
            [new(allowed, "StatusGood", "Allowed"), new(blocked, "StatusCritical", "Blocked"), new(unknown, "StatusNeutral", "Not known")];
        BarNow.SetData(Parts(e.AllowedNow, e.BlockedNow, e.UnknownNow), "Today");
        BarPlanned.SetData(Parts(e.AllowedPlanned, e.BlockedPlanned, e.UnknownPlanned), "With the plan");
        BarInternet.SetData(Parts(e.Internet.Allowed, e.Internet.Blocked, e.Internet.Unknown), "Internet connections with the plan");
        BarLocal.SetData(Parts(e.Local.Allowed, e.Local.Blocked, e.Local.Unknown), "Local-network connections with the plan");

        var today = _context?.Profiles ?? [];
        bool allowOutToday = today.Any(p => p.DefaultOutboundAction != DefaultAction.Block);
        bool allowRules = _plan.Rules.Any(r => r.Enabled && r.Action == RuleAction.Allow);
        DefaultsHint.Text = _plan.DefaultDenyOutbound == FirewallProfiles.None && allowOutToday && allowRules
            ? "Allow rules change nothing while outbound connections are allowed by default. Turn on \"Block outbound by default\" below to see what your allow rules leave out."
            : _plan.DefaultDenyOutbound != FirewallProfiles.None
                ? $"Default deny is on for {_plan.DefaultDenyOutbound}: every outbound connection no rule allows is blocked there. Check \"Would stop working\" before you export."
                : "Block rules take effect now; allow rules matter once outbound connections are blocked by default.";

        AffectedPanel.Children.Clear();
        var affected = e.Apps.Where(a => a.NewlyBlocked > 0 || a.NewlyAllowed > 0).Take(10).ToList();
        AffectedEmpty.Visibility = affected.Count == 0 ? Visibility.Visible : Visibility.Collapsed;
        foreach (var a in affected) AffectedPanel.Children.Add(AffectedRow(a, Parts));
        EffectNotes.Text = string.Join(" ", e.Notes);

        var byKey = e.Apps.ToDictionary(a => a.Key, StringComparer.Ordinal);
        foreach (var item in _items) item.SetEffect(byKey.GetValueOrDefault(item.App.Key));
        RenderPlan();
        if (_shown && Selected is { } selected) ShowAppDetails(selected);
    }

    private Grid AffectedRow(BuilderAppEffect a, Func<long, long, long, IReadOnlyList<BarSegment>> parts)
    {
        var row = new Grid { ColumnSpacing = 12, RowSpacing = 3 };
        row.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(200) });
        row.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
        row.RowDefinitions.Add(new RowDefinition());
        row.RowDefinitions.Add(new RowDefinition());
        row.RowDefinitions.Add(new RowDefinition());
        var name = new HyperlinkButton { Content = a.Label, Padding = new Thickness(0), VerticalAlignment = VerticalAlignment.Top };
        name.Click += (_, _) => SelectApp(a.Key);
        Grid.SetRowSpan(name, 2);
        row.Children.Add(name);
        var now = new SegmentBar { Height = 6 };
        now.SetData(parts(a.AllowedNow, a.BlockedNow, a.UnknownNow), $"{a.Label} today");
        ToolTipService.SetToolTip(now, "Today");
        Grid.SetColumn(now, 1);
        row.Children.Add(now);
        var planned = new SegmentBar { Height = 10 };
        planned.SetData(parts(a.AllowedPlanned, a.BlockedPlanned, a.UnknownPlanned), $"{a.Label} with the plan");
        Grid.SetColumn(planned, 1);
        Grid.SetRow(planned, 1);
        row.Children.Add(planned);
        string text = (a.NewlyBlocked > 0 ? $"{Format.Count(a.NewlyBlocked)} would stop working, e.g. {string.Join("; ", a.NewlyBlockedExamples.Take(2))}" : "")
            + (a.NewlyBlocked > 0 && a.NewlyAllowed > 0 ? ". " : "")
            + (a.NewlyAllowed > 0 ? $"{Format.Count(a.NewlyAllowed)} newly allowed" : "");
        var detail = new TextBlock { Text = text, TextWrapping = TextWrapping.Wrap, Style = (Style)Application.Current.Resources["CaptionTextBlockStyle"], Opacity = 0.85 };
        Grid.SetRow(detail, 2);
        Grid.SetColumnSpan(detail, 2);
        row.Children.Add(detail);
        return row;
    }

    private static string Signed(long n) => (n > 0 ? "+" : n < 0 ? "−" : "±") + Format.Count(Math.Abs(n));
    private static string Delta(long n, string suffix) => n == 0 ? $"unchanged {suffix}" : $"{Signed(n)} {suffix}";

    // ---- Export -----------------------------------------------------------------------------------

    private async void OnExport(object sender, RoutedEventArgs e) => await App.Guard(async () =>
    {
        var rules = _plan.Rules.Where(r => r.Enabled).ToList();
        if (rules.FirstOrDefault(r => BuilderPlanner.Validate(r).Any(p => p.IsError)) is { } bad)
        {
            Show(InfoBarSeverity.Error, "Not exported", $"\"{BuilderPlanner.Describe(bad)}\" has an error. Remove or fix it first.");
            return;
        }
        var drafts = rules.SelectMany(BuilderPlanner.ToDrafts).Select(d => Portability.Analyze(d, NetAuditor.Platform.Firewall.SystemFolders.Current).Rule).ToImmutableArray();
        var turnOff = _plan.TurnOffRuleIds
            .Select(id => new WeakeningRule(id, _existing.GetValueOrDefault(id)?.DisplayName ?? id, "turned off in the rules builder")).ToImmutableArray();
        var summary = new StackPanel { Spacing = 8 };
        summary.Children.Add(new TextBlock
        {
            TextWrapping = TextWrapping.Wrap,
            Text = $"{rules.Count} rule{(rules.Count == 1 ? "" : "s")} ({drafts.Length} firewall rule{(drafts.Length == 1 ? "" : "s")})"
                + (_plan.DefaultDenyOutbound != 0 ? $", outbound blocked by default on {_plan.DefaultDenyOutbound}" : "")
                + (_plan.DefaultDenyInbound != 0 ? $", inbound blocked by default on {_plan.DefaultDenyInbound}" : "")
                + (turnOff.IsEmpty ? "" : $", {turnOff.Length} existing rule{(turnOff.Length == 1 ? "" : "s")} switched off (not deleted)") + ".",
        });
        if (_effect is { NewlyBlocked: > 0 } effect)
            summary.Children.Add(new InfoBar
            {
                Severity = InfoBarSeverity.Warning, IsOpen = true, IsClosable = false, Title = "Some recorded traffic would stop working",
                Message = $"{Format.Count(effect.NewlyBlocked)} recorded connections of {effect.Apps.Count(a => a.NewlyBlocked > 0)} app(s) were allowed and would be blocked.",
            });
        summary.Children.Add(new TextBlock
        {
            TextWrapping = TextWrapping.Wrap, Style = (Style)Application.Current.Resources["CaptionTextBlockStyle"],
            Text = "The script changes nothing until you run it as administrator. It backs up the firewall first, supports -WhatIf to show what it would do, "
                + "and -Remove to take its rules away again. Default-deny is applied last, with an automatic rollback unless you confirm that everything still works.",
        });
        var dialog = new ContentDialog
        {
            Title = "Export as PowerShell", Content = summary, PrimaryButtonText = "Choose file…", CloseButtonText = "Cancel",
            DefaultButton = ContentDialogButton.Primary, XamlRoot = XamlRoot,
        };
        if (await dialog.ShowAsync() != ContentDialogResult.Primary) return;
        var path = await Pickers.SaveFileAsync($"{ProductInfo.Name}-rules", "PowerShell script", ".ps1");
        if (path is null) return;
        string script = PowerShellWriter.StandaloneExport(new ExportRequest
        {
            ExportId = RuleDraft.NewId(), Title = "Rules builder", Rules = drafts,
            DefaultDenyOutbound = _plan.DefaultDenyOutbound, DefaultDenyInbound = _plan.DefaultDenyInbound,
            DisableRules = turnOff,
        });
        try
        {
            await File.WriteAllTextAsync(path, script, PowerShellWriter.FileEncoding);
            Show(InfoBarSeverity.Success, "Exported", $"Saved {path}. Run it as administrator on the target computer; -WhatIf shows what it would do, -Remove takes its rules away again and switches turned-off rules back on.");
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            Show(InfoBarSeverity.Error, "Not exported", ex.Message);
        }
    });

    private void Show(InfoBarSeverity severity, string title, string message)
    {
        Message.Severity = severity;
        Message.Title = title;
        Message.Message = message;
        Message.IsOpen = true;
    }
}
