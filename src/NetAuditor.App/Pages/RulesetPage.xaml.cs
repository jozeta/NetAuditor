using System.Globalization;
using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;
using Microsoft.UI.Xaml.Navigation;
using NetAuditor.App.Services;
using NetAuditor.App.ViewModels;
using NetAuditor.Core.Changes;
using NetAuditor.Core.Firewall;
using NetAuditor.Core.Pipe;
using NetAuditor.Core.Ruleset;

namespace NetAuditor.App.Pages;

/// <summary>
/// The guided move to default-deny (prompt §8): observe, review applications, generate rules, check essentials
/// and existing rules, simulate, then apply one profile at a time through RuleHelper. The page changes nothing
/// itself; the drift tab only reports.
/// </summary>
public sealed partial class RulesetPage : Page, IAppPage
{
    private static readonly string[] DecisionNames = ["Not decided", "Allow", "Do not allow", "Later"];
    private static readonly string[] AdviceNames = ["Keep", "Replace", "Disable"];
    private static readonly FirewallProfiles[] ProfileChoices = [FirewallProfiles.Domain, FirewallProfiles.Private, FirewallProfiles.Public];

    private RulesetProject _project = new() { CreatedUtc = DateTime.UtcNow };
    private RulesetContextInfo? _context;
    private List<GeneratedRule> _generated = [];
    private DriftStateInfo? _drift;
    private bool _canSave = true;
    private int _generation;

    public RulesetPage() { InitializeComponent(); Localization.Localizer.Apply(Content); }

    protected override async void OnNavigatedTo(NavigationEventArgs e)
    {
        base.OnNavigatedTo(e);
        try
        {
            _project = RulesetStore.Load(out var problem);
            if (problem is not null) Show(InfoBarSeverity.Warning, problem);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            // Saving now would replace the project that could not be read.
            _canSave = false;
            Show(InfoBarSeverity.Error, $"The saved ruleset project could not be opened ({ex.Message}). Nothing is saved until you open this page again.");
        }
        RemoteBar.IsOpen = NativeSession.IsRemote;
        await App.Guard(RefreshAsync);
    }

    protected override void OnNavigatedFrom(NavigationEventArgs e)
    {
        base.OnNavigatedFrom(e);
        Capture();
        TrySave();
        _canSave = false; // from here a new page instance owns the choices; see Record
    }

    public void FocusSearch() => Steps.Focus(FocusState.Keyboard);

    public async Task RefreshAsync()
    {
        Capture();
        _context = await App.Data.RulesetContextAsync(CancellationToken.None);
        ShowObserve(_context);
        ShowApps(_context);
        ShowEssentialsAndExisting(_context);
        ShowRoute(_context);
        if (_generated.Count > 0 || _project.Selection.ApprovedApps.Count > 0) await GenerateAsync();
        if (_context.Problems.Count > 0) Show(InfoBarSeverity.Warning, string.Join(" ", _context.Problems));
    }

    // ---- step 1 ----

    private void ShowObserve(RulesetContextInfo c)
    {
        var cov = c.Coverage;
        CoverageText.Text = string.Join(Environment.NewLine, new[]
        {
            $"Observed since: {(cov.ObservationStartUtc is { } s ? Format.Time(s) : "not yet")} ({cov.DaysObserved.ToString("0.#", CultureInfo.CurrentCulture)} days)",
            $"Collector starts (usually restarts): {cov.CollectorStarts}",
            $"Network profiles seen: {(cov.ProfilesSeen.Count == 0 ? "none" : string.Join(", ", cov.ProfilesSeen))}",
            $"Windows Update traffic last seen: {Format.TimeOrNever(cov.WindowsUpdateSeenUtc)}",
            $"Connections in the last 30 days: {Format.Count(cov.Connections)}; programs: {Format.Count(cov.ProgramsSeen.Count)}",
            $"Applications to review: {c.Applications.Count}{(c.ApplicationsTruncated ? " (the riskiest 400 are listed)" : "")}",
        });
        var missing = new List<string>();
        if (cov.DaysObserved < BaselineCoverage.RecommendedDays) missing.Add($"observe at least {BaselineCoverage.RecommendedDays} days");
        if (cov.CollectorStarts < 2) missing.Add("include a restart");
        if (cov.WindowsUpdateSeenUtc is null) missing.Add("include a Windows Update cycle");
        if (cov.ProfilesSeen.Count < 2) missing.Add("use the networks you normally use (only one profile seen)");
        ReadinessText.Text = missing.Count == 0
            ? "The observation looks representative. Continue with step 2."
            : "Not ready yet: " + string.Join("; ", missing) + ". You can review applications already, but rules made now may miss what this computer does less often.";
        bool ready = missing.Count == 0;
        string key = ready ? "StatusGood" : "StatusWarning";
        ReadinessCard.Background = Controls.ChartTheme.Brush(this, key + "SubtleBrush");
        ReadinessCard.BorderThickness = new Thickness(0);
        ReadinessIcon.Glyph = ready ? "\uE73E" : "\uE7BA";
        ReadinessIcon.Foreground = Controls.ChartTheme.Brush(this, key + "TextBrush");

        ReadinessTiles.Children.Clear();
        ReadinessTiles.Children.Add(ReadinessTile("Days observed", $"{cov.DaysObserved.ToString("0.#", CultureInfo.CurrentCulture)} of {BaselineCoverage.RecommendedDays}",
            cov.DaysObserved / BaselineCoverage.RecommendedDays, "\uE787"));
        ReadinessTiles.Children.Add(ReadinessTile("Restarts seen", $"{cov.CollectorStarts} (2 or more)", cov.CollectorStarts / 2.0, "\uE777"));
        ReadinessTiles.Children.Add(ReadinessTile("Windows Update cycle", cov.WindowsUpdateSeenUtc is null ? "not seen yet" : "seen " + Format.Time(cov.WindowsUpdateSeenUtc.Value),
            cov.WindowsUpdateSeenUtc is null ? 0 : 1, "\uE895"));
        ReadinessTiles.Children.Add(ReadinessTile("Network profiles", cov.ProfilesSeen.Count == 0 ? "none seen" : string.Join(", ", cov.ProfilesSeen) + $" ({cov.ProfilesSeen.Count} of 2 or more)",
            cov.ProfilesSeen.Count / 2.0, "\uE701"));
    }

    /// <summary>One readiness criterion: icon, label, value, a progress bar and a met / not yet pill.</summary>
    private Border ReadinessTile(string label, string value, double progress, string glyph)
    {
        bool met = progress >= 1;
        var panel = new StackPanel { Spacing = 6 };
        var head = new Grid();
        var title = new StackPanel { Orientation = Orientation.Horizontal, Spacing = 8 };
        title.Children.Add(new FontIcon { Glyph = glyph, FontSize = 14, Foreground = Controls.ChartTheme.Brush(this, "Series1Brush") });
        title.Children.Add(new TextBlock { Text = label, Style = (Style)Application.Current.Resources["KpiLabelStyle"] });
        head.Children.Add(title);
        var pill = Controls.UiKit.Pill(this, met ? "Met" : "Not yet", met ? "StatusGood" : "StatusWarning", met ? "\uE73E" : "\uE7BA");
        pill.HorizontalAlignment = HorizontalAlignment.Right;
        head.Children.Add(pill);
        panel.Children.Add(head);
        panel.Children.Add(new TextBlock { Text = value, FontSize = 16, FontWeight = Microsoft.UI.Text.FontWeights.SemiBold, TextWrapping = TextWrapping.Wrap, MaxLines = 2 });
        panel.Children.Add(new ProgressBar { Value = Math.Clamp(progress, 0, 1) * 100, Maximum = 100, Margin = new Thickness(0, 4, 0, 0),
            ShowPaused = false, ShowError = false, IsIndeterminate = false });
        var card = new Border { Style = (Style)Application.Current.Resources["CardStyle"], Margin = new Thickness(0, 0, 12, 12), Child = panel };
        Microsoft.UI.Xaml.Automation.AutomationProperties.SetName(card, $"{label}: {value}, {(met ? "met" : "not yet")}");
        return card;
    }

    // ---- step 2 ----

    private void ShowApps(RulesetContextInfo c)
    {
        var rows = c.Applications.OrderByDescending(a => a.ReviewPriority).ThenByDescending(a => a.Connections).Select(a => new RulesetRow
        {
            Title = a.Label,
            Detail = string.Join(" · ", new[]
            {
                a.Program ?? "(no program path)",
                a.Publisher is { } p ? "publisher " + p : "no publisher",
                $"{Format.Count(a.Connections)} connection(s), {a.DistinctAddresses} address(es)",
                a.RemotePorts.Count > 0 ? "ports " + string.Join(", ", a.RemotePorts.Take(8)) : "",
                a.Concerns.Count > 0 ? "concerns: " + string.Join("; ", a.Concerns) : "",
            }.Where(s => s.Length > 0)),
            Badge = a.Concerns.Count > 0 ? "Review first" : a.SignatureStatus ?? "",
            Options = [.. DecisionNames],
            Selected = (int)(_project.Decisions.TryGetValue(a.Key, out var d) ? d : AppDecision.Undecided),
            Source = a,
        }).ToList();
        AppsList.ItemsSource = rows;
        UpdateAppsCount();
    }

    private void UpdateAppsCount()
    {
        if (AppsList.ItemsSource is not List<RulesetRow> rows) return;
        AppsCount.Text = $"{rows.Count(r => r.Selected == (int)AppDecision.Allow)} allowed, {rows.Count(r => r.Selected == (int)AppDecision.DoNotAllow)} not allowed, "
            + $"{rows.Count(r => r.Selected is (int)AppDecision.Undecided or (int)AppDecision.Later)} undecided of {rows.Count}.";
    }

    // ---- step 3 ----

    private async void OnGenerateClick(object sender, RoutedEventArgs e)
    {
        Capture();
        TrySave();
        await App.Guard(GenerateAsync);
    }

    /// <summary>Generates the rules for the applications allowed now. False when a newer request took over.</summary>
    private async Task<bool> GenerateAsync()
    {
        int generation = ++_generation;
        var approved = _project.Selection.ApprovedApps;
        if (approved.Count == 0)
        {
            _generated = [];
            RulesList.ItemsSource = null;
            RulesCount.Text = "No application is allowed yet: choose Allow in step 2.";
            return true;
        }
        var result = await App.Data.RulesetGenerateAsync(approved, CancellationToken.None);
        if (generation != _generation) return false;
        Capture(); // choices made while waiting
        if (!approved.SequenceEqual(_project.Selection.ApprovedApps)) return await GenerateAsync();
        _generated = result.Rules;
        var sel = _project.Selection;
        RulesList.ItemsSource = _generated.Select(g =>
        {
            string id = g.Choices[0].Draft.Id;
            var level = sel.Levels.TryGetValue(id, out var l) ? l : g.Recommended;
            var choice = g.Choice(level);
            return new RulesetRow
            {
                Title = g.Title,
                Detail = g.Reason + (choice is null ? "" : " " + choice.Explanation),
                Badge = g.Direction == RuleDirection.Inbound ? "Inbound" : g.IncludedByDefault ? $"{Format.Count(g.Connections)} conn." : "Left out",
                CanCheck = g.Direction == RuleDirection.Inbound || g.IncludedByDefault,
                Checked = g.Direction == RuleDirection.Inbound ? sel.IncludedInbound.Contains(id) : g.IncludedByDefault && !sel.ExcludedRules.Contains(id),
                Options = [.. g.Choices.Select(c => c.Level + (c.Available ? "" : " (not available)") + (c.Level == g.Recommended ? " (recommended)" : ""))],
                Selected = Math.Max(0, g.Choices.FindIndex(c => c.Level == level)),
                Source = g,
            };
        }).ToList();
        RulesCount.Text = $"{_generated.Count} rule(s) for {approved.Count} application(s)."
            + (result.Problems.Count > 0 ? " " + string.Join(" ", result.Problems.Select(p => p.Text).Take(3)) : "");
        return true;
    }

    // ---- step 4 ----

    private void ShowEssentialsAndExisting(RulesetContextInfo c)
    {
        var sel = _project.Selection;
        EssentialsList.ItemsSource = c.Essentials.Select(e => new RulesetRow
        {
            Title = e.Item.Name,
            Detail = e.Item.Why
                + (e.PresentDisabled.Count > 0 ? $" {e.PresentDisabled.Count} predefined rule(s) will be enabled." : "")
                + (e.Missing.Count > 0 ? $" Missing here: {string.Join(", ", e.Missing)}." : "")
                + $" Source: {e.Item.Basis}",
            Badge = e.Item.NeedsVmTest ? "Untested" : "",
            CanCheck = true,
            Checked = !sel.ExcludedEssentials.Contains(e.Item.Id),
            Source = e,
        }).ToList();

        ExistingList.ItemsSource = c.Existing.Select(r => new RulesetRow
        {
            Title = r.DisplayName,
            Detail = $"{r.Direction}, {r.Origin}. {r.Reason}",
            Badge = r.Central ? "Central" : r.Essential ? "Essential" : "",
            Options = [.. AdviceNames],
            Selected = (int)(sel.ExistingChoices.TryGetValue(r.RuleId, out var a) ? a : r.Advice),
            CanChoose = !r.Central && !r.Essential,
            Source = r,
        }).ToList();
        AdminListButton.IsEnabled = c.AdminChangeList.Length > 0;
    }

    private void OnCopyAdminListClick(object sender, RoutedEventArgs e)
    {
        if (_context is null) return;
        var package = new Windows.ApplicationModel.DataTransfer.DataPackage();
        package.SetText(_context.AdminChangeList);
        Windows.ApplicationModel.DataTransfer.Clipboard.SetContent(package);
        Show(InfoBarSeverity.Success, "The administrator's change list was copied.");
    }

    // ---- step 5 ----

    private async void OnSimulateClick(object sender, RoutedEventArgs e) => await App.Guard(SimulateAsync);

    private async Task SimulateAsync()
    {
        Capture();
        TrySave();
        var profile = ProfileChoices[Math.Clamp(SimProfile.SelectedIndex, 0, 2)];
        var defaults = new List<PlannedDefault>();
        if (SimOutbound.IsChecked == true) defaults.Add(new(profile, RuleDirection.Outbound, DefaultAction.Block));
        if (SimInbound.IsChecked == true) defaults.Add(new(profile, RuleDirection.Inbound, DefaultAction.Block));
        SimSummary.Text = "Simulating… (this replays every recorded connection and can take a little while)";
        SimList.ItemsSource = null;
        var result = await App.Data.RulesetSimulateAsync(_project.Selection with { Defaults = defaults }, CancellationToken.None);
        var s = result.Simulation;
        bool seen = _context?.Coverage.ProfilesSeen.Contains(profile.ToString()) ?? true;
        SimSummary.Text = (seen ? "" : $"No traffic was recorded on the {profile} profile, so its new defaults change nothing in this replay. Choose a profile you have used, or observe longer.{Environment.NewLine}")
            + $"Last {result.Days} days. Each connection is evaluated on the profile it was seen on, with the planned rules on every profile and the planned defaults on the {profile} profile: "
            + $"{Format.Count(s.Connections)} connection(s). Now: {Format.Count(s.AllowedNow)} allowed, {Format.Count(s.BlockedNow)} blocked, {Format.Count(s.UnknownNow)} unknown. "
            + $"Planned: {Format.Count(s.AllowedPlanned)} allowed, {Format.Count(s.BlockedPlanned)} blocked, {Format.Count(s.UnknownPlanned)} unknown."
            + (s.Notes.Count + result.Notes.Count > 0 ? Environment.NewLine + string.Join(Environment.NewLine, s.Notes.Concat(result.Notes).Take(12)) : "");
        SimList.ItemsSource = s.Programs.Select(p => new RulesetRow
        {
            Title = Format.FileName(p.Program) + (p.Service is { Length: > 0 } svc ? $" ({svc})" : "") + (p.PathUnverified ? " [unverified]" : ""),
            Detail = $"{p.Program}. Now {Format.Count(p.AllowedNow)} allowed / {Format.Count(p.BlockedNow)} blocked; planned {Format.Count(p.AllowedPlanned)} allowed / {Format.Count(p.BlockedPlanned)} blocked"
                     + (p.UnknownPlanned > 0 ? $" / {Format.Count(p.UnknownPlanned)} unknown" : "") + ".",
            Badge = p.BlockedPlanned > p.BlockedNow ? "Would lose access" : "",
            Source = p,
        }).ToList();
    }

    // ---- step 6 ----

    private void ShowRoute(RulesetContextInfo c)
    {
        RouteText.Text = $"Management: {c.Management}. {c.Route.Explanation}";
        ApplyButton.IsEnabled = c.Route.LocalAllowed;
        ReturnButton.IsEnabled = _project.FirstBackupId is not null;
        if (ChangeService.WhyNot is { } why) ApplyText.Text = why;
    }

    private async void OnApplyClick(object sender, RoutedEventArgs e)
    {
        ApplyButton.IsEnabled = false; // one change at a time
        try { await App.Guard(ApplyAsync); }
        finally { ApplyButton.IsEnabled = _context?.Route.LocalAllowed == true; }
    }

    private async Task ApplyAsync()
    {
        Capture();
        TrySave();
        if (_context is null) return;
        if (!_context.Route.LocalAllowed) { Show(InfoBarSeverity.Warning, _context.Route.Explanation); return; }
        // Always for the applications allowed now: an older set may cover one that is no longer allowed, or miss a new one.
        if (!await GenerateAsync()) { Show(InfoBarSeverity.Warning, "The rules were being generated again. Choose Apply once more."); return; }
        bool outbound = ApplyOutbound.IsChecked == true, inbound = ApplyInbound.IsChecked == true;
        if (!outbound && !inbound) { Show(InfoBarSeverity.Warning, "Choose outbound, inbound or both."); return; }
        var profile = ProfileChoices[Math.Clamp(ApplyProfile.SelectedIndex, 0, 2)];

        var composed = RulesetComposer.Compose(_project.Selection, _generated, _context.Essentials, _context.Existing);
        var existing = _context.RulesetRules.Select(d => d.ToFirewallRule()).ToList();
        var set = LocalStepPlanner.Build(composed.Plan, profile, outbound, inbound, existing, DateTime.UtcNow, Environment.GetEnvironmentVariable);
        ApplyText.Text = $"Handing {set.Operations.Length} change(s) to RuleHelper: {set.Title}."
            + (composed.Notes.Count > 0 ? Environment.NewLine + string.Join(Environment.NewLine, composed.Notes.Take(10)) : "");

        var result = await App.Changes.ApplyAsync(set);
        MainWindow.Instance?.SetStatus(result.Message);
        ApplyText.Text += Environment.NewLine + result.Message;
        if (result.Outcome is not (HelperOutcome.Applied or HelperOutcome.AppliedWithProblems)) return;

        var record = App.Changes.Records(out _).FirstOrDefault(r => r.Applied.Id == set.Id);
        var changedUtc = DateTime.UtcNow;
        Record(p => p with { AppliedChangeIds = [.. p.AppliedChangeIds, set.Id], FirstBackupId = p.FirstBackupId ?? record?.BackupId });
        ReturnButton.IsEnabled = _project.FirstBackupId is not null;
        ApplyText.Text += Environment.NewLine + $"Test what you use now. Then open the Changes page and choose \"Confirm it works…\" within {set.RollbackMinutes} minutes, or the previous configuration returns by itself.";
        _ = App.Guard(() => TakeBaselineAsync(changedUtc));
    }

    /// <summary>
    /// The accepted state after applying is the new drift baseline. The collector reads the rules about once a minute:
    /// a state read before the change would make the ruleset itself look like drift.
    /// </summary>
    private async Task TakeBaselineAsync(DateTime changedUtc)
    {
        string? why = null;
        for (int i = 0; i < 24; i++)
        {
            try
            {
                var state = await App.Data.DriftStateAsync(CancellationToken.None);
                if (App.IsSynthetic || state.Current.TakenUtc >= changedUtc)
                {
                    _drift = state;
                    Record(p => p with { Baseline = state.Current });
                    return;
                }
            }
            catch (DataUnavailableException ex) { why = ex.Message; }
            await Task.Delay(TimeSpan.FromSeconds(5));
        }
        Show(InfoBarSeverity.Warning, $"The state after the change was not recorded for the drift check{(why is null ? "" : $" ({why})")}. Open the drift tab later and accept the current state.");
    }

    private async void OnReturnClick(object sender, RoutedEventArgs e) => await App.Guard(async () =>
    {
        if (_project.FirstBackupId is not { } backup) return;
        var set = new ChangeSet
        {
            Id = NetAuditor.Core.Planning.RuleDraft.NewId(), CreatedUtc = DateTime.UtcNow,
            Title = "Return to the configuration before the ruleset", Operations = [ChangeOperation.Restore(backup)],
        };
        var result = await App.Changes.ApplyAsync(set);
        MainWindow.Instance?.SetStatus(result.Message);
        ApplyText.Text = result.Message;
    });

    // ---- administrator's package ----

    private async void OnExportPackageClick(object sender, RoutedEventArgs e) => await App.Guard(ExportPackageAsync);

    private async Task ExportPackageAsync()
    {
        Capture();
        TrySave();
        if (_context is null) return;
        if (!await GenerateAsync()) { Show(InfoBarSeverity.Warning, "The rules were being generated again. Choose Export once more."); return; }
        var target = PackageTarget.SelectedIndex == 1 ? CentralTarget.Intune : CentralTarget.GroupPolicy;
        var profiles = (PkgDomain.IsChecked == true ? FirewallProfiles.Domain : 0) | (PkgPrivate.IsChecked == true ? FirewallProfiles.Private : 0)
                       | (PkgPublic.IsChecked == true ? FirewallProfiles.Public : 0);
        IReadOnlyList<ChannelRule> channel;
        try
        {
            channel = target == CentralTarget.Intune ? ManagementChannel.ForIntune()
                : ManagementChannel.ForGroupPolicy([.. DomainControllers.Text.Split([',', ';', ' '], StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries)]);
        }
        catch (ArgumentException ex) { Show(InfoBarSeverity.Warning, ex.Message); return; }

        var composed = RulesetComposer.Compose(_project.Selection, _generated, _context.Essentials, _context.Existing);
        CentralPackage package;
        NetAuditor.Scripting.PackageFile[] files;
        try
        {
            package = CentralPackageBuilder.Build(composed.Plan, target, channel, profiles, PkgOutbound.IsChecked == true, PkgInbound.IsChecked == true,
                PkgIgnoreLocal.IsChecked == true, $"{NetAuditor.Core.ProductInfo.Name} default-deny", DateTime.UtcNow);
            files = [.. NetAuditor.Scripting.CentralPackageWriter.Files(package)];
        }
        catch (Exception ex) when (ex is ArgumentException or InvalidOperationException) { Show(InfoBarSeverity.Warning, ex.Message); return; }

        var folder = await Pickers.FolderAsync();
        if (folder is null) return;
        // Each package gets its own new folder, so an older package is never mixed with or overwritten by this one.
        string dir = Path.Combine(folder, $"{NetAuditor.Core.ProductInfo.Name}-package-{package.PackageId[..8]}");
        Directory.CreateDirectory(dir);
        foreach (var f in files)
            await File.WriteAllTextAsync(Path.Combine(dir, f.Name), f.Text, NetAuditor.Scripting.PowerShellWriter.FileEncoding);

        Record(p => p with { Package = package });
        PackageText.Text = $"Saved {files.Length} file(s) to {dir}: package A with {package.Rules.Length} rule(s) ({package.ChannelRuleIds.Length} for the management channel), "
            + $"package B with {package.Defaults.Length} default setting(s). Start with RolloutGuide.md."
            + (composed.Notes.Count > 0 ? Environment.NewLine + string.Join(Environment.NewLine, composed.Notes.Take(8)) : "");
    }

    private async void OnVerifyPackageClick(object sender, RoutedEventArgs e) => await App.Guard(async () =>
    {
        if (_project.Package is not { } package) { PackageText.Text = "No package was exported from this app yet. Export it, deploy package A, then verify here."; return; }
        var result = await App.Data.PackageVerifyAsync(new PackageVerifyRequest([.. package.Rules], [.. package.ChannelRuleIds]), CancellationToken.None);
        var problems = result.Rules.Where(r => r.State != PackageRuleState.Present).Take(15)
            .Select(r => $"{r.State}: {r.DisplayName}{(r.Channel ? " (management channel)" : "")}. {r.Detail}");
        PackageText.Text = result.Summary
            + (result.Conflicts.Count > 0 ? Environment.NewLine + string.Join(Environment.NewLine, result.Conflicts.Take(10)) : "")
            + (result.ReadyForB ? "" : Environment.NewLine + string.Join(Environment.NewLine, problems));
    });

    // ---- drift ----

    private async void OnDriftClick(object sender, RoutedEventArgs e) => await App.Guard(DriftAsync);

    private async Task DriftAsync()
    {
        _drift = await App.Data.DriftStateAsync(CancellationToken.None);
        AcceptButton.IsEnabled = true;
        if (_project.Baseline is not { } baseline)
        {
            DriftList.ItemsSource = null;
            DriftCount.Text = "No accepted state yet. It is recorded when you apply the ruleset, or choose \"Accept the current state\".";
            return;
        }
        var items = DriftDetector.Compare(baseline, _drift.Current, _drift.Usage);
        DriftList.ItemsSource = items.Select(i => new RulesetRow
        {
            Title = i.Subject, Detail = i.Detail, Badge = i.Highlight ? "Needs attention" : i.Kind.ToString(), Source = i,
        }).ToList();
        DriftCount.Text = items.Count == 0
            ? $"Nothing changed since {Format.Time(baseline.TakenUtc)}."
            : $"{items.Count} difference(s) since {Format.Time(baseline.TakenUtc)}, {items.Count(i => i.Highlight)} needing attention.";
    }

    private async void OnAcceptClick(object sender, RoutedEventArgs e) => await App.Guard(async () =>
    {
        _drift ??= await App.Data.DriftStateAsync(CancellationToken.None);
        var accepted = _drift.Current;
        Record(p => p with { Baseline = accepted });
        await DriftAsync();
    });

    // ---- shared ----

    /// <summary>Copies the choices in the lists into the project.</summary>
    private void Capture()
    {
        var sel = _project.Selection;
        var decisions = new Dictionary<string, AppDecision>(_project.Decisions, StringComparer.Ordinal);
        if (AppsList.ItemsSource is List<RulesetRow> apps)
            foreach (var row in apps)
                if (row.Source is ApplicationSummary a) decisions[a.Key] = (AppDecision)Math.Clamp(row.Selected, 0, 3);

        var levels = new Dictionary<string, ScopeLevel>(sel.Levels, StringComparer.Ordinal);
        var included = new HashSet<string>(sel.IncludedInbound, StringComparer.Ordinal);
        var excluded = new HashSet<string>(sel.ExcludedRules, StringComparer.Ordinal);
        if (RulesList.ItemsSource is List<RulesetRow> rules)
            foreach (var row in rules)
            {
                if (row.Source is not GeneratedRule g) continue;
                string id = g.Choices[0].Draft.Id;
                if (row.Selected >= 0 && row.Selected < g.Choices.Count) levels[id] = g.Choices[row.Selected].Level;
                if (g.Direction == RuleDirection.Inbound) { if (row.Checked) included.Add(id); else included.Remove(id); }
                else if (row.Checked) excluded.Remove(id); else excluded.Add(id);
            }

        var excludedEssentials = new HashSet<string>(sel.ExcludedEssentials, StringComparer.Ordinal);
        if (EssentialsList.ItemsSource is List<RulesetRow> essentials)
            foreach (var row in essentials)
                if (row.Source is EssentialStatus e) { if (row.Checked) excludedEssentials.Remove(e.Item.Id); else excludedEssentials.Add(e.Item.Id); }

        var choices = new Dictionary<string, ExistingAdvice>(sel.ExistingChoices, StringComparer.OrdinalIgnoreCase);
        if (ExistingList.ItemsSource is List<RulesetRow> existing)
            foreach (var row in existing)
                if (row.Source is ExistingRuleRecommendation r && row.CanChoose)
                {
                    var chosen = (ExistingAdvice)Math.Clamp(row.Selected, 0, 2);
                    if (chosen == r.Advice) choices.Remove(r.RuleId); else choices[r.RuleId] = chosen;
                }

        _project = _project with
        {
            Decisions = decisions,
            Selection = sel with
            {
                ApprovedApps = [.. decisions.Where(d => d.Value == AppDecision.Allow).Select(d => d.Key).Order(StringComparer.Ordinal)],
                Levels = levels, IncludedInbound = [.. included], ExcludedRules = [.. excluded],
                ExcludedEssentials = [.. excludedEssentials], ExistingChoices = choices,
            },
        };
        UpdateAppsCount();
    }

    /// <summary>Saves the choices on this page; everything else in the project is kept as saved.</summary>
    private bool TrySave() => _canSave && Update(p => p with { Decisions = _project.Decisions, Selection = _project.Selection });

    /// <summary>
    /// Saves something that happened (a change was applied, a package exported). Also after the user left the page, so
    /// it changes only its own part: a newer page may have saved other choices.
    /// </summary>
    private void Record(Func<RulesetProject, RulesetProject> change)
    {
        if (!Update(change)) _project = change(_project);
    }

    private bool Update(Func<RulesetProject, RulesetProject> change)
    {
        try
        {
            var saved = RulesetStore.Update(change);
            _project = saved with { Decisions = _project.Decisions, Selection = _project.Selection };
            return true;
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException)
        {
            Show(InfoBarSeverity.Error, $"The ruleset project could not be saved: {e.Message}");
            return false;
        }
    }

    private void OnSaveClick(object sender, RoutedEventArgs e)
    {
        Capture();
        if (!_canSave) { Show(InfoBarSeverity.Error, "Not saved: the saved project could not be opened. Open this page again."); return; }
        if (!TrySave()) return; // the error is shown
        Show(InfoBarSeverity.Success, App.IsSynthetic ? "Kept for this session (synthetic data is never saved)." : $"Saved to {RulesetStore.FilePath}.");
    }

    private async void OnRefreshClick(object sender, RoutedEventArgs e) => await App.Guard(RefreshAsync);

    private void OnStepChanged(SelectorBar sender, SelectorBarSelectionChangedEventArgs args)
    {
        string tag = sender.SelectedItem?.Tag as string ?? "observe";
        Capture();
        ObservePanel.Visibility = Vis(tag == "observe");
        AppsPanel.Visibility = Vis(tag == "apps");
        RulesPanel.Visibility = Vis(tag == "rules");
        ExistingPanel.Visibility = Vis(tag == "existing");
        SimulatePanel.Visibility = Vis(tag == "simulate");
        ApplyPanel.Visibility = Vis(tag == "apply");
        DriftPanel.Visibility = Vis(tag == "drift");
        if (tag == "rules") _ = App.Guard(GenerateAsync);
    }

    private static Visibility Vis(bool on) => on ? Visibility.Visible : Visibility.Collapsed;

    private void Show(InfoBarSeverity severity, string message)
    {
        MessageBar.Severity = severity;
        MessageBar.Message = message;
        MessageBar.IsOpen = true;
    }
}
