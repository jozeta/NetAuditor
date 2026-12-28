using System.Collections.Immutable;
using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;
using Microsoft.UI.Xaml.Navigation;
using NetAuditor.App.Services;
using NetAuditor.App.ViewModels;
using NetAuditor.Core.Changes;
using NetAuditor.Core.Firewall;
using NetAuditor.Core.Planning;
using NetAuditor.Scripting;

namespace NetAuditor.App.Pages;

/// <summary>
/// The single-rule builder (prompt §7). It can start empty, from an observed connection (scope ladder),
/// or from a rule this app created (edit). Check validates, explains and replays the draft; Apply hands
/// a one-operation change set to RuleHelper; Export writes a standalone PowerShell script.
/// </summary>
public sealed partial class BuilderPage : Page, IAppPage
{
    private string _id = RuleDraft.NewId();

    // The draft the form was filled from. Fields the form has no control for (package, App Control tag,
    // local addresses, ICMP types, interface types, enabled state) are kept from it, so editing never drops a condition.
    private RuleDraft? _original;

    // The opened rule uses a protocol the form cannot show: it is shown read-only and cannot be applied.
    private bool _unrepresentable;

    // When editing: the rule as it was when opened. RuleHelper refuses the edit if the rule has changed since.
    private RuleDraft? _expected;
    private bool _editing;
    private string? _intendedProgram;
    private ScopeSubject? _subject;
    private RuleDraft? _checked;
    // Raised by every edit, check and new form: a check that finishes late must not approve what the form no longer shows.
    private int _version;
    private int _form;
    private bool _checking;

    public BuilderPage()
    {
        InitializeComponent();
        Localization.Localizer.Apply(Content);
        foreach (var box in new[] { NameBox, ProgramBox, ServiceBox, RemotePortsBox, RemoteAddressesBox, LocalPortsBox, DescriptionBox })
            box.TextChanged += (_, _) => Invalidate();
        foreach (var combo in new[] { DirectionBox, ActionBox, ProtocolBox }) combo.SelectionChanged += (_, _) => Invalidate();
        foreach (var check in new[] { DomainBox, PrivateBox, PublicBox }) { check.Checked += (_, _) => Invalidate(); check.Unchecked += (_, _) => Invalidate(); }
    }

    public Task RefreshAsync() => CheckAsync();

    public void FocusSearch() => NameBox.Focus(FocusState.Keyboard);

    protected override void OnNavigatedTo(NavigationEventArgs e)
    {
        base.OnNavigatedTo(e);
        ModeBar.Message = ChangeService.WhyNot ?? "";
        ModeBar.IsOpen = ChangeService.WhyNot is not null;
        if (e.Parameter is not null) Open(e.Parameter);
    }

    /// <summary>Starts the builder from a connection (<see cref="ScopeSubject"/>) or an app-created rule (<see cref="RuleDraft"/>, edited in place).</summary>
    public void Open(object parameter)
    {
        Clear();
        switch (parameter)
        {
            case ScopeSubject subject:
                _subject = subject;
                _intendedProgram = subject.Program;
                var options = ScopeLadder.Suggest(subject);
                Ladder.ItemsSource = options.Select(o => new ScopeItem(o)).ToList();
                LadderPanel.Visibility = Visibility.Visible;
                Ladder.SelectedIndex = options.ToList().FindIndex(o => o.Recommended);
                break;
            case RuleDraft draft:
                _editing = true;
                _expected = draft;
                Fill(draft);
                ResultBar.Severity = InfoBarSeverity.Informational;
                ResultBar.Title = "Editing a rule this app created";
                ResultBar.Message = _unrepresentable
                    ? $"This rule uses protocol {draft.Protocol}, which the form cannot show. It can be removed, but not edited here."
                    : "Applying replaces the rule with the new definition; conditions the form does not show are kept"
                      + (draft.Enabled ? "." : ", and the rule stays disabled.") + " The Changes page can undo it.";
                ResultBar.IsOpen = true;
                break;
        }
    }

    private void OnScopeChanged(object sender, SelectionChangedEventArgs e)
    {
        if (Ladder.SelectedItem is ScopeItem item) Fill(item.Option.Draft with { Id = _id });
    }

    private void Fill(RuleDraft d)
    {
        _id = d.Id;
        _original = d;
        _unrepresentable = IpProtocol.Parse(d.Protocol) is { IsAny: false, Number: not (6 or 17 or 1 or 58) };
        NameBox.Text = d.DisplayName;
        Select(DirectionBox, d.Direction.ToString());
        Select(ActionBox, d.Action.ToString());
        ProgramBox.Text = d.Program ?? "";
        ServiceBox.Text = d.Service ?? "";
        Select(ProtocolBox, IpProtocol.Parse(d.Protocol) switch { { Number: 6 } => "TCP", { Number: 17 } => "UDP", { Number: 1 } => "ICMPv4", { Number: 58 } => "ICMPv6", _ => "Any" });
        RemotePortsBox.Text = string.Join(", ", d.RemotePorts);
        RemoteAddressesBox.Text = string.Join(", ", d.RemoteAddresses);
        LocalPortsBox.Text = string.Join(", ", d.LocalPorts);
        DomainBox.IsChecked = d.Profiles.HasFlag(FirewallProfiles.Domain);
        PrivateBox.IsChecked = d.Profiles.HasFlag(FirewallProfiles.Private);
        PublicBox.IsChecked = d.Profiles.HasFlag(FirewallProfiles.Public);
        DescriptionBox.Text = d.Description ?? "";
        ShowLifetime();
        Invalidate();
    }

    private static void Select(ComboBox box, string tag) =>
        box.SelectedIndex = Math.Max(0, box.Items.Cast<ComboBoxItem>().ToList().FindIndex(i => string.Equals((string)i.Tag, tag, StringComparison.OrdinalIgnoreCase)));

    private static string TagOf(ComboBox box) => (box.SelectedItem as ComboBoxItem)?.Tag as string ?? "";

    private static ImmutableArray<string> List(TextBox box) =>
        [.. box.Text.Split([',', ';', ' ', '\n', '\r', '\t'], StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries)];

    private RuleDraft Current() => (_original ?? new RuleDraft { Id = _id, DisplayName = "" }) with
    {
        Id = _id,
        DisplayName = NameBox.Text.Trim(),
        Description = string.IsNullOrWhiteSpace(DescriptionBox.Text) ? null : DescriptionBox.Text.Trim(),
        Direction = Enum.Parse<RuleDirection>(TagOf(DirectionBox)),
        Action = Enum.Parse<RuleAction>(TagOf(ActionBox)),
        Program = string.IsNullOrWhiteSpace(ProgramBox.Text) ? null : ProgramBox.Text.Trim(),
        Service = string.IsNullOrWhiteSpace(ServiceBox.Text) ? null : ServiceBox.Text.Trim(),
        // A protocol the form cannot show is kept, never replaced by what the combo box happens to show.
        Protocol = _unrepresentable ? _original!.Protocol : TagOf(ProtocolBox),
        RemotePorts = List(RemotePortsBox),
        RemoteAddresses = List(RemoteAddressesBox),
        LocalPorts = List(LocalPortsBox),
        Profiles = (DomainBox.IsChecked == true ? FirewallProfiles.Domain : 0) | (PrivateBox.IsChecked == true ? FirewallProfiles.Private : 0)
                 | (PublicBox.IsChecked == true ? FirewallProfiles.Public : 0),
    };

    /// <summary>Any edit makes the last check stale: Apply and Export need a fresh one.</summary>
    private void Invalidate()
    {
        _version++;
        if (_checking)
        {
            _checking = Busy.IsActive = false;
            PreviewText.Text = "The rule was changed during the check. Check again.";
        }
        _checked = null;
        ApplyButton.IsEnabled = ExportButton.IsEnabled = false;
    }

    private async void OnCheckClick(object sender, RoutedEventArgs e) => await App.Guard(CheckAsync);

    private async Task CheckAsync()
    {
        int version = ++_version;
        _checked = null;
        ApplyButton.IsEnabled = ExportButton.IsEnabled = false;
        var draft = Current();
        var advice = new List<AdviceItem>();
        var problems = RuleDraftValidator.Validate(draft);
        foreach (var p in problems)
            advice.Add(new AdviceItem(p.IsError ? $"Cannot be created: {p.Field}" : p.Field, p.Text, p.IsError ? InfoBarSeverity.Error : InfoBarSeverity.Warning));
        ResultsPanel.Visibility = Visibility.Visible;
        AdviceList.ItemsSource = advice;
        PreviewList.ItemsSource = null;
        RelationList.ItemsSource = null;
        if (problems.Any(p => p.IsError))
        {
            SummaryText.Text = "Correct the errors below, then check again.";
            PreviewText.Text = "";
            CommandBox.Text = "";
            return;
        }

        SummaryText.Text = ChangeDescriber.Summary(draft);
        CommandBox.Text = PowerShellWriter.NewRuleCommand(draft);
        _checking = Busy.IsActive = true;
        try
        {
            var check = await App.Data.DraftCheckAsync(draft, _intendedProgram, CancellationToken.None);
            if (version != _version) return;
            var context = new AdviceContext
            {
                Profiles = [.. check.Profiles], RemoteSession = NativeSession.IsRemote,
                Environment = Environment.GetEnvironmentVariable,
                DestinationOrganisation = _subject?.Organisation, DestinationHostname = _subject?.Hostname,
            };
            foreach (var a in BuilderAdvice.For(draft, context))
                advice.Add(new AdviceItem(a.Title, a.Text, a.Severity switch { AdviceSeverity.Error => InfoBarSeverity.Error, AdviceSeverity.Warning => InfoBarSeverity.Warning, _ => InfoBarSeverity.Informational }));
            var portable = Portability.Analyze(draft, NetAuditor.Platform.Firewall.SystemFolders.Current);
            foreach (var flag in portable.Flags) advice.Add(new AdviceItem("When exported to another computer", flag, InfoBarSeverity.Informational));
            AdviceList.ItemsSource = advice.ToList();

            var p = check.Preview;
            PreviewText.Text = p.Evaluated == 0
                ? $"No recorded connections in the last {check.Days} days were in this direction and profile."
                : $"Of {Format.Count(p.Evaluated)} recorded connections in this direction (last {check.Days} days), this rule would have matched {Format.Count(p.Matched)}"
                  + (p.Unknown > 0 ? $"; for {Format.Count(p.Unknown)} more it cannot be decided from what was recorded." : ".")
                  + (p.OtherPrograms.Count > 0 ? " It would also match other programs than the one it was built for:" : "");
            var lines = (p.OtherPrograms.Count > 0 ? p.OtherPrograms : p.Programs).Select(x => new TextItem($"{x.Label}: {Format.Count(x.Connections)} connections")).ToList();
            PreviewList.ItemsSource = lines;

            // Conflicts first (they change what the rule can do), then duplicates and coverage; the first 20 are listed.
            var ordered = check.Relations.OrderBy(r => r.Kind is DraftRelationKind.BlockedBy or DraftRelationKind.Overrides ? 0 : r.Kind == DraftRelationKind.Duplicate ? 1 : 2).ToList();
            var relations = ordered.Take(20).Select(r => new TextItem($"{RelationLabel(r.Kind)}: \"{r.DisplayName}\" ({r.Origin}) {r.Text}")).ToList();
            if (ordered.Count > 20) relations.Add(new TextItem($"… and {Format.Count(ordered.Count - 20)} more related rules."));
            if (relations.Count == 0) relations.Add(new TextItem("No existing rule duplicates, covers, or conflicts with this rule."));
            RelationList.ItemsSource = relations;

            _checked = draft;
            bool blocked = advice.Any(a => a.Severity == InfoBarSeverity.Error);
            ApplyButton.IsEnabled = !blocked && !_unrepresentable;
            ExportButton.IsEnabled = !_unrepresentable;
        }
        catch (DataUnavailableException ex)
        {
            if (version != _version) return;
            PreviewText.Text = $"The history could not be checked: {ex.Message}";
            _checked = draft;
            ExportButton.IsEnabled = !_unrepresentable;
            ApplyButton.IsEnabled = false;
        }
        finally { if (version == _version) _checking = Busy.IsActive = false; }
    }

    private static string RelationLabel(DraftRelationKind kind) => kind switch
    {
        DraftRelationKind.Duplicate => "Duplicate",
        DraftRelationKind.AlreadyCovered => "Already covered by",
        DraftRelationKind.MakesRedundant => "Would make redundant",
        DraftRelationKind.BlockedBy => "Blocked by",
        DraftRelationKind.Overrides => "Overrides",
        _ => kind.ToString(),
    };

    /// <summary>Hours a new rule lasts; 0 = permanent. Set for new rules only: an edited rule keeps the end it has.</summary>
    private int LifetimeHours => _editing ? 0 : int.Parse(TagOf(LifetimeBox) is { Length: > 0 } t ? t : "0", System.Globalization.CultureInfo.InvariantCulture);

    private void OnLifetimeChanged(object sender, SelectionChangedEventArgs e) => ShowLifetime();

    private void ShowLifetime()
    {
        if (LifetimeText is null) return; // while the page is being built
        LifetimeBox.IsEnabled = !_editing;
        LifetimeText.Text = _editing
            ? _original?.ExpiresUtc is { } end ? $"This rule ends {Format.Time(end)}. Editing keeps that time." : ""
            : LifetimeHours > 0 ? "A scheduled task removes the rule when the time is up. You approve both the rule and its end in RuleHelper. A temporary rule cannot be exported." : "";
    }

    private async void OnApplyClick(object sender, RoutedEventArgs e) => await App.Guard(ApplyAsync);

    private async Task ApplyAsync()
    {
        if (_checked is not { } draft) return;
        if (LifetimeHours is > 0 and var hours)
        {
            var end = DateTime.UtcNow.AddHours(hours);
            // Whole minutes, rounded up.
            draft = draft with { ExpiresUtc = new DateTime((end.Ticks / TimeSpan.TicksPerMinute + 1) * TimeSpan.TicksPerMinute, DateTimeKind.Utc) };
        }
        var set = new ChangeSet
        {
            Id = RuleDraft.NewId(), Title = (_editing ? "Change rule: " : "Create rule: ") + draft.DisplayName, CreatedUtc = DateTime.UtcNow,
            Operations = [_editing ? ChangeOperation.Update(draft, _expected) : ChangeOperation.Create(draft)],
        };
        int form = _form;
        ApplyButton.IsEnabled = false;
        Busy.IsActive = true;
        try
        {
            var result = await App.Changes.ApplyAsync(set);
            if (form != _form)
            {
                // Another rule was opened meanwhile: the result is not about what the form shows now.
                MainWindow.Instance?.SetStatus($"{set.Title}: {result.Message}");
                return;
            }
            ResultBar.Severity = result.Outcome switch
            {
                HelperOutcome.Applied => InfoBarSeverity.Success,
                HelperOutcome.AppliedWithProblems => InfoBarSeverity.Warning,
                HelperOutcome.Cancelled or HelperOutcome.NotApplied => InfoBarSeverity.Informational,
                _ => InfoBarSeverity.Error,
            };
            ResultBar.Title = result.Outcome == HelperOutcome.Applied ? "Done" : "Result";
            ResultBar.Message = result.Message;
            ResultBar.IsOpen = true;
            if (result.Outcome is HelperOutcome.Applied or HelperOutcome.AppliedWithProblems)
            {
                _editing = true; // the rule exists now: a further apply edits it
                _expected = _original = draft;
                ShowLifetime();
                App.Connections.Invalidate();
            }
        }
        finally
        {
            Busy.IsActive = false;
            ApplyButton.IsEnabled = _checked is not null && !_unrepresentable;
        }
    }

    private async void OnExportClick(object sender, RoutedEventArgs e) => await App.Guard(ExportAsync);

    private async Task ExportAsync()
    {
        if (_checked is not { } draft) return;
        var portable = Portability.Analyze(draft, NetAuditor.Platform.Firewall.SystemFolders.Current).Rule;
        string script = PowerShellWriter.StandaloneExport(new ExportRequest { ExportId = RuleDraft.NewId(), Title = draft.DisplayName, Rules = [portable] });
        var file = await Pickers.SaveFileAsync($"{NetAuditor.Core.ProductInfo.Name}-rule", "PowerShell script", ".ps1");
        if (file is null) return;
        await File.WriteAllTextAsync(file, script, PowerShellWriter.FileEncoding);
        ResultBar.Severity = InfoBarSeverity.Success;
        ResultBar.Title = "Exported";
        ResultBar.Message = $"Saved {file}. Run it as administrator on the target computer; -WhatIf shows what it would do, -Remove takes its rules away again.";
        ResultBar.IsOpen = true;
    }

    private void OnClearClick(object sender, RoutedEventArgs e) => Clear();

    private void Clear()
    {
        _form++;
        _id = RuleDraft.NewId();
        _original = null;
        _expected = null;
        _unrepresentable = false;
        _editing = false;
        _intendedProgram = null;
        _subject = null;
        LadderPanel.Visibility = Visibility.Collapsed;
        Ladder.ItemsSource = null;
        foreach (var box in new[] { NameBox, ProgramBox, ServiceBox, RemotePortsBox, RemoteAddressesBox, LocalPortsBox, DescriptionBox }) box.Text = "";
        DirectionBox.SelectedIndex = 0;
        ActionBox.SelectedIndex = 0;
        ProtocolBox.SelectedIndex = 1;
        DomainBox.IsChecked = PrivateBox.IsChecked = PublicBox.IsChecked = true;
        ResultsPanel.Visibility = Visibility.Collapsed;
        ResultBar.IsOpen = false;
        Invalidate();
    }
}

/// <summary>Whether this window is shown in a Remote Desktop session (a block rule could end it).</summary>
internal static partial class NativeSession
{
    private const int SmRemoteSession = 0x1000;

    [System.Runtime.InteropServices.LibraryImport("user32.dll")]
    private static partial int GetSystemMetrics(int index);

    public static bool IsRemote => GetSystemMetrics(SmRemoteSession) != 0;
}
