using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;
using NetAuditor.App.Services;
using NetAuditor.App.ViewModels;
using NetAuditor.Core.Builder;
using NetAuditor.Core.Changes;
using NetAuditor.Core.Planning;
using NetAuditor.Core.Review;

namespace NetAuditor.App.Pages;

/// <summary>
/// The clean-up assistant: choose rules, see what turning them off together would have changed in the recorded
/// traffic, and hand them to RuleHelper as one change. Apply needs a simulation of exactly the selection shown.
/// </summary>
public sealed partial class CleanupPage : Page, IAppPage
{
    private List<CleanupItem> _items = [];
    private CleanupPlan? _plan;
    // Raised by every change of the selection: a simulation that finishes late must not approve another selection.
    private int _version;

    public CleanupPage()
    {
        InitializeComponent();
        Localization.Localizer.Apply(Content);
        Loaded += async (_, _) => await App.Guard(RefreshAsync);
    }

    public void FocusSearch() => List.Focus(FocusState.Keyboard);

    public async Task RefreshAsync()
    {
        int version = ++_version;
        Busy.IsActive = true;
        SimulateButton.IsEnabled = ApplyButton.IsEnabled = false;
        try
        {
            var plan = await App.Data.CleanupAsync(CancellationToken.None);
            if (version != _version) return;
            _plan = plan;
            _items = [.. plan.Candidates.Select(c => new CleanupItem(c))];
            Show();
        }
        catch (DataUnavailableException ex)
        {
            if (version == _version) Message(InfoBarSeverity.Error, ex.Message);
        }
        finally { if (version == _version) Busy.IsActive = false; }
    }

    private void Show()
    {
        List.ItemsSource = null;
        List.ItemsSource = _items;
        SelectionChanged();
    }

    private void SelectionChanged()
    {
        _version++;
        Busy.IsActive = false;
        int selected = _items.Count(i => i.Selected);
        CountText.Text = _items.Count == 0 ? "Nothing to clean up was found."
            : $"{Format.Count(selected)} of {Format.Count(_items.Count)} rules selected"
              + (_plan is { CentralCount: > 0 } p ? $" · {Format.Count(p.CentralCount)} more come from central policy; only the administrator can change those" : "")
              + (_plan?.Truncated == true ? " · the list is cut; clean up in rounds" : "");
        SimulateButton.IsEnabled = selected > 0;
        ApplyButton.IsEnabled = false;
        var ids = _items.Where(i => i.Selected).Select(i => i.Candidate.RuleId).ToHashSet(StringComparer.OrdinalIgnoreCase);
        int pairs = _items.Count(i => i.Selected && i.Candidate.ReliesOnRuleId is { } other && ids.Contains(other));
        EffectText.Text = selected == 0 ? "" : (pairs > 0 ? $"{Format.Count(pairs)} selected rules are redundant only because of another rule you have also selected. Together, what they allow or block is lost. " : "")
            + "Show the effect before you turn anything off.";
    }

    private void OnItemClick(object sender, RoutedEventArgs e) => SelectionChanged();

    private void OnSelectSuggested(object sender, RoutedEventArgs e)
    {
        foreach (var i in _items) i.Selected = i.Candidate.Suggested;
        Show();
    }

    private void OnClearSelection(object sender, RoutedEventArgs e)
    {
        foreach (var i in _items) i.Selected = false;
        Show();
    }

    private async void OnRefreshClick(object sender, RoutedEventArgs e) => await App.Guard(RefreshAsync);
    private async void OnSimulateClick(object sender, RoutedEventArgs e) => await App.Guard(SimulateAsync);
    private async void OnApplyClick(object sender, RoutedEventArgs e) => await App.Guard(ApplyAsync);

    private async Task SimulateAsync()
    {
        int version = ++_version;
        Busy.IsActive = true;
        ApplyButton.IsEnabled = false;
        EffectText.Text = "Replaying the recorded connections…";
        try
        {
            var effect = await App.Data.BuilderSimulateAsync(new BuilderPlan { TurnOffRuleIds = [.. _items.Where(i => i.Selected).Select(i => i.Candidate.RuleId)] }, CancellationToken.None);
            if (version != _version) return;
            var lines = new List<string> { $"Of {Format.Count(effect.Connections)} recorded connections (evaluated, last 30 days):" };
            lines.Add(effect.NewlyBlocked == 0 ? "• None would stop working." : $"• {Format.Count(effect.NewlyBlocked)} would be blocked: "
                + string.Join(", ", effect.Apps.Where(a => a.NewlyBlocked > 0).Take(5).Select(a => a.Label)) + ".");
            if (effect.NewlyAllowed > 0) lines.Add($"• {Format.Count(effect.NewlyAllowed)} that are blocked today would be allowed, because a selected rule blocks them.");
            if (effect.UnknownPlanned > effect.UnknownNow) lines.Add($"• {Format.Count(effect.UnknownPlanned - effect.UnknownNow)} more could not be decided.");
            lines.Add("Traffic that did not happen in this period is not included: a yearly backup or a VPN may still need a rule.");
            EffectText.Text = string.Join("\n", lines);
            ApplyButton.IsEnabled = true;
        }
        catch (DataUnavailableException ex)
        {
            if (version == _version) EffectText.Text = $"The effect could not be calculated: {ex.Message}";
        }
        finally { if (version == _version) Busy.IsActive = false; }
    }

    private async Task ApplyAsync()
    {
        var ids = _items.Where(i => i.Selected).Select(i => i.Candidate.RuleId).ToList();
        if (ids.Count == 0) return;
        var set = new ChangeSet
        {
            Id = RuleDraft.NewId(), Title = $"Clean up: turn off {ids.Count} rule{(ids.Count == 1 ? "" : "s")}", CreatedUtc = DateTime.UtcNow,
            Operations = [.. ids.Select(ChangeOperation.Disable)],
        };
        ApplyButton.IsEnabled = SimulateButton.IsEnabled = false;
        Busy.IsActive = true;
        try
        {
            var result = await App.Changes.ApplyAsync(set);
            Message(result.Outcome switch
            {
                HelperOutcome.Applied => InfoBarSeverity.Success, HelperOutcome.AppliedWithProblems => InfoBarSeverity.Warning,
                HelperOutcome.Cancelled or HelperOutcome.NotApplied => InfoBarSeverity.Informational, _ => InfoBarSeverity.Error,
            }, result.Message + (result.Outcome is HelperOutcome.Applied or HelperOutcome.AppliedWithProblems ? " Undo it on the Changes page. The list here is up to date when the collector has read the rules again." : ""));
        }
        finally { SelectionChanged(); }
    }

    private void Message(InfoBarSeverity severity, string text)
    {
        MessageBar.Severity = severity;
        MessageBar.Message = text;
        MessageBar.IsOpen = true;
    }
}
