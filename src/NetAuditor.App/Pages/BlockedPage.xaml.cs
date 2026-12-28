using System.Globalization;
using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;
using NetAuditor.App.Services;
using NetAuditor.App.ViewModels;

namespace NetAuditor.App.Pages;

public sealed partial class BlockedPage : Page, IAppPage
{
    private List<BlockedItem> _all = [];
    private bool _loaded;

    public BlockedPage()
    {
        InitializeComponent();
        Loaded += async (_, _) => { if (!_loaded) { _loaded = true; await App.Guard(RefreshAsync); } };
    }

    public void FocusSearch() => SearchBox.Focus(FocusState.Keyboard);

    private int _load;

    public async Task RefreshAsync()
    {
        int version = ++_load;
        ErrorBar.IsOpen = false;
        try
        {
            var hours = int.Parse((string)((ComboBoxItem)RangeBox.SelectedItem).Tag, CultureInfo.InvariantCulture);
            var rows = await App.Data.BlockedAsync(TimeSpan.FromHours(hours), CancellationToken.None);
            if (version != _load) return; // another range was chosen meanwhile
            var intended = new HashSet<string>(RulesetStore.Load().IntentionallyBlocked, StringComparer.Ordinal);
            // Repeated entries (same program, direction, protocol and remote end) are shown once, newest first.
            _all = [.. rows.GroupBy(b => NetAuditor.Core.Ruleset.RulesetProject.BlockedKey(b.AppPath, b.Direction, b.Protocol, b.RemoteEndpoint))
                .Select(g => new BlockedItem(g.MaxBy(b => b.TimeUtc)!, g.Count(), intended.Contains(g.Key)))
                .OrderByDescending(b => b.Row.TimeUtc)];
            ApplyFilter();
        }
        catch (DataUnavailableException ex)
        {
            if (version != _load) return;
            ErrorBar.Message = ex.Message;
            ErrorBar.IsOpen = true;
        }
    }

    private void ApplyFilter()
    {
        string text = SearchBox.Text.Trim();
        List.ItemsSource = text.Length == 0 ? _all : _all.Where(b =>
            b.Remote.Contains(text, StringComparison.OrdinalIgnoreCase) || b.Local.Contains(text, StringComparison.OrdinalIgnoreCase)
            || (b.Row.AppPath?.Contains(text, StringComparison.OrdinalIgnoreCase) ?? false) || b.Filter.Contains(text, StringComparison.OrdinalIgnoreCase)).ToList();
    }

    private void OnFilterChanged(object sender, TextChangedEventArgs e) { if (_loaded) ApplyFilter(); }
    private async void OnRangeChanged(object sender, SelectionChangedEventArgs e) { if (_loaded) await App.Guard(RefreshAsync); }
    private async void OnRefreshClick(object sender, RoutedEventArgs e) => await App.Guard(RefreshAsync);

    private void OnSelectionChanged(object sender, SelectionChangedEventArgs e)
    {
        if (List.SelectedItem is not BlockedItem b) return;
        var model = Explainer.Blocked(b.Row);
        var actions = new List<DetailAction>();
        if (Subject(b.Row) is { } subject)
            actions.Add(new DetailAction("Create a rule…", () => MainWindow.Instance?.Navigate("builder", subject),
                "Opens the rule builder for this program and destination. Nothing changes until you apply it in RuleHelper."));
        actions.Add(b.Intended
            ? new DetailAction("Unmark as intentionally blocked", () => _ = App.Guard(() => MarkAsync(b, false)))
            : new DetailAction("Mark as intentionally blocked", () => _ = App.Guard(() => MarkAsync(b, true)),
                "Records that this should stay blocked. It is shown as intended and gets no notification."));
        App.Details.Show(model.WithActions([.. actions]));
    }

    private async Task MarkAsync(BlockedItem item, bool intended)
    {
        RulesetStore.Update(p => p with
        {
            IntentionallyBlocked = intended ? [.. p.IntentionallyBlocked.Append(item.Key).Distinct(StringComparer.Ordinal)] : [.. p.IntentionallyBlocked.Where(k => k != item.Key)],
        });
        await RefreshAsync();
    }

    /// <summary>A builder subject for a blocked entry; null without a program path (the rule would cover every program).</summary>
    private static NetAuditor.Core.Planning.ScopeSubject? Subject(NetAuditor.Core.Pipe.BlockedRow r)
    {
        if (string.IsNullOrEmpty(r.AppPath) || r.AppPath.StartsWith(@"\device", StringComparison.OrdinalIgnoreCase)
            || r.Direction is not ("Inbound" or "Outbound") || r.Protocol is not (6 or 17)) return null;
        var (address, port) = Format.Endpoint(r.RemoteEndpoint);
        var (_, localPort) = Format.Endpoint(r.LocalEndpoint);
        return new NetAuditor.Core.Planning.ScopeSubject
        {
            Direction = r.Direction == "Inbound" ? NetAuditor.Core.Firewall.RuleDirection.Inbound : NetAuditor.Core.Firewall.RuleDirection.Outbound,
            Program = r.AppPath, Protocol = r.Protocol == 17 ? "UDP" : "TCP", RemoteAddress = address, RemotePort = port, LocalPort = localPort,
        };
    }
}
