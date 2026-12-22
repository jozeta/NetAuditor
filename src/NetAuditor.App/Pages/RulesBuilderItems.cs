using Microsoft.UI.Xaml;
using NetAuditor.App.ViewModels;
using NetAuditor.Core.Builder;
using NetAuditor.Core.Firewall;

namespace NetAuditor.App.Pages;

/// <summary>One app in the rules builder's list. Its status follows the latest replay of the plan.</summary>
public sealed partial class BuilderAppItem : Observable
{
    private string _statusText = "", _statusKey = "StatusNeutral", _statusGlyph = "";
    private Visibility _statusVisibility = Visibility.Collapsed;
    private string _detail = "";

    public BuilderAppItem(BuilderApp app)
    {
        App = app;
        Title = app.Label;
        long scoped = Math.Max(1, app.InternetConnections + app.LocalConnections + app.ThisComputerConnections);
        InternetShare = Star(app.InternetConnections, scoped);
        LocalShare = Star(app.LocalConnections, scoped);
        OtherShare = Star(app.ThisComputerConnections, scoped);
        SetRuleCount(0);
    }

    public BuilderApp App { get; }
    public string Title { get; }
    public GridLength InternetShare { get; }
    public GridLength LocalShare { get; }
    public GridLength OtherShare { get; }
    public int RuleCount { get; private set; }
    public BuilderAppEffect? Effect { get; private set; }

    public string Detail { get => _detail; private set { if (Set(ref _detail, value)) Raise(nameof(AccessibleName)); } }
    public string StatusText { get => _statusText; private set => Set(ref _statusText, value); }
    public string StatusKey { get => _statusKey; private set => Set(ref _statusKey, value); }
    public string StatusGlyph { get => _statusGlyph; private set => Set(ref _statusGlyph, value); }
    public Visibility StatusVisibility { get => _statusVisibility; private set => Set(ref _statusVisibility, value); }

    public string AccessibleName => $"{Title}. {Detail}. {(StatusVisibility == Visibility.Visible ? "With the plan: " + StatusText : "")}";

    public void SetRuleCount(int count)
    {
        RuleCount = count;
        var a = App;
        long scoped = a.InternetConnections + a.LocalConnections;
        string split = scoped == 0 ? "this computer only"
            : $"{(double)a.InternetConnections / scoped:P0} internet · {(double)a.LocalConnections / scoped:P0} local";
        Detail = $"{Format.Count(a.Connections)} connections · {split}" + (a.Inbound > 0 ? " · inbound" : "")
                 + (count > 0 ? $" · {count} rule{(count == 1 ? "" : "s")}" : "");
    }

    public void SetEffect(BuilderAppEffect? effect)
    {
        Effect = effect;
        (StatusText, StatusKey, StatusGlyph) = effect?.Status switch
        {
            BuilderAppStatus.Allowed => ("Allowed", "StatusGood", "\uE73E"),
            BuilderAppStatus.Blocked => ("Blocked", "StatusCritical", "\uE711"),
            BuilderAppStatus.Partly => ("Partly", "StatusWarning", "\uE7BA"),
            BuilderAppStatus.Unknown => ("Not known", "StatusNeutral", "\uE9CE"),
            _ => ("", "StatusNeutral", ""),
        };
        StatusVisibility = effect is null ? Visibility.Collapsed : Visibility.Visible;
        Raise(nameof(AccessibleName));
    }

    private static GridLength Star(long part, long total) => new(Math.Max(0.0001, (double)part / total), GridUnitType.Star);
}

/// <summary>One subnet an app connected to, for the "Where it connected" list.</summary>
public sealed class SubnetItem(BuilderSubnet subnet)
{
    public BuilderSubnet Subnet { get; } = subnet;
    public string Network => Subnet.Network;
    public string ScopeText => Subnet.Scope == BuilderScope.Internet ? "Internet" : "Local network";
    public string ScopeKey => Subnet.Scope == BuilderScope.Internet ? "Accent" : "StatusNeutral";
    public string CountText => Format.Count(Subnet.Connections);

    public string Detail =>
        string.Join(" · ", new[]
        {
            Subnet.Direction == RuleDirection.Inbound ? "inbound" : null,
            Subnet.Hostnames.Count > 0 ? string.Join(", ", Subnet.Hostnames) : "no host name seen",
            Subnet.Ports.Count == 0 ? null : (Subnet.Direction == RuleDirection.Inbound ? "local port " : "port ") + string.Join(", ", Subnet.Ports.Take(6)) + (Subnet.Ports.Count > 6 ? "…" : ""),
        }.Where(s => s is not null));

    public string AccessibleName => $"{Network}, {ScopeText}, {CountText} connections, {Detail}";
}
