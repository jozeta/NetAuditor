using System.Collections;
using System.Text.Json;
using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Automation;
using Microsoft.UI.Xaml.Controls;

namespace NetAuditor.App.Localization;

/// <summary>
/// Translates the fixed texts of the XAML files. A page calls <see cref="Apply"/> right after InitializeComponent:
/// the walk follows the logical tree, so it never touches texts that a control's own template shows, and texts set
/// later in code stay as they are. A text without a translation stays in English.
/// </summary>
public static class Localizer
{
    private static Dictionary<string, string>? _texts;

    /// <summary>Loads the chosen language; "en" (the default) translates nothing.</summary>
    public static void Load(string language)
    {
        _texts = null;
        if (language != "sv") return;
        using var stream = typeof(Localizer).Assembly.GetManifestResourceStream("sv.json")!;
        _texts = JsonSerializer.Deserialize<Dictionary<string, string>>(stream);
    }

    private static string T(string text) => _texts!.GetValueOrDefault(text, text);

    public static void Apply(object? node)
    {
        if (_texts is null || node is null) return;
        if (node is DependencyObject d)
        {
            if (AutomationProperties.GetName(d) is { Length: > 0 } name) AutomationProperties.SetName(d, T(name));
            if (AutomationProperties.GetHelpText(d) is { Length: > 0 } help) AutomationProperties.SetHelpText(d, T(help));
            if (ToolTipService.GetToolTip(d) is string tip) ToolTipService.SetToolTip(d, T(tip));
        }
        switch (node)
        {
            case TextBlock t: if (t.Inlines.Count <= 1 && t.Text.Length > 0) t.Text = T(t.Text); return;
            case TextBox t: t.PlaceholderText = T(t.PlaceholderText); if (t.Header is string th) t.Header = T(th); return;
            case NumberBox n: if (n.Header is string nh) n.Header = T(nh); return;
            case ToggleSwitch s: if (s.Header is string sh) s.Header = T(sh); return;
            case InfoBar i: i.Title = T(i.Title ?? ""); i.Message = T(i.Message ?? ""); Apply(i.Content); return;
            case SelectorBar b: foreach (var item in b.Items) { item.Text = T(item.Text); Apply(item); } return;
            case RadioButtons r: { if (r.Header is string rh) r.Header = T(rh); int at = r.SelectedIndex; Items(r.Items); r.SelectedIndex = at; return; }
            case NavigationView v: v.Loaded += (_, _) => Apply(v.SettingsItem); Items(v.MenuItems); Items(v.FooterMenuItems); Apply(v.Content); return;
            case Expander e: if (e.Header is string eh) e.Header = T(eh); else Apply(e.Header); break;
            case ComboBox c:
            {
                if (c.Header is string ch) c.Header = T(ch);
                int at = c.SelectedIndex; // replacing a selected string clears the selection
                Items(c.Items);
                if (c.SelectedIndex != at) c.SelectedIndex = at;
                return;
            }
            case ListViewBase l: Apply(l.Header); return;
            case ItemsControl: return; // its items are data
            case Panel p: foreach (var child in p.Children) Apply(child); return;
            case Border b: Apply(b.Child); return;
        }
        if (node is ContentControl { Content: var content } control)
        {
            if (content is string text) control.Content = T(text); else Apply(content);
        }
        else if (node is UserControl { Content: var inner }) Apply(inner);
    }

    private static void Items(IList items)
    {
        for (int i = 0; i < items.Count; i++)
            if (items[i] is string text) items[i] = T(text); else Apply(items[i]);
    }

    private static void Items(IList<object> items)
    {
        for (int i = 0; i < items.Count; i++)
            if (items[i] is string text) items[i] = T(text); else Apply(items[i]);
    }
}
