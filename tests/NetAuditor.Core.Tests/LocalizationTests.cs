using System.Text.Json;
using System.Xml.Linq;

namespace NetAuditor.Core.Tests;

/// <summary>Every fixed text in the app's XAML has a Swedish entry, and no entry is left over from a removed text.</summary>
public class LocalizationTests
{
    private static readonly HashSet<string> TextAttributes =
        ["Text", "Content", "Header", "PlaceholderText", "Title", "Message", "AutomationProperties.Name", "AutomationProperties.HelpText", "ToolTipService.ToolTip"];

    [Fact]
    public void Swedish_covers_exactly_the_texts_in_the_XAML_files()
    {
        string app = Path.Combine(Root(), "src", "NetAuditor.App");
        var used = Directory.EnumerateFiles(app, "*.xaml", SearchOption.TopDirectoryOnly).Concat(Directory.EnumerateFiles(Path.Combine(app, "Pages"), "*.xaml"))
            .SelectMany(f => XDocument.Load(f).Descendants()).SelectMany(e => e.Attributes().Where(a => TextAttributes.Contains(a.Name.LocalName)).Select(a => a.Value)
                .Concat(e.Name.LocalName == "String" ? [e.Value.Trim()] : []))
            .Where(t => !t.StartsWith('{') && t.Any(char.IsLetter)).ToHashSet(StringComparer.Ordinal);
        var swedish = JsonSerializer.Deserialize<Dictionary<string, string>>(File.ReadAllText(Path.Combine(app, "Localization", "sv.json")))!;
        Assert.Equal([], used.Except(swedish.Keys).Order(StringComparer.Ordinal));
        Assert.Equal([], swedish.Keys.Except(used).Order(StringComparer.Ordinal));
        Assert.DoesNotContain(swedish.Values, string.IsNullOrWhiteSpace);
    }

    private static string Root()
    {
        var d = new DirectoryInfo(AppContext.BaseDirectory);
        while (d is not null && !File.Exists(Path.Combine(d.FullName, "NetAuditor.slnx"))) d = d.Parent;
        return d?.FullName ?? throw new InvalidOperationException("The repository root was not found.");
    }
}
