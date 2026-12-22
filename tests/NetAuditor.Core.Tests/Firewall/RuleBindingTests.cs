using NetAuditor.Core.Assessment;
using NetAuditor.Core.Firewall;

namespace NetAuditor.Core.Tests.Firewall;

public class RuleBindingTests
{
    private static string? Env(string name) => name.ToUpperInvariant() switch
    {
        "SYSTEMROOT" => @"C:\Windows",
        "PROGRAMFILES" => @"C:\Program Files",
        _ => null,
    };

    private sealed class Files(bool? userWritable) : IFileFacts
    {
        public FileFacts? Lookup(string path) => new(true, userWritable, FileSignature.Valid, null);
    }

    private static FirewallRule Rule(string? program = null, string? service = null, string? package = null, string? owner = null, string? appId = null) => new()
    {
        Id = "r", DisplayName = "r", Program = program, Service = service, Package = package, Owner = owner, PolicyAppId = appId,
    };

    [Fact]
    public void Any_program_is_not_bound()
    {
        var b = RuleBindingRater.Rate(Rule(), Env, null);
        Assert.Equal(BindingStrength.None, b.Strength);
        Assert.Contains("any program", b.Summary, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public void Package_and_app_control_tags_are_strong()
    {
        Assert.Equal(BindingStrength.Strong, RuleBindingRater.Rate(Rule(package: "S-1-15-2-1-2-3"), Env, null).Strength);
        Assert.Equal(BindingStrength.Strong, RuleBindingRater.Rate(Rule(appId: "tag"), Env, null).Strength);
    }

    [Fact]
    public void Service_with_protected_program_is_strong_service_alone_moderate_any_service_weak()
    {
        var files = new Files(userWritable: false);
        Assert.Equal(BindingStrength.Strong, RuleBindingRater.Rate(Rule(@"%SystemRoot%\system32\svchost.exe", "Dnscache"), Env, files).Strength);
        Assert.Equal(BindingStrength.Moderate, RuleBindingRater.Rate(Rule(service: "Dnscache"), Env, files).Strength);
        Assert.Equal(BindingStrength.Weak, RuleBindingRater.Rate(Rule(service: "*"), Env, files).Strength);
    }

    [Fact]
    public void Program_paths_depend_on_who_can_replace_the_file()
    {
        var protectedPath = RuleBindingRater.Rate(Rule(@"%ProgramFiles%\App\app.exe"), Env, new Files(false));
        Assert.Equal(BindingStrength.Moderate, protectedPath.Strength);
        Assert.Contains(protectedPath.Reasons, r => r.Contains("path", StringComparison.OrdinalIgnoreCase) && r.Contains("not", StringComparison.Ordinal));

        var writable = RuleBindingRater.Rate(Rule(@"%ProgramFiles%\App\app.exe"), Env, new Files(true));
        Assert.Equal(BindingStrength.Weak, writable.Strength);

        // Not checked on disk, but in a user profile: weak by location, said so.
        var userDir = RuleBindingRater.Rate(Rule(@"C:\Users\a\AppData\Local\App\app.exe"), Env, null);
        Assert.Equal(BindingStrength.Weak, userDir.Strength);

        // Protection not established (no facts, or the check failed): weak, never assumed protected.
        Assert.Equal(BindingStrength.Weak, RuleBindingRater.Rate(Rule(@"%ProgramFiles%\App\app.exe"), Env, null).Strength);
        Assert.Equal(BindingStrength.Weak, RuleBindingRater.Rate(Rule(@"%ProgramFiles%\App\app.exe"), Env, new Files(null)).Strength);
        Assert.Equal(BindingStrength.Weak, RuleBindingRater.Rate(Rule(@"%SystemRoot%\system32\svchost.exe", "Dnscache"), Env, new Files(null)).Strength);

        // Cannot be resolved: weak, and the reason says why.
        var unresolved = RuleBindingRater.Rate(Rule(@"%LOCALAPPDATA%\App\app.exe"), Env, null);
        Assert.Equal(BindingStrength.Weak, unresolved.Strength);
        Assert.Contains(unresolved.Reasons, r => r.Contains("resolved", StringComparison.Ordinal));
    }

    [Fact]
    public void Owner_only_is_weak()
    {
        Assert.Equal(BindingStrength.Weak, RuleBindingRater.Rate(Rule(owner: "S-1-5-21-1-2-3-1001"), Env, null).Strength);
    }
}
