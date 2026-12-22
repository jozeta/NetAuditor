using System.Collections.Immutable;
using NetAuditor.Core.Assessment;

namespace NetAuditor.Core.Firewall;

/// <summary>How narrowly a rule is tied to the software it is meant for.</summary>
public enum BindingStrength
{
    /// <summary>Any program.</summary>
    None,
    /// <summary>Easy to satisfy with other software: a path a standard user can replace, any service, or one account.</summary>
    Weak,
    /// <summary>A path in a folder shown to be protected, or a service name. Windows checks the path or name, not the file's content.</summary>
    Moderate,
    /// <summary>An identity Windows verifies: a Store app package, an App Control tag, or a service plus a protected program.</summary>
    Strong,
}

public sealed record RuleBinding(BindingStrength Strength, string Summary, ImmutableArray<string> Reasons);

/// <summary>
/// Rates a rule's program binding for the Firewall rules page. Windows Firewall matches a program
/// rule by path only: it never checks a hash or signature. So a path rule is at best "moderate",
/// and "weak" when a standard user can put different software at that path.
/// </summary>
public static class RuleBindingRater
{
    public static RuleBinding Rate(FirewallRule rule, Func<string, string?> environment, IFileFacts? files)
    {
        ArgumentNullException.ThrowIfNull(rule);
        ArgumentNullException.ThrowIfNull(environment);

        if (!string.IsNullOrEmpty(rule.PolicyAppId))
            return new(BindingStrength.Strong, "App Control tag", ["Matches processes that App Control for Business tagged by its policy (publisher or hash based)."]);
        if (rule.Package is not null)
            return new(BindingStrength.Strong, "Store app package", ["Matches the app's AppContainer identity, which Windows assigns when the package is installed."]);

        var reasons = ImmutableArray.CreateBuilder<string>();
        var program = ProgramStrength(rule.Program, environment, files, reasons);

        if (rule.Service is "*")
        {
            reasons.Insert(0, "Matches any program running as any Windows service.");
            return new(Min(BindingStrength.Weak, program ?? BindingStrength.Weak), "any service", reasons.ToImmutable());
        }
        if (rule.Service is { } service)
        {
            reasons.Insert(0, $"Matches the service \"{service}\" by its service SID; only an administrator can register a service under that name.");
            return program switch
            {
                BindingStrength.Moderate => new(BindingStrength.Strong, $"service {service} in {rule.Program}", reasons.ToImmutable()),
                BindingStrength.Weak => new(BindingStrength.Weak, $"service {service} in {rule.Program}", reasons.ToImmutable()),
                _ => new(BindingStrength.Moderate, $"service {service}", reasons.ToImmutable()),
            };
        }
        if (program is { } strength) return new(strength, rule.Program!, reasons.ToImmutable());

        if (rule.Owner is not null)
            return new(BindingStrength.Weak, "any program of one account", ["Matches every program the account runs; the owner condition does not name software."]);
        return new(BindingStrength.None, "any program", ["The rule has no program, service or package condition."]);
    }

    /// <summary>Null when the rule has no program condition.</summary>
    private static BindingStrength? ProgramStrength(string? rawPath, Func<string, string?> environment, IFileFacts? files, ImmutableArray<string>.Builder reasons)
    {
        var path = ProgramPaths.Normalize(rawPath, environment);
        if (path is null) return null;
        if (path == "SYSTEM")
        {
            reasons.Add("Matches the kernel (\"System\"), which only Windows itself runs as.");
            return BindingStrength.Moderate;
        }
        if (!ProgramPaths.IsResolved(path))
        {
            reasons.Add("The path could not be resolved (a per-user variable, short name or relative part), so which file it names is not known.");
            return BindingStrength.Weak;
        }
        reasons.Add("Windows matches the program by path, not by its signature or hash.");
        var facts = files?.Lookup(rawPath!);
        if (facts?.UserWritable == true)
        {
            reasons.Add("A standard user can replace the file or its folder, so any software can run under this path.");
            return BindingStrength.Weak;
        }
        if (facts?.UserWritable == false) return BindingStrength.Moderate;
        // Not shown to be protected: rated weak. A path is only as strong as who can write to it.
        reasons.Add(path.StartsWith(@"C:\USERS\", StringComparison.Ordinal) || path.Contains(@"\APPDATA\", StringComparison.Ordinal) || path.StartsWith(@"C:\PROGRAMDATA\", StringComparison.Ordinal)
            ? "Write access was not checked, but this folder is usually writable by a standard user."
            : $"Who can replace the file could not be established{(facts?.SignatureDetail is { } d ? $" ({d})" : "")}, so it is not treated as protected.");
        return BindingStrength.Weak;
    }

    private static BindingStrength Min(BindingStrength a, BindingStrength b) => a < b ? a : b;
}
