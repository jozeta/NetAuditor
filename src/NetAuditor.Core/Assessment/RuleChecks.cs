using System.Collections.Immutable;
using System.Text.RegularExpressions;
using NetAuditor.Core.Firewall;
using Match = NetAuditor.Core.Firewall.Match;
using static NetAuditor.Core.Assessment.Frameworks;

namespace NetAuditor.Core.Assessment;

internal static class RuleText
{
    public static string Describe(FirewallRule r) =>
        $"\"{r.DisplayName}\" ({r.Direction}, {r.Action}, {CheckText.Profiles(r.Profiles)}, {r.Protocol}, local ports {(r.Unreadable.HasFlag(UnreadableParts.PortsAndProtocol) ? "unknown" : r.LocalPorts.ToString())}, remote {(r.Unreadable.HasFlag(UnreadableParts.Addresses) ? "unknown" : r.RemoteAddresses.ToString())}, program {r.Program ?? "any"}{(r.Service is null ? "" : $", service {r.Service}")}{(r.Package is null ? "" : $", package {r.Package}")}{(r.Owner is null ? "" : $", owner {r.Owner}")}, origin {r.Origin})";

    public static string Fix(FirewallRule r, string local) =>
        r.Origin.IsLocal() ? local : $"This rule comes from {r.Origin} policy and cannot be changed locally: send the change to the administrator. ({local})";

    /// <summary>
    /// No visible condition limits which program the rule applies to. An owner (user SID) alone does
    /// not count: it limits the rule to that account's processes, which may be any program. Store-app
    /// capability rules also carry a package condition Windows does not expose; whether one exists
    /// cannot be told from the rule (its ID can be chosen freely), so such findings are Unknown.
    /// </summary>
    public static bool AnyProgram(FirewallRule r) => r.Program is null && r.Service is null && r.Package is null;

    /// <summary>The ID has the shape Windows uses for Store-app capability rules, with the owner's SID in it. A hint, never proof.</summary>
    public static bool LooksLikeStoreAppRule(FirewallRule r) =>
        r.Owner is not null && r.Id.Contains(r.Owner + "-", StringComparison.OrdinalIgnoreCase)
        && Regex.IsMatch(r.Id, @"^[A-Za-z0-9.\-]+_[a-z0-9]{13}S-1-", RegexOptions.CultureInvariant);

    public static ImmutableArray<string> HiddenConditionNote(FirewallRule r) => r.HasHiddenConditions
        ? [$"The rule applies only to processes of account {r.Owner}" + (LooksLikeStoreAppRule(r)
            ? "; its ID has the shape Windows gives Store-app capability rules, which are also limited to one app package that Windows does not expose. Whether it is limited to one app cannot be confirmed."
            : "; any program that account runs may match.")]
        : [];

    public static bool ScopeReadable(FirewallRule r) =>
        !r.Unreadable.HasFlag(UnreadableParts.PortsAndProtocol) && !r.Unreadable.HasFlag(UnreadableParts.Addresses);

    /// <summary>Ports of any protocol: no port condition, or a port protocol with Any local port.</summary>
    public static bool AnyLocalPort(FirewallRule r) => !r.Protocol.HasPorts ? r.Protocol.IsAny : r.LocalPorts.IsEffectivelyAny;
}

/// <summary>RUL-01: inbound allow rules open to any address, port or program.</summary>
public sealed class BroadInboundAllowCheck : ICheck
{
    public string Id => "RUL-01";
    public string Title => "Broad inbound allow rules";

    public IEnumerable<Finding> Run(AssessmentContext context)
    {
        ArgumentNullException.ThrowIfNull(context);
        var inbound = context.EffectiveRules.Where(r => r.Direction == RuleDirection.Inbound && r.IsAllow).ToList();

        var unreadable = inbound.Where(r => !RuleText.ScopeReadable(r)).ToList();
        if (unreadable.Count > 0)
            yield return new Finding
            {
                CheckId = Id, Title = "Scope of inbound allow rules could not be checked", Severity = Severity.Informational, Confidence = Confidence.Unknown,
                Evidence = [$"{CheckText.N(unreadable.Count)} enabled inbound allow rules have port or address conditions that could not be read (reading them needs elevation)."],
                Impact = "Broad rules among them are not reported.", RootCause = "Port and address filters are readable only by administrators.",
                Remediation = "Run the audit elevated to check them.", RuleIds = [.. unreadable.Select(r => r.Id)],
            };

        foreach (var r in inbound.Where(RuleText.ScopeReadable))
        {
            bool anyRemote = r.RemoteAddresses.IsEffectivelyAny, anyPort = RuleText.AnyLocalPort(r), anyProgram = RuleText.AnyProgram(r);
            if (!anyRemote || !(anyPort || anyProgram)) continue;
            bool onPublic = (r.Profiles & FirewallProfiles.Public) != 0;
            bool listening = !anyProgram && r.Program is not null && context.Listeners is { } ls
                && ls.Any(l => ProgramPaths.Compare(ProgramPaths.Normalize(r.Program, context.Environment), ProgramPaths.Normalize(l.ProgramPath, context.Environment)) == Match.Yes);
            var (severity, what) = (anyPort, anyProgram) switch
            {
                (true, true) => (onPublic ? Severity.High : Severity.Medium, "any program, on any port, from any address"),
                (true, false) => (onPublic && listening ? Severity.Medium : Severity.Low, "its program on any port from any address"),
                _ => (onPublic ? Severity.Medium : Severity.Low, "any program on these ports from any address"),
            };
            var evidence = ImmutableArray.CreateBuilder<string>();
            evidence.Add(RuleText.Describe(r));
            if (listening) evidence.Add("The program is listening now.");
            evidence.AddRange(RuleText.HiddenConditionNote(r));
            yield return new Finding
            {
                CheckId = Id, Title = $"Inbound rule allows {(r.HasHiddenConditions ? what.Replace("any program", "any program of one account (or one app)", StringComparison.Ordinal) : what)}",
                Severity = severity, Groups = FindingGroups.Dangerous, Confidence = r.HasHiddenConditions ? Confidence.Unknown : Confidence.Evaluated,
                Evidence = evidence.ToImmutable(), RuleIds = [r.Id],
                Impact = onPublic ? "Reachable from untrusted (Public) networks." : "Reachable from every device on Domain or Private networks.",
                RootCause = "The rule has no remote address limit" + (anyPort ? " and no port limit." : " and no program limit."),
                Remediation = RuleText.Fix(r, "Limit the rule to the ports and remote addresses actually used (NetAuditor's observed traffic shows them), or remove the Public profile."),
                Frameworks = [Csc45, Sc7_5, Cm7, T1190, T1210],
            };
        }
    }
}

/// <summary>RUL-02: remote administration services reachable from Public networks or from any address.</summary>
public sealed class RemoteAdminExposureCheck : ICheck
{
    private static readonly (int Port, string Name, FrameworkRef Technique)[] AdminPorts =
    [
        (3389, "Remote Desktop", Att("T1021.001", "Remote Services: Remote Desktop Protocol")),
        (445, "SMB file sharing", Att("T1021.002", "Remote Services: SMB/Windows Admin Shares")),
        (139, "NetBIOS session (SMB)", Att("T1021.002", "Remote Services: SMB/Windows Admin Shares")),
        (5985, "WinRM (HTTP)", Att("T1021.006", "Remote Services: Windows Remote Management")),
        (5986, "WinRM (HTTPS)", Att("T1021.006", "Remote Services: Windows Remote Management")),
        (22, "SSH", Att("T1021.004", "Remote Services: SSH")),
        (135, "RPC endpoint mapper", Att("T1021.003", "Remote Services: Distributed Component Object Model")),
    ];

    public string Id => "RUL-02";
    public string Title => "Remote administration exposed";

    public IEnumerable<Finding> Run(AssessmentContext context)
    {
        ArgumentNullException.ThrowIfNull(context);
        foreach (var r in context.EffectiveRules.Where(r => r.Direction == RuleDirection.Inbound && r.IsAllow && RuleText.ScopeReadable(r)))
        {
            if (!(r.Protocol.IsAny || r.Protocol == IpProtocol.Tcp)) continue;
            // A rule with any port is about remote administration only if it also allows any program.
            var hits = AdminPorts.Where(a => r.LocalPorts.IsEffectivelyAny ? RuleText.AnyProgram(r) && r.Protocol.HasPorts : r.LocalPorts.Contains(a.Port) == Match.Yes).ToList();
            if (hits.Count == 0) continue;
            bool anyRemote = r.RemoteAddresses.IsEffectivelyAny;
            bool onPublic = (r.Profiles & FirewallProfiles.Public) != 0;
            if (!anyRemote && !onPublic) continue;
            var names = string.Join(", ", hits.Select(h => $"{h.Name} (TCP {h.Port})"));
            yield return new Finding
            {
                CheckId = Id, Title = $"Remote administration reachable: {names}",
                Severity = anyRemote && onPublic ? Severity.High : Severity.Medium, Groups = FindingGroups.Dangerous,
                Confidence = r.HasHiddenConditions ? Confidence.Unknown : Confidence.Evaluated,
                Evidence = [RuleText.Describe(r), .. RuleText.HiddenConditionNote(r)], RuleIds = [r.Id],
                Impact = "Remote administration services are a common target for password guessing and exploits" + (onPublic ? ", and this rule applies on untrusted (Public) networks." : ", and this rule accepts any remote address."),
                RootCause = onPublic ? "The rule includes the Public profile." : "The rule has no remote address limit.",
                Remediation = RuleText.Fix(r, "Remove the Public profile and limit the remote addresses to the computers that administer this one, or disable the rule if the service is not used."),
                Frameworks = [Csc45, Sp("AC-17", "Remote Access"), Sc7_5, Cm7, .. hits.Select(h => h.Technique).Distinct(), T1133, T1210],
            };
        }
    }
}

/// <summary>
/// RUL-03, RUL-04, RUL-05, RUL-10: program location, existence, signature and versioned paths.
/// One finding per program file, listing every rule that names it (a program often has several).
/// </summary>
public sealed class ProgramPathChecks : ICheck
{
    public string Id => "RUL-03";
    public string Title => "Program paths";

    /// <summary>A directory segment that carries a version number, e.g. "1.2.3" or "app-12.0.1".</summary>
    private static readonly Regex VersionSegment = new(@"(^|[\\\-_ v])\d+\.\d+(\.\d+){0,2}\\", RegexOptions.CultureInvariant | RegexOptions.IgnoreCase);

    private static readonly Regex InUserProfile = new(@"^[A-Z]:\\USERS\\", RegexOptions.CultureInvariant);

    public IEnumerable<Finding> Run(AssessmentContext context)
    {
        ArgumentNullException.ThrowIfNull(context);
        var byFile = context.EffectiveRules
            .Where(r => r.Program is not null && r.IsAllow && !r.Unreadable.HasFlag(UnreadableParts.Application))
            .Select(r => (Rule: r, Path: ProgramPaths.Normalize(r.Program, context.Environment)))
            .Where(x => x.Path is not null and not "SYSTEM")
            .GroupBy(x => x.Path!, StringComparer.Ordinal);
        var unverified = new List<(string Program, string? Why, int Rules)>();

        foreach (var group in byFile)
        {
            string path = group.Key;
            var rules = group.Select(x => x.Rule).ToList();
            string program = rules[0].Program!;
            var facts = context.Files?.Lookup(program);
            if (context.Files is not null && facts?.Exists is null) unverified.Add((program, facts?.SignatureDetail, rules.Count));
            else if (facts is { UserWritable: null } && !InUserProfile.IsMatch(path)) unverified.Add((program, "write access could not be read", rules.Count));
            ImmutableArray<string> ruleIds = [.. rules.Select(r => r.Id)];
            string fix(string local) => rules.All(r => r.Origin.IsLocal()) ? local : RuleText.Fix(rules.First(r => !r.Origin.IsLocal()), local);
            ImmutableArray<string> evidence(string fact) =>
                [$"{program}: {fact}", $"Named by {CheckText.N(rules.Count)} enabled allow rule(s):", .. rules.Take(5).Select(RuleText.Describe),
                 .. rules.Count > 5 ? [$"… and {CheckText.N(rules.Count - 5)} more."] : Array.Empty<string>()];

            bool? writable = facts?.UserWritable ?? (InUserProfile.IsMatch(path) ? true : null);
            if (writable == true)
                yield return new Finding
                {
                    CheckId = "RUL-03", Title = "Allowed program is in a location users can write to", Severity = Severity.Medium, Groups = FindingGroups.Dangerous,
                    Evidence = evidence(facts?.UserWritable == true ? "file permissions let a non-administrative account change the file or its folder." : "the path is inside a user profile, which its user can write to."),
                    RuleIds = ruleIds,
                    Impact = "Any program running as such an account can replace the file and inherit the rules' network access.",
                    RootCause = "The rules allow a program installed per user, or a file in a folder that standard users can write to.",
                    Remediation = fix("Prefer a per-machine installation in Program Files, or narrow the rules' ports and addresses."),
                    Frameworks = [Cm5],
                };

            if (facts?.Exists == false)
                yield return new Finding
                {
                    CheckId = "RUL-04", Title = "Rules name a program that does not exist", Severity = writable == true ? Severity.Medium : Severity.Low,
                    Groups = FindingGroups.Broken | (writable == true ? FindingGroups.Dangerous : FindingGroups.None),
                    Evidence = evidence("no file at this path."), RuleIds = ruleIds,
                    Impact = "The rules do nothing today, but any file placed at that path later gets their access.",
                    RootCause = "The program was uninstalled or moved without its rules.",
                    Remediation = fix("Remove the rules if the program is gone."),
                    Frameworks = [Cm7_1],
                };

            if (facts?.Exists == true && facts.Signature is FileSignature.Invalid or FileSignature.NotSigned)
                yield return new Finding
                {
                    CheckId = "RUL-05",
                    Title = facts.Signature == FileSignature.Invalid ? "Allowed program has an invalid signature" : "Allowed program is not signed",
                    Severity = facts.Signature == FileSignature.Invalid ? Severity.Medium : Severity.Low, Groups = FindingGroups.Dangerous,
                    Evidence = evidence($"signature {facts.Signature}{(facts.SignatureDetail is null ? "" : $" ({facts.SignatureDetail})")}."),
                    RuleIds = ruleIds,
                    Impact = facts.Signature == FileSignature.Invalid ? "The file may have been modified after signing, or its certificate is not trusted." : "The publisher of the file cannot be verified.",
                    RootCause = "Code-signing state of the file.",
                    Remediation = fix("Check where the file came from; reinstall it from its publisher, or narrow the rules."),
                    Frameworks = [Sp("CM-14", "Signed Components"), Sp("SI-7(15)", "Code Authentication")],
                };

            if (VersionSegment.IsMatch(path))
                yield return new Finding
                {
                    CheckId = "RUL-10", Title = "Program path contains a version number", Severity = Severity.Low, Groups = FindingGroups.Broken,
                    Evidence = evidence("a folder in the path carries a version number."), RuleIds = ruleIds,
                    Impact = "After an update the program runs from a new folder and the rules silently stop matching; often a broader rule is then added.",
                    RootCause = "The rules name a versioned installation folder.",
                    Remediation = fix("After each update, check that the rules still match, or use the application's stable launcher path if it has one."),
                };
        }

        if (unverified.Count > 0)
            yield return new Finding
            {
                CheckId = "RUL-04", Title = "Some program files could not be checked", Severity = Severity.Informational, Confidence = Confidence.Unknown,
                Evidence = [$"{CheckText.N(unverified.Count)} program file(s) named by allow rules could not be checked for existence, signature or write access:",
                    .. unverified.Take(10).Select(u => $"{u.Program}: {u.Why ?? "not checked"} ({CheckText.N(u.Rules)} rule(s))"),
                    .. unverified.Count > 10 ? [$"… and {CheckText.N(unverified.Count - 10)} more."] : Array.Empty<string>()],
                Impact = "Missing, unsigned or user-writable programs among them are not reported.",
                RootCause = "Paths on network or non-local drives, paths through links, relative or unexpanded paths, and files that could not be opened are never opened by NetAuditor.",
                Remediation = "Check these paths yourself, or narrow the rules that name them.",
            };
    }
}
/// <summary>RUL-06: script hosts and other living-off-the-land binaries allowed broadly.</summary>
public sealed class ScriptHostCheck : ICheck
{
    private static readonly Dictionary<string, FrameworkRef[]> Binaries = new(StringComparer.OrdinalIgnoreCase)
    {
        ["powershell.exe"] = [Att("T1059.001", "Command and Scripting Interpreter: PowerShell")],
        ["pwsh.exe"] = [Att("T1059.001", "Command and Scripting Interpreter: PowerShell")],
        ["powershell_ise.exe"] = [Att("T1059.001", "Command and Scripting Interpreter: PowerShell")],
        ["cmd.exe"] = [Att("T1059.003", "Command and Scripting Interpreter: Windows Command Shell")],
        ["wscript.exe"] = [Att("T1059.005", "Command and Scripting Interpreter: Visual Basic"), Att("T1059.007", "Command and Scripting Interpreter: JavaScript")],
        ["cscript.exe"] = [Att("T1059.005", "Command and Scripting Interpreter: Visual Basic"), Att("T1059.007", "Command and Scripting Interpreter: JavaScript")],
        ["mshta.exe"] = [Att("T1218", "System Binary Proxy Execution"), Att("T1218.005", "System Binary Proxy Execution: Mshta")],
        ["regsvr32.exe"] = [Att("T1218", "System Binary Proxy Execution"), Att("T1218.010", "System Binary Proxy Execution: Regsvr32")],
        ["rundll32.exe"] = [Att("T1218", "System Binary Proxy Execution"), Att("T1218.011", "System Binary Proxy Execution: Rundll32")],
        ["certutil.exe"] = [Att("T1105", "Ingress Tool Transfer")],
        ["bitsadmin.exe"] = [Att("T1105", "Ingress Tool Transfer"), Att("T1197", "BITS Jobs")],
    };

    public string Id => "RUL-06";
    public string Title => "Script hosts allowed broadly";

    public IEnumerable<Finding> Run(AssessmentContext context)
    {
        ArgumentNullException.ThrowIfNull(context);
        foreach (var r in context.EffectiveRules.Where(r => r.IsAllow && r.Program is not null))
        {
            // The file name after normalisation ("." / ".." resolved). An 8.3 short name (POWERS~1.EXE)
            // cannot be mapped to its long name here, so it is reported as a possible match.
            string? normal = ProgramPaths.Normalize(r.Program, context.Environment);
            if (normal is null) continue;
            string name = normal.Split('\\')[^1];
            bool shortName = name.Contains('~', StringComparison.Ordinal) && !ProgramPaths.IsResolved(normal);
            if (!Binaries.TryGetValue(name, out var techniques) && !shortName) continue;
            techniques ??= [];
            bool unknownScope = r.Unreadable.HasFlag(UnreadableParts.Addresses) || shortName;
            if (!r.Unreadable.HasFlag(UnreadableParts.Addresses) && !r.RemoteAddresses.IsEffectivelyAny) continue;
            bool inbound = r.Direction == RuleDirection.Inbound;
            bool outboundMatters = context.Snapshot.Profiles.Any(p => (p.Profile & r.Profiles) != 0 && p.EffectiveOutbound == DefaultAction.Block);
            yield return new Finding
            {
                CheckId = Id, Title = $"{name} is allowed {(inbound ? "inbound" : "outbound")} {(unknownScope ? "(remote addresses unknown)" : "to any address")}",
                Severity = inbound ? Severity.High : outboundMatters ? Severity.Medium : Severity.Low,
                Confidence = unknownScope ? Confidence.Unknown : Confidence.Evaluated, Groups = FindingGroups.Dangerous,
                Evidence = [RuleText.Describe(r), .. outboundMatters || inbound ? Array.Empty<string>() : ["Outbound is allowed by default on these profiles, so this rule changes nothing today; it matters once outbound is set to Block."]],
                RuleIds = [r.Id],
                Impact = $"{name} runs arbitrary scripts or downloads files; attackers use it to fetch and run tools. A broad rule for it lets any script use the network.",
                RootCause = "A rule allows a general-purpose system binary rather than a specific application.",
                Remediation = RuleText.Fix(r, "Remove the rule, or limit it to the exact remote addresses and ports needed."),
                Frameworks = [Csc45, Cm7, Sc7_5, .. techniques],
            };
        }
    }
}

/// <summary>RUL-07: inbound allow rules with edge traversal (reachable through NAT via Teredo).</summary>
public sealed class EdgeTraversalCheck : ICheck
{
    public string Id => "RUL-07";
    public string Title => "Edge traversal";

    public IEnumerable<Finding> Run(AssessmentContext context)
    {
        ArgumentNullException.ThrowIfNull(context);
        foreach (var r in context.EffectiveRules.Where(r => r.Direction == RuleDirection.Inbound && r.IsAllow && r.EdgeTraversal != EdgeTraversal.Block))
            yield return new Finding
            {
                CheckId = Id, Title = $"Inbound rule allows edge traversal ({r.EdgeTraversal})",
                Severity = r.EdgeTraversal == EdgeTraversal.Allow ? Severity.Medium : Severity.Low, Groups = FindingGroups.Dangerous,
                Evidence = [RuleText.Describe(r), $"EdgeTraversalPolicy = {r.EdgeTraversal}."], RuleIds = [r.Id],
                Impact = "Traffic tunnelled through the NAT router (for example with Teredo IPv6) can reach the program from the internet.",
                RootCause = r.EdgeTraversal == EdgeTraversal.Allow ? "Edge traversal is allowed." : "The application or user decides about edge traversal.",
                Remediation = RuleText.Fix(r, "Set edge traversal to Block unless the application must be reachable from the internet."),
                Frameworks = [Csc45, Sc7, Sc7_5, T1190, T1133],
            };
    }
}

/// <summary>RUL-08 and RUL-09: redundant rules and block rules that override allow rules, proven by set operations.</summary>
public sealed class RuleRelationChecks : ICheck
{
    public string Id => "RUL-08";
    public string Title => "Redundant and overridden rules";

    public IEnumerable<Finding> Run(AssessmentContext context)
    {
        ArgumentNullException.ThrowIfNull(context);
        foreach (var rel in context.Relations)
        {
            var (id, title, severity, groups, impact, fix) = rel.Kind switch
            {
                RelationKind.Duplicate => ("RUL-08", "Duplicate rule", Severity.Low, FindingGroups.Redundant,
                    "Two rules do the same; changing one but not the other leaves the access in place.", "Remove the duplicate."),
                RelationKind.CoveredBy => ("RUL-08", "Rule covered by a broader rule", Severity.Low, FindingGroups.Redundant,
                    "The narrow rule adds nothing while the broad rule exists.", "Keep the narrow rule and narrow or remove the broad rule, if observed traffic shows the narrow one is enough."),
                RelationKind.Mergeable => ("RUL-08", "Rules can be merged", Severity.Informational, FindingGroups.Redundant,
                    "Several rules where one would do make the rule set harder to review.", "Merge them into one rule."),
                RelationKind.FullyOverriddenByBlock => ("RUL-09", "Allow rule has no effect: a block rule overrides it", Severity.Low, FindingGroups.Broken,
                    "The allow rule never takes effect; the application it was made for may not work.", "Remove the allow rule, or narrow the block rule if the connection is wanted."),
                _ => ("RUL-09", "Block rule overrides part of an allow rule", Severity.Informational, FindingGroups.None,
                    "Part of what the allow rule permits is blocked; block rules always win.", "Check that this is intended."),
            };
            yield return new Finding
            {
                CheckId = id, Title = title, Severity = severity, Groups = groups,
                Evidence = [rel.Explanation, RuleText.Describe(rel.Rule), .. rel.Others.Select(o => "Related: " + RuleText.Describe(o))],
                RuleIds = [rel.Rule.Id, .. rel.Others.Select(o => o.Id)],
                Impact = impact, RootCause = "Rules overlap; proven by comparing their conditions as sets.",
                Remediation = RuleText.Fix(rel.Rule, fix),
            };
        }
    }
}

/// <summary>
/// RUL-11: rules that observed traffic never used, after at least 30 days of observation, and
/// RUL-12: rules that only ever matched together with other rules. Needs collector history.
/// </summary>
public sealed class RuleUsageCheck : ICheck
{
    public string Id => "RUL-11";
    public string Title => "Unused rules";

    public IEnumerable<Finding> Run(AssessmentContext context)
    {
        ArgumentNullException.ThrowIfNull(context);
        if (context.Usage is null) yield break;
        foreach (var rule in context.EffectiveRules)
        {
            if (!context.Usage.TryGetValue(rule.Id, out var u)) continue;
            if (u.DisableSuggested)
            {
                yield return new Finding
                {
                    CheckId = "RUL-11", Title = "Rule had no matching traffic", Severity = Severity.Low, Groups = FindingGroups.Unused,
                    Evidence = [RuleText.Describe(rule), u.Period, u.ScopeUse, .. u.Reasons, .. (u.RareEventWarning is { } w ? new[] { w } : [])],
                    RuleIds = [rule.Id],
                    Impact = "An allow rule nobody uses is access nobody needs; it can be used by whatever matches it later.",
                    RootCause = "Rules stay behind after software is removed or its needs change.",
                    Remediation = RuleText.Fix(rule, u.Advice ?? "Disable it first; remove it later."),
                    Frameworks = [Frameworks.Cm7_1, Frameworks.Csc45],
                };
            }
            else if (u.Class == NetAuditor.Core.Usage.UsageClass.Covered)
            {
                yield return new Finding
                {
                    CheckId = "RUL-12", Title = "Rule only matched together with other rules", Severity = Severity.Informational, Groups = FindingGroups.Redundant,
                    Evidence = [RuleText.Describe(rule), u.Period, u.ScopeUse, .. u.Reasons],
                    RuleIds = [rule.Id, .. u.Usage?.CoMatched ?? []],
                    Impact = "Another rule would have allowed the same traffic; this one may be redundant.",
                    RootCause = "Several rules allow the same connections. Windows uses one of them but does not say which.",
                    Remediation = RuleText.Fix(rule, "Keep the narrowest rule that covers the traffic and disable the others."),
                };
            }
        }
    }
}
