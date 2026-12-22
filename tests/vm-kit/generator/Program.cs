// Generates the rules-builder exports for the VM test kit from a fixed test plan, through the same code the app uses.
using System.Collections.Immutable;
using NetAuditor.Core;
using NetAuditor.Core.Builder;
using NetAuditor.Core.Firewall;
using NetAuditor.Core.Planning;
using NetAuditor.Scripting;

string outDir = args[0];
Directory.CreateDirectory(outDir);
string prefix = ProductInfo.Name + "VmTest";
string curl = @"C:\Windows\System32\curl.exe";
string nslookup = @"C:\Windows\System32\nslookup.exe";

BuilderRule Rule(string? program, string label, RuleAction action, BuilderScope scope, params string[] destinations) => new()
{
    Id = RuleDraft.NewId(), Program = program, AppLabel = label, Action = action, Scope = scope, Destinations = [.. destinations],
};

var plan = new BuilderPlan
{
    Rules =
    [
        Rule(curl, "curl.exe", RuleAction.Allow, BuilderScope.Internet) with { Protocol = "TCP", Ports = ["443"] },
        Rule(curl, "curl.exe", RuleAction.Block, BuilderScope.Destinations, "192.0.2.0/24"),
        Rule(nslookup, "nslookup.exe", RuleAction.Allow, BuilderScope.LocalNetwork) with { Ports = ["53"] },   // Any + ports: TCP and UDP rules
        Rule(null, "every app", RuleAction.Block, BuilderScope.Destinations, "198.51.100.0/24"),
        Rule(curl, "curl.exe", RuleAction.Block, BuilderScope.Everywhere) with { Direction = RuleDirection.Inbound, Protocol = "TCP", Ports = ["8080"], Profiles = FirewallProfiles.Public },
    ],
    DefaultDenyOutbound = FirewallProfiles.Private | FirewallProfiles.Public,
    TurnOffRuleIds = [prefix + "-TurnOff-Allow", prefix + "-TurnOff-Block", prefix + "-Missing"],
};
var parsed = BuilderPlanner.ParsePlan(BuilderPlanner.PlanToJson(plan));   // the same checks as the pipe
foreach (var r in parsed.Rules)
    if (BuilderPlanner.Validate(r).FirstOrDefault(p => p.IsError) is { } e) throw new InvalidOperationException(e.Text);
var drafts = parsed.Rules.SelectMany(BuilderPlanner.ToDrafts).Select(d => Portability.Analyze(d).Rule).ToImmutableArray();
var turnOff = parsed.TurnOffRuleIds.Select(id => new WeakeningRule(id, id, "turned off in the rules builder")).ToImmutableArray();

ExportRequest Request(string id, int rollback) => new()
{
    ExportId = id, Title = "Rules builder VM test", Rules = drafts, DisableRules = turnOff,
    DefaultDenyOutbound = parsed.DefaultDenyOutbound, DefaultDenyInbound = parsed.DefaultDenyInbound, RollbackMinutes = rollback,
};
// Main export (10-minute rollback, confirmed by the harness) and a second one whose 2-minute rollback is left to run.
File.WriteAllText(Path.Combine(outDir, "export-main.ps1"), PowerShellWriter.StandaloneExport(Request(RuleDraft.NewId(), 10)), PowerShellWriter.FileEncoding);
File.WriteAllText(Path.Combine(outDir, "export-rollback.ps1"), PowerShellWriter.StandaloneExport(Request(RuleDraft.NewId(), 2)), PowerShellWriter.FileEncoding);

// Policy test (Run-PolicyTests.ps1): an export with no new rules that only asks to turn off the rule the harness
// creates in the local Group Policy. The script must leave it alone: it disables local-store rules only.
File.WriteAllText(Path.Combine(outDir, "export-policy.ps1"), PowerShellWriter.StandaloneExport(new ExportRequest
{
    ExportId = RuleDraft.NewId(), Title = "Policy rule VM test", Rules = [],
    DisableRules = [new WeakeningRule(prefix + "-Gpo-Block", prefix + " GPO block", "turned off in the rules builder")], RollbackMinutes = 10,
}), PowerShellWriter.FileEncoding);

// What the harness checks: the expected firewall rules, one line each.
var expected = drafts.Select(d => string.Join('|', d.RuleName, d.Action, d.Direction, d.Protocol, string.Join(',', d.RemotePorts.IsDefault ? [] : d.RemotePorts),
    string.Join(',', d.LocalPorts.IsDefault ? [] : d.LocalPorts), d.Program ?? "", d.Profiles));
File.WriteAllLines(Path.Combine(outDir, "expected-rules.txt"), expected);
File.WriteAllText(Path.Combine(outDir, "prefix.txt"), prefix);
Console.WriteLine($"{drafts.Length} firewall rules from {parsed.Rules.Length} builder rules, {turnOff.Length} turned off.");
