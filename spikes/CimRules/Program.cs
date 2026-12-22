// THROWAWAY Phase 0 spike: bulk-read effective firewall rules + filter classes via CIM
// (root\StandardCimv2, ActiveStore) and join them in memory. Read-only.
using System.Diagnostics;
using Microsoft.Management.Infrastructure;
using Microsoft.Management.Infrastructure.Options;

const string Ns = @"root\StandardCimv2";
using var session = CimSession.Create(null);

List<CimInstance> Enum(string cls, string store)
{
    var opts = new CimOperationOptions();
    opts.SetCustomOption("PolicyStore", store, false);
    return session.EnumerateInstances(Ns, cls, opts).ToList();
}

var total = Stopwatch.StartNew();
var sw = Stopwatch.StartNew();
var rules = Enum("MSFT_NetFirewallRule", "ActiveStore");
Console.WriteLine($"MSFT_NetFirewallRule: {rules.Count} in {sw.ElapsedMilliseconds} ms");

string[] filterClasses =
{
    "MSFT_NetAddressFilter", "MSFT_NetProtocolPortFilter", "MSFT_NetApplicationFilter",
    "MSFT_NetServiceFilter", "MSFT_NetInterfaceFilter", "MSFT_NetInterfaceTypeFilter",
    "MSFT_NetNetworkLayerSecurityFilter",
};
var ruleIds = rules.Select(r => (string)r.CimInstanceProperties["InstanceID"].Value).ToHashSet();
foreach (var cls in filterClasses)
{
    sw.Restart();
    try
    {
        var filters = Enum(cls, "ActiveStore");
        // Hypothesis: a filter's InstanceID equals its rule's InstanceID (1:1 join key).
        int joined = filters.Count(f => ruleIds.Contains((string)f.CimInstanceProperties["InstanceID"].Value));
        Console.WriteLine($"{cls}: {filters.Count} in {sw.ElapsedMilliseconds} ms, joined to rule by InstanceID: {joined}");
    }
    catch (CimException ex) { Console.WriteLine($"{cls}: FAILED {ex.NativeErrorCode} {ex.Message.Trim()}"); }
}
Console.WriteLine($"TOTAL rules + 7 filter classes: {total.ElapsedMilliseconds} ms");

Console.WriteLine("\nPolicyStoreSourceType distribution:");
foreach (var g in rules.GroupBy(r => r.CimInstanceProperties["PolicyStoreSourceType"].Value?.ToString()))
    Console.WriteLine($"  {g.Key}: {g.Count()}");

Console.WriteLine("\nProperties on MSFT_NetFirewallRule:");
Console.WriteLine("  " + string.Join(", ", rules[0].CimInstanceProperties.Select(p => p.Name)));

// Which other policy stores are readable unelevated? (management-state evidence)
foreach (var store in new[] { "PersistentStore", "RSOP", "SystemDefaults", "StaticServiceStore", "ConfigurableServiceStore", "MDM" })
{
    try
    {
        sw.Restart();
        var r = Enum("MSFT_NetFirewallRule", store);
        var p = Enum("MSFT_NetFirewallProfile", store);
        Console.WriteLine($"store {store}: {r.Count} rules, {p.Count} profiles ({sw.ElapsedMilliseconds} ms)");
    }
    catch (CimException ex) { Console.WriteLine($"store {store}: FAILED {ex.NativeErrorCode} {ex.Message.Trim()}"); }
}
