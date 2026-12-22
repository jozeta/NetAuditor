using System.ComponentModel;
using System.Net;
using NetAuditor.Core.Firewall;
using NetAuditor.Platform.Firewall;

namespace NetAuditor.Platform.Tests;

/// <summary>Read-only live checks of the Phase 3 sources on this computer.</summary>
public class UsageSourceTests
{
    [Fact]
    public void Firewall_log_rule_events_are_readable_unelevated()
    {
        var events = FirewallEventLogReader.ReadRuleEvents(DateTime.UtcNow.AddYears(-5), max: 200);
        // A fresh machine may have none; when present every one has a kind and a time.
        Assert.All(events, e => { Assert.NotNull(e.Kind); Assert.True(e.TimeUtc > DateTime.UtcNow.AddYears(-6)); });
    }

    [Fact]
    public void Network_context_maps_the_addresses_of_connected_networks()
    {
        var profiles = CimFirewallReader.ReadConnectionProfiles(out var problems);
        Assert.Empty(problems);
        var context = NetworkContextReader.Read(profiles);
        Assert.NotEmpty(context.Interfaces);
        foreach (var p in profiles)
        {
            var iface = context.Interfaces.FirstOrDefault(i => i.Index == p.InterfaceIndex);
            if (iface is null || iface.Addresses.IsEmpty) continue;
            Assert.Equal(p.Profile, context.Resolve(iface.Addresses[0]).Profile);
        }
        Assert.Equal(FirewallProfiles.None, context.Resolve(IPAddress.Any).Profile);
    }

    [Fact]
    public void Package_sid_is_derived_from_the_family_name()
    {
        var sid = NetworkContextReader.PackageSid("Microsoft.WindowsCalculator_8wekyb3d8bbwe");
        Assert.NotNull(sid);
        Assert.StartsWith("S-1-15-2-", sid, StringComparison.Ordinal);
        Assert.Equal(sid, NetworkContextReader.PackageSid("Microsoft.WindowsCalculator_8wekyb3d8bbwe"));
    }

    [Fact]
    public void Wfp_and_audit_reads_need_elevation_and_fail_loudly_otherwise()
    {
        if (CimFirewallReader.IsElevated()) return; // covered by the elevated validation script
        Assert.Throws<Win32Exception>(() => { using var r = new WfpNetEventReader(); r.ReadDrops(DateTime.UtcNow.AddMinutes(-5), DateTime.UtcNow); });
        Assert.Throws<Win32Exception>(() => FirewallEventLogReader.QueryAudit(FirewallEventLogReader.FilteringPlatformConnection));
    }
}
