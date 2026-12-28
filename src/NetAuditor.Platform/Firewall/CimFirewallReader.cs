using System.Collections.Immutable;
using System.Globalization;
using System.Management;
using System.Security.Principal;
using Microsoft.Win32;
using NetAuditor.Core.Firewall;

namespace NetAuditor.Platform.Firewall;

/// <summary>
/// Reads the firewall configuration through CIM (WMI), READ-ONLY. Each class is read once in bulk
/// and joined in memory on InstanceID, which is far faster than per-rule association queries.
/// Every source that fails is reported in <see cref="FirewallSnapshot.Problems"/>; the rule parts it
/// would have supplied become Unreadable, so they evaluate as Unknown rather than as "Any".
/// </summary>
/// <remarks>
/// Only queries are issued: no method calls and no instance writes (the architecture tests enforce
/// this). Without elevation Windows denies MSFT_NetProtocolPortFilter and MSFT_NetAddressFilter.
/// </remarks>
/// <summary>The local (PersistentStore) policy plus the effective and Group Policy profile settings.</summary>
public sealed record LocalFirewallView(
    ImmutableArray<FirewallRule> LocalRules,
    ImmutableArray<FirewallProfileSettings> LocalProfiles,
    ImmutableArray<FirewallProfileSettings> EffectiveProfiles,
    ImmutableArray<FirewallProfileSettings> GroupPolicyProfiles,
    ImmutableArray<SourceProblem> Problems)
{
    public NetAuditor.Core.Changes.FirewallState ToState() =>
        NetAuditor.Core.Changes.FirewallState.ForLocalChanges(LocalRules, LocalProfiles, EffectiveProfiles, GroupPolicyProfiles);
}

public static class CimFirewallReader
{
    private const string FirewallNamespace = @"root\StandardCimv2";

    /// <summary>Reads the effective policy (ActiveStore) and everything needed to judge it.</summary>
    public static FirewallSnapshot Read()
    {
        var problems = ImmutableArray.CreateBuilder<SourceProblem>();
        var scope = new ManagementScope(FirewallNamespace);
        scope.Connect();

        var rules = ReadRules(scope, problems);
        return new FirewallSnapshot
        {
            ReadAt = DateTimeOffset.UtcNow,
            Elevated = IsElevated(),
            Rules = rules,
            Profiles = ReadProfiles(scope, "ActiveStore", problems),
            LocalProfiles = ReadProfiles(scope, "PersistentStore", problems),
            GroupPolicyProfiles = ReadProfiles(scope, "RSOP", problems),
            Connections = ReadConnections(scope, problems),
            FirewallService = ReadService("mpssvc", problems),
            FilteringEngineService = ReadService("BFE", problems),
            ThirdPartyFirewalls = ReadSecurityCenter(problems),
            HyperV = ReadHyperV(scope, problems),
            Evidence = ReadEvidence(problems),
            Problems = problems.ToImmutable(),
        };
    }

    /// <summary>
    /// What RuleHelper needs before and after a change: the local rules and profile settings it may
    /// change (PersistentStore), the effective profiles, and the Group Policy profile values. Read-only.
    /// </summary>
    public static LocalFirewallView ReadLocal()
    {
        var problems = ImmutableArray.CreateBuilder<SourceProblem>();
        var scope = new ManagementScope(FirewallNamespace);
        scope.Connect();
        return new LocalFirewallView(
            ReadRules(scope, problems, "PersistentStore"),
            ReadProfiles(scope, "PersistentStore", problems),
            ReadProfiles(scope, "ActiveStore", problems),
            ReadProfiles(scope, "RSOP", problems),
            problems.ToImmutable());
    }

    private static ImmutableArray<FirewallRule> ReadRules(ManagementScope scope, ImmutableArray<SourceProblem>.Builder problems, string store = "ActiveStore")
    {
        var ruleRows = Query(scope, "MSFT_NetFirewallRule", store, problems, required: true)!;

        // Each filter class: rows by InstanceID, or null if the class could not be read at all.
        var ports = Index(Query(scope, "MSFT_NetProtocolPortFilter", store, problems));
        var addresses = Index(Query(scope, "MSFT_NetAddressFilter", store, problems));
        var apps = Index(Query(scope, "MSFT_NetApplicationFilter", store, problems));
        var services = Index(Query(scope, "MSFT_NetServiceFilter", store, problems));
        var ifTypes = Index(Query(scope, "MSFT_NetInterfaceTypeFilter", store, problems));
        var ifs = Index(Query(scope, "MSFT_NetInterfaceFilter", store, problems));
        var security = Index(Query(scope, "MSFT_NetNetworkLayerSecurityFilter", store, problems));

        var result = ImmutableArray.CreateBuilder<FirewallRule>(ruleRows.Count);
        int withProblems = 0;
        var missing = new Dictionary<UnreadableParts, int>();
        var duplicateRuleIds = ruleRows.GroupBy(r => Str(r, "InstanceID") ?? "", StringComparer.OrdinalIgnoreCase)
            .Where(g => g.Count() > 1).Select(g => g.Key).ToHashSet(StringComparer.OrdinalIgnoreCase);
        if (duplicateRuleIds.Count > 0)
            problems.Add(new SourceProblem("Firewall rules", $"{duplicateRuleIds.Count} rule ID(s) occur more than once; their conditions cannot be joined reliably and are treated as unknown."));
        foreach (var row in ruleRows)
        {
            string id = Str(row, "InstanceID") ?? "";
            var unreadable = UnreadableParts.None;
            var negated = UnreadableParts.None;

            // Every rule in ActiveStore has exactly one row in each filter class (verified through the
            // association on 807 rules). A missing row therefore means the row was not returned (e.g. a
            // partial, access-denied enumeration), and an ID shared by several rules cannot be joined
            // safely: both make that part unknown, never "no condition".
            Dictionary<string, object?>? Filter(FilterIndex? index, UnreadableParts part)
            {
                if (index is null || duplicateRuleIds.Contains(id)) { unreadable |= part; return null; }
                if (index.Ambiguous.Contains(id) || !index.Rows.TryGetValue(id, out var f))
                {
                    unreadable |= part;
                    missing[part] = missing.GetValueOrDefault(part) + 1;
                    return null;
                }
                if (f.TryGetValue("IsNegated", out var n) && n is true) negated |= part;
                return f;
            }

            var pf = Filter(ports, UnreadableParts.PortsAndProtocol);
            var af = Filter(addresses, UnreadableParts.Addresses);
            var apf = Filter(apps, UnreadableParts.Application);
            var sf = Filter(services, UnreadableParts.Service);
            var itf = Filter(ifTypes, UnreadableParts.InterfaceTypes);
            var inf = Filter(ifs, UnreadableParts.Interfaces);
            var sec = Filter(security, UnreadableParts.Security);

            var raw = new RawRule
            {
                InstanceId = id,
                DisplayName = Str(row, "DisplayName"),
                Description = Str(row, "Description"),
                DisplayGroup = Str(row, "DisplayGroup"),
                Enabled = Int(row, "Enabled"),
                Direction = Int(row, "Direction"),
                Action = Int(row, "Action"),
                Profiles = Int(row, "Profiles"),
                EdgeTraversalPolicy = Int(row, "EdgeTraversalPolicy"),
                PolicyStoreSourceType = Int(row, "PolicyStoreSourceType"),
                PolicyStoreSource = Str(row, "PolicyStoreSource"),
                Owner = Str(row, "Owner"),
                PolicyAppId = Str(row, "PolicyAppId"),
                EnforcementStatus = Ints(row, "EnforcementStatus"),
                RemoteDynamicKeywordAddresses = Strs(row, "RemoteDynamicKeywordAddresses"),
                Protocol = Str(pf, "Protocol"),
                LocalPort = Strs(pf, "LocalPort"),
                RemotePort = Strs(pf, "RemotePort"),
                IcmpType = Strs(pf, "IcmpType"),
                LocalAddress = Strs(af, "LocalAddress"),
                RemoteAddress = Strs(af, "RemoteAddress"),
                AppPath = Str(apf, "AppPath"),
                Package = Str(apf, "Package"),
                ServiceName = Str(sf, "ServiceName"),
                InterfaceType = Int(itf, "InterfaceType"),
                InterfaceAlias = Strs(inf, "InterfaceAlias"),
                Authentication = Int(sec, "Authentication"),
                Encryption = Int(sec, "Encryption"),
                OverrideBlockRules = sec is not null && sec.TryGetValue("OverrideBlockRules", out var o) ? o as bool? : null,
                LocalUsers = Str(sec, "LocalUsers"),
                RemoteUsers = Str(sec, "RemoteUsers"),
                RemoteMachines = Str(sec, "RemoteMachines"),
                Unreadable = unreadable,
                Negated = negated,
            };
            var (rule, ruleProblems) = FirewallRuleMapper.Map(raw);
            // Problems from the class-level failures are reported once, above; per-rule ones are counted.
            if (ruleProblems.Any(p => !p.StartsWith("Negated", StringComparison.Ordinal))) withProblems++;
            result.Add(rule);
        }
        foreach (var (part, count) in missing)
            problems.Add(new SourceProblem("Firewall rules", $"{count} rule(s) had no {part} filter row (the class returned a partial result); those conditions are treated as unknown."));
        if (withProblems > 0)
            problems.Add(new SourceProblem("Firewall rules", $"{withProblems} rule(s) had values that could not be interpreted; those conditions are treated as unknown."));
        return result.ToImmutable();
    }

    private static ImmutableArray<FirewallProfileSettings> ReadProfiles(ManagementScope scope, string store, ImmutableArray<SourceProblem>.Builder problems)
    {
        var rows = Query(scope, "MSFT_NetFirewallProfile", store, problems);
        if (rows is null) return [];
        // RSOP returns no profile instances when Group Policy configures nothing (seen on a computer
        // without Group Policy). A successful, empty read means "not configured", not "unknown".
        if (rows.Count == 0 && store == "RSOP")
            return [.. new[] { FirewallProfiles.Domain, FirewallProfiles.Private, FirewallProfiles.Public }.Select(p => new FirewallProfileSettings { Profile = p })];
        var result = ImmutableArray.CreateBuilder<FirewallProfileSettings>();
        foreach (var row in rows)
        {
            if (!Enum.TryParse<FirewallProfiles>(Str(row, "Name") ?? Str(row, "InstanceID")?.Split('\\').Last(), ignoreCase: true, out var profile)
                || profile is not (FirewallProfiles.Domain or FirewallProfiles.Private or FirewallProfiles.Public))
            {
                problems.Add(new SourceProblem($"Firewall profiles ({store})", $"Unrecognised profile '{Str(row, "Name")}' ignored."));
                continue;
            }
            result.Add(FirewallRuleMapper.MapProfile(profile, row));
        }
        return result.ToImmutable();
    }

    /// <summary>Only the network profile of each connected network: cheap enough to refresh often.</summary>
    public static ImmutableArray<ConnectionProfile> ReadConnectionProfiles(out ImmutableArray<SourceProblem> problems)
    {
        var list = ImmutableArray.CreateBuilder<SourceProblem>();
        var scope = new ManagementScope(@"root\StandardCimv2");
        var result = ReadConnections(scope, list);
        problems = list.ToImmutable();
        return result;
    }

    private static ImmutableArray<ConnectionProfile> ReadConnections(ManagementScope scope, ImmutableArray<SourceProblem>.Builder problems)
    {
        var rows = Query(scope, "MSFT_NetConnectionProfile", store: null, problems);
        if (rows is null) return [];
        return [.. rows.Select(r => new ConnectionProfile(
            Str(r, "InterfaceAlias") ?? "",
            Int(r, "InterfaceIndex") ?? -1,
            Str(r, "Name"),
            Int(r, "NetworkCategory") switch // 0 Public, 1 Private, 2 DomainAuthenticated
            {
                1 => FirewallProfiles.Private,
                2 => FirewallProfiles.Domain,
                _ => FirewallProfiles.Public,
            }))];
    }

    private static ServiceState? ReadService(string name, ImmutableArray<SourceProblem>.Builder problems)
    {
        try
        {
            using var searcher = new ManagementObjectSearcher(@"root\cimv2", $"SELECT Name, State, StartMode FROM Win32_Service WHERE Name = '{name}'");
            foreach (ManagementBaseObject o in searcher.Get())
                using (o) return new ServiceState(name, o["State"] as string, o["StartMode"] as string);
            problems.Add(new SourceProblem($"Service {name}", "Service not found."));
        }
        catch (Exception e) when (e is ManagementException or UnauthorizedAccessException or System.Runtime.InteropServices.COMException)
        {
            problems.Add(new SourceProblem($"Service {name}", e.Message));
        }
        return null;
    }

    private static ImmutableArray<SecurityProduct>? ReadSecurityCenter(ImmutableArray<SourceProblem>.Builder problems)
    {
        try
        {
            using var searcher = new ManagementObjectSearcher(@"root\SecurityCenter2", "SELECT displayName, productState FROM FirewallProduct");
            var list = ImmutableArray.CreateBuilder<SecurityProduct>();
            foreach (ManagementBaseObject o in searcher.Get())
            {
                using (o)
                {
                    uint state = o["productState"] is { } s ? Convert.ToUInt32(s, CultureInfo.InvariantCulture) : 0;
                    list.Add(new SecurityProduct(o["displayName"] as string ?? "(unnamed)", state, DecodeEnabled(state)));
                }
            }
            return list.ToImmutable();
        }
        catch (Exception e) when (e is ManagementException or UnauthorizedAccessException or System.Runtime.InteropServices.COMException)
        {
            problems.Add(new SourceProblem("Security Center", $"Third-party firewalls could not be listed: {e.Message}"));
            return null;
        }
    }

    /// <summary>
    /// productState is undocumented. The widely used reading takes bits 12–15 of the middle byte:
    /// 0x1 means on, 0x0 off. Anything else is reported as unknown.
    /// </summary>
    internal static bool? DecodeEnabled(uint productState) => ((productState >> 12) & 0xF) switch
    {
        0x1 => true,
        0x0 => false,
        _ => null,
    };

    private static HyperVFirewallSummary? ReadHyperV(ManagementScope scope, ImmutableArray<SourceProblem>.Builder problems)
    {
        // The Hyper-V firewall classes exist only on builds with WSL/container support; absence is normal.
        var notes = ImmutableArray.CreateBuilder<string>();
        var silent = ImmutableArray.CreateBuilder<SourceProblem>();
        var rules = Query(scope, "MSFT_NetFirewallHyperVRule", store: null, silent);
        var vms = Query(scope, "MSFT_NetFirewallHyperVVMSetting", store: null, silent);
        if (rules is null && vms is null)
        {
            notes.Add("Hyper-V firewall classes are not available or not readable.");
            return new HyperVFirewallSummary(0, 0, notes.ToImmutable());
        }
        foreach (var p in silent) notes.Add($"{p.Source}: {p.Message}");
        return new HyperVFirewallSummary(rules?.Count ?? 0, vms?.Count ?? 0, notes.ToImmutable());
    }

    private static PolicyEvidence ReadEvidence(ImmutableArray<SourceProblem>.Builder problems)
    {
        bool? gpo = null;
        var enrollments = ImmutableArray.CreateBuilder<MdmEnrollment>();
        try
        {
            using var key = Registry.LocalMachine.OpenSubKey(@"SOFTWARE\Policies\Microsoft\WindowsFirewall");
            gpo = key is not null && (key.ValueCount > 0 || key.SubKeyCount > 0);

            using var root = Registry.LocalMachine.OpenSubKey(@"SOFTWARE\Microsoft\Enrollments");
            foreach (var name in root?.GetSubKeyNames() ?? [])
            {
                using var e = root!.OpenSubKey(name);
                if (e?.GetValue("ProviderID") is not string provider || provider.Length == 0) continue;
                int? state = e.GetValue("EnrollmentState") is int s ? s : null;
                bool hasAccount = e.GetValue("UPN") is string upn && upn.Length > 0; // only its presence is kept, not the account name
                enrollments.Add(new MdmEnrollment(provider, state, hasAccount));
            }
        }
        catch (Exception e) when (e is System.Security.SecurityException or UnauthorizedAccessException or IOException)
        {
            problems.Add(new SourceProblem("Policy evidence (registry)", e.Message));
        }

        bool? domainJoined = null;
        try
        {
            using var searcher = new ManagementObjectSearcher(@"root\cimv2", "SELECT PartOfDomain FROM Win32_ComputerSystem");
            foreach (ManagementBaseObject o in searcher.Get())
                using (o) domainJoined = o["PartOfDomain"] as bool?;
        }
        catch (Exception e) when (e is ManagementException or UnauthorizedAccessException or System.Runtime.InteropServices.COMException)
        {
            problems.Add(new SourceProblem("Domain membership", e.Message));
        }
        return new PolicyEvidence { GroupPolicyFirewallKeyHasValues = gpo, MdmEnrollments = enrollments.ToImmutable(), DomainJoined = domainJoined };
    }

    /// <summary>
    /// Reads all instances of a class into plain dictionaries. Returns null (and records why) when the
    /// class cannot be read. <paramref name="store"/> selects the policy store through the WMI context.
    /// </summary>
    private static List<Dictionary<string, object?>>? Query(ManagementScope scope, string className, string? store,
        ImmutableArray<SourceProblem>.Builder problems, bool required = false)
    {
        var options = new System.Management.EnumerationOptions { ReturnImmediately = true, Rewindable = false };
        if (store is not null)
        {
            var context = new ManagementNamedValueCollection();
            context.Add("PolicyStore", store);
            options.Context = context;
        }
        try
        {
            using var searcher = new ManagementObjectSearcher(scope, new ObjectQuery($"SELECT * FROM {className}"), options);
            var rows = new List<Dictionary<string, object?>>();
            foreach (ManagementBaseObject o in searcher.Get())
            {
                using (o)
                {
                    var row = new Dictionary<string, object?>(StringComparer.OrdinalIgnoreCase);
                    foreach (PropertyData p in o.Properties) row[p.Name] = p.Value;
                    rows.Add(row);
                }
            }
            return rows;
        }
        catch (Exception e) when (!required && e is (ManagementException or UnauthorizedAccessException or System.Runtime.InteropServices.COMException))
        {
            string source = store is null ? className : $"{className} ({store})";
            string message = e is ManagementException { ErrorCode: ManagementStatus.AccessDenied } or UnauthorizedAccessException
                ? "Access denied: run elevated to read it. Conditions from this source are treated as unknown."
                : e.Message;
            problems.Add(new SourceProblem(source, message));
            return null;
        }
    }

    /// <summary>Filter rows by InstanceID. IDs that occur more than once are ambiguous and are not joined.</summary>
    private sealed record FilterIndex(Dictionary<string, Dictionary<string, object?>> Rows, HashSet<string> Ambiguous);

    private static FilterIndex? Index(List<Dictionary<string, object?>>? rows)
    {
        if (rows is null) return null;
        var index = new Dictionary<string, Dictionary<string, object?>>(StringComparer.OrdinalIgnoreCase);
        var ambiguous = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        foreach (var row in rows)
        {
            if (!row.TryGetValue("InstanceID", out var id) || id is not string s) continue;
            if (!index.TryAdd(s, row)) ambiguous.Add(s);
        }
        return new FilterIndex(index, ambiguous);
    }

    private static string? Str(Dictionary<string, object?>? row, string name) =>
        row is not null && row.TryGetValue(name, out var v) ? v as string : null;

    private static int? Int(Dictionary<string, object?>? row, string name) =>
        row is not null && row.TryGetValue(name, out var v) && v is not null && v is not Array ? Convert.ToInt32(v, CultureInfo.InvariantCulture) : null;

    private static ImmutableArray<string> Strs(Dictionary<string, object?>? row, string name) =>
        row is not null && row.TryGetValue(name, out var v) && v is string[] a ? [.. a] : [];

    private static ImmutableArray<int> Ints(Dictionary<string, object?>? row, string name) =>
        row is not null && row.TryGetValue(name, out var v) && v is Array a ? [.. a.Cast<object>().Select(x => Convert.ToInt32(x, CultureInfo.InvariantCulture))] : [];

    public static bool IsElevated()
    {
        using var identity = WindowsIdentity.GetCurrent();
        return new WindowsPrincipal(identity).IsInRole(WindowsBuiltInRole.Administrator);
    }
}
