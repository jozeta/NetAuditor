using System.Collections.Immutable;

namespace NetAuditor.Core.Firewall;

/// <summary>
/// One rule as read from CIM, before interpretation: numbers and strings exactly as Windows
/// returned them. A filter class that could not be read leaves its fields null and sets its bit in
/// <see cref="Unreadable"/>. <see cref="FirewallRuleMapper"/> turns this into a <see cref="FirewallRule"/>.
/// </summary>
public sealed record RawRule
{
    public required string InstanceId { get; init; }
    public string? DisplayName { get; init; }
    public string? Description { get; init; }
    public string? DisplayGroup { get; init; }
    public int? Enabled { get; init; }
    public int? Direction { get; init; }
    public int? Action { get; init; }
    public int? Profiles { get; init; }
    public int? EdgeTraversalPolicy { get; init; }
    public int? PolicyStoreSourceType { get; init; }
    public string? PolicyStoreSource { get; init; }
    public string? Owner { get; init; }
    public string? PolicyAppId { get; init; }
    public ImmutableArray<int> EnforcementStatus { get; init; } = [];
    public ImmutableArray<string> RemoteDynamicKeywordAddresses { get; init; } = [];

    // MSFT_NetProtocolPortFilter
    public string? Protocol { get; init; }
    public ImmutableArray<string> LocalPort { get; init; } = [];
    public ImmutableArray<string> RemotePort { get; init; } = [];
    public ImmutableArray<string> IcmpType { get; init; } = [];
    // MSFT_NetAddressFilter
    public ImmutableArray<string> LocalAddress { get; init; } = [];
    public ImmutableArray<string> RemoteAddress { get; init; } = [];
    // MSFT_NetApplicationFilter
    public string? AppPath { get; init; }
    public string? Package { get; init; }
    // MSFT_NetServiceFilter
    public string? ServiceName { get; init; }
    // MSFT_NetInterfaceTypeFilter / MSFT_NetInterfaceFilter
    public int? InterfaceType { get; init; }
    public ImmutableArray<string> InterfaceAlias { get; init; } = [];
    // MSFT_NetNetworkLayerSecurityFilter
    public int? Authentication { get; init; }
    public int? Encryption { get; init; }
    public bool? OverrideBlockRules { get; init; }
    public string? LocalUsers { get; init; }
    public string? RemoteUsers { get; init; }
    public string? RemoteMachines { get; init; }

    /// <summary>Filters that were present but negated (<c>IsNegated</c>), which the model does not represent.</summary>
    public UnreadableParts Negated { get; init; }
    public UnreadableParts Unreadable { get; init; }
}

/// <summary>A network connection and the firewall profile Windows assigned to it.</summary>
public sealed record ConnectionProfile(string InterfaceAlias, int InterfaceIndex, string? NetworkName, FirewallProfiles Profile);

/// <summary>State of a Windows service, e.g. the firewall service (mpssvc) or the Base Filtering Engine (BFE).</summary>
public sealed record ServiceState(string Name, string? State, string? StartMode);

/// <summary>A firewall product registered with Windows Security Center (root\SecurityCenter2).</summary>
/// <param name="Enabled">Decoded from the undocumented <c>productState</c> bit field: a best effort, so null if not recognised.</param>
public sealed record SecurityProduct(string DisplayName, uint ProductState, bool? Enabled);

/// <summary>Hyper-V firewall (for WSL and containers): how many rules and the defaults per profile.</summary>
public sealed record HyperVFirewallSummary(int RuleCount, int VmSettingCount, ImmutableArray<string> Notes);

/// <summary>Something that could not be read, and what that means for the results.</summary>
public sealed record SourceProblem(string Source, string Message);

/// <summary>Registry and enrollment evidence for who manages the firewall.</summary>
public sealed record PolicyEvidence
{
    /// <summary><c>HKLM\SOFTWARE\Policies\Microsoft\WindowsFirewall</c> exists and holds values (written by Group Policy).</summary>
    public bool? GroupPolicyFirewallKeyHasValues { get; init; }
    /// <summary>Entries under <c>HKLM\SOFTWARE\Microsoft\Enrollments</c> that name a ProviderID.</summary>
    public ImmutableArray<MdmEnrollment> MdmEnrollments { get; init; } = [];
    /// <summary>Computer is joined to an Active Directory domain.</summary>
    public bool? DomainJoined { get; init; }
}

/// <summary>
/// One enrollment entry. Windows also keeps entries without a signed-in account (seen on an
/// unmanaged Windows 11 Home computer: "Deploy Authority", "Cloud Authority", "Local Authority"), so
/// only an entry with an account (UPN) or the Intune provider ID counts as evidence of management.
/// </summary>
public sealed record MdmEnrollment(string ProviderId, int? EnrollmentState, bool HasAccount)
{
    public const string IntuneProviderId = "MS DM Server";

    public bool IsManagementEvidence =>
        EnrollmentState == 1 && (HasAccount || ProviderId.Equals(IntuneProviderId, StringComparison.OrdinalIgnoreCase));
}

/// <summary>Everything read about the firewall at one moment. Read-only; no field ever came from a guess.</summary>
public sealed record FirewallSnapshot
{
    public required DateTimeOffset ReadAt { get; init; }
    public bool Elevated { get; init; }
    public ImmutableArray<FirewallRule> Rules { get; init; } = [];
    /// <summary>Effective profile settings (ActiveStore).</summary>
    public ImmutableArray<FirewallProfileSettings> Profiles { get; init; } = [];
    /// <summary>Profile settings in the local store (PersistentStore).</summary>
    public ImmutableArray<FirewallProfileSettings> LocalProfiles { get; init; } = [];
    /// <summary>Profile settings from Group Policy (RSOP).</summary>
    public ImmutableArray<FirewallProfileSettings> GroupPolicyProfiles { get; init; } = [];
    public ImmutableArray<ConnectionProfile> Connections { get; init; } = [];
    public ServiceState? FirewallService { get; init; }
    public ServiceState? FilteringEngineService { get; init; }
    /// <summary>Null when Security Center could not be read (e.g. on Windows Server it does not exist).</summary>
    public ImmutableArray<SecurityProduct>? ThirdPartyFirewalls { get; init; }
    public HyperVFirewallSummary? HyperV { get; init; }
    public PolicyEvidence Evidence { get; init; } = new();
    public ImmutableArray<SourceProblem> Problems { get; init; } = [];

    public FirewallProfileSettings? Profile(FirewallProfiles p) => Profiles.FirstOrDefault(x => x.Profile == p);
}
