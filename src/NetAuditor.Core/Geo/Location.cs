using System.Globalization;
using System.Net;
using System.Net.Sockets;
using NetAuditor.Core.Network;

namespace NetAuditor.Core.Geo;

/// <summary>Where an address belongs, before any database is consulted.</summary>
public enum AddressScope
{
    Public,
    /// <summary>Private, link-local, CGNAT or unique-local: not in a location database.</summary>
    LocalNetwork,
    ThisComputer,
    Multicast,
}

/// <summary>
/// An estimate of where an address is registered or routed, from a local location database.
/// It is never an observation: <see cref="Basis"/> always says so.
/// </summary>
public sealed record LocationInfo
{
    public string? CountryCode { get; init; }
    public string? CountryName { get; init; }
    public string? City { get; init; }
    /// <summary>Approximate coordinates of the city or country, when the database has them.</summary>
    public GeoPoint? Point { get; init; }
    public long? Asn { get; init; }
    public string? Organisation { get; init; }
    /// <summary>The database(s) the estimate comes from, with their build date.</summary>
    public required string Source { get; init; }

    public string Place => (City, CountryName, CountryCode) switch
    {
        (null or "", null or "", null or "") => "not known",
        (null or "", { Length: > 0 } n, var c) => $"{n}{Code(c)}",
        ({ Length: > 0 } city, { Length: > 0 } n, var c) => $"{city}, {n}{Code(c)}",
        (var city, _, var c) => string.IsNullOrEmpty(city) ? c! : $"{city}{Code(c)}",
    };

    public string Network => Asn is { } asn
        ? string.Create(CultureInfo.InvariantCulture, $"AS{asn}{(string.IsNullOrEmpty(Organisation) ? "" : " " + Organisation)}")
        : string.IsNullOrEmpty(Organisation) ? "not known" : Organisation;

    public string Basis =>
        $"Estimated from the location database ({Source}), not observed. Locations are approximate; " +
        "addresses of CDNs, cloud providers and anycast services may be shown in the wrong country.";

    private static string Code(string? code) => string.IsNullOrEmpty(code) ? "" : $" ({code})";

    /// <summary>Only public addresses are worth looking up; the rest are described by scope.</summary>
    public static AddressScope ScopeOf(IPAddress address)
    {
        ArgumentNullException.ThrowIfNull(address);
        var a = AddressDecoding.Normalize(address);
        if (IPAddress.IsLoopback(a)) return AddressScope.ThisComputer;
        if (a.AddressFamily == AddressFamily.InterNetworkV6 ? a.IsIPv6Multicast : a.GetAddressBytes()[0] >= 224) return AddressScope.Multicast;
        return AddressDecoding.IsPublic(a) ? AddressScope.Public : AddressScope.LocalNetwork;
    }

    public static string DescribeScope(AddressScope scope) => scope switch
    {
        AddressScope.ThisComputer => "This computer (loopback).",
        AddressScope.LocalNetwork => "Local or private network address: it has no location in the database.",
        AddressScope.Multicast => "Multicast or broadcast address: a group, not a place.",
        _ => "Public address.",
    };
}

/// <summary>Looks up public addresses in a local database. Returns null when the address is not in it.</summary>
public interface ILocationLookup
{
    /// <summary>A short description of the loaded data, e.g. "DB-IP Lite City (2026-12)", or null when none is loaded.</summary>
    string? Description { get; }

    LocationInfo? Lookup(IPAddress address);
}
