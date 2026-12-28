namespace NetAuditor.Core.Processes;

public enum ServiceAttributionKind { None = 0, Exact = 1, Ambiguous = 2 }

/// <summary>
/// Which Windows service a connection belongs to. A svchost process can host several services;
/// when the socket's owner module (service tag) does not settle it, every hosted service is a
/// candidate and the result is marked ambiguous rather than guessed.
/// </summary>
public sealed record ServiceAttribution(ServiceAttributionKind Kind, IReadOnlyList<string> Services)
{
    /// <summary>Starts the text stored for a connection whose service could not be decided. No service has such a name.</summary>
    public const string AmbiguousPrefix = "ambiguous: ";

    public static readonly ServiceAttribution None = new(ServiceAttributionKind.None, []);

    public string Display => Kind switch
    {
        ServiceAttributionKind.Exact => Services[0],
        ServiceAttributionKind.Ambiguous => AmbiguousPrefix + string.Join(", ", Services),
        _ => "",
    };

    /// <param name="hostedServices">Services running in the process (from the service control manager).</param>
    /// <param name="ownerModule">Owner module reported for the socket, if any. For svchost services this is the service name.</param>
    public static ServiceAttribution Resolve(IReadOnlyCollection<string> hostedServices, string? ownerModule)
    {
        ArgumentNullException.ThrowIfNull(hostedServices);
        if (!string.IsNullOrEmpty(ownerModule))
        {
            var match = hostedServices.FirstOrDefault(s => string.Equals(s, ownerModule, StringComparison.OrdinalIgnoreCase));
            if (match is not null) return new(ServiceAttributionKind.Exact, [match]);
        }
        return hostedServices.Count switch
        {
            0 => None,
            1 => new(ServiceAttributionKind.Exact, [hostedServices.First()]),
            _ => new(ServiceAttributionKind.Ambiguous, hostedServices.Order(StringComparer.OrdinalIgnoreCase).ToList()),
        };
    }
}
