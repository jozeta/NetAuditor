using NetAuditor.Core;

namespace NetAuditor.RuleHelper;

/// <summary>
/// The guard in front of every firewall write. A development (Debug) build refuses unless
/// NETAUDITOR_ALLOW_FIREWALL_WRITES=1, which is only ever set in a disposable VM: the development
/// computer's firewall is never changed. It is called before any backup, script or API call.
/// </summary>
internal static class WriteGate
{
    public static bool IsDevelopmentBuild =>
#if DEBUG
        true;
#else
        false;
#endif

    public static bool Allowed =>
        !IsDevelopmentBuild || Environment.GetEnvironmentVariable(ProductInfo.AllowFirewallWritesVariable) == "1";

    /// <exception cref="InvalidOperationException">Writes are not allowed in this build and environment.</exception>
    public static void EnsureAllowed()
    {
        if (!Allowed)
            throw new InvalidOperationException(
                $"This is a development build of {ProductInfo.Name}. It changes the firewall only in a test VM with {ProductInfo.AllowFirewallWritesVariable}=1. Nothing was changed.");
    }
}
