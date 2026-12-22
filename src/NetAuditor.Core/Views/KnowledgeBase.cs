using System.Collections.Immutable;
using System.Text.Json;
using System.Text.Json.Serialization;

namespace NetAuditor.Core.Views;

/// <summary>An explanation and what it is based on. <see cref="What"/> is <see cref="KnowledgeBase.NotKnown"/> when nothing matched.</summary>
public sealed record Explanation(string What, string? IfBlocked, string Basis);

/// <summary>
/// The small, editable knowledge file behind the details panel: what a program or destination
/// probably is, and what might stop working if it were blocked. Entries match only on what can be
/// checked (file name plus, where given, the signature's publisher and the service), so a file
/// merely named like a known program is not explained as that program.
/// </summary>
public sealed class KnowledgeBase
{
    public const string NotKnown = "Not known.";
    public const int Version = 1;

    private readonly ImmutableArray<ProgramEntry> _programs;
    private readonly ImmutableArray<DestinationEntry> _destinations;

    private KnowledgeBase(ImmutableArray<ProgramEntry> programs, ImmutableArray<DestinationEntry> destinations)
    {
        _programs = programs;
        _destinations = destinations;
    }

    public static KnowledgeBase Empty { get; } = new([], []);

    public int ProgramCount => _programs.Length;

    /// <exception cref="FormatException">The file is not valid JSON or has another version.</exception>
    public static KnowledgeBase Load(string json)
    {
        KnowledgeFile? file;
        try { file = JsonSerializer.Deserialize<KnowledgeFile>(json, Options); }
        catch (JsonException ex) { throw new FormatException($"The knowledge file is not valid JSON: {ex.Message}", ex); }
        if (file is null || file.Version != Version) throw new FormatException($"The knowledge file must have \"version\": {Version}.");
        return new KnowledgeBase([.. (file.Programs ?? []).Where(p => !string.IsNullOrWhiteSpace(p.File) && !string.IsNullOrWhiteSpace(p.What))],
            [.. (file.Destinations ?? []).Where(d => !string.IsNullOrWhiteSpace(d.HostSuffix) && !string.IsNullOrWhiteSpace(d.What))]);
    }

    /// <param name="path">Full image path, or a pseudo-name such as "System" for the kernel.</param>
    /// <param name="publisher">Authenticode signer; used only when <paramref name="signatureStatus"/> is "Valid".</param>
    /// <param name="signatureStatus">As the collector recorded it; anything but "Valid" means the publisher is not trusted.</param>
    /// <param name="pathVerified">
    /// False when the path came only from an event (any running program can write those) and was not
    /// read from the live process. Such a path is not explained at all: its name proves nothing.
    /// </param>
    public Explanation ExplainProgram(string? path, string? publisher, string? signatureStatus, string? service, bool pathVerified)
    {
        string file = Path.GetFileName(path ?? "");
        if (file.Length == 0) return new(NotKnown, null, "No program path is known.");
        if (!pathVerified) return new(NotKnown, null, "The program path is not verified, so it is not matched against the knowledge file.");
        // A publisher name read from an invalid or unchecked signature proves nothing.
        if (signatureStatus != "Valid") publisher = null;
        // Most specific first: entries that also check publisher and service win.
        foreach (var e in _programs.OrderByDescending(e => (e.Publisher is null ? 0 : 1) + (e.Service is null ? 0 : 1)))
        {
            if (!e.File!.Equals(file, StringComparison.OrdinalIgnoreCase)) continue;
            // Pseudo-processes ("System") match only the bare name, never a file of that name on disk.
            if (e.ExactPath && !string.Equals(path, e.File, StringComparison.OrdinalIgnoreCase)) continue;
            if (e.Publisher is not null && !string.Equals(e.Publisher, publisher, StringComparison.OrdinalIgnoreCase)) continue;
            if (e.Service is not null && !string.Equals(e.Service, service, StringComparison.OrdinalIgnoreCase)) continue;
            var basis = new List<string> { $"knowledge file entry for {e.File}" };
            if (e.Publisher is not null) basis.Add($"signature publisher \"{e.Publisher}\" matches");
            if (e.Service is not null) basis.Add($"service \"{e.Service}\" matches");
            if (e.Publisher is null && !e.ExactPath) basis.Add("matched by file name only");
            return new(e.What!, e.IfBlocked, string.Join("; ", basis) + ".");
        }
        return new(NotKnown, null, "No knowledge-file entry matches this program.");
    }

    public Explanation ExplainDestination(string? hostname)
    {
        if (string.IsNullOrWhiteSpace(hostname)) return new(NotKnown, null, "The hostname is not known.");
        string host = hostname.TrimEnd('.');
        foreach (var e in _destinations.OrderByDescending(d => d.HostSuffix!.Length))
        {
            string suffix = e.HostSuffix!.TrimStart('.');
            bool match = host.Equals(suffix, StringComparison.OrdinalIgnoreCase)
                         || host.EndsWith("." + suffix, StringComparison.OrdinalIgnoreCase);
            if (match) return new(e.What!, e.IfBlocked, $"knowledge file entry for *.{suffix}; based on the hostname, which can be shared by many services.");
        }
        return new(NotKnown, null, "No knowledge-file entry matches this hostname.");
    }

    private static readonly JsonSerializerOptions Options = new(JsonSerializerDefaults.Web) { ReadCommentHandling = JsonCommentHandling.Skip, AllowTrailingCommas = true };

    private sealed class KnowledgeFile
    {
        public int Version { get; set; }
        public List<ProgramEntry>? Programs { get; set; }
        public List<DestinationEntry>? Destinations { get; set; }
    }

    private sealed class ProgramEntry
    {
        public string? File { get; set; }
        public string? Publisher { get; set; }
        public string? Service { get; set; }
        /// <summary>Match only when the whole recorded path equals <see cref="File"/> (pseudo-processes such as "System").</summary>
        public bool ExactPath { get; set; }
        public string? What { get; set; }
        [JsonPropertyName("ifBlocked")] public string? IfBlocked { get; set; }
    }

    private sealed class DestinationEntry
    {
        public string? HostSuffix { get; set; }
        public string? What { get; set; }
        [JsonPropertyName("ifBlocked")] public string? IfBlocked { get; set; }
    }
}
