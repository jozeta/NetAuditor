using System.Collections.Immutable;

namespace NetAuditor.Core.CommandLine;

/// <summary>What one command of the command-line tool accepts.</summary>
/// <param name="Flags">Options without a value.</param>
/// <param name="Values">Options that need a value.</param>
public sealed record CommandOptions(ImmutableArray<string> Flags, ImmutableArray<string> Values);

/// <summary>The options that were given (flags have the value "true"), or why the command line was refused.</summary>
public sealed record ParsedCommandLine(string Command, Dictionary<string, string> Options, string? Error);

/// <summary>
/// Reads "command --flag --name value --name=value". Anything not understood is an error: a mistyped filter that is
/// ignored gives an answer to another question than the one asked.
/// </summary>
public static class CommandLineParser
{
    public static ParsedCommandLine Parse(IReadOnlyList<string> args, IReadOnlyDictionary<string, CommandOptions> commands, CommandOptions common)
    {
        ArgumentNullException.ThrowIfNull(args);
        ArgumentNullException.ThrowIfNull(commands);
        ArgumentNullException.ThrowIfNull(common);
        var options = new Dictionary<string, string>(StringComparer.Ordinal);
        if (args.Count == 0 || args[0] is "help" or "--help" or "-h" or "/?") return new("help", options, null);
        string command = args[0];
        ParsedCommandLine Refuse(string why) => new(command, options, why);
        if (!commands.TryGetValue(command, out var allowed)) return Refuse($"Unknown command '{command}'.");

        for (int i = 1; i < args.Count; i++)
        {
            if (args[i] is "--help" or "-h") return new("help", options, null);
            if (!args[i].StartsWith("--", StringComparison.Ordinal)) return Refuse($"Unexpected '{args[i]}'. Options start with --; put quotes around a value with spaces.");
            int equals = args[i].IndexOf('=', StringComparison.Ordinal);
            string name = equals < 0 ? args[i][2..] : args[i][2..equals];
            string? value = equals < 0 ? null : args[i][(equals + 1)..];
            if (allowed.Flags.Contains(name) || common.Flags.Contains(name))
            {
                if (value is not null) return Refuse($"--{name} takes no value.");
                value = "true";
            }
            else if (allowed.Values.Contains(name) || common.Values.Contains(name))
            {
                if (value is null && i + 1 < args.Count && !args[i + 1].StartsWith("--", StringComparison.Ordinal)) value = args[++i];
                if (string.IsNullOrWhiteSpace(value)) return Refuse($"--{name} needs a value.");
            }
            else return Refuse($"'{command}' has no option --{name}.");
            if (!options.TryAdd(name, value)) return Refuse($"--{name} is given twice.");
        }
        return new(command, options, null);
    }
}
