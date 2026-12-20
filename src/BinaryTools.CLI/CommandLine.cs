using System.Globalization;
using BinaryTools.IO;

namespace BinaryTools.CLI;

internal sealed class CommandLineException(string message) : Exception(message);

internal abstract record CliInvocation;

internal sealed record HelpInvocation : CliInvocation;

internal sealed record RunInvocation(string InputPath, int? Workers, bool Json, bool Quiet) : CliInvocation;

internal static class CommandLine
{
    internal const string HelpText = """
        Usage: BinaryTools <directory> [options]

        Automatically restores recognized ACE Android, ACE Windows, nProtect and Senbei files.
        Scans recursively, skips unpack directories and debugger databases, and writes to <directory>/unpack.
        ACE Windows also extracts embedded IL2CPP metadata from matching PE images.

        Options:
          -j, --workers <count>     Parallel worker count (1..32)
          --json                    Write machine-readable JSON to stdout
          -q, --quiet               Suppress progress output on stderr
          -h, --help                Show this help text

        """;

    internal static CliInvocation Parse(string[] args)
    {
        string? input = null;
        int? workers = null;
        bool json = false;
        bool quiet = false;
        bool options = true;
        HashSet<string> seen = [];
        for (int i = 0; i < args.Length; i++)
        {
            string token = args[i];
            if (options && token == "--")
            {
                options = false;
                continue;
            }
            if (options && token is "-h" or "--help")
            {
                return new HelpInvocation();
            }
            if (options && token.StartsWith('-'))
            {
                int separator = token.IndexOf('=');
                string name = separator < 0 ? token : token[..separator];
                string? value = separator < 0 ? null : token[(separator + 1)..];
                string canonical = name switch
                {
                    "-j" or "--workers" => "--workers",
                    "-q" or "--quiet" => "--quiet",
                    "--json" => name,
                    _ => throw new CommandLineException($"Unknown option '{name}'."),
                };
                if (!seen.Add(canonical))
                {
                    throw new CommandLineException($"Duplicate option '{name}'.");
                }
                if (canonical == "--workers")
                {
                    if (value is null && ++i < args.Length)
                    {
                        value = args[i];
                    }
                    if (
                        !int.TryParse(value, NumberStyles.None, CultureInfo.InvariantCulture, out int count)
                        || count < 1
                        || count > ParallelWork.MaxWorkerCount
                    )
                    {
                        throw new CommandLineException($"Invalid worker count '{value}'. Expected 1..{ParallelWork.MaxWorkerCount}.");
                    }
                    workers = count;
                }
                else
                {
                    if (value is not null)
                    {
                        throw new CommandLineException($"Option '{name}' does not accept a value.");
                    }
                    json |= canonical == "--json";
                    quiet |= canonical == "--quiet";
                }
                continue;
            }
            if (input is not null)
            {
                throw new CommandLineException($"Unexpected positional argument '{token}'; provide one input directory.");
            }
            if (string.IsNullOrWhiteSpace(token))
            {
                throw new CommandLineException("Input directory must not be empty.");
            }
            input = Path.TrimEndingDirectorySeparator(Path.GetFullPath(token));
        }
        return new RunInvocation(input ?? throw new CommandLineException("Missing input directory."), workers, json, quiet);
    }
}
