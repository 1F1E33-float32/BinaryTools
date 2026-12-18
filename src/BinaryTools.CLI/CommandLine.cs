using System.Globalization;
using BinaryTools.IO;
using BinaryTools.NProtect;

namespace BinaryTools.CLI;

internal enum CliTool
{
    AceAndroid,
    AceWindows,
    NProtect,
    Senbei,
}

internal sealed class CommandLineException(string message) : Exception(message);

internal abstract record CliInvocation;

internal sealed record HelpInvocation(CliTool? Tool) : CliInvocation;

internal sealed record RunInvocation(
    CliTool Tool,
    string InputPath,
    string? OutputPath,
    int? Workers,
    bool Json,
    bool Quiet,
    string? LoaderPath,
    string? ProtectorPath,
    IReadOnlyList<string> ModuleDirectories,
    bool RecursiveModules,
    NProtectFileKind? FileKind,
    bool Inspect,
    bool IncludeSmallFiles,
    bool StrictIntegrity
) : CliInvocation;

internal static class CommandLine
{
    internal static string FormatTool(CliTool tool) =>
        tool switch
        {
            CliTool.AceAndroid => "ace-android",
            CliTool.AceWindows => "ace-windows",
            CliTool.NProtect => "nprotect",
            CliTool.Senbei => "senbei",
            _ => throw new ArgumentOutOfRangeException(nameof(tool), tool, "Unknown CLI tool."),
        };

    internal static string GetHelpText(CliTool? tool) =>
        tool switch
        {
            null => """
                Usage: BinaryTools <tool> <input> [options]

                Tools:
                  ace-android   Restore ACE Android ELF modules and protected IL2CPP metadata
                  ace-windows   Restore ACE Windows PE executables and optional TVM modules
                  nprotect      Restore nProtect Android libraries and AEI metadata
                  senbei        Restore or inspect Senbei Windows PE, Android ELF/APK, and IL2CPP metadata

                Common options:
                  -o, --output <path>       Output directory (or output file for single-file ace-android / nprotect)
                  -j, --workers <count>     Parallel worker count (1..32; sets ParallelWork.WorkerCount)
                  --json                    Write machine-readable JSON result to stdout
                  -q, --quiet               Suppress progress output on stderr
                  -h, --help                Show global or tool-specific help

                Tool-specific options:
                  ace-android:
                    -l, --loader <path>     Loader binary (libtprt.so / libanort.so) when <input> is a single file
                  ace-windows:
                    -p, --protector <path>  Protector DLL (*Base.dll) when <input> is a single executable file
                    -m, --module-dir <dir>  Additional module search directory (repeatable)
                    --recursive-modules     Search module directories recursively
                  nprotect:
                    -k, --kind <kind>       File kind for single-file input: compatible | engine | library | metadata
                                            (auto-inferred from filename if omitted)
                  senbei:
                    --inspect               Inspect only without writing output files
                    --include-small-files   Include files below the default size filter
                    --strict-integrity      Fail PE recovery when integrity findings exist

                Run 'BinaryTools <tool> --help' for tool-specific usage.

                """,
            CliTool.AceAndroid => """
                Usage: BinaryTools ace-android <input> [options]

                Restore ACE Android AArch64 ELF modules and protected IL2CPP metadata.
                When <input> is a directory, scans recursively (skipping unpack/ and debugger databases),
                matches nearest ancestor libtprt.so/libanort.so loaders, and writes to <input>/unpack by default.

                Options:
                  -l, --loader <path>       Loader binary (libtprt.so / libanort.so) when <input> is a single file
                  -o, --output <path>       Output directory (or output file for single-file input)
                  -j, --workers <count>     Parallel worker count (1..32)
                  --json                    Write machine-readable JSON result to stdout
                  -q, --quiet               Suppress progress output on stderr
                  -h, --help                Show this help text

                """,
            CliTool.AceWindows => """
                Usage: BinaryTools ace-windows <input> [options]

                Restore ACE Windows PE32+ executables and optional TVM modules.
                When <input> is a directory, locates the matching <name>.exe + <name>Base.dll pair
                and writes restored outputs to <input>/unpack by default.

                Options:
                  -p, --protector <path>    Protector DLL (*Base.dll) when <input> is a single executable file
                  -m, --module-dir <dir>    Additional module search directory (repeatable)
                  --recursive-modules       Search module directories recursively
                  -o, --output <path>       Output directory
                  -j, --workers <count>     Parallel worker count (1..32)
                  --json                    Write machine-readable JSON result to stdout
                  -q, --quiet               Suppress progress output on stderr
                  -h, --help                Show this help text

                """,
            CliTool.NProtect => """
                Usage: BinaryTools nprotect <input> [options]

                Restore nProtect Android shared libraries and AEI IL2CPP metadata.
                When <input> is a directory, scans recursively (skipping unpack/) and writes to <input>/unpack by default.

                Options:
                  -k, --kind <kind>         File kind for single-file input: compatible | engine | library | metadata
                                            (auto-inferred from filename if omitted)
                  -o, --output <path>       Output directory (or output file for single-file input)
                  -j, --workers <count>     Parallel worker count (1..32)
                  --json                    Write machine-readable JSON result to stdout
                  -q, --quiet               Suppress progress output on stderr
                  -h, --help                Show this help text

                """,
            CliTool.Senbei => """
                Usage: BinaryTools senbei <input> [options]

                Restore or inspect Senbei Windows PE images, Android ELF/APK packages, and IL2CPP metadata.
                Writes restored outputs to <input>/unpack (or <input-dir>/unpack for a single file) by default.

                Options:
                  --inspect                 Inspect only without writing output files
                  --include-small-files     Include files below the default size filter
                  --strict-integrity        Fail PE recovery when integrity findings exist
                  -o, --output <path>       Output directory
                  -j, --workers <count>     Parallel worker count (1..32)
                  --json                    Write machine-readable JSON result to stdout
                  -q, --quiet               Suppress progress output on stderr
                  -h, --help                Show this help text

                """,
            _ => throw new ArgumentOutOfRangeException(nameof(tool), tool, "Unknown CLI tool."),
        };

    internal static CliInvocation Parse(string[] args)
    {
        if (args.Length == 0)
        {
            throw new CommandLineException("Missing tool and input path.");
        }
        if (args[0] is "-h" or "--help")
        {
            return new HelpInvocation(null);
        }
        CliTool tool = ParseTool(args[0]);
        string? inputPath = null;
        string? outputPath = null;
        int? workers = null;
        bool json = false;
        bool quiet = false;
        string? loaderPath = null;
        string? protectorPath = null;
        List<string> moduleDirectories = [];
        bool recursiveModules = false;
        NProtectFileKind? fileKind = null;
        bool inspect = false;
        bool includeSmallFiles = false;
        bool strictIntegrity = false;
        HashSet<string> seen = [];
        bool parseOptions = true;

        for (int index = 1; index < args.Length; index++)
        {
            string token = args[index];
            if (parseOptions && token == "--")
            {
                parseOptions = false;
                continue;
            }
            if (parseOptions && token is "-h" or "--help")
            {
                return new HelpInvocation(tool);
            }
            if (parseOptions && token.StartsWith('-') && token.Length > 1)
            {
                (string name, string? inlineValue) = SplitOption(token);
                switch (name)
                {
                    case "-o" or "--output":
                        MarkUnique(seen, "--output", name);
                        outputPath = ResolvePath(ReadValue(args, ref index, name, inlineValue), name);
                        break;
                    case "-j" or "--workers":
                        MarkUnique(seen, "--workers", name);
                        workers = ParseWorkers(ReadValue(args, ref index, name, inlineValue));
                        break;
                    case "--json":
                        RejectInlineValue(name, inlineValue);
                        MarkUnique(seen, "--json", name);
                        json = true;
                        break;
                    case "-q" or "--quiet":
                        RejectInlineValue(name, inlineValue);
                        MarkUnique(seen, "--quiet", name);
                        quiet = true;
                        break;
                    case "-l" or "--loader":
                        RequireTool(tool, CliTool.AceAndroid, name);
                        MarkUnique(seen, "--loader", name);
                        loaderPath = ResolvePath(ReadValue(args, ref index, name, inlineValue), name);
                        break;
                    case "-p" or "--protector":
                        RequireTool(tool, CliTool.AceWindows, name);
                        MarkUnique(seen, "--protector", name);
                        protectorPath = ResolvePath(ReadValue(args, ref index, name, inlineValue), name);
                        break;
                    case "-m" or "--module-dir":
                        RequireTool(tool, CliTool.AceWindows, name);
                        moduleDirectories.Add(ResolveDirectoryPath(ReadValue(args, ref index, name, inlineValue), name));
                        break;
                    case "--recursive-modules":
                        RequireTool(tool, CliTool.AceWindows, name);
                        RejectInlineValue(name, inlineValue);
                        MarkUnique(seen, "--recursive-modules", name);
                        recursiveModules = true;
                        break;
                    case "-k" or "--kind":
                        RequireTool(tool, CliTool.NProtect, name);
                        MarkUnique(seen, "--kind", name);
                        fileKind = ParseFileKind(ReadValue(args, ref index, name, inlineValue));
                        break;
                    case "--inspect":
                        RequireTool(tool, CliTool.Senbei, name);
                        RejectInlineValue(name, inlineValue);
                        MarkUnique(seen, "--inspect", name);
                        inspect = true;
                        break;
                    case "--include-small-files":
                        RequireTool(tool, CliTool.Senbei, name);
                        RejectInlineValue(name, inlineValue);
                        MarkUnique(seen, "--include-small-files", name);
                        includeSmallFiles = true;
                        break;
                    case "--strict-integrity":
                        RequireTool(tool, CliTool.Senbei, name);
                        RejectInlineValue(name, inlineValue);
                        MarkUnique(seen, "--strict-integrity", name);
                        strictIntegrity = true;
                        break;
                    default:
                        throw new CommandLineException($"Unknown option '{name}'.");
                }
                continue;
            }

            if (inputPath is not null)
            {
                throw new CommandLineException($"Unexpected positional argument '{token}'.");
            }
            inputPath = ResolvePath(token, "<input>");
        }

        if (inputPath is null)
        {
            throw new CommandLineException($"Missing required <input> path for '{FormatTool(tool)}'.");
        }
        if (inspect && outputPath is not null)
        {
            throw new CommandLineException("Option '--output' cannot be combined with '--inspect'.");
        }
        if (inspect && strictIntegrity)
        {
            throw new CommandLineException("Option '--strict-integrity' cannot be combined with '--inspect'.");
        }

        return new RunInvocation(
            Tool: tool,
            InputPath: inputPath,
            OutputPath: outputPath,
            Workers: workers,
            Json: json,
            Quiet: quiet,
            LoaderPath: loaderPath,
            ProtectorPath: protectorPath,
            ModuleDirectories: moduleDirectories.AsReadOnly(),
            RecursiveModules: recursiveModules,
            FileKind: fileKind,
            Inspect: inspect,
            IncludeSmallFiles: includeSmallFiles,
            StrictIntegrity: strictIntegrity
        );
    }

    private static CliTool ParseTool(string token) =>
        token switch
        {
            "ace-android" => CliTool.AceAndroid,
            "ace-windows" => CliTool.AceWindows,
            "nprotect" => CliTool.NProtect,
            "senbei" => CliTool.Senbei,
            _ => throw new CommandLineException($"Unknown tool '{token}'. Expected one of: ace-android, ace-windows, nprotect, senbei."),
        };

    private static (string Name, string? InlineValue) SplitOption(string token)
    {
        if (token.StartsWith("--", StringComparison.Ordinal))
        {
            int separator = token.IndexOf('=');
            if (separator >= 0)
            {
                return (token[..separator], token[(separator + 1)..]);
            }
        }
        return (token, null);
    }

    private static void MarkUnique(HashSet<string> seen, string canonical, string provided)
    {
        if (!seen.Add(canonical))
        {
            throw new CommandLineException($"Duplicate option '{provided}'.");
        }
    }

    private static void RequireTool(CliTool actual, CliTool expected, string option)
    {
        if (actual != expected)
        {
            throw new CommandLineException($"Option '{option}' is only supported by '{FormatTool(expected)}'.");
        }
    }

    private static void RejectInlineValue(string option, string? inlineValue)
    {
        if (inlineValue is not null)
        {
            throw new CommandLineException($"Option '{option}' does not accept a value.");
        }
    }

    private static string ReadValue(string[] args, ref int index, string option, string? inlineValue)
    {
        if (inlineValue is not null)
        {
            if (string.IsNullOrWhiteSpace(inlineValue))
            {
                throw new CommandLineException($"Option '{option}' requires a non-empty value.");
            }
            return inlineValue;
        }
        if (index + 1 >= args.Length)
        {
            throw new CommandLineException($"Option '{option}' requires a value.");
        }
        index++;
        string value = args[index];
        if (string.IsNullOrWhiteSpace(value))
        {
            throw new CommandLineException($"Option '{option}' requires a non-empty value.");
        }
        return value;
    }

    private static string ResolvePath(string value, string label)
    {
        if (string.IsNullOrWhiteSpace(value))
        {
            throw new CommandLineException($"Path '{label}' must not be empty.");
        }
        return Path.GetFullPath(value);
    }

    private static string ResolveDirectoryPath(string value, string label) => Path.TrimEndingDirectorySeparator(ResolvePath(value, label));

    private static int ParseWorkers(string value)
    {
        if (
            !int.TryParse(value, NumberStyles.None, CultureInfo.InvariantCulture, out int workers)
            || workers < 1
            || workers > ParallelWork.MaxWorkerCount
        )
        {
            throw new CommandLineException($"Invalid worker count '{value}'. Expected an integer between 1 and {ParallelWork.MaxWorkerCount}.");
        }
        return workers;
    }

    private static NProtectFileKind ParseFileKind(string value) =>
        value.ToLowerInvariant() switch
        {
            "compatible" => NProtectFileKind.Compatible,
            "engine" => NProtectFileKind.Engine,
            "library" => NProtectFileKind.Library,
            "metadata" => NProtectFileKind.Metadata,
            _ => throw new CommandLineException($"Invalid nProtect file kind '{value}'. Expected one of: compatible, engine, library, metadata."),
        };
}
