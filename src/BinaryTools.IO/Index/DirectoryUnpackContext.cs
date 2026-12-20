using System.Security.Cryptography;

namespace BinaryTools.IO;

/// <summary>Shares directory scanning, output path validation and per-file diagnostics across unpackers.</summary>
public sealed class DirectoryUnpackContext
{
    private readonly List<UnpackedFile> _files = [];
    private readonly List<UnpackFailure> _failures = [];
    private readonly HashSet<string> _destinations = new(OperatingSystem.IsWindows() ? StringComparer.OrdinalIgnoreCase : StringComparer.Ordinal);
    private readonly CancellationToken _token;

    public string InputRoot { get; }
    public string OutputRoot { get; }
    public IReadOnlyList<string> Inputs { get; }

    public DirectoryUnpackContext(string inputDirectory, CancellationToken cancellationToken = default)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(inputDirectory);
        InputRoot = Path.TrimEndingDirectorySeparator(Path.GetFullPath(inputDirectory));
        OutputRoot = Path.Combine(InputRoot, "unpack");
        _token = cancellationToken;
        if (!Directory.Exists(InputRoot))
        {
            throw new DirectoryNotFoundException($"Input directory '{InputRoot}' does not exist.");
        }
        ValidateOutputPath(OutputRoot);
        List<string> files = [];
        Stack<string> directories = new();
        directories.Push(InputRoot);
        EnumerationOptions options = new() { AttributesToSkip = FileAttributes.ReparsePoint, IgnoreInaccessible = false };
        while (directories.TryPop(out string? directory))
        {
            Process(
                directory,
                () =>
                {
                    foreach (FileSystemInfo entry in new DirectoryInfo(directory).EnumerateFileSystemInfos("*", options))
                    {
                        _token.ThrowIfCancellationRequested();
                        if (entry is DirectoryInfo child)
                        {
                            if (!child.Name.Equals("unpack", StringComparison.OrdinalIgnoreCase))
                            {
                                directories.Push(child.FullName);
                            }
                        }
                        else if (
                            entry is FileInfo file
                            && file.Extension.ToLowerInvariant()
                                is not (".id0" or ".id1" or ".id2" or ".i64" or ".idb" or ".nam" or ".til" or ".bndb")
                        )
                        {
                            files.Add(file.FullName);
                        }
                    }
                }
            );
        }
        files.Sort(StringComparer.Ordinal);
        Inputs = files.AsReadOnly();
    }

    /// <summary>Runs a file operation, recording supported data and IO failures while propagating cancellation.</summary>
    public void Process(string inputPath, Action action)
    {
        _token.ThrowIfCancellationRequested();
        try
        {
            action();
        }
        catch (Exception error)
            when (error is IOException or InvalidDataException or NotSupportedException or UnauthorizedAccessException or CryptographicException)
        {
            _failures.Add(new(inputPath, ErrorMessage.DescribeCauses(error), ErrorMessage.Describe(error)));
        }
    }

    /// <summary>Validates a unique destination before restoring to it, and records the published output.</summary>
    public void Publish(string inputPath, string relativePath, string kind, Action<string> write)
    {
        _token.ThrowIfCancellationRequested();
        string destination = SafePath.CombineUnder(OutputRoot, relativePath);
        ValidateOutputPath(destination);
        if (!_destinations.Add(destination))
        {
            throw new InvalidDataException($"Multiple inputs target unpack output '{destination}'.");
        }
        write(destination);
        _files.Add(new(inputPath, destination, kind));
    }

    /// <summary>Adds diagnostics returned by an existing library batch interface.</summary>
    public void AddFailure(string inputPath, string error) => _failures.Add(new(inputPath, error));

    public DirectoryUnpackResult Result(string name) => new(name, _files.AsReadOnly(), _failures.AsReadOnly());

    private void ValidateOutputPath(string path)
    {
        for (string? current = path; current is not null && SafePath.IsUnder(current, OutputRoot); current = Path.GetDirectoryName(current))
        {
            if ((File.Exists(current) || Directory.Exists(current)) && (File.GetAttributes(current) & FileAttributes.ReparsePoint) != 0)
            {
                throw new IOException($"Unpack output '{path}' traverses symbolic link or reparse point '{current}'.");
            }
        }
        if (File.Exists(OutputRoot))
        {
            throw new IOException($"Unpack output '{OutputRoot}' is an existing file; expected a directory.");
        }
    }
}
