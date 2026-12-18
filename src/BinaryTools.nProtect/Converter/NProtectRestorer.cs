using System.Security.Cryptography;
using BinaryTools.IO;

namespace BinaryTools.NProtect;

/// <summary>Restores protected Android libraries and AEI metadata without a command-line host.</summary>
public static class NProtectRestorer
{
    /// <summary>Scans a directory recursively and returns restored bytes without creating or modifying files.</summary>
    public static NProtectBatchResult Restore(
        string inputRoot,
        Action<StageProgress>? progress = null,
        CancellationToken cancellationToken = default
    ) => RestoreDirectory(inputRoot, excludedRoot: null, progress, cancellationToken);

    /// <summary>Scans a directory recursively, skipping <c>unpack</c> and <paramref name="excludedDirectory"/>, and returns restored bytes without modifying files.</summary>
    public static NProtectBatchResult Restore(
        string inputRoot,
        string excludedDirectory,
        Action<StageProgress>? progress,
        CancellationToken cancellationToken
    )
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(excludedDirectory);
        return RestoreDirectory(inputRoot, Path.TrimEndingDirectorySeparator(Path.GetFullPath(excludedDirectory)), progress, cancellationToken);
    }

    private static NProtectBatchResult RestoreDirectory(
        string inputRoot,
        string? excludedRoot,
        Action<StageProgress>? progress,
        CancellationToken cancellationToken
    )
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(inputRoot);
        string input = Path.TrimEndingDirectorySeparator(Path.GetFullPath(inputRoot));
        if (!Directory.Exists(input))
        {
            throw new DirectoryNotFoundException($"Input directory '{input}' does not exist.");
        }
        cancellationToken.ThrowIfCancellationRequested();
        using ProgressScope outer = ProgressTracker.Begin("Restore nProtect files", progress);
        List<string> paths = [];
        using (ProgressScope scan = ProgressTracker.Begin("Scan nProtect directory", progress))
        {
            StringComparer comparer = OperatingSystem.IsWindows() ? StringComparer.OrdinalIgnoreCase : StringComparer.Ordinal;
            EnumerationOptions options = new() { AttributesToSkip = FileAttributes.ReparsePoint, IgnoreInaccessible = false };
            Stack<string> directories = new();
            directories.Push(input);
            while (directories.TryPop(out string? directory))
            {
                cancellationToken.ThrowIfCancellationRequested();
                DirectoryInfo current = new(directory);
                foreach (FileSystemInfo entry in current.EnumerateFileSystemInfos("*", options))
                {
                    cancellationToken.ThrowIfCancellationRequested();
                    if (entry is DirectoryInfo child)
                    {
                        string childPath = Path.TrimEndingDirectorySeparator(child.FullName);
                        if (
                            !child.Name.Equals("unpack", StringComparison.OrdinalIgnoreCase)
                            && (excludedRoot is null || !comparer.Equals(childPath, excludedRoot))
                        )
                        {
                            directories.Push(child.FullName);
                        }
                    }
                    else if (entry is FileInfo file)
                    {
                        paths.Add(file.FullName);
                    }
                }
            }
            paths.Sort(StringComparer.Ordinal);
            scan.Complete();
        }
        List<NProtectFileResult> results = [];
        try
        {
            int skipped = 0;
            foreach (string path in ProgressTracker.Track(paths, "Process nProtect files", paths.Count, progress))
            {
                cancellationToken.ThrowIfCancellationRequested();
                NProtectFileKind? kind = Path.GetFileName(path).ToLowerInvariant() switch
                {
                    "libcompatible.so" => NProtectFileKind.Compatible,
                    "libengine.so" => NProtectFileKind.Engine,
                    "libstub.so" or "libil2cpp.so" => NProtectFileKind.Library,
                    "global-metadata.dat" => NProtectFileKind.Metadata,
                    _ => null,
                };
                if (kind is not NProtectFileKind selected)
                {
                    skipped++;
                    continue;
                }
                try
                {
                    using BinarySourceReader source = BinarySourceReader.Open(path);
                    byte[] data = Restore(source.Data, selected, progress, cancellationToken);
                    results.Add(new(path, data, null));
                }
                catch (Exception error)
                    when (error
                            is IOException
                                or InvalidDataException
                                or NotSupportedException
                                or UnauthorizedAccessException
                                or CryptographicException
                    )
                {
                    results.Add(new(path, null, $"Failed to restore '{path}': {ErrorMessage.DescribeCauses(error)}"));
                }
            }
            outer.Complete();
            return new(results.AsReadOnly(), skipped);
        }
        catch
        {
            foreach (NProtectFileResult result in results)
            {
                result.Dispose();
            }
            throw;
        }
    }

    /// <summary>Restores a borrowed binary source into a caller-owned byte array. The source is unchanged and is not disposed.</summary>
    public static byte[] Restore(
        BinaryData input,
        NProtectFileKind kind,
        Action<StageProgress>? progress = null,
        CancellationToken cancellationToken = default
    )
    {
        cancellationToken.ThrowIfCancellationRequested();
        using ProgressScope scope = ProgressTracker.Begin("Restore nProtect binary", progress);
        byte[] restored;
        switch (kind)
        {
            case NProtectFileKind.Metadata:
                restored = MetadataCipher.Decrypt(input, cancellationToken);
                break;
            case NProtectFileKind.Compatible:
                restored = ElfRebuilder.RestoreCompatible(input, cancellationToken);
                break;
            case NProtectFileKind.Engine:
            case NProtectFileKind.Library:
                (byte[] image, LibraryInfo info) = LibraryCipher.Decrypt(input, kind == NProtectFileKind.Engine, cancellationToken);
                try
                {
                    restored = ElfRebuilder.FromMapped(image, info, cancellationToken);
                }
                finally
                {
                    Array.Clear(image);
                }
                break;
            default:
                throw new ArgumentOutOfRangeException(nameof(kind), kind, "Unknown nProtect file format.");
        }
        cancellationToken.ThrowIfCancellationRequested();
        scope.Complete();
        return restored;
    }
}
