using System.Security.Cryptography;
using BinaryTools.IO;

namespace BinaryTools.NProtect;

/// <summary>Restores protected Android libraries and AEI metadata without a command-line host.</summary>
public static class NProtectRestorer
{
    /// <summary>Scans a directory recursively and returns restored bytes without creating or modifying files.</summary>
    public static NProtectBatchResult Restore(string inputRoot, Action<StageProgress>? progress = null, CancellationToken cancellationToken = default)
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
            EnumerationOptions options = new() { RecurseSubdirectories = true, AttributesToSkip = FileAttributes.ReparsePoint };
            foreach (string path in Directory.EnumerateFiles(input, "*", options))
            {
                cancellationToken.ThrowIfCancellationRequested();
                paths.Add(path);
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
