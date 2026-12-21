using BinaryTools.IO;

namespace BinaryTools.Senbei;

/// <summary>Locates supported local files without opening unrelated assets or traversing directory links.</summary>
public static class SenbeiScanner
{
    private const string CandidateMetadata = "global-metadata.dat";
    private static readonly StringComparer PathComparer = OperatingSystem.IsWindows() ? StringComparer.OrdinalIgnoreCase : StringComparer.Ordinal;

    /// <summary>Probes the content of a single file irrespective of its name, except for Android archive extensions.</summary>
    public static SenbeiInput Inspect(string path, CancellationToken cancellationToken = default)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(path);
        cancellationToken.ThrowIfCancellationRequested();
        path = Path.GetFullPath(path);
        using BinarySourceReader source = BinarySourceReader.Open(path);
        BinaryData data = source.Data;
        SenbeiInputKind kind = SenbeiInputKind.NotTarget;
        if (MetadataRestorer.Identify(data) is not null)
        {
            kind = SenbeiInputKind.Il2CppMetadata;
        }
        else if (data.Length >= 64 && data.ReadUInt32(0) == 0x464C457F && data.ReadUInt16(18) == 183)
        {
            try
            {
                AndroidElfDecoder.DecodeLoader(data, Stream.Null, cancellationToken: cancellationToken);
                kind = SenbeiInputKind.AndroidLibrary;
            }
            catch (Exception error) when (error is InvalidDataException or NotSupportedException)
            {
                // A plain shared library has no supported private loader.
            }
        }
        else if (data.Length >= 4 && data.ReadUInt32(0) == 0x04034B50 && PackageExtension(Path.GetExtension(path)))
        {
            kind = SenbeiInputKind.AndroidPackage;
        }
        else if (data.Length >= WindowsPayloadCipher.HeaderOffset + WindowsPayloadCipher.HeaderSize && data.ReadUInt16(0) == 0x5A4D)
        {
            uint pe = data.ReadUInt32(60);
            if (
                pe + 4L <= data.Length
                && data.ReadUInt32(pe) == 0x4550
                && (data.ReadUInt32(4096) ^ data.ReadUInt32(4100)) == WindowsPayloadCipher.Magic
            )
            {
                kind = SenbeiInputKind.WindowsPe;
            }
        }
        return new(path, kind, data.Length);
    }

    internal static SenbeiScanResult ScanTree(
        string path,
        string? excluded,
        bool includeSmallFiles,
        Action<StageProgress>? progress,
        CancellationToken token,
        bool recursive
    )
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(path);
        token.ThrowIfCancellationRequested();
        string root = Path.GetFullPath(path);
        List<SenbeiInputError> errors = [];
        List<Probe> files = [];
        Stack<string> directories = new();
        EnumerationOptions options = new() { AttributesToSkip = FileAttributes.ReparsePoint, IgnoreInaccessible = false };
        directories.Push(root);
        while (directories.TryPop(out string? directory))
        {
            token.ThrowIfCancellationRequested();
            try
            {
                DirectoryInfo current = new(directory);
                foreach (FileSystemInfo entry in current.EnumerateFileSystemInfos("*", options))
                {
                    token.ThrowIfCancellationRequested();
                    if (entry is DirectoryInfo child)
                    {
                        if (
                            recursive
                            && !child.Name.Equals("unpack", StringComparison.OrdinalIgnoreCase)
                            && (excluded is null || !PathComparer.Equals(Path.TrimEndingDirectorySeparator(child.FullName), excluded))
                        )
                        {
                            directories.Push(child.FullName);
                        }
                    }
                    else if (
                        entry is FileInfo file
                        && IsCandidateName(file.Name)
                        && (includeSmallFiles || file.Length >= WindowsPayloadCipher.HeaderOffset + WindowsPayloadCipher.HeaderSize)
                    )
                    {
                        files.Add(new(file.FullName, file.Length));
                    }
                }
            }
            catch (Exception error) when (error is IOException or UnauthorizedAccessException)
            {
                errors.Add(new(directory, ErrorMessage.DescribeCauses(error)));
            }
        }
        files.Sort(static (left, right) => PathComparer.Compare(left.Path, right.Path));
        ProbeResult[] readable = ParallelWork.SelectToArray(
            files,
            static file => [DiskRead.Range(file.Path, 0, Math.Min(file.Size, 8192))],
            ProbeFile,
            token,
            "Probe Senbei input files",
            files.Count,
            progress
        );
        List<SenbeiInput> inputs = [];
        int skipped = 0;
        foreach (ProbeResult result in readable)
        {
            token.ThrowIfCancellationRequested();
            if (result.Error is not null)
            {
                errors.Add(new(result.Path, result.Error));
            }
            else if (result.Input is SenbeiInput input && input.Kind != SenbeiInputKind.NotTarget)
            {
                inputs.Add(input);
            }
            else
            {
                skipped++;
            }
        }
        return new(inputs.AsReadOnly(), skipped, errors.AsReadOnly());

        ProbeResult ProbeFile(Probe file)
        {
            try
            {
                return new(file.Path, Inspect(file.Path, token), null);
            }
            catch (Exception error) when (error is IOException or UnauthorizedAccessException or InvalidDataException or NotSupportedException)
            {
                return new(file.Path, null, ErrorMessage.DescribeCauses(error));
            }
        }
    }

    private static bool IsCandidateName(string name)
    {
        string extension = Path.GetExtension(name);
        return name.Equals(CandidateMetadata, StringComparison.OrdinalIgnoreCase)
            || PackageExtension(extension)
            || extension.Equals(".exe", StringComparison.OrdinalIgnoreCase)
            || extension.Equals(".dll", StringComparison.OrdinalIgnoreCase)
            || extension.Equals(".so", StringComparison.OrdinalIgnoreCase);
    }

    private static bool PackageExtension(string extension) =>
        extension.Equals(".apk", StringComparison.OrdinalIgnoreCase)
        || extension.Equals(".apks", StringComparison.OrdinalIgnoreCase)
        || extension.Equals(".xapk", StringComparison.OrdinalIgnoreCase);

    private sealed record Probe(string Path, long Size);

    private sealed record ProbeResult(string Path, SenbeiInput? Input, string? Error);
}
