using BinaryTools.IO;

namespace BinaryTools.Senbei;

/// <summary>Dispatches recovery for local files, split APKs and directory trees.</summary>
public static class SenbeiRestorer
{
    /// <summary>Restores one file or recursively restores a directory. Returns errors and validation findings to the caller.</summary>
    public static SenbeiBatchResult Restore(
        string inputPath,
        string outputRoot,
        bool includeSmallFiles = false,
        bool strictIntegrity = false,
        Action<StageProgress>? progress = null,
        CancellationToken cancellationToken = default
    )
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(outputRoot);
        return Run(
            inputPath,
            Path.TrimEndingDirectorySeparator(Path.GetFullPath(outputRoot)),
            includeSmallFiles,
            strictIntegrity,
            progress,
            cancellationToken
        );
    }

    /// <summary>Runs recovery and integrity checks for a file or directory and returns observations without publishing files.</summary>
    public static SenbeiBatchResult Inspect(
        string inputPath,
        bool includeSmallFiles = false,
        Action<StageProgress>? progress = null,
        CancellationToken cancellationToken = default
    ) => Run(inputPath, output: null, includeSmallFiles, strictIntegrity: false, progress, cancellationToken);

    /// <summary>Restores immediate directory targets for the unified command-line host.</summary>
    internal static SenbeiBatchResult RestoreAutomatic(
        string inputPath,
        string outputRoot,
        Action<StageProgress>? progress,
        CancellationToken token
    ) => Run(inputPath, outputRoot, includeSmallFiles: true, strictIntegrity: false, progress, token, automatic: true, recursive: false);

    private static SenbeiBatchResult Run(
        string inputPath,
        string? output,
        bool includeSmallFiles,
        bool strictIntegrity,
        Action<StageProgress>? progress,
        CancellationToken cancellationToken,
        bool automatic = false,
        bool recursive = true
    )
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(inputPath);
        cancellationToken.ThrowIfCancellationRequested();
        using ProgressScope outer = ProgressTracker.Begin(output is null ? "Inspect Senbei targets" : "Restore Senbei targets", progress);
        string path = Path.GetFullPath(inputPath);
        bool folder = Directory.Exists(path);
        string parent = folder ? path : Path.GetDirectoryName(path) ?? path;
        SenbeiScanResult scan;
        if (folder)
        {
            scan = SenbeiScanner.ScanTree(path, output, includeSmallFiles, progress, cancellationToken, recursive);
        }
        else
        {
            SenbeiInput input = SenbeiScanner.Inspect(path, cancellationToken);
            scan = input.Kind == SenbeiInputKind.NotTarget ? new([], 1, []) : new([input], 0, []);
        }

        List<PeRecoveryResult> windows = [];
        List<AndroidPackageRestorer.Candidate> android = [];
        List<SenbeiInputError> packageErrors = [];
        const string stage = "Dispatch Senbei recovery targets";
        foreach (SenbeiInput input in ProgressTracker.Track(scan.Inputs, stage, scan.Inputs.Count, progress))
        {
            cancellationToken.ThrowIfCancellationRequested();
            string? target = output is not null ? SafePath.CombineUnder(output, Path.GetRelativePath(parent, input.Path)) : null;
            switch (input.Kind)
            {
                case SenbeiInputKind.WindowsPe:
                    windows.Add(RestorePe(input.Path, target is not null ? AndroidPackageRestorer.OutputName(target) : null));
                    break;
                case SenbeiInputKind.AndroidPackage:
                    try
                    {
                        AndroidPackageRestorer.Candidate[] entries = [.. AndroidPackageRestorer.Inventory(input.Path, target, cancellationToken)];
                        android.AddRange(entries);
                    }
                    catch (Exception error)
                        when (error is IOException or InvalidDataException or NotSupportedException or UnauthorizedAccessException)
                    {
                        packageErrors.Add(new(input.Path, ErrorMessage.DescribeCauses(error)));
                    }
                    break;
                case SenbeiInputKind.Il2CppMetadata:
                case SenbeiInputKind.AndroidLibrary:
                    bool library = input.Kind == SenbeiInputKind.AndroidLibrary;
                    string? root = library ? LibraryRoot(input.Path) : MetadataRoot(input.Path);
                    AndroidPackageRestorer.Application scope = root is not null ? new(root, string.Empty, null) : new(input.Path, string.Empty, null);
                    android.Add(
                        new(
                            input.Path,
                            new(null, Path.GetFileName(input.Path), input.Size),
                            scope,
                            target is not null ? AndroidPackageRestorer.OutputName(target) : null,
                            library,
                            Archived: false
                        )
                    );
                    break;
            }
        }
        IReadOnlyList<AndroidRecoveryResult> recovered =
            android.Count == 0
                ? []
                : AndroidPackageRestorer.RestoreCandidates(
                    [.. android.OrderBy(static candidate => candidate.Archived)],
                    progress,
                    cancellationToken,
                    automatic
                );
        outer.Complete();
        return new(scan, windows.AsReadOnly(), recovered, packageErrors.AsReadOnly());

        PeRecoveryResult RestorePe(string input, string? destination)
        {
            BinaryIntegrityReport? integrity = null;
            try
            {
                using BinarySourceReader stub = BinarySourceReader.Open(input);
                using BinarySourceReader? companion = OpenCompanion(input + "._");
                if (destination is null)
                {
                    Recover(Stream.Null);
                }
                else
                {
                    using MemoryFile outputFile = new();
                    Recover(outputFile);
                    outputFile.Save(destination, cancellationToken);
                }
                return new(input, destination, integrity, null);

                void Recover(Stream stream)
                {
                    BinaryIntegrityReport report = PeRestorer.Restore(stub.Data, companion?.Data, stream, progress, cancellationToken);
                    integrity = report;
                    if (strictIntegrity && report.Findings.Count != 0)
                    {
                        throw new InvalidDataException(
                            "Recovered PE did not pass strict integrity checks. "
                                + string.Join(" ", report.Findings.Select(static finding => finding.Message))
                        );
                    }
                }
            }
            catch (Exception error) when (error is IOException or InvalidDataException or NotSupportedException or UnauthorizedAccessException)
            {
                return new(input, null, integrity, ErrorMessage.DescribeCauses(error));
            }
        }
    }

    private static BinarySourceReader? OpenCompanion(string path)
    {
        try
        {
            return BinarySourceReader.Open(path);
        }
        catch (FileNotFoundException)
        {
            return null;
        }
    }

    private static string? LibraryRoot(string path)
    {
        string? lib = Path.GetDirectoryName(Path.GetDirectoryName(path));
        return string.Equals(Path.GetFileName(lib), "lib", StringComparison.OrdinalIgnoreCase) ? Path.GetDirectoryName(lib) : null;
    }

    private static string? MetadataRoot(string path)
    {
        if (!Path.GetFileName(path).Equals("global-metadata.dat", StringComparison.OrdinalIgnoreCase))
        {
            return null;
        }
        for (string? directory = Path.GetDirectoryName(path); directory is not null; directory = Path.GetDirectoryName(directory))
        {
            if (Path.GetFileName(directory).Equals("assets", StringComparison.OrdinalIgnoreCase))
            {
                return Path.GetDirectoryName(directory);
            }
        }
        return null;
    }
}
