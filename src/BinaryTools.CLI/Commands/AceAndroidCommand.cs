using System.Buffers.Binary;
using BinaryTools.ACEAndroid;
using BinaryTools.IO;

namespace BinaryTools.CLI.Commands;

internal static class AceAndroidCommand
{
    private const uint ElfMagic = 0x464c457f;

    private static bool IsSkippedExtension(string extension) =>
        extension.ToLowerInvariant() is ".id0" or ".id1" or ".id2" or ".i64" or ".idb" or ".nam" or ".til" or ".bndb";

    internal static AceAndroidCliResult Run(
        RunInvocation command,
        Action<StageProgress>? progress,
        TextWriter stderr,
        CancellationToken cancellationToken
    )
    {
        string inputPath = command.InputPath;
        if (File.Exists(inputPath))
        {
            return RunSingleFile(command, inputPath, progress, cancellationToken);
        }
        if (Directory.Exists(inputPath))
        {
            return RunDirectory(command, PathHelper.NormalizeDirectory(inputPath), progress, stderr, cancellationToken);
        }
        throw new FileNotFoundException($"Input path '{inputPath}' does not exist.", inputPath);
    }

    private static AceAndroidCliResult RunSingleFile(
        RunInvocation command,
        string inputFile,
        Action<StageProgress>? progress,
        CancellationToken cancellationToken
    )
    {
        if (command.LoaderPath is not string loaderPath)
        {
            throw new CommandLineException("Option '--loader' is required when <input> is a single file.");
        }
        string outputFile = PathHelper.ResolveSingleFileOutput(inputFile, command.OutputPath);
        PathHelper.EnsureNotReparsePoint(outputFile);
        bool isMetadata;
        using (BinarySourceReader probe = BinarySourceReader.Open(inputFile))
        {
            isMetadata = AceMetadataRestorer.IsProtected(probe.Data);
        }
        if (isMetadata)
        {
            AceMetadataRestorer.Restore(inputFile, loaderPath, outputFile, progress, cancellationToken);
            return new(inputFile, outputFile, [new("metadata", inputFile, outputFile, loaderPath)], []);
        }
        ModuleRestoreResult result = AceModuleRestorer.Restore(inputFile, loaderPath, outputFile, progress, cancellationToken);
        return new(
            inputFile,
            outputFile,
            [
                new(
                    "module",
                    inputFile,
                    outputFile,
                    loaderPath,
                    result.RestoredSymbols,
                    result.RestoredHooks,
                    result.Warnings,
                    result.LoaderImports,
                    result.LoaderRelocations.Count
                ),
            ],
            []
        );
    }

    private static AceAndroidCliResult RunDirectory(
        RunInvocation command,
        string inputDir,
        Action<StageProgress>? progress,
        TextWriter stderr,
        CancellationToken cancellationToken
    )
    {
        if (command.LoaderPath is not null)
        {
            throw new CommandLineException("Option '--loader' can only be used with a single-file input.");
        }
        string outputDir = PathHelper.ResolveOutputDirectory(inputDir, inputIsDirectory: true, command.OutputPath);
        using ProgressScope outer = ProgressTracker.Begin("Restore ACE Android directory", progress);
        List<string> files = CollectFiles(inputDir, outputDir, cancellationToken);
        List<LoaderEntry> loaders = [];
        List<AceLoaderProfile> loaderProfiles = [];
        foreach (string file in files)
        {
            cancellationToken.ThrowIfCancellationRequested();
            if (!IsLoaderFile(file))
            {
                continue;
            }
            using BinarySourceReader source = BinarySourceReader.Open(file);
            AceLoaderProfile profile = AceModuleRestorer.InspectLoader(source.Data, cancellationToken);
            string parent = PathHelper.NormalizeDirectory(Path.GetDirectoryName(file) ?? inputDir);
            loaders.Add(new(file, Path.GetFileName(file), parent));
            loaderProfiles.Add(profile);
        }

        List<Job> jobs = [];
        List<CliFileFailure> failures = [];
        foreach (string file in ProgressTracker.Track(files, "Scan ACE Android targets", files.Count, progress))
        {
            cancellationToken.ThrowIfCancellationRequested();
            if (IsLoaderFile(file))
            {
                continue;
            }
            try
            {
                if (!TryReadMagic(file, out uint magic))
                {
                    continue;
                }
                bool isMetadata;
                string? requiredLoader;
                if (magic == AceMetadataRestorer.ProtectedMagic)
                {
                    isMetadata = true;
                    requiredLoader = null;
                }
                else if (magic == ElfMagic)
                {
                    using BinarySourceReader source = BinarySourceReader.Open(file);
                    AceModuleProbe? probe = AceModuleRestorer.Probe(source.Data, Path.GetFileName(file), loaderProfiles, cancellationToken);
                    if (probe is null)
                    {
                        continue;
                    }
                    isMetadata = false;
                    requiredLoader = probe.RequiredLoaderName;
                }
                else
                {
                    continue;
                }
                LoaderEntry loader = SelectLoader(file, inputDir, loaders, requiredLoader);
                jobs.Add(new(file, loader.Path, isMetadata));
            }
            catch (Exception error) when (error is IOException or InvalidDataException or NotSupportedException or UnauthorizedAccessException)
            {
                ReportBatchError(stderr, file, error);
                failures.Add(new(file, ErrorMessage.DescribeCauses(error)));
            }
        }

        List<AceAndroidRestoredFile> restored = [];
        foreach (Job job in ProgressTracker.Track(jobs, "Restore ACE Android targets", jobs.Count, progress))
        {
            cancellationToken.ThrowIfCancellationRequested();
            try
            {
                string outputFile = SafePath.CombineUnder(outputDir, Path.GetRelativePath(inputDir, job.InputPath));
                PathHelper.EnsureNotReparsePoint(outputFile);
                if (job.IsMetadata)
                {
                    AceMetadataRestorer.Restore(job.InputPath, job.LoaderPath, outputFile, progress, cancellationToken);
                    restored.Add(new("metadata", job.InputPath, outputFile, job.LoaderPath));
                }
                else
                {
                    ModuleRestoreResult result = AceModuleRestorer.Restore(job.InputPath, job.LoaderPath, outputFile, progress, cancellationToken);
                    restored.Add(
                        new(
                            "module",
                            job.InputPath,
                            outputFile,
                            job.LoaderPath,
                            result.RestoredSymbols,
                            result.RestoredHooks,
                            result.Warnings,
                            result.LoaderImports,
                            result.LoaderRelocations.Count
                        )
                    );
                }
            }
            catch (Exception error) when (error is IOException or InvalidDataException or NotSupportedException or UnauthorizedAccessException)
            {
                ReportBatchError(stderr, job.InputPath, error);
                failures.Add(new(job.InputPath, ErrorMessage.DescribeCauses(error)));
            }
        }

        outer.Complete();
        return new(inputDir, outputDir, restored.AsReadOnly(), failures.AsReadOnly());
    }

    private static List<string> CollectFiles(string inputDir, string outputDir, CancellationToken cancellationToken)
    {
        List<string> files = [];
        Stack<string> directories = new();
        EnumerationOptions options = new() { AttributesToSkip = FileAttributes.ReparsePoint, IgnoreInaccessible = false };
        directories.Push(inputDir);
        while (directories.TryPop(out string? directory))
        {
            cancellationToken.ThrowIfCancellationRequested();
            DirectoryInfo current = new(directory);
            foreach (FileSystemInfo entry in current.EnumerateFileSystemInfos("*", options))
            {
                cancellationToken.ThrowIfCancellationRequested();
                if (entry is DirectoryInfo child)
                {
                    string childPath = PathHelper.NormalizeDirectory(child.FullName);
                    if (!child.Name.Equals("unpack", StringComparison.OrdinalIgnoreCase) && !SafePath.IsUnder(childPath, outputDir))
                    {
                        directories.Push(childPath);
                    }
                }
                else if (entry is FileInfo file && !IsSkippedExtension(file.Extension))
                {
                    files.Add(file.FullName);
                }
            }
        }
        files.Sort(StringComparer.Ordinal);
        return files;
    }

    private static bool IsLoaderFile(string path)
    {
        string name = Path.GetFileName(path);
        return name.Equals("libtprt.so", StringComparison.OrdinalIgnoreCase) || name.Equals("libanort.so", StringComparison.OrdinalIgnoreCase);
    }

    private static bool TryReadMagic(string path, out uint magic)
    {
        using Stream stream = StorageFile.OpenRead(path);
        Span<byte> buffer = stackalloc byte[4];
        int total = 0;
        while (total < 4)
        {
            int read = stream.Read(buffer[total..]);
            if (read == 0)
            {
                magic = 0;
                return false;
            }
            total += read;
        }
        magic = BinaryPrimitives.ReadUInt32LittleEndian(buffer);
        return true;
    }

    private static LoaderEntry SelectLoader(string inputFile, string inputRoot, List<LoaderEntry> loaders, string? requiredLoader)
    {
        List<LoaderEntry> candidates =
        [
            .. loaders.Where(loader => requiredLoader is null || loader.FileName.Equals(requiredLoader, StringComparison.OrdinalIgnoreCase)),
        ];
        for (
            string? directory = Path.GetDirectoryName(inputFile);
            directory is not null && SafePath.IsUnder(directory, inputRoot);
            directory = Path.GetDirectoryName(directory)
        )
        {
            string normalized = PathHelper.NormalizeDirectory(directory);
            List<LoaderEntry> local = [.. candidates.Where(loader => string.Equals(loader.ParentDirectory, normalized, PathHelper.PathComparison))];
            if (local.Count == 1)
            {
                return local[0];
            }
            if (local.Count > 1)
            {
                throw new InvalidDataException($"Ambiguous protection loaders for '{inputFile}'; use a narrower input directory.");
            }
            if (string.Equals(normalized, inputRoot, PathHelper.PathComparison))
            {
                break;
            }
        }
        return candidates.Count switch
        {
            1 => candidates[0],
            0 => throw new InvalidDataException($"No matching libtprt.so or libanort.so found for '{inputFile}'."),
            _ => throw new InvalidDataException($"Ambiguous protection loaders for '{inputFile}'; use a narrower input directory."),
        };
    }

    private static void ReportBatchError(TextWriter stderr, string filePath, Exception error)
    {
        stderr.WriteLine($"Error restoring '{filePath}': {ErrorMessage.DescribeCauses(error)}");
        stderr.WriteLine(ErrorMessage.Describe(error));
    }

    private sealed record LoaderEntry(string Path, string FileName, string ParentDirectory);

    private sealed record Job(string InputPath, string LoaderPath, bool IsMetadata);
}
