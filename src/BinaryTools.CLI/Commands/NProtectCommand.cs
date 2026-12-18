using BinaryTools.IO;
using BinaryTools.NProtect;

namespace BinaryTools.CLI.Commands;

internal static class NProtectCommand
{
    internal static NProtectCliResult Run(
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

    private static NProtectCliResult RunSingleFile(
        RunInvocation command,
        string inputFile,
        Action<StageProgress>? progress,
        CancellationToken cancellationToken
    )
    {
        string fileName = Path.GetFileName(inputFile);
        NProtectFileKind kind =
            command.FileKind
            ?? InferKind(fileName)
            ?? throw new CommandLineException(
                $"Cannot infer nProtect file kind from '{fileName}'; specify '--kind <compatible|engine|library|metadata>'."
            );
        string outputFile = PathHelper.ResolveSingleFileOutput(inputFile, command.OutputPath);
        PathHelper.EnsureDistinctFile(inputFile, outputFile);
        PathHelper.EnsureNotReparsePoint(outputFile);

        using BinarySourceReader source = BinarySourceReader.Open(inputFile);
        byte[] restored = NProtectRestorer.Restore(source.Data, kind, progress, cancellationToken);
        try
        {
            AtomicFileWriter.WriteBytes(outputFile, restored, cancellationToken);
            return new(inputFile, outputFile, [new(inputFile, outputFile, kind, restored.Length)], 0, []);
        }
        finally
        {
            Array.Clear(restored);
        }
    }

    private static NProtectCliResult RunDirectory(
        RunInvocation command,
        string inputDir,
        Action<StageProgress>? progress,
        TextWriter stderr,
        CancellationToken cancellationToken
    )
    {
        if (command.FileKind is not null)
        {
            throw new CommandLineException("Option '--kind' can only be used with a single-file input.");
        }
        string outputDir = PathHelper.ResolveOutputDirectory(inputDir, inputIsDirectory: true, command.OutputPath);
        using NProtectBatchResult batch = NProtectRestorer.Restore(inputDir, outputDir, progress, cancellationToken);
        List<NProtectRestoredFile> restored = [];
        List<CliFileFailure> failures = [];
        foreach (NProtectFileResult file in batch.Files)
        {
            cancellationToken.ThrowIfCancellationRequested();
            if (file.Error is not null)
            {
                failures.Add(new(file.InputPath, file.Error));
                continue;
            }
            if (file.Data is not byte[] data)
            {
                failures.Add(new(file.InputPath, "Restored output buffer was unexpectedly empty."));
                continue;
            }
            try
            {
                string destination = SafePath.CombineUnder(outputDir, Path.GetRelativePath(inputDir, file.InputPath));
                PathHelper.EnsureDistinctFile(file.InputPath, destination);
                PathHelper.EnsureNotReparsePoint(destination);
                AtomicFileWriter.WriteBytes(destination, data, cancellationToken);
                NProtectFileKind kind = InferKind(Path.GetFileName(file.InputPath)) ?? NProtectFileKind.Library;
                restored.Add(new(file.InputPath, destination, kind, data.Length));
            }
            catch (Exception error) when (error is IOException or UnauthorizedAccessException or InvalidDataException)
            {
                stderr.WriteLine($"Error writing '{file.InputPath}': {ErrorMessage.DescribeCauses(error)}");
                stderr.WriteLine(ErrorMessage.Describe(error));
                failures.Add(new(file.InputPath, ErrorMessage.DescribeCauses(error)));
            }
        }
        return new(inputDir, outputDir, restored.AsReadOnly(), batch.SkippedCount, failures.AsReadOnly());
    }

    internal static NProtectFileKind? InferKind(string fileName) =>
        fileName.ToLowerInvariant() switch
        {
            "libcompatible.so" => NProtectFileKind.Compatible,
            "libengine.so" => NProtectFileKind.Engine,
            "libstub.so" or "libil2cpp.so" => NProtectFileKind.Library,
            "global-metadata.dat" => NProtectFileKind.Metadata,
            _ => null,
        };
}
