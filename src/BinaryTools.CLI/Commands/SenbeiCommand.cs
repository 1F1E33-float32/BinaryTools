using BinaryTools.IO;
using BinaryTools.Senbei;

namespace BinaryTools.CLI.Commands;

internal static class SenbeiCommand
{
    internal static SenbeiCliResult Run(RunInvocation command, Action<StageProgress>? progress, CancellationToken cancellationToken)
    {
        string inputPath = command.InputPath;
        bool isFile = File.Exists(inputPath);
        bool isDirectory = !isFile && Directory.Exists(inputPath);
        if (!isFile && !isDirectory)
        {
            throw new FileNotFoundException($"Input path '{inputPath}' does not exist.", inputPath);
        }
        string normalizedInput = isDirectory ? PathHelper.NormalizeDirectory(inputPath) : Path.GetFullPath(inputPath);
        string? outputDir;
        SenbeiBatchResult batch;
        if (command.Inspect)
        {
            outputDir = null;
            batch = SenbeiRestorer.Inspect(normalizedInput, command.IncludeSmallFiles, progress, cancellationToken);
        }
        else
        {
            string resolvedOutput = PathHelper.ResolveOutputDirectory(normalizedInput, isDirectory, command.OutputPath);
            outputDir = resolvedOutput;
            batch = SenbeiRestorer.Restore(
                normalizedInput,
                resolvedOutput,
                command.IncludeSmallFiles,
                command.StrictIntegrity,
                progress,
                cancellationToken
            );
        }

        SenbeiScanSummary scan = new(batch.Scan.Inputs.Count, batch.Scan.Skipped, batch.Scan.Errors);
        List<SenbeiWindowsSummary> windows =
        [
            .. batch.Windows.Select(static item => new SenbeiWindowsSummary(
                item.InputPath,
                item.OutputPath,
                item.Integrity?.Findings ?? [],
                item.Integrity?.HasFatal ?? false,
                item.Error
            )),
        ];
        List<SenbeiAndroidSummary> android =
        [
            .. batch.Android.Select(static item => new SenbeiAndroidSummary(
                item.PackagePath,
                item.Entry.Apk,
                item.Entry.Name,
                item.Status,
                item.OutputPath,
                item.Metadata,
                item.EmbeddedMetadataPath,
                item.HasEmbeddedMetadata,
                item.Integrity?.Findings ?? [],
                item.Integrity?.HasFatal ?? false,
                item.Error
            )),
        ];

        bool succeeded =
            batch.Scan.Errors.Count == 0
            && batch.PackageErrors.Count == 0
            && batch.Windows.All(static item => item.Error is null)
            && batch.Android.All(static item => item.Status != AndroidRecoveryStatus.Failed);

        return new(
            command.Inspect ? "inspect" : "restore",
            normalizedInput,
            outputDir,
            scan,
            windows.AsReadOnly(),
            android.AsReadOnly(),
            batch.PackageErrors,
            succeeded
        );
    }
}
