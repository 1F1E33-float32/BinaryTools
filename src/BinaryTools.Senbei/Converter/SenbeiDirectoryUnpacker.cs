using BinaryTools.IO;

namespace BinaryTools.Senbei;

/// <summary>Runs Senbei directory recovery with a fixed unpack output directory.</summary>
public sealed class SenbeiDirectoryUnpacker : IDirectoryUnpacker
{
    public string Name => "senbei";

    public DirectoryUnpackResult Unpack(string inputDirectory, Action<StageProgress>? progress = null, CancellationToken cancellationToken = default)
    {
        DirectoryUnpackContext context = new(inputDirectory, cancellationToken);
        SenbeiBatchResult batch = SenbeiRestorer.RestoreAutomatic(context.InputRoot, context.OutputRoot, progress, cancellationToken);
        List<UnpackedFile> files = [];
        foreach (PeRecoveryResult item in batch.Windows)
        {
            if (item.Error is string error)
            {
                context.AddFailure(item.InputPath, error);
            }
            else if (item.OutputPath is string output)
            {
                files.Add(new(item.InputPath, output, "pe"));
            }
        }
        foreach (AndroidRecoveryResult item in batch.Android)
        {
            if (item.Status == AndroidRecoveryStatus.Failed)
            {
                context.AddFailure(item.PackagePath, item.Error ?? "Senbei recovery failed.");
            }
            else
            {
                if (item.Status == AndroidRecoveryStatus.Restored && item.OutputPath is string output)
                {
                    files.Add(new(item.PackagePath, output, item.Metadata is null ? "module" : "metadata"));
                }
                if (item.EmbeddedMetadataPath is string metadata)
                {
                    files.Add(new(item.PackagePath, metadata, "metadata"));
                }
            }
        }
        foreach (SenbeiInputError error in batch.Scan.Errors.Concat(batch.PackageErrors))
        {
            context.AddFailure(error.Path, error.Error);
        }
        return new(Name, files.AsReadOnly(), context.Result(Name).Failures);
    }
}
