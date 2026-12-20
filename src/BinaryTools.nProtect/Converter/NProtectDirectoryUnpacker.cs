using BinaryTools.IO;

namespace BinaryTools.NProtect;

/// <summary>Restores recognized nProtect files without interpreting other protectors' inputs.</summary>
public sealed class NProtectDirectoryUnpacker : IDirectoryUnpacker
{
    public string Name => "nprotect";

    public DirectoryUnpackResult Unpack(string inputDirectory, Action<StageProgress>? progress = null, CancellationToken cancellationToken = default)
    {
        using ProgressScope scope = ProgressTracker.Begin("Restore nProtect directory", progress);
        DirectoryUnpackContext context = new(inputDirectory, cancellationToken);
        foreach (string path in ProgressTracker.Track(context.Inputs, "Restore nProtect targets", context.Inputs.Count, progress))
        {
            context.Process(
                path,
                () =>
                {
                    string name = Path.GetFileName(path).ToLowerInvariant();
                    using BinarySourceReader input = BinarySourceReader.Open(path);
                    bool metadata = input.Data.Length >= 3 && input.Data.Slice(0, 3).ReadBytes().AsSpan().SequenceEqual("AEI"u8);
                    bool marked =
                        input.Data.Length >= 24
                        && input.Data.Slice(input.Data.Length - 20, 20).ReadBytes().AsSpan().SequenceEqual(LibraryContext.Marker);
                    // libcompatible.so has its own loader/catalog format and no RSA trailer.
                    if (!metadata && !marked && name != "libcompatible.so")
                    {
                        return;
                    }
                    NProtectFileKind kind =
                        metadata ? NProtectFileKind.Metadata
                        : marked
                            ? input.Data.ReadUInt32(0) == 0x464c457f ? NProtectFileKind.Library
                                : NProtectFileKind.Engine
                        : NProtectFileKind.Compatible;
                    byte[] output;
                    try
                    {
                        output = NProtectRestorer.Restore(input.Data, kind, progress, cancellationToken);
                    }
                    catch (NotSupportedException error)
                        when (kind == NProtectFileKind.Compatible
                            && error.Message == "No supported compatible loader and code range catalog were found."
                        )
                    {
                        return;
                    }
                    try
                    {
                        context.Publish(
                            path,
                            Path.GetRelativePath(context.InputRoot, path),
                            metadata ? "metadata" : "module",
                            destination => AtomicFileWriter.WriteBytes(destination, output, cancellationToken)
                        );
                    }
                    finally
                    {
                        Array.Clear(output);
                    }
                }
            );
        }
        scope.Complete();
        return context.Result(Name);
    }
}
