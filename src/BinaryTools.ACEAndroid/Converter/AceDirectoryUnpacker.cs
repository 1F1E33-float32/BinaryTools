using BinaryTools.IO;

namespace BinaryTools.ACEAndroid;

/// <summary>Restores ACE Android modules and metadata using nearby protection loaders.</summary>
public sealed class AceDirectoryUnpacker : IDirectoryUnpacker
{
    public string Name => "ace-android";

    public DirectoryUnpackResult Unpack(string inputDirectory, Action<StageProgress>? progress = null, CancellationToken cancellationToken = default)
    {
        using ProgressScope scope = ProgressTracker.Begin("Restore ACE Android directory", progress);
        DirectoryUnpackContext context = new(inputDirectory, cancellationToken);
        List<Loader> loaders = [];
        foreach (string path in context.Inputs.Where(IsLoader))
        {
            context.Process(
                path,
                () =>
                {
                    using BinarySourceReader source = BinarySourceReader.Open(path);
                    loaders.Add(new(path, AceModuleRestorer.InspectLoader(source.Data, cancellationToken)));
                }
            );
        }
        List<AceLoaderProfile> profiles = [.. loaders.Select(static loader => loader.Profile)];
        foreach (string path in ProgressTracker.Track(context.Inputs, "Restore ACE Android targets", context.Inputs.Count, progress))
        {
            context.Process(
                path,
                () =>
                {
                    if (IsLoader(path))
                    {
                        return;
                    }
                    using BinarySourceReader source = BinarySourceReader.Open(path);
                    if (source.Data.Length < 4)
                    {
                        return;
                    }
                    bool metadata = AceMetadataRestorer.IsProtected(source.Data);
                    string? required = null;
                    if (!metadata)
                    {
                        if (source.Data.ReadUInt32(0) != 0x464c457f)
                        {
                            return;
                        }
                        AceModuleProbe? probe = AceModuleRestorer.Probe(source.Data, Path.GetFileName(path), profiles, cancellationToken);
                        if (probe is null)
                        {
                            return;
                        }
                        required = probe.RequiredLoaderName;
                    }
                    Loader loader = SelectLoader(path, context.InputRoot, loaders, required);
                    using BinarySourceReader protector = BinarySourceReader.Open(loader.Path);
                    using MemoryFile output = new();
                    if (metadata)
                    {
                        AceMetadataRestorer.Restore(source.Data, protector.Data, output, progress, cancellationToken);
                    }
                    else
                    {
                        AceModuleRestorer.Restore(source.Data, protector.Data, Path.GetFileName(path), output, progress, cancellationToken);
                    }
                    context.Publish(
                        path,
                        Path.GetRelativePath(context.InputRoot, path),
                        metadata ? "metadata" : "module",
                        destination => output.Save(destination, cancellationToken)
                    );
                }
            );
        }
        scope.Complete();
        return context.Result(Name);
    }

    private static bool IsLoader(string path) => Path.GetFileName(path).ToLowerInvariant() is "libtprt.so" or "libanort.so";

    private static Loader SelectLoader(string path, string root, IReadOnlyList<Loader> loaders, string? required)
    {
        List<Loader> candidates =
        [
            .. loaders.Where(loader => required is null || Path.GetFileName(loader.Path).Equals(required, StringComparison.OrdinalIgnoreCase)),
        ];
        StringComparison comparison = OperatingSystem.IsWindows() ? StringComparison.OrdinalIgnoreCase : StringComparison.Ordinal;
        for (
            string? directory = Path.GetDirectoryName(path);
            directory is not null && SafePath.IsUnder(directory, root);
            directory = Path.GetDirectoryName(directory)
        )
        {
            List<Loader> local = [.. candidates.Where(loader => string.Equals(Path.GetDirectoryName(loader.Path), directory, comparison))];
            if (local.Count == 1)
            {
                return local[0];
            }
            if (local.Count > 1)
            {
                throw new InvalidDataException($"Ambiguous protection loaders for '{path}'.");
            }
        }
        return candidates.Count switch
        {
            1 => candidates[0],
            0 => throw new InvalidDataException($"No matching libtprt.so or libanort.so found for '{path}'."),
            _ => throw new InvalidDataException($"Ambiguous protection loaders for '{path}'."),
        };
    }

    private sealed record Loader(string Path, AceLoaderProfile Profile);
}
