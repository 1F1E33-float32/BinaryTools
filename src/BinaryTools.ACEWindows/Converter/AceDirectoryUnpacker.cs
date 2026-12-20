using BinaryTools.IO;

namespace BinaryTools.ACEWindows;

/// <summary>Restores every ACE executable pair and extracts embedded metadata independently.</summary>
public sealed class AceDirectoryUnpacker : IDirectoryUnpacker
{
    public string Name => "ace-windows";

    public DirectoryUnpackResult Unpack(string inputDirectory, Action<StageProgress>? progress = null, CancellationToken cancellationToken = default)
    {
        using ProgressScope scope = ProgressTracker.Begin("Restore ACE Windows directory", progress);
        DirectoryUnpackContext context = new(inputDirectory, cancellationToken);
        StringComparer comparer = OperatingSystem.IsWindows() ? StringComparer.OrdinalIgnoreCase : StringComparer.Ordinal;
        Dictionary<string, string> files = context.Inputs.ToDictionary(static path => path, comparer);
        foreach (string path in ProgressTracker.Track(context.Inputs, "Restore ACE Windows targets", context.Inputs.Count, progress))
        {
            context.Process(
                path,
                () =>
                {
                    string extension = Path.GetExtension(path);
                    if (extension.Equals(".exe", StringComparison.OrdinalIgnoreCase))
                    {
                        string protectorName = Path.Combine(
                            Path.GetDirectoryName(path) ?? context.InputRoot,
                            Path.GetFileNameWithoutExtension(path) + "Base.dll"
                        );
                        if (files.TryGetValue(protectorName, out string? protector))
                        {
                            RestoreExecutable(path, protector);
                        }
                    }
                }
            );
            context.Process(
                path,
                () =>
                {
                    if (Path.GetExtension(path).ToLowerInvariant() is not (".dll" or ".exe"))
                    {
                        return;
                    }
                    using BinarySourceReader source = BinarySourceReader.Open(path);
                    if (!AceMetadataRestorer.IsProtected(source.Data, cancellationToken))
                    {
                        return;
                    }
                    using MemoryFile output = new();
                    AceMetadataRestorer.Restore(source.Data, output, progress, cancellationToken);
                    string parent = Path.GetRelativePath(context.InputRoot, Path.GetDirectoryName(path) ?? context.InputRoot);
                    string name = Path.GetFileName(path).Equals("GameAssembly.dll", StringComparison.OrdinalIgnoreCase)
                        ? "global-metadata.dat"
                        : Path.GetFileNameWithoutExtension(path) + ".global-metadata.dat";
                    context.Publish(
                        path,
                        parent == "." ? name : Path.Combine(parent, name),
                        "metadata",
                        destination => output.Save(destination, cancellationToken)
                    );
                }
            );
        }
        scope.Complete();
        return context.Result(Name);

        void RestoreExecutable(string path, string protector)
        {
            string parent = Path.GetDirectoryName(path) ?? context.InputRoot;
            List<AceModuleDirectory> modules = [new(parent, true)];
            if (!comparer.Equals(parent, context.InputRoot))
            {
                modules.Add(new(context.InputRoot, true));
            }
            string relative = Path.GetRelativePath(context.InputRoot, path);
            using ModuleDirectoryScanner scanner = new(modules, cancellationToken, context.OutputRoot);
            using MemoryFile executable = new();
            using MemoryFile module = new();
            string? name = AceExecutableRestorer.RestoreImages(path, protector, executable, module, scanner.Sources, progress, cancellationToken);
            context.Publish(path, relative, "executable", destination => executable.Save(destination, cancellationToken));
            if (name is not null)
            {
                string moduleRelative = Path.Combine(Path.GetDirectoryName(relative) ?? string.Empty, name);
                context.Publish(path, moduleRelative, "tvm", destination => module.Save(destination, cancellationToken));
            }
        }
    }
}
