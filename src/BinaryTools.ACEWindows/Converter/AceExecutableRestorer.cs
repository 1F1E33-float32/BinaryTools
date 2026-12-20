using BinaryTools.IO;

namespace BinaryTools.ACEWindows;

/// <summary>Statically reconstructs a protected Windows executable and its optional TVM module.</summary>
public static class AceExecutableRestorer
{
    /// <summary>Uses only caller-supplied modules, in priority order, for import resolution and optional TVM restoration. Their data sources must remain alive until this call returns.</summary>
    public static WindowsRestoreResult Restore(
        string executablePath,
        string protectorPath,
        string outputRoot,
        IReadOnlyList<AceModuleSource> modules,
        Action<StageProgress>? progress = null,
        CancellationToken cancellationToken = default
    )
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(executablePath);
        ArgumentException.ThrowIfNullOrWhiteSpace(protectorPath);
        ArgumentException.ThrowIfNullOrWhiteSpace(outputRoot);
        string root = Path.GetFullPath(outputRoot);
        string output = SafePath.CombineUnder(root, Path.GetFileName(executablePath));
        StringComparison comparison = OperatingSystem.IsWindows() ? StringComparison.OrdinalIgnoreCase : StringComparison.Ordinal;
        if (string.Equals(Path.GetFullPath(executablePath), output, comparison) || string.Equals(Path.GetFullPath(protectorPath), output, comparison))
        {
            throw new ArgumentException("ACE output must use a different directory from its input executable.", nameof(outputRoot));
        }
        using MemoryFile executable = new();
        using MemoryFile module = new();
        string? name = RestoreImages(executablePath, protectorPath, executable, module, modules, progress, cancellationToken);
        string? moduleOutput = name is null ? null : SafePath.CombineUnder(root, name);
        if (
            moduleOutput is not null
            && (
                string.Equals(moduleOutput, output, comparison)
                || string.Equals(moduleOutput, Path.GetFullPath(executablePath), comparison)
                || string.Equals(moduleOutput, Path.GetFullPath(protectorPath), comparison)
            )
        )
        {
            throw new InvalidDataException($"ACE TVM output '{moduleOutput}' aliases the executable or protector.");
        }
        executable.Save(output, cancellationToken);
        if (moduleOutput is not null)
        {
            module.Save(moduleOutput, cancellationToken);
        }
        return new(output, moduleOutput);
    }

    /// <summary>Restores using modules discovered lazily in caller-ordered directories; only referenced DLLs are opened.</summary>
    public static WindowsRestoreResult Restore(
        string executablePath,
        string protectorPath,
        string outputRoot,
        IReadOnlyList<AceModuleDirectory> directories,
        Action<StageProgress>? progress = null,
        CancellationToken cancellationToken = default
    )
    {
        using ModuleDirectoryScanner scanner = new(directories, cancellationToken);
        return Restore(executablePath, protectorPath, outputRoot, scanner.Sources, progress, cancellationToken);
    }

    /// <summary>Restores only the executable into a caller-owned memory file for immediate analysis.</summary>
    public static void RestoreExecutable(
        string executablePath,
        string protectorPath,
        MemoryFile output,
        IReadOnlyList<AceModuleDirectory> directories,
        Action<StageProgress>? progress = null,
        CancellationToken cancellationToken = default
    )
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(executablePath);
        ArgumentException.ThrowIfNullOrWhiteSpace(protectorPath);
        using ModuleDirectoryScanner scanner = new(directories, cancellationToken);
        using MemoryFile executable = new();
        RestoreImages(executablePath, protectorPath, executable, null, scanner.Sources, progress, cancellationToken);
        output.ReplaceWith(executable);
    }

    internal static string? RestoreImages(
        string executablePath,
        string protectorPath,
        MemoryFile executable,
        MemoryFile? module,
        IReadOnlyList<AceModuleSource> modules,
        Action<StageProgress>? progress,
        CancellationToken cancellationToken
    )
    {
        cancellationToken.ThrowIfCancellationRequested();
        using ProgressScope outer = ProgressTracker.Begin("Restore ACE executable", progress);
        try
        {
            using BinarySourceReader body = BinarySourceReader.Open(executablePath);
            using BinarySourceReader protectorSource = BinarySourceReader.Open(protectorPath);
            using ProgressScope stageScope = ProgressTracker.Begin("Read ACE metadata", progress);
            PeImage bodyImage = new(body.Data, cancellationToken);
            if (!bodyImage.Is64)
            {
                throw new NotSupportedException("ACE executable restoration requires a PE32+ image.");
            }
            ImageMetadata metadata = MetadataReader.Recover(bodyImage, new(protectorSource.Data, cancellationToken), cancellationToken);
            stageScope.Complete();
            string? moduleName = null;
            if (module is not null && metadata.Tail is TailTarget tail && metadata.Fragments is BinaryData fragments)
            {
                ImportResolver.ValidateName(tail.Module);
                AceModuleSource source =
                    modules.FirstOrDefault(m => m.Name.Equals(tail.Module, StringComparison.OrdinalIgnoreCase))
                    ?? throw new InvalidDataException($"ACE TVM module '{tail.Module}' was not supplied.");
                using ProgressScope progressScope = ProgressTracker.Begin("Restore ACE TVM module", progress);
                PeImage.Copy(source.Data, module, cancellationToken);
                TailRestorer.Restore(new(module, cancellationToken), tail, fragments, cancellationToken);
                moduleName = tail.Module;
                progressScope.Complete();
            }
            Restore(body.Data, executable, metadata, modules, progress, cancellationToken);
            outer.Complete();
            return moduleName;
        }
        catch (Exception ex) when (ex is IOException or InvalidDataException or NotSupportedException)
        {
            throw new InvalidDataException(
                $"Cannot restore ACE executable '{executablePath}' with protector '{protectorPath}': {ErrorMessage.DescribeCauses(ex)}",
                ex
            );
        }
    }

    private static void Restore(
        BinaryData source,
        Stream output,
        ImageMetadata metadata,
        IReadOnlyList<AceModuleSource> modules,
        Action<StageProgress>? progress,
        CancellationToken token
    )
    {
        using ProgressScope stageScope2 = ProgressTracker.Begin("Restore ACE sections", progress);
        PeImage.Copy(source, output, token);
        PeImage image = new(output, token);
        SectionRestorer.Restore(image, metadata.Code, token);
        stageScope2.Complete();
        using ProgressScope stageScope3 = ProgressTracker.Begin("Resolve ACE imports", progress);
        IatShape iat = ImportRecipeReader.Walk(image, token);
        IReadOnlyList<ImportRecord> recipe = ImportRecipeReader.FindRecipe(image, iat, token);
        IReadOnlyList<ResolvedImport> imports = ImportResolver.Resolve(recipe, modules, image.Machine, token);
        stageScope3.Complete();
        using ProgressScope stageScope4 = ProgressTracker.Begin("Rebuild ACE executable", progress);
        ImportRebuilder.Rebuild(image, imports, metadata.EntryPoint, token);
        stageScope4.Complete();
    }
}
