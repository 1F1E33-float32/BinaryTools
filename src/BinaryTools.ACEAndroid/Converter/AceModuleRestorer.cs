using BinaryTools.IO;

namespace BinaryTools.ACEAndroid;

/// <summary>Restores protected AArch64 ELF sections, symbols, hooks and constructor arrays using the matching loader.</summary>
public static class AceModuleRestorer
{
    /// <summary>Reads all loader-resident module descriptors from a loader binary once for reuse across candidates.</summary>
    public static AceLoaderProfile InspectLoader(BinaryData loaderData, CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();
        return new(ModuleDescriptorReader.Read(loaderData, cancellationToken));
    }

    /// <summary>Returns whether <paramref name="data"/> is a protected AArch64 ACE module matching <paramref name="loaderData"/>.</summary>
    public static bool IsProtected(BinaryData data, BinaryData loaderData, string moduleName, CancellationToken cancellationToken = default) =>
        Probe(data, moduleName, [InspectLoader(loaderData, cancellationToken)], cancellationToken) is not null;

    /// <summary>Identifies whether <paramref name="data"/> is a protected AArch64 ACE module and reads any required loader name from DT_NEEDED.</summary>
    public static AceModuleProbe? Probe(
        BinaryData data,
        string moduleName,
        IReadOnlyList<AceLoaderProfile> loaders,
        CancellationToken cancellationToken = default
    )
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(moduleName);
        cancellationToken.ThrowIfCancellationRequested();
        ElfImage image;
        try
        {
            image = new(data, cancellationToken);
        }
        catch (Exception ex) when (ex is InvalidDataException or NotSupportedException)
        {
            return null;
        }
        if (image.Dynamic(12) is null or 0)
        {
            return null;
        }
        bool embedded;
        if (ModuleDescriptorReader.ReadEmbedded(image, cancellationToken) is not null)
        {
            embedded = true;
        }
        else if (
            loaders
                .SelectMany(static profile => profile.Descriptors)
                .Where(descriptor => descriptor.Name == moduleName)
                .Any(descriptor => ModuleDescriptorReader.MatchesDescriptor(image, descriptor))
        )
        {
            embedded = false;
        }
        else
        {
            return null;
        }
        List<string> loaderNames = [];
        foreach (string needed in image.NeededLibraries())
        {
            if (needed.Equals("libtprt.so", StringComparison.OrdinalIgnoreCase) || needed.Equals("libanort.so", StringComparison.OrdinalIgnoreCase))
            {
                loaderNames.Add(needed);
            }
        }
        if (loaderNames.Count > 1)
        {
            throw new InvalidDataException($"ACE module '{moduleName}' references multiple protection loaders.");
        }
        return new(embedded, loaderNames.Count == 1 ? loaderNames[0] : null);
    }

    /// <summary>Atomically writes the restored module; unresolved hooks and remaining loader references are returned to the caller.</summary>
    public static ModuleRestoreResult Restore(
        string inputPath,
        string loaderPath,
        string outputPath,
        Action<StageProgress>? progress = null,
        CancellationToken cancellationToken = default
    )
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(inputPath);
        ArgumentException.ThrowIfNullOrWhiteSpace(loaderPath);
        ArgumentException.ThrowIfNullOrWhiteSpace(outputPath);
        string output = Path.GetFullPath(outputPath);
        CheckOutput(inputPath, loaderPath, output);
        cancellationToken.ThrowIfCancellationRequested();
        try
        {
            using BinarySourceReader source = BinarySourceReader.Open(inputPath);
            using BinarySourceReader loader = BinarySourceReader.Open(loaderPath);
            using MemoryFile restored = new();
            ModuleRestoreResult result = Restore(source.Data, loader.Data, Path.GetFileName(inputPath), restored, progress, cancellationToken);
            restored.Save(output, cancellationToken);
            return result;
        }
        catch (Exception ex) when (ex is IOException or InvalidDataException or NotSupportedException)
        {
            throw new InvalidDataException(
                $"Cannot restore ACE module '{inputPath}' with loader '{loaderPath}' to '{output}': {ErrorMessage.DescribeCauses(ex)}",
                ex
            );
        }
    }

    /// <summary>Restores borrowed binary views into a caller-owned readable, writable, seekable stream; inputs must remain alive until completion.</summary>
    public static ModuleRestoreResult Restore(
        BinaryData data,
        BinaryData loaderData,
        string moduleName,
        Stream output,
        Action<StageProgress>? progress = null,
        CancellationToken cancellationToken = default
    )
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(moduleName);
        if (!output.CanRead || !output.CanWrite || !output.CanSeek)
        {
            throw new ArgumentException("ACE module output must be readable, writable and seekable.", nameof(output));
        }
        cancellationToken.ThrowIfCancellationRequested();
        using ProgressScope outer = ProgressTracker.Begin("Restore ACE module", progress);
        using ProgressScope stageScope = ProgressTracker.Begin("Read ACE module", progress);
        ElfImage image = new(data, cancellationToken);
        ElfImage loader = new(loaderData, cancellationToken);
        Protection? protection = ModuleDescriptorReader.ReadEmbedded(image, cancellationToken);
        bool embedded = protection is not null;
        uint? permutation = embedded ? ProtectionReader.FindPermutation(loaderData, cancellationToken) : null;
        if (protection is null)
        {
            List<Protection> matching = [];
            foreach (LoaderDescriptor descriptor in ModuleDescriptorReader.Read(loaderData, cancellationToken).Where(d => d.Name == moduleName))
            {
                if (ModuleDescriptorReader.MatchesDescriptor(image, descriptor))
                {
                    matching.Add(descriptor.Protection);
                }
            }
            protection =
                matching.Count == 1
                    ? matching[0]
                    : throw new InvalidDataException($"ACE module '{moduleName}' has {matching.Count} active loader descriptors; expected one.");
        }
        stageScope.Complete();
        using ProgressScope progressScope = ProgressTracker.Begin("Copy ACE module", progress);
        Copy(data, output, cancellationToken);
        progressScope.Complete();
        using (ProgressScope decrypt = ProgressTracker.Begin("Decrypt ACE regions", progress, protection.Regions.Count))
        {
            foreach (Region region in protection.Regions)
            {
                cancellationToken.ThrowIfCancellationRequested();
                if (region.Enabled)
                {
                    RegionCipher.Transform(
                        data,
                        output,
                        region.Offset,
                        region.Size,
                        region.Address,
                        protection.Seed,
                        region.Mode,
                        permutation,
                        cancellationToken
                    );
                }
                decrypt.Advance();
            }
        }
        if (!embedded)
        {
            output.Position = image.Map(protection.PrologueAddress, protection.PrologueSize);
            output.Write(new byte[protection.PrologueSize]);
        }
        output.Flush();
        using BinarySourceReader working = new(output, leaveOpen: true);
        ElfImage restored = new(working.Data, cancellationToken);
        using ProgressScope stageScope2 = ProgressTracker.Begin("Restore ACE ELF", progress);
        int symbolCount = restored.RestoreSymbols(output);
        output.Flush();
        (IReadOnlyList<string> hooks, IReadOnlyList<string> warnings) = embedded
            ? new ElfHookRestorer(restored, loader, cancellationToken).Restore(output)
            : (Array.Empty<string>(), Array.Empty<string>());
        HashSet<string> exports = loader.Symbols().Where(ElfImage.IsExport).Select(s => s.Name).ToHashSet(StringComparer.Ordinal);
        Dictionary<int, string> names = restored.Symbols().ToDictionary(s => s.Index, s => s.Name);
        SortedSet<string> imports = new(StringComparer.Ordinal);
        List<ulong> sites = [];
        foreach (ElfRelocation relocation in restored.Relocations())
        {
            if (relocation.Symbol <= int.MaxValue && names.TryGetValue((int)relocation.Symbol, out string? name) && exports.Contains(name))
            {
                imports.Add(name);
                sites.Add(relocation.Address);
            }
        }
        restored.RestoreConstructors(output, protection.InitAddress, protection.InitCount);
        output.Flush();
        using BinarySourceReader validation = new(output, leaveOpen: true);
        _ = new ElfImage(validation.Data, cancellationToken);
        stageScope2.Complete();
        outer.Complete();
        return new(symbolCount, hooks, warnings, [.. imports], sites);
    }

    internal static void CheckOutput(string input, string loader, string output)
    {
        StringComparison comparison = OperatingSystem.IsWindows() ? StringComparison.OrdinalIgnoreCase : StringComparison.Ordinal;
        if (string.Equals(Path.GetFullPath(input), output, comparison) || string.Equals(Path.GetFullPath(loader), output, comparison))
        {
            throw new ArgumentException("ACE output must use a different path from the input module and loader.", nameof(output));
        }
    }

    internal static void Copy(BinaryData input, Stream output, CancellationToken token)
    {
        output.Position = 0;
        output.SetLength(input.Length);
        using Stream source = input.OpenRead();
        byte[] buffer = new byte[0x20000];
        for (long left = input.Length; left > 0; )
        {
            token.ThrowIfCancellationRequested();
            int size = (int)Math.Min(left, buffer.Length);
            source.ReadExactly(buffer.AsSpan(0, size));
            output.Write(buffer.AsSpan(0, size));
            left -= size;
        }
    }
}
