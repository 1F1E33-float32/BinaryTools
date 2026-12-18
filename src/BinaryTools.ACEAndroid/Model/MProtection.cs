namespace BinaryTools.ACEAndroid;

internal sealed record Region(string Name, ulong Address, long Offset, long Size, uint Mode, bool Enabled);

internal sealed record Protection(
    uint Seed,
    IReadOnlyList<Region> Regions,
    ulong InitAddress,
    uint InitCount,
    ulong PrologueAddress,
    uint PrologueSize
);

internal sealed record RegistryToken(long Offset, string Encoded, uint Seed);

internal sealed record LoaderDescriptor(string Name, Protection Protection);

/// <summary>Cached module descriptors scanned from a protection loader binary.</summary>
public sealed class AceLoaderProfile
{
    internal IReadOnlyList<LoaderDescriptor> Descriptors { get; }

    internal AceLoaderProfile(IReadOnlyList<LoaderDescriptor> descriptors)
    {
        Descriptors = descriptors;
    }
}

/// <summary>Static protection classification for an AArch64 ELF module.</summary>
public sealed record AceModuleProbe(bool IsEmbedded, string? RequiredLoaderName);

/// <summary>Restored ELF entries and remaining references to the matching protection loader.</summary>
public sealed record ModuleRestoreResult(
    int RestoredSymbols,
    IReadOnlyList<string> RestoredHooks,
    IReadOnlyList<string> Warnings,
    IReadOnlyList<string> LoaderImports,
    IReadOnlyList<ulong> LoaderRelocations
);
