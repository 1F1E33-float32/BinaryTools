namespace BinaryTools.ACEWindows;

internal sealed record AuthenticatedArchive(uint Algorithm, byte[] Build, IReadOnlyList<AuthenticatedRegion> Regions);

internal sealed record AuthenticatedRegion(
    uint Id,
    int Section,
    uint Address,
    uint Size,
    uint Seed,
    byte Kind,
    byte Storage,
    byte[] Key,
    IReadOnlyList<AuthenticatedChunk> Chunks
);

internal sealed record AuthenticatedChunk(uint Address, uint Size, uint PackedSize, uint Offset, byte Compression, uint Source);
