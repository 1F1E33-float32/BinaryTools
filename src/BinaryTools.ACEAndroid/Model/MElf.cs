namespace BinaryTools.ACEAndroid;

internal sealed record ElfSegment(uint Type, uint Flags, ulong Offset, ulong Address, ulong FileSize, ulong MemorySize);

internal sealed record ElfSection(
    uint Name,
    uint Type,
    ulong Flags,
    ulong Address,
    ulong Offset,
    ulong Size,
    uint Link,
    uint Info,
    ulong Alignment,
    ulong EntrySize
);

internal sealed record ElfSymbol(int Index, string Name, byte Info, byte Visibility, ushort Section, ulong Address);

internal sealed record ElfRelocation(ulong Address, uint Type, uint Symbol, long Addend);
