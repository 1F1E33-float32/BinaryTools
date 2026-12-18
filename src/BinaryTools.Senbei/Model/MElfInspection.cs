namespace BinaryTools.Senbei;

/// <summary>Address ranges and section information from a little-endian AArch64 shared library.</summary>
public sealed record ElfInspection(ulong EntryPoint, IReadOnlyList<ElfLoadSegment> LoadSegments, IReadOnlyList<ElfSection> Sections);

/// <summary>File-backed and virtual ranges of an ELF load segment.</summary>
public sealed record ElfLoadSegment(ulong Address, long FileOffset, long FileSize, ulong MemorySize, uint Flags);

/// <summary>An ELF section header with its string-table name and file bounds.</summary>
public sealed record ElfSection(string Name, uint Type, ulong Address, long FileOffset, long Size);
