namespace BinaryTools.NProtect;

internal sealed record ElfProgram(uint Kind, uint Flags, int Offset, int Address, ulong PhysicalAddress, int FileSize, int MemorySize, int Alignment)
{
    internal static ElfProgram Load(int address, int fileSize, int memorySize, uint flags, int alignment) =>
        new(1, flags, address, address, (ulong)address, fileSize, memorySize, alignment);

    internal static ElfProgram Segment(uint kind, int address, int size, uint flags, int alignment) =>
        new(kind, flags, address, address, (ulong)address, size, size, alignment);
}
