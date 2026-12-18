namespace BinaryTools.NProtect;

internal sealed record ElfSection(string Name, uint Kind, ulong Flags, int Address, int Size, int Alignment, int EntrySize)
{
    internal uint Link { get; set; }
    internal uint Info { get; set; }
    internal int End => BinaryImage.End(Address, Size);
}
