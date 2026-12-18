namespace BinaryTools.NProtect;

internal sealed record LibraryInfo(
    bool Remapped,
    ImageRange Dynsym,
    ImageRange Dynstr,
    ImageRange RelaDyn,
    ImageRange RelaPlt,
    ImageRange InitArray,
    int Dynamic,
    IReadOnlyList<string> Dependencies,
    int CodeStart,
    int PayloadEnd
);

internal readonly record struct ImageRange(int Address, int Size)
{
    internal int End => BinaryImage.End(Address, Size);
}
