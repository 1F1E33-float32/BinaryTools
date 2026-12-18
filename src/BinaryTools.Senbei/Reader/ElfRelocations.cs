using BinaryTools.IO;

namespace BinaryTools.Senbei;

internal static class ElfRelocations
{
    internal const uint Absolute = 0x101;
    internal const uint GlobalData = 0x401;
    internal const uint JumpSlot = 0x402;
    internal const uint Relative = 0x403;
    internal const int EntrySize = AndroidAuxiliaryImage.EntrySize;

    internal static void Add(
        List<Relocation> result,
        BinaryData source,
        ReadOnlySpan<uint> kinds,
        int symbolCount,
        int baseCount,
        int originalCount,
        uint? seed,
        string label,
        CancellationToken cancellationToken
    )
    {
        if (source.Length % EntrySize != 0 || source.Length / EntrySize > int.MaxValue)
        {
            throw new InvalidDataException($"ELF {label} has an invalid relocation table size.");
        }
        Span<byte> record = stackalloc byte[EntrySize];
        using Stream input = source.OpenRead(64 * 1024);
        for (int index = 0; index < source.Length / EntrySize; index++)
        {
            cancellationToken.ThrowIfCancellationRequested();
            input.ReadExactly(record);
            uint kind = Endian.ReadUInt32(record[8..]);
            uint symbol = Endian.ReadUInt32(record[12..]);
            if (!kinds.Contains(kind) || symbol >= symbolCount)
            {
                throw new InvalidDataException($"ELF {label} relocation {index} has invalid type 0x{kind:X} or symbol {symbol}.");
            }
            if (originalCount != 0 && symbol >= baseCount)
            {
                continue;
            }
            if (symbol != 0 && originalCount == 0)
            {
                if (seed is uint permutation)
                {
                    uint modulus = (uint)symbolCount - 1;
                    uint square = unchecked(permutation * permutation);
                    uint rotation = unchecked(((square >> (index & 0x1B)) + 0x1BC5) | ((square << (index & 3)) + 0x2048)) % modulus;
                    symbol = (uint)(((long)modulus - 1 + symbol - rotation) % modulus) + 1;
                }
                symbol += (uint)baseCount - 1;
            }
            result.Add(new(Endian.ReadUInt64(record), kind, symbol, unchecked((long)Endian.ReadUInt64(record[16..]))));
        }
    }

    internal static void ConvertLocal(List<Relocation> relocations, ReadOnlySpan<byte> symbols, CancellationToken cancellationToken)
    {
        for (int index = 0; index < relocations.Count; index++)
        {
            cancellationToken.ThrowIfCancellationRequested();
            Relocation relocation = relocations[index];
            if (relocation.Kind == Relative || relocation.Symbol == 0)
            {
                continue;
            }
            ReadOnlySpan<byte> symbol = symbols.Slice((int)relocation.Symbol * ElfSymbolTables.EntrySize, ElfSymbolTables.EntrySize);
            if (Endian.ReadUInt16(symbol[6..]) == 0)
            {
                continue;
            }
            Int128 addend = (Int128)Endian.ReadUInt64(symbol[8..]) + relocation.Addend;
            if (addend < long.MinValue || addend > long.MaxValue)
            {
                throw new InvalidDataException($"ELF relocation at 0x{relocation.Target:X} has an unrepresentable addend.");
            }
            relocations[index] = new(relocation.Target, Relative, 0, (long)addend);
        }
    }

    internal static byte[] Encode(IReadOnlyList<Relocation> relocations, string name, long limit, CancellationToken cancellationToken)
    {
        byte[] output = ElfSymbolTables.Allocate(relocations.Count * (long)EntrySize, limit, name);
        for (int index = 0; index < relocations.Count; index++)
        {
            cancellationToken.ThrowIfCancellationRequested();
            Relocation relocation = relocations[index];
            Span<byte> record = output.AsSpan(index * EntrySize, EntrySize);
            Endian.WriteUInt64(record, relocation.Target);
            Endian.WriteUInt32(record[8..], relocation.Kind);
            Endian.WriteUInt32(record[12..], relocation.Symbol);
            Endian.WriteUInt64(record[16..], unchecked((ulong)relocation.Addend));
        }
        return output;
    }

    internal readonly record struct Relocation(ulong Target, uint Kind, uint Symbol, long Addend);
}
