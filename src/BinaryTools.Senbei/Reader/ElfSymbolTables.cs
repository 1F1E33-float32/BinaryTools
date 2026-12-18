using BinaryTools.IO;

namespace BinaryTools.Senbei;

internal static class ElfSymbolTables
{
    internal const int EntrySize = AndroidAuxiliaryImage.EntrySize;

    internal static int RestoreHidden(Span<byte> symbols, Span<byte> strings, ReadOnlySpan<byte> patch, CancellationToken cancellationToken)
    {
        if (patch.Length < 24 || RangeEnd(8, Endian.ReadUInt32(patch), patch.Length, "patch blob") < 24)
        {
            throw new InvalidDataException("Android 0x9E symbol patch header is truncated.");
        }
        ReadOnlySpan<byte> blob = patch.Slice(8, (int)Endian.ReadUInt32(patch));
        uint count = Endian.ReadUInt32(blob);
        uint symbolOffset = Endian.ReadUInt32(blob[4..]);
        uint indexOffset = Endian.ReadUInt32(blob[8..]);
        uint nameOffset = Endian.ReadUInt32(blob[12..]);
        _ = RangeEnd(symbolOffset, count * (long)EntrySize, blob.Length, "patch symbols");
        _ = RangeEnd(indexOffset, count * 4L, blob.Length, "patch indices");
        if (count == 0 || nameOffset >= blob.Length)
        {
            throw new InvalidDataException("Android 0x9E patch has no symbols or its string offset is invalid.");
        }

        int cursor = (int)nameOffset;
        HashSet<uint> seen = [];
        uint last = 0;
        for (int index = 0; index < count; index++)
        {
            cancellationToken.ThrowIfCancellationRequested();
            ReadOnlySpan<byte> replacement = blob.Slice((int)symbolOffset + index * EntrySize, EntrySize);
            uint target = Endian.ReadUInt32(blob[((int)indexOffset + index * 4)..]);
            if (target == 0 || target >= symbols.Length / EntrySize || !seen.Add(target))
            {
                throw new InvalidDataException($"Android 0x9E symbol index {target} is out of range or repeated.");
            }

            ReadOnlySpan<byte> name = ReadName(blob, (uint)cursor);
            cursor += name.Length + 1;
            uint offset = Endian.ReadUInt32(replacement);
            _ = RangeEnd(offset, name.Length + 1L, strings.Length, "patched symbol name");
            ReadOnlySpan<byte> existing = ReadName(strings, offset);
            if (existing.IsEmpty)
            {
                name.CopyTo(strings[(int)offset..]);
                strings[(int)offset + name.Length] = 0;
            }
            else if (!name.SequenceEqual(existing))
            {
                throw new InvalidDataException($"Android 0x9E symbol {target} conflicts with its existing name.");
            }
            replacement.CopyTo(symbols[((int)target * EntrySize)..]);
            last = Math.Max(last, target);
        }
        if (blob.Length - cursor > 3 || blob[cursor..].ContainsAnyExcept((byte)0))
        {
            throw new InvalidDataException("Android 0x9E symbol names have invalid trailing padding.");
        }
        return (int)last;
    }

    internal static ReadOnlySpan<byte> ReadName(ReadOnlySpan<byte> table, uint offset)
    {
        if (offset >= table.Length)
        {
            throw new InvalidDataException($"ELF symbol name offset 0x{offset:X} exceeds its string table.");
        }
        ReadOnlySpan<byte> bytes = table[(int)offset..];
        int end = bytes.IndexOf((byte)0);
        if (end < 0)
        {
            throw new InvalidDataException($"ELF symbol name at 0x{offset:X} has no terminator.");
        }
        return bytes[..end];
    }

    internal static byte[] BuildSysvHash(byte[] symbols, byte[] strings, long limit, CancellationToken cancellationToken)
    {
        int count = symbols.Length / EntrySize;
        byte[] table = Allocate(8 + count * 8L, limit, ".hash");
        Span<byte> buckets = table.AsSpan(8, count * 4);
        Span<byte> chains = table.AsSpan(8 + count * 4);
        int[] tails = new int[count];
        Endian.WriteUInt32(table, (uint)count);
        Endian.WriteUInt32(table.AsSpan(4), (uint)count);
        for (int symbol = 1; symbol < count; symbol++)
        {
            cancellationToken.ThrowIfCancellationRequested();
            uint value = 0;
            foreach (byte part in ReadName(strings, Endian.ReadUInt32(symbols.AsSpan(symbol * EntrySize))))
            {
                value = (value << 4) + part;
                uint high = value & 0xF0000000;
                value = (value ^ (high >> 24)) & ~high;
            }
            int bucket = (int)(value % (uint)count);
            int tail = tails[bucket];
            Span<byte> entry = tail == 0 ? buckets[(bucket * 4)..] : chains[(tail * 4)..];
            Endian.WriteUInt32(entry, (uint)symbol);
            tails[bucket] = symbol;
        }
        return table;
    }

    internal static byte[] BuildGnuHash(byte[] symbols, byte[] strings, long limit, CancellationToken cancellationToken)
    {
        int count = symbols.Length / EntrySize;
        byte[] table = Allocate(28 + (count - 1) * 4L, limit, ".gnu.hash");
        Endian.WriteUInt32(table, 1);
        Endian.WriteUInt32(table.AsSpan(4), 1);
        Endian.WriteUInt32(table.AsSpan(8), 1);
        Endian.WriteUInt32(table.AsSpan(12), 5);
        Endian.WriteUInt32(table.AsSpan(24), 1);
        ulong bloom = 0;
        for (int symbol = 1; symbol < count; symbol++)
        {
            cancellationToken.ThrowIfCancellationRequested();
            uint value = 5381;
            foreach (byte part in ReadName(strings, Endian.ReadUInt32(symbols.AsSpan(symbol * EntrySize))))
            {
                value = unchecked(value * 33 + part);
            }
            bloom |= 1UL << (int)(value & 63);
            bloom |= 1UL << (int)((value >> 5) & 63);
            Endian.WriteUInt32(table.AsSpan(28 + (symbol - 1) * 4), (value & ~1U) | (symbol == count - 1 ? 1U : 0U));
        }
        Endian.WriteUInt64(table.AsSpan(16), bloom);
        return table;
    }

    internal static byte[] Allocate(long length, long limit, string label)
    {
        if (length > limit || length > Array.MaxLength)
        {
            throw new InvalidDataException($"ELF {label} table with {length} bytes exceeds the output size limit.");
        }
        return new byte[length];
    }

    private static long RangeEnd(uint offset, long size, int length, string label)
    {
        long end = offset + size;
        if (end > length)
        {
            throw new InvalidDataException($"Android 0x9E {label} at 0x{offset:X} exceeds its data bounds.");
        }
        return end;
    }
}
