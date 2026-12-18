using BinaryTools.IO;

namespace BinaryTools.NProtect;

internal static class LibraryCipher
{
    internal static (byte[] Image, LibraryInfo Info) Decrypt(BinaryData source, bool engine, CancellationToken token)
    {
        LibraryContext context = LibraryContext.Read(source, token);
        int payloadEnd = 0;
        byte[] image;
        if (engine)
        {
            (image, payloadEnd) = MapEngine(source, token);
            Payload(
                BinaryImage.Slice(image, context.U64(0x30), context.U32(0x4C)),
                image,
                context.U64(0x30),
                context.U32(0x48),
                context.PayloadKey,
                token
            );
        }
        else if (context.Remapped)
        {
            int prefix = context.U64(8);
            image = new byte[BinaryImage.Align(BinaryImage.End(prefix, context.U64(16)), 0x4000)];
            source.ReadExactly(0, BinaryImage.Slice(image, 0, prefix));
            Payload(BinaryImage.Read(source, context.U32(0x44), context.U32(0x4C)), image, prefix, context.U32(0x48), context.PayloadKey, token);
            payloadEnd = BinaryImage.End(prefix, context.U32(0x48));
        }
        else
        {
            image = new ElfImage(source, token).Map(source, 0x4000, token);
            foreach (
                (int target, int unpacked, int packed) in new (int, int, int)[] { (0x30, 0x48, 0x4C), (0x180, 0x190, 0x194), (0x198, 0x1A8, 0x1AC) }
            )
            {
                if (packed + 4 > context.Size)
                {
                    break;
                }
                int size = context.U32(unpacked);
                int length = context.U32(packed);
                if (size == 0 && length == 0)
                {
                    continue;
                }
                if (size == 0 || length == 0)
                {
                    throw new InvalidDataException("Inconsistent compressed payload sizes.");
                }
                int address = context.U64(target);
                Payload(BinaryImage.Slice(image, address, length), image, address, size, context.PayloadKey, token);
            }
        }
        ImageRange[] tables = context.RestoreTables(source, image, !engine, token);
        LibraryInfo info = context.Info(source, tables, payloadEnd, token);
        Relocate(image, info, token);
        return (image, info);
    }

    private static void Payload(ReadOnlySpan<byte> source, byte[] image, int target, int size, ReadOnlySpan<byte> key, CancellationToken token)
    {
        byte[] packed = source.ToArray();
        BlockCipher.Xor(packed, key, token);
        BlockCipher.Lz4(packed, size, token).CopyTo(BinaryImage.Slice(image, target, size));
    }

    private static (byte[], int) MapEngine(BinaryData source, CancellationToken token)
    {
        uint header = source.ReadUInt32(0);
        int count = (int)(header & 255);
        if (count == 0)
        {
            throw new InvalidDataException("Empty engine segment descriptor table.");
        }
        byte[] table = BinaryImage.Read(source, 4, count * 12 + 4);
        (int Source, int Target, int Size)[] segments = new (int, int, int)[count];
        int copiedEnd = 0;
        for (int index = 0; index < count; index++)
        {
            uint seed = unchecked((uint)index * header);
            int at = index * 12;
            int input = BinaryImage.Index(BinaryImage.U32(table, at) ^ seed);
            int target = BinaryImage.Index(BinaryImage.U32(table, at + 4) ^ seed);
            int size = BinaryImage.Index(BinaryImage.U32(table, at + 8) ^ seed);
            if (size == 0)
            {
                throw new InvalidDataException($"Empty engine segment {index}.");
            }
            segments[index] = (input, target, size);
            copiedEnd = Math.Max(copiedEnd, BinaryImage.End(target, size));
        }
        uint control = BinaryImage.U32(table, count * 12) ^ source.ReadUInt32((header >> 24) * 4);
        int mappedSize = BinaryImage.Align(BinaryImage.End(segments[^1].Target, BinaryImage.Index(control)), 0x1000);
        if (mappedSize < copiedEnd)
        {
            throw new InvalidDataException("Engine mapped size ends before its copied segments.");
        }
        byte[] image = new byte[mappedSize];
        foreach ((int input, int target, int size) in segments)
        {
            token.ThrowIfCancellationRequested();
            source.ReadExactly(input, BinaryImage.Slice(image, target, size));
        }
        return (image, copiedEnd);
    }

    internal static void Relocate(byte[] image, LibraryInfo info, CancellationToken token)
    {
        if (info.Dynsym.Size % 24 != 0 || info.RelaDyn.Size % 24 != 0 || info.RelaPlt.Size % 24 != 0)
        {
            throw new InvalidDataException("Invalid ELF symbol or relocation entry length.");
        }
        foreach (ImageRange range in new[] { info.RelaDyn, info.RelaPlt })
        {
            for (int at = range.Address; at < range.End; at += 24)
            {
                if ((at & 65535) < 24)
                {
                    token.ThrowIfCancellationRequested();
                }
                int target = BinaryImage.I64(image, at);
                ulong rawInfo = BinaryImage.U64(image, at + 8);
                uint kind = (uint)rawInfo;
                ulong addend = BinaryImage.U64(image, at + 16);
                ulong value;
                if (kind == 0)
                {
                    continue;
                }
                if (kind == 0x403)
                {
                    value = addend;
                }
                else if (kind is 0x101 or 0x401 or 0x402)
                {
                    ulong index = rawInfo >> 32;
                    if (index >= (ulong)(info.Dynsym.Size / 24))
                    {
                        throw new InvalidDataException($"Relocation at 0x{at:X} references symbol {index} outside dynsym.");
                    }
                    int symbol = info.Dynsym.Address + (int)index * 24;
                    value =
                        BinaryImage.U16(image, symbol + 6) == 0 ? 0 : unchecked(BinaryImage.U64(image, symbol + 8) + (kind == 0x101 ? addend : 0));
                }
                else
                {
                    throw new NotSupportedException($"Unsupported AArch64 relocation type 0x{kind:X} at 0x{at:X}.");
                }
                BinaryImage.W64(image, target, value);
            }
        }
    }
}
