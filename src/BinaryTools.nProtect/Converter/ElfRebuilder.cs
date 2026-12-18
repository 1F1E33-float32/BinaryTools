using BinaryTools.IO;

namespace BinaryTools.NProtect;

internal static partial class ElfRebuilder
{
    internal static byte[] RestoreCompatible(BinaryData source, CancellationToken token)
    {
        ElfImage elf = new(source, token);
        byte[] image = elf.Map(source, 1, token);
        try
        {
            ElfProgram dynamic =
                elf.Programs.FirstOrDefault(static program => program.Kind == 2) ?? throw new InvalidDataException("Missing ELF dynamic segment.");
            List<(ulong Tag, ulong Value)> entries = ReadDynamic(image, dynamic.Address, dynamic.FileSize);
            int Value(ulong tag) => BinaryImage.Index(entries.FirstOrDefault(entry => entry.Tag == tag).Value);
            ImageRange Range(ulong tag, ulong size) => new(Value(tag), Value(size));
            ImageRange strings = Range(5, 10);
            List<string> dependencies =
            [
                .. entries.Where(static entry => entry.Tag == 1).Select(entry => BinaryImage.Text(image, strings, BinaryImage.Index(entry.Value))),
            ];
            int count = SymbolCount(image, entries, token);
            ImageRange symbols = new(Value(6), BinaryImage.Index((ulong)count * 24));
            BinaryImage.Slice(image, symbols.Address, symbols.Size);
            int code = int.MaxValue;
            for (int at = symbols.Address; at < symbols.End; at += 24)
            {
                if ((image[at + 4] & 15) == 2 && BinaryImage.U16(image, at + 6) != 0 && BinaryImage.U64(image, at + 8) != 0)
                {
                    code = Math.Min(code, BinaryImage.I64(image, at + 8));
                }
            }
            LibraryInfo info = new(
                false,
                symbols,
                strings,
                Range(7, 8),
                Range(23, 2),
                Range(25, 27),
                dynamic.Address,
                dependencies,
                code == int.MaxValue ? 0 : code,
                0
            );
            LibraryCipher.Relocate(image, info, token);
            CompatibleCipher.Decrypt(image, info, token);
            return Build(image, info, elf.Programs, elf.Entry, token);
        }
        finally
        {
            Array.Clear(image);
        }
    }

    internal static byte[] FromMapped(byte[] image, LibraryInfo info, CancellationToken token)
    {
        List<ElfProgram> programs = [];
        ulong entry = 0;
        if (image.AsSpan(0, Math.Min(4, image.Length)).SequenceEqual("\u007fELF"u8))
        {
            ElfImage elf = new(BinaryData.FromBytes(image), token);
            entry = elf.Entry;
            programs = elf.Programs;
        }
        if (info.Remapped)
        {
            int capacity =
                programs.FirstOrDefault(static program => program.Kind == 2)?.FileSize
                ?? throw new InvalidDataException("Missing remapped dynamic segment.");
            int dynamic = FindDynamic(image, info, capacity, token);
            int alignment = programs.Where(static program => program.Kind == 1).Max(static program => program.Alignment);
            if (alignment == 0)
            {
                throw new InvalidDataException("Missing remapped segment alignment.");
            }
            int dataStart = RelocationTargets(image, info).DefaultIfEmpty(info.InitArray.Address).Min() & ~(alignment - 1);
            if (dataStart > info.PayloadEnd || info.PayloadEnd > image.Length)
            {
                throw new InvalidDataException("Invalid remapped data range.");
            }
            info = info with { Dynamic = dynamic };
            programs =
            [
                ElfProgram.Load(0, dataStart, dataStart, 5, alignment),
                ElfProgram.Load(dataStart, info.PayloadEnd - dataStart, image.Length - dataStart, 6, alignment),
                ElfProgram.Segment(2, dynamic, capacity, 6, 8),
                .. programs.Where(static program => program.Kind is 4 or 0x6474E550),
            ];
        }
        else if (programs.Count == 0)
        {
            int codeStart = info.CodeStart;
            int codeEnd = codeStart;
            List<int> objects = [];
            for (int at = info.Dynsym.Address; at < info.Dynsym.End; at += 24)
            {
                token.ThrowIfCancellationRequested();
                if (BinaryImage.U16(image, at + 6) == 0)
                {
                    continue;
                }
                int value = BinaryImage.I64(image, at + 8);
                if ((image[at + 4] & 15) == 2 && value != 0)
                {
                    codeStart = Math.Min(codeStart, value);
                    codeEnd = Math.Max(codeEnd, BinaryImage.End(value, BinaryImage.I64(image, at + 16)));
                }
                else if ((image[at + 4] & 15) == 1)
                {
                    objects.Add(value);
                }
            }
            int dataStart = RelocationTargets(image, info).Concat(objects).Where(value => value >= codeEnd).DefaultIfEmpty(info.Dynamic).Min();
            if (dataStart <= codeStart || dataStart > info.PayloadEnd)
            {
                throw new InvalidDataException("Invalid engine code and data ranges.");
            }
            int capacity = ReadDynamic(image, info.Dynamic, image.Length - info.Dynamic).Count * 16;
            while (
                info.Dynamic + capacity + 16 <= info.PayloadEnd && BinaryImage.Slice(image, info.Dynamic + capacity, 16).IndexOfAnyExcept((byte)0) < 0
            )
            {
                capacity += 16;
            }
            info = info with { CodeStart = codeStart };
            programs =
            [
                ElfProgram.Load(0, codeStart, codeStart, 6, 0x1000),
                ElfProgram.Load(codeStart, dataStart - codeStart, dataStart - codeStart, 5, 0x1000),
                ElfProgram.Load(dataStart, info.PayloadEnd - dataStart, image.Length - dataStart, 6, 0x1000),
                ElfProgram.Segment(2, info.Dynamic, capacity, 6, 8),
            ];
        }
        return Build(image, info, programs, entry, token);
    }

    private static List<int> RelocationTargets(byte[] image, LibraryInfo info)
    {
        List<int> targets = [];
        foreach (ImageRange range in new[] { info.RelaDyn, info.RelaPlt })
        {
            for (int at = range.Address; at < range.End; at += 24)
            {
                targets.Add(BinaryImage.I64(image, at));
            }
        }
        return targets;
    }

    internal static List<(ulong Tag, ulong Value)> ReadDynamic(byte[] image, int start, int capacity)
    {
        List<(ulong, ulong)> entries = [];
        int limit = BinaryImage.End(start, capacity);
        for (int at = start; at + 16 <= limit; at += 16)
        {
            ulong tag = BinaryImage.U64(image, at);
            entries.Add((tag, BinaryImage.U64(image, at + 8)));
            if (tag == 0)
            {
                return entries;
            }
        }
        throw new InvalidDataException($"Dynamic table at 0x{start:X} has no terminator within its capacity.");
    }

    private static int FindDynamic(byte[] image, LibraryInfo info, int capacity, CancellationToken token)
    {
        int? found = null;
        for (int at = info.InitArray.Address; at + 16 <= info.PayloadEnd; at += 8)
        {
            token.ThrowIfCancellationRequested();
            if (BinaryImage.U64(image, at) != 6 || BinaryImage.U64(image, at + 8) != (ulong)info.Dynsym.Address)
            {
                continue;
            }
            int start = at;
            while (start >= 16 && at - start < capacity)
            {
                ulong tag = BinaryImage.U64(image, start - 16);
                if (tag is not (>= 1 and <= 35) and not (>= 0x6FFFF000 and <= 0x6FFFFFFF))
                {
                    break;
                }
                start -= 16;
            }
            List<(ulong Tag, ulong Value)> entries;
            try
            {
                entries = ReadDynamic(image, start, capacity);
            }
            catch (InvalidDataException)
            {
                continue;
            }
            if (entries.Contains((5, (ulong)info.Dynstr.Address)) && entries.Contains((10, (ulong)info.Dynstr.Size)))
            {
                if (found is not null && found != start)
                {
                    throw new InvalidDataException("Ambiguous remapped dynamic tables.");
                }
                found = start;
            }
        }
        return found ?? throw new InvalidDataException("Remapped dynamic table is missing.");
    }

    private static int SymbolCount(byte[] image, List<(ulong Tag, ulong Value)> entries, CancellationToken token)
    {
        ulong hash = entries.FirstOrDefault(static entry => entry.Tag == 4).Value;
        if (hash != 0)
        {
            return BinaryImage.I32(image, BinaryImage.Index(hash) + 4);
        }
        int start = BinaryImage.Index(entries.FirstOrDefault(static entry => entry.Tag == 0x6FFFFEF5).Value);
        if (start == 0)
        {
            throw new NotSupportedException("ELF symbol count requires a SysV or GNU hash table.");
        }
        int buckets = BinaryImage.I32(image, start);
        int first = BinaryImage.I32(image, start + 4);
        int bloom = BinaryImage.I32(image, start + 8);
        int bucketStart = BinaryImage.End(start + 16, BinaryImage.Index((ulong)bloom * 8));
        int chainStart = BinaryImage.End(bucketStart, BinaryImage.Index((ulong)buckets * 4));
        int count = first;
        for (int index = 0; index < buckets; index++)
        {
            token.ThrowIfCancellationRequested();
            int symbol = BinaryImage.I32(image, bucketStart + index * 4);
            if (symbol == 0)
            {
                continue;
            }
            if (symbol < first)
            {
                throw new InvalidDataException("GNU hash bucket precedes its first symbol.");
            }
            while ((BinaryImage.U32(image, BinaryImage.End(chainStart, BinaryImage.Index((ulong)(symbol - first) * 4))) & 1) == 0)
            {
                token.ThrowIfCancellationRequested();
                symbol++;
            }
            count = Math.Max(count, symbol + 1);
        }
        return count;
    }
}
