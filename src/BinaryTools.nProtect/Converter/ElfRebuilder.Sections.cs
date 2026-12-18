using System.Text;

namespace BinaryTools.NProtect;

internal static partial class ElfRebuilder
{
    private static byte[] Build(byte[] image, LibraryInfo info, List<ElfProgram> programs, ulong entry, CancellationToken token)
    {
        int fileEnd = programs.Where(static program => program.Kind == 1).Max(static program => BinaryImage.End(program.Address, program.FileSize));
        int memoryEnd = programs
            .Where(static program => program.Kind == 1)
            .Max(static program => BinaryImage.End(program.Address, program.MemorySize));
        BinaryImage.Slice(image, 0, memoryEnd);
        ElfProgram dynamic =
            programs.FirstOrDefault(static program => program.Kind == 2) ?? throw new InvalidDataException("Missing dynamic segment.");
        int capacity = dynamic.FileSize;
        List<(ulong Tag, ulong Value)> old = ReadDynamic(image, info.Dynamic, capacity);
        int? Value(ulong tag) => old.FindIndex(entry => entry.Tag == tag) is int index && index >= 0 ? BinaryImage.Index(old[index].Value) : null;
        List<ElfSection> sections =
        [
            new("", 0, 0, 0, 0, 0, 0),
            new(".dynsym", 11, 2, info.Dynsym.Address, info.Dynsym.Size, 8, 24),
            new(".dynstr", 3, 2, info.Dynstr.Address, info.Dynstr.Size, 1, 0),
            new(".rela.dyn", 4, 2, info.RelaDyn.Address, info.RelaDyn.Size, 8, 24),
            new(".rela.plt", 4, 2, info.RelaPlt.Address, info.RelaPlt.Size, 8, 24),
        ];
        if (Value(4) is int hash)
        {
            int count = BinaryImage.End(BinaryImage.I32(image, hash), BinaryImage.I32(image, hash + 4));
            sections.Add(new(".hash", 5, 2, hash, BinaryImage.End(8, BinaryImage.Index((ulong)count * 4)), 4, 4));
        }
        if (Value(0x6FFFFEF5) is int gnuHash)
        {
            int buckets = BinaryImage.I32(image, gnuHash);
            int first = BinaryImage.I32(image, gnuHash + 4);
            int bloom = BinaryImage.I32(image, gnuHash + 8);
            int chains = info.Dynsym.Size / 24 - first;
            if (chains < 0)
            {
                throw new InvalidDataException("GNU hash first symbol exceeds dynsym.");
            }
            int size = BinaryImage.Index(16UL + (ulong)bloom * 8 + (ulong)buckets * 4 + (ulong)chains * 4);
            sections.Add(new(".gnu.hash", 0x6FFFFFF6, 2, gnuHash, size, 8, 0));
        }
        int symbolCount = info.Dynsym.Size / 24;
        int versym = Value(0x6FFFFFF0) ?? (info.Dynsym.End == info.Dynstr.Address ? BinaryImage.Align(info.Dynstr.End, 2) : info.Dynsym.End);
        int verneed = Value(0x6FFFFFFE) ?? BinaryImage.Align(BinaryImage.End(versym, symbolCount * 2), 4);
        int versionEnd = sections.Where(section => section.Address > verneed).Select(static section => section.Address).DefaultIfEmpty(fileEnd).Min();
        int versionCount = 0;
        try
        {
            versionCount = VersionCount(image, verneed, versionEnd, info.Dynstr, token);
        }
        catch (InvalidDataException) when (Value(0x6FFFFFFE) is null)
        {
            // Removed version tags can only be restored when their record chain validates.
        }
        if (versionCount != 0)
        {
            sections.Add(new(".gnu.version", 0x6FFFFFFF, 2, versym, symbolCount * 2, 2, 2));
            sections.Add(new(".gnu.version_r", 0x6FFFFFFE, 2, verneed, versionEnd - verneed, 4, 0) { Info = (uint)versionCount });
        }
        if (info.InitArray.Size != 0)
        {
            sections.Add(new(".init_array", 14, 3, info.InitArray.Address, info.InitArray.Size, 8, 8));
        }
        if (Value(26) is int fini && Value(28) is int finiSize)
        {
            sections.Add(new(".fini_array", 15, 3, fini, finiSize, 8, 8));
        }
        ulong[] patched = [0, 1, 7, 8, 9, 23, 2, 6, 11, 5, 10, 25, 27, 0x6FFFFFF0, 0x6FFFFFFE, 0x6FFFFFFF];
        List<(ulong Tag, ulong Value)> entries = [.. old.Where(entry => !patched.Contains(entry.Tag))];
        foreach (string name in info.Dependencies)
        {
            int cursor = 0;
            int? offset = null;
            while (cursor < info.Dynstr.Size)
            {
                string text = BinaryImage.Text(image, info.Dynstr, cursor);
                if (text == name)
                {
                    offset = cursor;
                    break;
                }
                cursor += Encoding.UTF8.GetByteCount(text) + 1;
            }
            entries.Add((1, (ulong)(offset ?? throw new InvalidDataException($"Dependency '{name}' is absent from dynstr."))));
        }
        entries.AddRange([
            (7, (ulong)info.RelaDyn.Address),
            (8, (ulong)info.RelaDyn.Size),
            (9, 24),
            (23, (ulong)info.RelaPlt.Address),
            (2, (ulong)info.RelaPlt.Size),
            (6, (ulong)info.Dynsym.Address),
            (11, 24),
            (5, (ulong)info.Dynstr.Address),
            (10, (ulong)info.Dynstr.Size),
        ]);
        if (info.InitArray.Size != 0)
        {
            entries.AddRange([(25, (ulong)info.InitArray.Address), (27, (ulong)info.InitArray.Size)]);
        }
        if (versionCount != 0)
        {
            entries.AddRange([(0x6FFFFFF0, (ulong)versym), (0x6FFFFFFE, (ulong)verneed), (0x6FFFFFFF, (ulong)versionCount)]);
        }
        entries.Add((0, 0));
        if (entries.Count * 16 > capacity)
        {
            throw new InvalidDataException("Restored dynamic entries exceed their segment capacity.");
        }
        sections.Add(new(".dynamic", 6, 3, info.Dynamic, capacity, 8, 16));
        int noteIndex = 0;
        foreach (ElfProgram program in programs)
        {
            if (program.Kind == 4)
            {
                sections.Add(new($".note.{noteIndex++}", 7, 2, program.Address, program.FileSize, 4, 0));
            }
            else if (program.Kind == 0x6474E550)
            {
                sections.Add(new(".eh_frame_hdr", 1, 2, program.Address, program.FileSize, 4, 0));
            }
        }
        ElfSection[] reserved = [.. sections];
        int textIndex = 0;
        foreach (ElfProgram program in programs.Where(static program => program.Kind == 1 && (program.Flags & 1) != 0))
        {
            int cursor = Math.Max(program.Address, info.CodeStart);
            int limit = BinaryImage.End(program.Address, program.FileSize);
            foreach (
                ElfSection section in reserved
                    .Where(section => section.Size > 0 && section.Address < limit && section.End > cursor)
                    .OrderBy(static section => section.Address)
            )
            {
                if (section.Address > cursor)
                {
                    sections.Add(new(textIndex == 0 ? ".text" : $".text.{textIndex}", 1, 6, cursor, section.Address - cursor, 4, 0));
                    textIndex++;
                }
                cursor = Math.Max(cursor, section.End);
            }
            if (cursor < limit)
            {
                sections.Add(new(textIndex == 0 ? ".text" : $".text.{textIndex}", 1, 6, cursor, limit - cursor, 4, 0));
                textIndex++;
            }
        }
        sections.Sort(1, sections.Count - 1, Comparer<ElfSection>.Create(static (left, right) => left.Address.CompareTo(right.Address)));
        for (int index = 1; index < sections.Count; index++)
        {
            ElfSection section = sections[index];
            if (section.End > fileEnd)
            {
                throw new InvalidDataException($"Recovered section '{section.Name}' exceeds the file-backed image.");
            }
            BinaryImage.Slice(image, section.Address, section.Size);
            if (index > 1 && sections[index - 1].Size > 0 && section.Size > 0 && sections[index - 1].End > section.Address)
            {
                throw new InvalidDataException($"Recovered sections '{sections[index - 1].Name}' and '{section.Name}' overlap.");
            }
        }
        ElfSection[] known = [.. sections.Skip(1)];
        int gap = 0;
        foreach (ElfProgram program in programs.Where(static program => program.Kind == 1))
        {
            int cursor = program.Address;
            int limit = BinaryImage.End(cursor, program.FileSize);
            ulong flags = 2UL | ((program.Flags & 2) != 0 ? 1UL : 0UL) | ((program.Flags & 1) != 0 ? 4UL : 0UL);
            foreach (ElfSection section in known.Where(section => section.Size > 0 && section.Address >= program.Address && section.Address < limit))
            {
                if (section.Address > cursor)
                {
                    sections.Add(new($".image.{gap++}", 1, flags, cursor, section.Address - cursor, 1, 0));
                }
                cursor = Math.Max(cursor, section.End);
            }
            if (cursor < limit)
            {
                sections.Add(new($".image.{gap++}", 1, flags, cursor, limit - cursor, 1, 0));
            }
        }
        if (memoryEnd > fileEnd)
        {
            sections.Add(new(".bss", 8, 3, fileEnd, memoryEnd - fileEnd, 16, 0));
        }
        sections.Sort(1, sections.Count - 1, Comparer<ElfSection>.Create(static (left, right) => left.Address.CompareTo(right.Address)));
        int dynsymIndex = sections.FindIndex(static section => section.Name == ".dynsym");
        int dynstrIndex = sections.FindIndex(static section => section.Name == ".dynstr");
        foreach (ElfSection section in sections)
        {
            section.Link = section.Kind switch
            {
                11 or 6 or 0x6FFFFFFE => (uint)dynstrIndex,
                4 or 5 or 0x6FFFFFF6 or 0x6FFFFFFF => (uint)dynsymIndex,
                _ => 0,
            };
            if (section.Kind == 11)
            {
                section.Info = (uint)symbolCount;
                for (int index = 0; index < symbolCount; index++)
                {
                    if ((image[info.Dynsym.Address + index * 24 + 4] >> 4) != 0)
                    {
                        section.Info = (uint)index;
                        break;
                    }
                }
            }
        }
        int stringsIndex = sections.Count;
        sections.Add(new(".shstrtab", 3, 0, 0, 0, 1, 0));
        List<byte> names = [];
        List<uint> nameOffsets = [];
        foreach (ElfSection section in sections)
        {
            nameOffsets.Add((uint)names.Count);
            names.AddRange(Encoding.UTF8.GetBytes(section.Name));
            names.Add(0);
        }
        sections[stringsIndex] = sections[stringsIndex] with { Size = names.Count };
        int shoff = BinaryImage.Align(BinaryImage.End(fileEnd, names.Count), 8);
        byte[] output = new byte[BinaryImage.End(shoff, sections.Count * 64)];
        image.AsSpan(0, fileEnd).CopyTo(output);
        names.CopyTo(output, fileEnd);
        BinaryImage.Slice(output, info.Dynamic, capacity).Clear();
        for (int index = 0; index < entries.Count; index++)
        {
            BinaryImage.W64(output, info.Dynamic + index * 16, entries[index].Tag);
            BinaryImage.W64(output, info.Dynamic + index * 16 + 8, entries[index].Value);
        }
        NormalizeSymbols(output, info, sections, old.FirstOrDefault(static entry => entry.Tag == 12).Value, token);
        WriteHeaders(output, sections, programs, entry, shoff, fileEnd, stringsIndex, nameOffsets);
        return output;
    }

    private static void NormalizeSymbols(byte[] output, LibraryInfo info, List<ElfSection> sections, ulong init, CancellationToken token)
    {
        for (int at = info.Dynsym.Address; at < info.Dynsym.End; at += 24)
        {
            token.ThrowIfCancellationRequested();
            ushort old = BinaryImage.U16(output, at + 6);
            string name = BinaryImage.Text(output, info.Dynstr, BinaryImage.I32(output, at));
            if (old == 0)
            {
                continue;
            }
            ulong value = BinaryImage.U64(output, at + 8);
            // Strip synthetic nProtect protector exports (x/y prefixes, DT_INIT stub, and I/i/L/l/digit obfuscated names).
            if (
                value != 0
                && (
                    name is "x" or "y"
                    || name.StartsWith("x.", StringComparison.Ordinal)
                    || name.StartsWith("y.", StringComparison.Ordinal)
                    || value == init
                    || name.Length != 0 && name.All(static character => character is 'I' or 'i' or 'L' or 'l' or >= '0' and <= '9')
                )
            )
            {
                BinaryImage.W32(output, at, 0);
                BinaryImage.W16(output, at + 6, 0);
                BinaryImage.W64(output, at + 8, 0);
                BinaryImage.W64(output, at + 16, 0);
                continue;
            }
            if (old >= 0xFF00)
            {
                continue;
            }
            int sectionIndex = sections.FindIndex(section =>
                (section.Flags & 2) != 0
                && value >= (ulong)section.Address
                && (value < (ulong)section.End || section.Kind == 8 && value == (ulong)section.End)
            );
            if (sectionIndex < 0)
            {
                throw new InvalidDataException($"Symbol '{name}' at 0x{value:X} is outside mapped sections.");
            }
            BinaryImage.W16(output, at + 6, checked((ushort)sectionIndex));
        }
    }

    private static void WriteHeaders(
        byte[] output,
        List<ElfSection> sections,
        List<ElfProgram> programs,
        ulong entry,
        int shoff,
        int stringsOffset,
        int stringsIndex,
        List<uint> nameOffsets
    )
    {
        int metadataStart = sections
            .Where(static section =>
                (section.Flags & 2) != 0 && section.Name != ".text" && !section.Name.StartsWith(".image.", StringComparison.Ordinal)
            )
            .Select(static section => section.Address)
            .DefaultIfEmpty(stringsOffset)
            .Min();
        if (64 + programs.Count * 56 > metadataStart)
        {
            throw new InvalidDataException("Rebuilt program headers overlap recovered metadata.");
        }
        output.AsSpan(0, 64).Clear();
        "\u007fELF\x02\x01\x01"u8.CopyTo(output);
        BinaryImage.W16(output, 16, 3);
        BinaryImage.W16(output, 18, 183);
        BinaryImage.W32(output, 20, 1);
        BinaryImage.W64(output, 24, entry);
        BinaryImage.W64(output, 32, 64);
        BinaryImage.W64(output, 40, (ulong)shoff);
        BinaryImage.W16(output, 52, 64);
        BinaryImage.W16(output, 54, 56);
        BinaryImage.W16(output, 56, checked((ushort)programs.Count));
        BinaryImage.W16(output, 58, 64);
        BinaryImage.W16(output, 60, checked((ushort)sections.Count));
        BinaryImage.W16(output, 62, checked((ushort)stringsIndex));
        for (int index = 0; index < programs.Count; index++)
        {
            int at = 64 + index * 56;
            ElfProgram program = programs[index];
            BinaryImage.W32(output, at, program.Kind);
            BinaryImage.W32(output, at + 4, program.Flags);
            BinaryImage.W64(output, at + 8, (ulong)program.Address);
            BinaryImage.W64(output, at + 16, (ulong)program.Address);
            BinaryImage.W64(output, at + 24, program.PhysicalAddress);
            BinaryImage.W64(output, at + 32, (ulong)program.FileSize);
            BinaryImage.W64(output, at + 40, (ulong)program.MemorySize);
            BinaryImage.W64(output, at + 48, (ulong)program.Alignment);
        }
        for (int index = 0; index < sections.Count; index++)
        {
            int at = shoff + index * 64;
            ElfSection section = sections[index];
            BinaryImage.W32(output, at, nameOffsets[index]);
            BinaryImage.W32(output, at + 4, section.Kind);
            BinaryImage.W64(output, at + 8, section.Flags);
            BinaryImage.W64(output, at + 16, (ulong)section.Address);
            BinaryImage.W64(output, at + 24, (ulong)(index == stringsIndex ? stringsOffset : section.Address));
            BinaryImage.W64(output, at + 32, (ulong)section.Size);
            BinaryImage.W32(output, at + 40, section.Link);
            BinaryImage.W32(output, at + 44, section.Info);
            BinaryImage.W64(output, at + 48, (ulong)section.Alignment);
            BinaryImage.W64(output, at + 56, (ulong)section.EntrySize);
        }
    }
}
