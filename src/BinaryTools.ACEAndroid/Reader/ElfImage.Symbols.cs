using BinaryTools.IO;

namespace BinaryTools.ACEAndroid;

internal sealed partial class ElfImage
{
    internal int SymbolCount()
    {
        ulong address = RequireDynamic(6);
        if (Sections.FirstOrDefault(s => s.Type == 11 && s.Address == address) is ElfSection symbols)
        {
            if (symbols.Size % 24 != 0 || symbols.Size / 24 > int.MaxValue)
            {
                throw new InvalidDataException("ACE ELF dynamic symbol table has an invalid size.");
            }
            _ = Map(address, symbols.Size);
            return (int)(symbols.Size / 24);
        }
        if (Dynamic(4) is ulong hash)
        {
            uint count = Data.ReadUInt32(Map(hash, 8) + 4);
            _ = Map(address, count * 24UL);
            return count <= int.MaxValue ? (int)count : throw new InvalidDataException("ACE ELF symbol count exceeds Int32.");
        }
        ulong gnu = RequireDynamic(0x6ffffef5);
        long start = Map(gnu, 16);
        uint buckets = Data.ReadUInt32(start);
        uint first = Data.ReadUInt32(start + 4);
        uint bloom = Data.ReadUInt32(start + 8);
        ulong tableSize = 16 + (bloom * 8UL) + (buckets * 4UL);
        _ = Map(gnu, tableSize);
        long bucketOffset = start + 16 + (bloom * 8L);
        long chains = start + Offset(tableSize);
        long end = Sections.FirstOrDefault(s => s.Address == gnu) is ElfSection section ? Offset(section.Offset + section.Size) : Data.Length;
        uint largest = 0;
        for (long i = 0; i < buckets; i++)
        {
            _token.ThrowIfCancellationRequested();
            largest = Math.Max(largest, Data.ReadUInt32(bucketOffset + (i * 4)));
        }
        if (largest == 0)
        {
            return first <= int.MaxValue ? (int)first : throw new InvalidDataException("ACE ELF GNU hash symbol offset exceeds Int32.");
        }
        if (largest < first)
        {
            throw new InvalidDataException("ACE ELF GNU hash bucket precedes its first symbol.");
        }
        for (uint symbol = largest; symbol < int.MaxValue; symbol++)
        {
            _token.ThrowIfCancellationRequested();
            long at = chains + ((symbol - first) * 4L);
            if (at + 4 > end)
            {
                break;
            }
            if ((Data.ReadUInt32(at) & 1) != 0)
            {
                _ = Map(address, (symbol + 1UL) * 24);
                return (int)symbol + 1;
            }
        }
        throw new InvalidDataException("ACE ELF GNU hash chain is unterminated.");
    }

    internal List<ElfSymbol> Symbols()
    {
        int count = SymbolCount();
        long offset = Map(RequireDynamic(6), (ulong)count * 24);
        ulong stringSize = RequireDynamic(10);
        BinaryData strings = Data.Slice(Map(RequireDynamic(5), stringSize), Offset(stringSize));
        List<ElfSymbol> result = [];
        for (int i = 0; i < count; i++)
        {
            _token.ThrowIfCancellationRequested();
            long at = offset + (i * 24L);
            string name = String(strings, Data.ReadUInt32(at));
            if (name.Length != 0)
            {
                result.Add(new(i, name, Data.ReadByte(at + 4), Data.ReadByte(at + 5), Data.ReadUInt16(at + 6), Data.ReadUInt64(at + 8)));
            }
        }
        return result;
    }

    internal static bool IsExport(ElfSymbol symbol) => symbol.Section != 0 && (symbol.Info >> 4) is 1 or 2 && (symbol.Visibility & 3) is 0 or 3;

    internal int RestoreSymbols(Stream output)
    {
        int count = SymbolCount();
        long offset = Map(RequireDynamic(6), (ulong)count * 24);
        int restored = 0;
        using BinaryDataWriter writer = new(output, leaveOpen: true);
        Span<byte> bytes = stackalloc byte[8];
        for (int i = 0; i < count; i++)
        {
            _token.ThrowIfCancellationRequested();
            long at = offset + (i * 24L);
            Data.ReadExactly(at + 8, bytes);
            if ((bytes[7] & 0x80) == 0)
            {
                continue;
            }
            bytes[..7].Reverse();
            bytes[7] &= 0x7f;
            uint name = Data.ReadUInt32(at);
            if (name == uint.MaxValue)
            {
                throw new InvalidDataException($"ACE ELF symbol {i} has an overflowing name index.");
            }
            writer.Position = at;
            writer.WriteUInt32(name + 1);
            writer.Position = at + 8;
            writer.Write(bytes);
            restored++;
        }
        return restored;
    }

    internal List<ElfRelocation> Relocations()
    {
        List<ElfRelocation> result = [];
        foreach ((ulong addressTag, ulong sizeTag) in new (ulong, ulong)[] { (7, 8), (23, 2) })
        {
            if (Dynamic(addressTag) is not ulong address)
            {
                continue;
            }
            ulong size = RequireDynamic(sizeTag);
            if (size % 24 != 0)
            {
                throw new InvalidDataException($"ACE ELF relocation table 0x{address:X} has a partial entry.");
            }
            long offset = Map(address, size);
            for (long i = 0; i < Offset(size); i += 24)
            {
                _token.ThrowIfCancellationRequested();
                ulong info = Data.ReadUInt64(offset + i + 8);
                result.Add(new(Data.ReadUInt64(offset + i), (uint)info, (uint)(info >> 32), Data.ReadInt64(offset + i + 16)));
            }
        }
        return result;
    }

    internal void RestoreConstructors(Stream output, ulong address, uint count)
    {
        ulong size = count * 8UL;
        long arrayOffset = Map(address, size);
        List<(ulong Tag, ulong Value)> entries = [.. _dynamic.Where(e => e.Tag is not (0 or 12 or 25 or 27))];
        entries.Add((25, address));
        entries.Add((27, size));
        entries.Add((0, 0));
        ElfSegment dynamic = Segments.Single(s => s.Type == 2);
        if ((ulong)entries.Count > dynamic.FileSize / 16)
        {
            throw new InvalidDataException("ACE ELF dynamic table has no space for the saved constructor array.");
        }
        using BinaryDataWriter writer = new(output, leaveOpen: true);
        writer.Position = Map(dynamic.Address, (ulong)entries.Count * 16);
        foreach ((ulong tag, ulong value) in entries)
        {
            writer.WriteUInt64(tag);
            writer.WriteUInt64(value);
        }
        List<ElfSection> sections = [.. Sections];
        int index = sections.FindIndex(s => s.Type == 14);
        long sectionTable = _sectionTable;
        if (index >= 0)
        {
            sections[index] = sections[index] with { Address = address, Offset = (ulong)arrayOffset, Size = size };
        }
        else
        {
            ElfSection names = sections[_stringSection];
            if (names.Size > uint.MaxValue)
            {
                throw new InvalidDataException("ACE ELF section-name table exceeds UInt32.");
            }
            uint nameOffset = (uint)names.Size;
            long newNamesOffset = output.Length;
            byte[] buffer = new byte[0x10000];
            for (long done = 0; done < Offset(names.Size); done += buffer.Length)
            {
                _token.ThrowIfCancellationRequested();
                Span<byte> block = buffer.AsSpan(0, (int)Math.Min(buffer.Length, Offset(names.Size) - done));
                Data.ReadExactly(Offset(names.Offset) + done, block);
                output.Position = newNamesOffset + done;
                output.Write(block);
            }
            output.Position = newNamesOffset + Offset(names.Size);
            output.Write(".init_array\0"u8);
            sections[_stringSection] = names with { Offset = (ulong)newNamesOffset, Size = names.Size + 12 };
            sections.Add(new(nameOffset, 14, 3, address, (ulong)arrayOffset, size, 0, 0, 8, 8));
            if (sections.Count > ushort.MaxValue)
            {
                throw new InvalidDataException("ACE ELF restored section count exceeds UInt16.");
            }
            sectionTable = (output.Length + 63) & ~63L;
            output.SetLength(sectionTable + (sections.Count * 64L));
        }
        writer.Position = 40;
        writer.WriteUInt64((ulong)sectionTable);
        writer.Position = 60;
        writer.WriteUInt16((ushort)sections.Count);
        writer.Position = sectionTable;
        foreach (ElfSection section in sections)
        {
            _token.ThrowIfCancellationRequested();
            writer.WriteUInt32(section.Name);
            writer.WriteUInt32(section.Type);
            writer.WriteUInt64(section.Flags);
            writer.WriteUInt64(section.Address);
            writer.WriteUInt64(section.Offset);
            writer.WriteUInt64(section.Size);
            writer.WriteUInt32(section.Link);
            writer.WriteUInt32(section.Info);
            writer.WriteUInt64(section.Alignment);
            writer.WriteUInt64(section.EntrySize);
        }
    }
}
