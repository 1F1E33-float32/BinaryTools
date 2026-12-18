using BinaryTools.IO;

namespace BinaryTools.Senbei;

internal static class ElfTablePlacement
{
    private const int ProgramSize = 56;

    internal static long Write(
        Stream output,
        ElfOutputLayout layout,
        IReadOnlyList<Table> tables,
        IReadOnlyDictionary<string, int> indices,
        long start,
        long limit,
        CancellationToken token
    )
    {
        HashSet<string> relocated = new(tables.Select(static table => table.Name), StringComparer.Ordinal);
        long capacity = layout.PrivateOffset;
        foreach (ElfOutputLayout.Section section in layout.Sections)
        {
            if (section.Type != 8 && section.Size != 0 && section.Offset >= start && !relocated.Contains(section.Name))
            {
                capacity = Math.Min(capacity, section.Offset);
            }
        }

        ElfLoadSegment? existing = null;
        long end = Place(tables, start, long.MaxValue);
        foreach (ElfLoadSegment segment in layout.Segments)
        {
            if (start >= segment.FileOffset && end <= segment.FileOffset + segment.FileSize)
            {
                existing = segment;
                break;
            }
        }

        long origin = start;
        long dataEnd = layout.PrivateOffset;
        ElfLoadSegment placement;
        if (end > capacity || existing is null)
        {
            (placement, origin, dataEnd) = AppendLoad(output, layout, tables, limit, token);
        }
        else
        {
            placement = existing;
        }

        ZeroRange(output, start, capacity, token);
        if (origin != start)
        {
            ZeroRange(output, origin, dataEnd, token);
        }
        long cursor = origin;
        foreach (Table table in tables)
        {
            token.ThrowIfCancellationRequested();
            cursor = Align(cursor, table.Alignment, limit);
            output.Position = cursor;
            output.Write(table.Data);
            int index = indices[table.Name];
            layout.Sections[index] = layout.Sections[index] with
            {
                Address = placement.Address + (ulong)(cursor - placement.FileOffset),
                Offset = cursor,
                Size = table.Data.Length,
            };
            cursor += table.Data.Length;
        }
        return dataEnd;
    }

    private static (ElfLoadSegment Segment, long Tables, long End) AppendLoad(
        Stream output,
        ElfOutputLayout layout,
        IReadOnlyList<Table> tables,
        long limit,
        CancellationToken token
    )
    {
        Span<byte> header = stackalloc byte[64];
        output.Position = 0;
        output.ReadExactly(header);
        ulong rawOffset = Endian.ReadUInt64(header[32..]);
        ushort count = Endian.ReadUInt16(header[56..]);
        if (rawOffset >= (ulong)layout.PrivateOffset || count is 0 or >= ushort.MaxValue - 1 || Endian.ReadUInt16(header[54..]) != ProgramSize)
        {
            throw new InvalidDataException("ELF recovery cannot append a load segment with invalid program headers.");
        }
        long offset = (long)rawOffset;
        int oldSize = count * ProgramSize;
        int newSize = oldSize + ProgramSize;
        if (oldSize > layout.PrivateOffset - offset)
        {
            throw new InvalidDataException("ELF program header table exceeds the primary image.");
        }
        byte[] programs = new byte[newSize];
        output.Position = offset;
        output.ReadExactly(programs.AsSpan(0, oldSize));
        int phdr = -1;
        int reuse = -1;
        int notes = 0;
        long alignment = 0;
        ulong lastNote = 0;
        for (int index = 0; index < oldSize; index += ProgramSize)
        {
            token.ThrowIfCancellationRequested();
            ReadOnlySpan<byte> row = programs.AsSpan(index, ProgramSize);
            uint type = Endian.ReadUInt32(row);
            if (type == 1)
            {
                ulong value = Endian.ReadUInt64(row[48..]);
                if (value > long.MaxValue || (value & (value - 1)) != 0)
                {
                    throw new InvalidDataException("ELF load alignment is out of range or is not a power of two.");
                }
                alignment = Math.Max(alignment, (long)value);
            }
            else if (type == 6)
            {
                if (phdr >= 0)
                {
                    throw new InvalidDataException("ELF program table has multiple PT_PHDR entries.");
                }
                phdr = index;
            }
            else if (type == 4)
            {
                notes++;
                ulong noteOffset = Endian.ReadUInt64(row[8..]);
                ulong noteSize = Endian.ReadUInt64(row[32..]);
                if (noteOffset < lastNote || noteOffset > (ulong)layout.PrivateOffset || noteSize > (ulong)layout.PrivateOffset - noteOffset)
                {
                    continue;
                }
                foreach (ElfLoadSegment segment in layout.Segments)
                {
                    if (noteOffset >= (ulong)segment.FileOffset && noteOffset + noteSize <= (ulong)(segment.FileOffset + segment.FileSize))
                    {
                        lastNote = noteOffset;
                        reuse = index;
                        break;
                    }
                }
            }
        }
        if (alignment == 0)
        {
            throw new InvalidDataException("ELF load alignment is zero.");
        }
        long firstSection = layout.PrivateOffset;
        foreach (ElfOutputLayout.Section section in layout.Sections)
        {
            if (section.Type != 8 && section.Size != 0)
            {
                firstSection = Math.Min(firstSection, section.Offset);
            }
        }
        long fileStart = Align(layout.PrivateOffset, alignment, limit);
        ulong virtualStart = (ulong)Align((long)layout.LoadEnd, alignment, long.MaxValue);
        int reserved = offset + newSize <= firstSection ? 0 : newSize;
        long firstTable = fileStart + reserved;
        long end = Place(tables, firstTable, limit);
        long size = end - fileStart;
        int load = oldSize;
        if (reserved != 0)
        {
            if (notes >= 2 && reuse >= 0)
            {
                load = reuse;
                newSize = oldSize;
                phdr = -1;
            }
            else if (phdr >= 0)
            {
                offset = fileStart;
                Span<byte> descriptor = programs.AsSpan(phdr, ProgramSize);
                Endian.WriteUInt64(descriptor[8..], (ulong)fileStart);
                Endian.WriteUInt64(descriptor[16..], virtualStart);
                Endian.WriteUInt64(descriptor[24..], virtualStart);
                Endian.WriteUInt64(header[32..], (ulong)fileStart);
            }
            else
            {
                throw new InvalidDataException("ELF program headers cannot be extended without a PT_PHDR or redundant PT_NOTE.");
            }
        }
        if (phdr >= 0)
        {
            Span<byte> descriptor = programs.AsSpan(phdr, ProgramSize);
            Endian.WriteUInt64(descriptor[32..], (ulong)newSize);
            Endian.WriteUInt64(descriptor[40..], (ulong)newSize);
        }
        Span<byte> segmentHeader = programs.AsSpan(load, ProgramSize);
        Endian.WriteUInt32(segmentHeader, 1);
        Endian.WriteUInt32(segmentHeader[4..], 4);
        Endian.WriteUInt64(segmentHeader[8..], (ulong)fileStart);
        Endian.WriteUInt64(segmentHeader[16..], virtualStart);
        Endian.WriteUInt64(segmentHeader[24..], virtualStart);
        Endian.WriteUInt64(segmentHeader[32..], (ulong)size);
        Endian.WriteUInt64(segmentHeader[40..], (ulong)size);
        Endian.WriteUInt64(segmentHeader[48..], (ulong)alignment);
        Endian.WriteUInt16(header[56..], (ushort)(newSize / ProgramSize));
        output.SetLength(end);
        ZeroRange(output, layout.PrivateOffset, firstTable, token);
        output.Position = offset;
        output.Write(programs.AsSpan(0, newSize));
        output.Position = 0;
        output.Write(header);
        return (new ElfLoadSegment(virtualStart, fileStart, size, (ulong)size, 4), firstTable, end);
    }

    private static long Place(IReadOnlyList<Table> tables, long start, long limit)
    {
        long cursor = start;
        foreach (Table table in tables)
        {
            cursor = Align(cursor, table.Alignment, limit);
            if (table.Data.LongLength > limit - cursor)
            {
                throw new InvalidDataException($"ELF table '{table.Name}' would exceed the output size limit.");
            }
            cursor += table.Data.LongLength;
        }
        return cursor;
    }

    private static long Align(long offset, long alignment, long limit)
    {
        long padding = (alignment - offset % alignment) % alignment;
        if (offset < 0 || padding > limit - offset)
        {
            throw new InvalidDataException("ELF table alignment exceeds the output size limit.");
        }
        return offset + padding;
    }

    private static void ZeroRange(Stream output, long start, long end, CancellationToken token)
    {
        Span<byte> zeroes = stackalloc byte[1024];
        zeroes.Clear();
        output.Position = start;
        while (output.Position < end)
        {
            token.ThrowIfCancellationRequested();
            output.Write(zeroes[..(int)Math.Min(zeroes.Length, end - output.Position)]);
        }
    }

    internal sealed record Table(string Name, byte[] Data, int Alignment);
}
