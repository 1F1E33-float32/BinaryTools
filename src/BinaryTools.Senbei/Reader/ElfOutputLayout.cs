using BinaryTools.IO;

namespace BinaryTools.Senbei;

internal sealed record ElfOutputLayout(
    IReadOnlyList<ElfLoadSegment> Segments,
    ElfOutputLayout.Section[] Sections,
    ushort NameIndex,
    long PrivateOffset,
    ulong LoadEnd
)
{
    internal static ElfOutputLayout Read(BinaryData source, CancellationToken cancellationToken)
    {
        ElfInspection info = ElfInspector.Inspect(source, cancellationToken);
        if (info.LoadSegments.Count == 0 || info.Sections.Count < 2 || info.Sections[^1].Type != 0x80000000)
        {
            throw new InvalidDataException("Protected ELF must have load segments and a final private section.");
        }

        long fileEnd = 0;
        ulong loadEnd = 0;
        foreach (ElfLoadSegment segment in info.LoadSegments)
        {
            cancellationToken.ThrowIfCancellationRequested();
            fileEnd = Math.Max(fileEnd, segment.FileOffset + segment.FileSize);
            loadEnd = Math.Max(loadEnd, segment.Address + segment.MemorySize);
        }
        long privateOffset = info.Sections[^1].FileOffset;
        if (privateOffset < fileEnd || privateOffset - fileEnd != ((16 - fileEnd % 16) % 16))
        {
            throw new InvalidDataException($"ELF private section at 0x{privateOffset:X} does not follow the aligned PT_LOAD end 0x{fileEnd:X}.");
        }
        Span<byte> padding = stackalloc byte[(int)(privateOffset - fileEnd)];
        source.ReadExactly(fileEnd, padding);
        if (padding.ContainsAnyExcept((byte)0))
        {
            throw new InvalidDataException($"ELF padding at 0x{fileEnd:X} before the private section is nonzero.");
        }
        long programTable = (long)source.ReadUInt64(32);
        long programEnd = programTable + source.ReadUInt16(56) * 56L;
        if (programTable < 64 || programEnd > privateOffset)
        {
            throw new InvalidDataException("ELF program headers extend beyond the load image or overlap its file header.");
        }

        ushort nameIndex = source.ReadUInt16(62);
        Section[] sections = new Section[info.Sections.Count - 1];
        if (nameIndex == 0 || nameIndex >= sections.Length)
        {
            throw new InvalidDataException("ELF section names refer to the discarded section or an invalid index.");
        }
        long table = (long)source.ReadUInt64(40);
        Span<byte> record = stackalloc byte[64];
        for (int index = 0; index < sections.Length; index++)
        {
            cancellationToken.ThrowIfCancellationRequested();
            source.ReadExactly(table + index * 64L, record);
            ElfSection entry = info.Sections[index];
            if (entry.Type == 0x80000000)
            {
                throw new InvalidDataException("ELF contains multiple private sections.");
            }
            ulong flags = Endian.ReadUInt64(record[8..]);
            ulong alignment = Endian.ReadUInt64(record[48..]);
            if (alignment > long.MaxValue || (alignment & (alignment - 1)) != 0)
            {
                throw new InvalidDataException($"ELF section '{entry.Name}' has invalid alignment 0x{alignment:X}.");
            }
            if (entry.Type != 8 && (flags & 2) != 0 && entry.Size != 0 && entry.FileOffset + entry.Size > privateOffset)
            {
                throw new InvalidDataException($"ELF allocated section '{entry.Name}' extends beyond the file-backed load image.");
            }
            sections[index] = new(
                entry.Name,
                Endian.ReadUInt32(record),
                entry.Type,
                flags,
                entry.Address,
                entry.FileOffset,
                entry.Size,
                Endian.ReadUInt32(record[40..]),
                Endian.ReadUInt32(record[44..]),
                (long)alignment,
                Endian.ReadUInt64(record[56..])
            );
        }
        return new(info.LoadSegments, sections, nameIndex, privateOffset, loadEnd);
    }

    internal sealed record Section(
        string Name,
        uint NameIndex,
        uint Type,
        ulong Flags,
        ulong Address,
        long Offset,
        long Size,
        uint Link,
        uint Info,
        long Alignment,
        ulong EntrySize
    )
    {
        internal void Write(Span<byte> record)
        {
            Endian.WriteUInt32(record, NameIndex);
            Endian.WriteUInt32(record[4..], Type);
            Endian.WriteUInt64(record[8..], Flags);
            Endian.WriteUInt64(record[16..], Address);
            Endian.WriteUInt64(record[24..], (ulong)Offset);
            Endian.WriteUInt64(record[32..], (ulong)Size);
            Endian.WriteUInt32(record[40..], Link);
            Endian.WriteUInt32(record[44..], Info);
            Endian.WriteUInt64(record[48..], (ulong)Alignment);
            Endian.WriteUInt64(record[56..], EntrySize);
        }
    }
}
