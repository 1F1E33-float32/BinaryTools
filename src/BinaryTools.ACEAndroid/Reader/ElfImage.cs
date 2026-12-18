using System.Text;
using BinaryTools.IO;

namespace BinaryTools.ACEAndroid;

// Borrows Data: its BinarySourceReader must remain alive for all reads.
internal sealed partial class ElfImage
{
    internal BinaryData Data { get; }
    internal List<ElfSegment> Segments { get; } = [];
    internal List<ElfSection> Sections { get; } = [];
    private readonly List<(ulong Tag, ulong Value)> _dynamic = [];
    private readonly long _sectionTable;
    private readonly int _stringSection;
    private readonly CancellationToken _token;

    internal ElfImage(BinaryData data, CancellationToken token)
    {
        Data = data;
        _token = token;
        if (data.Length < 64 || data.ReadUInt32(0) != 0x464c457f)
        {
            throw new InvalidDataException("ACE module is missing the ELF header.");
        }
        if (data.ReadByte(4) != 2 || data.ReadByte(5) != 1 || data.ReadUInt16(18) != 183)
        {
            throw new NotSupportedException("ACE module requires a little-endian AArch64 ELF64 image.");
        }
        if (data.ReadByte(6) != 1 || data.ReadUInt32(20) != 1 || data.ReadUInt16(52) != 64 || data.ReadUInt16(54) != 56 || data.ReadUInt16(58) != 64)
        {
            throw new InvalidDataException("ACE ELF header has invalid version or table entry sizes.");
        }
        long programTable = Offset(data.ReadUInt64(32));
        _sectionTable = Offset(data.ReadUInt64(40));
        int programCount = data.ReadUInt16(56);
        int sectionCount = data.ReadUInt16(60);
        _stringSection = data.ReadUInt16(62);
        _ = data.Slice(programTable, programCount * 56L);
        _ = data.Slice(_sectionTable, sectionCount * 64L);
        if (_stringSection >= sectionCount)
        {
            throw new InvalidDataException("ACE ELF section-name table index is outside the section table.");
        }
        for (int i = 0; i < programCount; i++)
        {
            token.ThrowIfCancellationRequested();
            long at = programTable + (i * 56);
            ElfSegment segment = new(
                data.ReadUInt32(at),
                data.ReadUInt32(at + 4),
                data.ReadUInt64(at + 8),
                data.ReadUInt64(at + 16),
                data.ReadUInt64(at + 32),
                data.ReadUInt64(at + 40)
            );
            _ = data.Slice(Offset(segment.Offset), Offset(segment.FileSize));
            if (segment.Type == 1 && (segment.FileSize > segment.MemorySize || segment.MemorySize > ulong.MaxValue - segment.Address))
            {
                throw new InvalidDataException($"ACE ELF segment {i} has invalid memory bounds.");
            }
            Segments.Add(segment);
        }
        for (int i = 0; i < sectionCount; i++)
        {
            token.ThrowIfCancellationRequested();
            long at = _sectionTable + (i * 64);
            ElfSection section = new(
                data.ReadUInt32(at),
                data.ReadUInt32(at + 4),
                data.ReadUInt64(at + 8),
                data.ReadUInt64(at + 16),
                data.ReadUInt64(at + 24),
                data.ReadUInt64(at + 32),
                data.ReadUInt32(at + 40),
                data.ReadUInt32(at + 44),
                data.ReadUInt64(at + 48),
                data.ReadUInt64(at + 56)
            );
            if (section.Type != 8)
            {
                _ = data.Slice(Offset(section.Offset), Offset(section.Size));
            }
            Sections.Add(section);
        }
        ElfSegment[] dynamicSegments = [.. Segments.Where(s => s.Type == 2)];
        if (dynamicSegments.Length != 1)
        {
            throw new InvalidDataException($"ACE ELF contains {dynamicSegments.Length} PT_DYNAMIC segments; expected one.");
        }
        ElfSegment dynamic = dynamicSegments[0];
        if (dynamic.FileSize % 16 != 0)
        {
            throw new InvalidDataException("ACE ELF dynamic table contains a partial entry.");
        }
        for (ulong i = 0; i < dynamic.FileSize; i += 16)
        {
            token.ThrowIfCancellationRequested();
            long at = Offset(dynamic.Offset + i);
            ulong tag = data.ReadUInt64(at);
            _dynamic.Add((tag, data.ReadUInt64(at + 8)));
            if (tag == 0)
            {
                break;
            }
        }
        if (_dynamic.Count == 0 || _dynamic[^1].Tag != 0)
        {
            throw new InvalidDataException("ACE ELF dynamic table lacks DT_NULL.");
        }
    }

    internal static long Offset(ulong value) =>
        value <= long.MaxValue ? (long)value : throw new InvalidDataException($"ACE ELF offset 0x{value:X} exceeds the supported file range.");

    internal ulong? Dynamic(ulong tag)
    {
        foreach ((ulong key, ulong value) in _dynamic)
        {
            if (key == tag)
            {
                return value;
            }
        }
        return null;
    }

    internal ulong RequireDynamic(ulong tag) => Dynamic(tag) ?? throw new InvalidDataException($"ACE ELF is missing dynamic tag 0x{tag:X}.");

    internal List<string> NeededLibraries()
    {
        ulong stringSize = RequireDynamic(10);
        BinaryData strings = Data.Slice(Map(RequireDynamic(5), stringSize), Offset(stringSize));
        List<string> result = [];
        foreach ((ulong tag, ulong value) in _dynamic)
        {
            if (tag == 1)
            {
                if (value > uint.MaxValue)
                {
                    throw new InvalidDataException("ACE ELF DT_NEEDED string offset exceeds UInt32.");
                }
                result.Add(String(strings, (uint)value));
            }
        }
        return result;
    }

    internal bool TryMap(ulong address, ulong size, out long offset)
    {
        foreach (ElfSegment segment in Segments)
        {
            if (
                segment.Type == 1
                && address >= segment.Address
                && address - segment.Address <= segment.FileSize
                && size <= segment.FileSize - (address - segment.Address)
            )
            {
                offset = Offset(segment.Offset + (address - segment.Address));
                return true;
            }
        }
        offset = 0;
        return false;
    }

    internal long Map(ulong address, ulong size) =>
        TryMap(address, size, out long offset)
            ? offset
            : throw new InvalidDataException($"ACE ELF virtual range 0x{address:X}+0x{size:X} is not file-backed.");

    internal string SectionName(ElfSection section)
    {
        ElfSection strings = Sections[_stringSection];
        return String(Data.Slice(Offset(strings.Offset), Offset(strings.Size)), section.Name);
    }

    internal static string String(BinaryData table, uint offset)
    {
        if (offset >= table.Length)
        {
            throw new InvalidDataException($"ACE ELF string offset 0x{offset:X} exceeds its table.");
        }
        using Stream stream = table.Slice(offset, table.Length - offset).OpenRead(256);
        List<byte> bytes = [];
        for (int value = stream.ReadByte(); value >= 0 && bytes.Count <= 0x10000; value = stream.ReadByte())
        {
            if (value == 0)
            {
                return Encoding.UTF8.GetString([.. bytes]);
            }
            bytes.Add((byte)value);
        }
        throw new InvalidDataException($"ACE ELF string at 0x{offset:X} is unterminated or too long.");
    }

    internal IReadOnlyList<(long Offset, long Size)> AppendedRanges()
    {
        int count;
        if (Segments.FirstOrDefault(s => s.Type == 6) is ElfSegment table)
        {
            if (table.FileSize == 0 || table.FileSize % 56 != 0 || table.FileSize / 56 > (ulong)Segments.Count)
            {
                throw new InvalidDataException("ACE ELF PT_PHDR has an invalid original table size.");
            }
            count = (int)(table.FileSize / 56);
        }
        else
        {
            count = Segments.FindLastIndex(s => s.Type != 1) + 1;
            if (count == 0)
            {
                throw new InvalidDataException("ACE ELF original program header boundary is unavailable.");
            }
        }
        List<(long Offset, long Size)> ranges = [];
        foreach (ElfSegment segment in Segments.Skip(count).Where(s => s.Type == 1 && s.FileSize != 0).OrderBy(s => s.Offset))
        {
            long offset = Offset(segment.Offset);
            long size = Offset(segment.FileSize);
            if (ranges.Count > 0 && offset <= ranges[^1].Offset + ranges[^1].Size)
            {
                (long previous, long length) = ranges[^1];
                ranges[^1] = (previous, Math.Max(previous + length, offset + size) - previous);
            }
            else
            {
                ranges.Add((offset, size));
            }
        }
        return ranges;
    }
}
