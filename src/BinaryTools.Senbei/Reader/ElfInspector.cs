using System.Text;
using BinaryTools.IO;

namespace BinaryTools.Senbei;

/// <summary>Reads ELF64 AArch64 image headers and file-backed ranges without loading the image.</summary>
public static class ElfInspector
{
    /// <summary>Checks load segment mappings, dynamic tables, relocations and callback addresses in a restored Android ELF.</summary>
    public static BinaryIntegrityReport CheckIntegrity(BinaryData data, CancellationToken cancellationToken = default) =>
        ElfIntegrityReader.Check(data, cancellationToken);

    /// <summary>Reads an Android-compatible little-endian AArch64 shared library.</summary>
    public static ElfInspection Inspect(BinaryData data, CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();
        if (data.Length < 64 || data.ReadUInt32(0) != 0x464C457F)
        {
            throw new InvalidDataException("ELF64 signature or file header is missing.");
        }
        if (data.ReadByte(4) != 2 || data.ReadByte(5) != 1 || data.ReadUInt16(18) != 183 || data.ReadUInt16(16) != 3)
        {
            throw new NotSupportedException("Expected a little-endian ELF64 AArch64 shared library.");
        }
        if (data.ReadByte(6) != 1 || data.ReadUInt32(20) != 1 || data.ReadUInt16(52) != 64)
        {
            throw new InvalidDataException("ELF64 file header has an invalid version or size.");
        }

        ulong entry = data.ReadUInt64(24);
        ulong programOffset = data.ReadUInt64(32);
        ulong sectionOffset = data.ReadUInt64(40);
        ushort programStride = data.ReadUInt16(54);
        ushort programCount = data.ReadUInt16(56);
        ushort sectionStride = data.ReadUInt16(58);
        ushort sectionCount = data.ReadUInt16(60);
        ushort nameIndex = data.ReadUInt16(62);
        if (programCount == ushort.MaxValue || nameIndex == ushort.MaxValue || (sectionCount == 0 && sectionOffset != 0))
        {
            throw new NotSupportedException("ELF64 extended program, section or name-table numbering is unsupported.");
        }
        if ((programCount != 0 && programStride != 56) || (sectionCount != 0 && sectionStride != 64))
        {
            throw new InvalidDataException("ELF64 program or section header stride is invalid.");
        }
        BinaryData programs = Slice(data, programOffset, (ulong)programCount * programStride, "program header table");
        BinaryData sections = Slice(data, sectionOffset, (ulong)sectionCount * sectionStride, "section header table");
        BinaryData? names = null;
        if (nameIndex != 0)
        {
            if (nameIndex >= sectionCount || sections.ReadUInt32(nameIndex * 64L + 4) != 3)
            {
                throw new InvalidDataException($"ELF64 section-name string table index {nameIndex} is invalid.");
            }
            names = Slice(data, sections.ReadUInt64(nameIndex * 64L + 24), sections.ReadUInt64(nameIndex * 64L + 32), "section names");
        }

        List<ElfLoadSegment> loads = [];
        Span<byte> record = stackalloc byte[64];
        for (int index = 0; index < programCount; index++)
        {
            cancellationToken.ThrowIfCancellationRequested();
            programs.ReadExactly(index * 56L, record[..56]);
            if (Endian.ReadUInt32(record) != 1)
            {
                continue;
            }
            ulong offset = Endian.ReadUInt64(record[8..]);
            ulong address = Endian.ReadUInt64(record[16..]);
            ulong size = Endian.ReadUInt64(record[32..]);
            ulong memorySize = Endian.ReadUInt64(record[40..]);
            if (size > memorySize || address > ulong.MaxValue - memorySize)
            {
                throw new InvalidDataException($"ELF64 load segment {index} has an invalid virtual range.");
            }
            _ = Slice(data, offset, size, $"load segment {index}");
            loads.Add(new(address, (long)offset, (long)size, memorySize, Endian.ReadUInt32(record[4..])));
        }

        ElfSection[] entries = new ElfSection[sectionCount];
        for (int index = 0; index < entries.Length; index++)
        {
            cancellationToken.ThrowIfCancellationRequested();
            sections.ReadExactly(index * 64L, record);
            uint type = Endian.ReadUInt32(record[4..]);
            ulong offset = Endian.ReadUInt64(record[24..]);
            ulong size = Endian.ReadUInt64(record[32..]);
            string name = names is not null ? ReadName(names, Endian.ReadUInt32(record), cancellationToken) : string.Empty;
            if (type == 8)
            {
                if (offset > long.MaxValue || size > long.MaxValue)
                {
                    throw new InvalidDataException($"ELF64 unbacked section {index} ({name}) exceeds signed offset bounds.");
                }
            }
            else
            {
                _ = Slice(data, offset, size, $"section {index} ({name})");
            }
            entries[index] = new(name, type, Endian.ReadUInt64(record[16..]), (long)offset, (long)size);
        }
        return new(entry, loads.AsReadOnly(), Array.AsReadOnly(entries));
    }

    private static BinaryData Slice(BinaryData data, ulong offset, ulong size, string label)
    {
        if (offset > (ulong)data.Length || size > (ulong)data.Length - offset)
        {
            throw new InvalidDataException($"ELF64 {label} exceeds file bounds at 0x{offset:X} with length 0x{size:X}.");
        }
        return data.Slice((long)offset, (long)size);
    }

    private static string ReadName(BinaryData names, uint start, CancellationToken cancellationToken)
    {
        if (start == 0)
        {
            return string.Empty;
        }
        if (start >= names.Length)
        {
            throw new InvalidDataException($"ELF64 section name offset 0x{start:X} exceeds the string table.");
        }
        StringBuilder name = new();
        Span<byte> chunk = stackalloc byte[128];
        for (long offset = start; offset < names.Length; offset += chunk.Length)
        {
            cancellationToken.ThrowIfCancellationRequested();
            ReadOnlySpan<byte> bytes = chunk[..(int)Math.Min(chunk.Length, names.Length - offset)];
            names.ReadExactly(offset, chunk[..bytes.Length]);
            int end = bytes.IndexOf((byte)0);
            name.Append(Encoding.Latin1.GetString(end < 0 ? bytes : bytes[..end]));
            if (end >= 0)
            {
                return name.ToString();
            }
        }
        throw new InvalidDataException($"ELF64 section name at 0x{start:X} has no terminator.");
    }
}
