using BinaryTools.IO;

namespace BinaryTools.Senbei;

internal sealed record AndroidAuxiliaryImage(BinaryData Strings, BinaryData Symbols, BinaryData Relocations, BinaryData PltRelocations)
{
    internal const int EntrySize = 24;

    internal static AndroidAuxiliaryImage Read(BinaryData data)
    {
        Span<byte> header = stackalloc byte[0x40];
        data.ReadExactly(0, header);
        uint strings = Endian.ReadUInt32(header[16..]);
        uint stringSize = Endian.ReadUInt32(header[20..]);
        uint symbols = Endian.ReadUInt32(header[24..]);
        uint symbolCount = Endian.ReadUInt32(header[28..]);
        uint relocations = Endian.ReadUInt32(header[32..]);
        uint relocationCount = Endian.ReadUInt32(header[36..]);
        uint plt = Endian.ReadUInt32(header[40..]);
        uint pltCount = Endian.ReadUInt32(header[44..]);
        long relocationEnd = relocations + (long)relocationCount * EntrySize;
        long pltEnd = plt + (long)pltCount * EntrySize;
        if (
            Endian.ReadUInt32(header[4..]) != 0
            || Endian.ReadUInt32(header[12..]) != 0
            || Endian.ReadUInt64(header[48..]) != 0
            || Endian.ReadUInt32(header[56..]) != 183
            || Endian.ReadUInt32(header[60..]) != 0
            || relocations != header.Length
            || symbolCount == 0
            || ((relocationEnd + 15) & ~15L) != plt
            || ((pltEnd + 15) & ~15L) != symbols
            || symbols + (long)symbolCount * EntrySize != strings
            || (long)strings + stringSize != data.Length
        )
        {
            throw new InvalidDataException($"Android auxiliary image at 0x{data.Offset:X} has invalid table bounds or machine.");
        }
        Span<byte> padding = stackalloc byte[EntrySize];
        CheckZero(data, relocationEnd, (int)(plt - relocationEnd), padding);
        CheckZero(data, pltEnd, (int)(symbols - pltEnd), padding);
        CheckZero(data, symbols, EntrySize, padding);

        return new(
            data.Slice(strings, stringSize),
            data.Slice(symbols, (long)symbolCount * EntrySize),
            data.Slice(relocations, relocationEnd - relocations),
            data.Slice(plt, pltEnd - plt)
        );
    }

    private static void CheckZero(BinaryData data, long offset, int length, Span<byte> buffer)
    {
        Span<byte> bytes = buffer[..length];
        data.ReadExactly(offset, bytes);
        if (bytes.ContainsAnyExcept((byte)0))
        {
            throw new InvalidDataException($"Android auxiliary image at 0x{data.Offset:X} has nonzero padding or null symbol at 0x{offset:X}.");
        }
    }
}
