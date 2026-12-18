using BinaryTools.IO;

namespace BinaryTools.Senbei;

internal static class AndroidRecordReader
{
    private const int RecordSize = 0x5C;

    internal static IReadOnlyList<Record> Read(BinaryData stream, uint id, CancellationToken cancellationToken)
    {
        if (stream.Length < 8)
        {
            throw new InvalidDataException($"Android module stream 0x{id:X2} has a truncated header.");
        }
        uint state;
        unchecked
        {
            uint key = id * 0x9D323CD7;
            uint value = (key >> (int)(id & 7)) + 0x5E727D74 + (key << (int)(id & 0xB)) + 0xF71E3005;
            uint second = AndroidModuleCipher.Multiply(stream.ReadUInt32(4) + stream.ReadUInt32(0)) ^ (0xEBE81DBAU * 5 + value);
            state = second + value;
        }

        List<Record> records = [];
        long firstPayload = stream.Length;
        Span<byte> encoded = stackalloc byte[RecordSize];
        Span<uint> words = stackalloc uint[9];
        for (int index = 0; index < 256; index++)
        {
            cancellationToken.ThrowIfCancellationRequested();
            int start = 8 + index * RecordSize;
            int end = start + RecordSize;
            if (end > firstPayload)
            {
                throw new InvalidDataException($"Android stream 0x{id:X2} descriptor {index} crosses its payload boundary at 0x{firstPayload:X}.");
            }
            stream.ReadExactly(start, encoded);
            Decode(encoded, index, state, words);
            uint command = words[0];
            if (words[6] != 0 && words[6] != command)
            {
                throw new InvalidDataException($"Android stream 0x{id:X2} descriptor {index} has inconsistent command identifiers.");
            }
            Record record = new(command, (words[1] & 2) != 0, words[2], words[3], words[4], words[5], words[7], words[8]);
            firstPayload = UpdateBoundary(record.ImageOffset, record.ImageSize, firstPayload, stream.Length, end, id, index);
            firstPayload = UpdateBoundary(record.MetadataOffset, record.MetadataSize, firstPayload, stream.Length, end, id, index);
            records.Add(record);
            if (end == firstPayload)
            {
                return records;
            }
        }
        throw new InvalidDataException($"Android stream 0x{id:X2} has no payload boundary within 256 descriptors.");
    }

    private static long UpdateBoundary(uint offset, uint size, long boundary, long length, int end, uint id, int index)
    {
        if (size == 0)
        {
            return boundary;
        }
        if (offset < end || offset >= length)
        {
            throw new InvalidDataException($"Android stream 0x{id:X2} descriptor {index} has an invalid payload offset 0x{offset:X}.");
        }
        return Math.Min(boundary, offset);
    }

    private static void Decode(ReadOnlySpan<byte> encoded, int index, uint state, Span<uint> words)
    {
        unchecked
        {
            uint product = (state + 0x96F60B71) * state;
            uint mask = product << ((index + 1) & 3);
            uint mix = state * 0x06A55BCC + product;
            uint accumulator = 0x79934CF6;
            uint feedback = 0xF02F7685;
            for (int word = 0; word < words.Length; word++)
            {
                feedback *= feedback;
                uint cipher = Endian.ReadUInt32(encoded[(word * 4)..]);
                uint value = AndroidModuleCipher.Multiply(cipher ^ (feedback >> 3)) ^ mask;
                words[word] = value + accumulator + state - (mix >> ((word * 4 + 3) & 5));
                accumulator += 0xE64D33D8;
                feedback = cipher;
            }
        }
    }

    internal readonly record struct Record(
        uint Command,
        bool Direct,
        uint ImageOffset,
        uint ImageSize,
        uint MetadataOffset,
        uint MetadataSize,
        uint EntryPoint,
        uint Initializer
    );
}
