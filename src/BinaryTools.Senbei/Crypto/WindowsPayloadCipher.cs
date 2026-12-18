using System.Numerics;
using BinaryTools.IO;

namespace BinaryTools.Senbei;

internal static class WindowsPayloadCipher
{
    internal const int HeaderOffset = 0x1000;
    internal const int HeaderSize = 32;
    internal const uint Magic = 0x4E4E4F4B;
    internal const int MaximumImageSize = 1 << 30;
    private static readonly byte[] BytecodeKey = MakeBytecodeKey();
    private static readonly uint[] CrcTable = MakeCrcTable();

    internal static void ReadHeader(BinaryData image, Span<uint> words)
    {
        Span<byte> encoded = stackalloc byte[HeaderSize];
        image.ReadExactly(HeaderOffset, encoded);
        DecodeHeader(encoded, words);
    }

    internal static void DecodeHeader(ReadOnlySpan<byte> encoded, Span<uint> words)
    {
        uint state = Endian.ReadUInt32(encoded);
        words[0] = state;
        for (uint index = 0; index < 7; index++)
        {
            uint cell = Endian.ReadUInt32(encoded[((int)index * 4 + 4)..]);
            words[(int)index + 1] = state ^ cell;
            state = unchecked(index * index ^ (state + cell - index));
        }
    }

    internal static void DecodePrefix(BinaryData image, long source, Span<byte> output, uint seed, uint length, CancellationToken token)
    {
        // The initial key is based on the full declared prefix, even when only a bounded portion is inspected.
        int bytes = output.Length & ~3;
        image.ReadExactly(source, output[..bytes]);
        uint state = unchecked(seed + ~length);
        for (int offset = 0; offset < bytes; offset += 4)
        {
            if ((offset & 0xFFFF) == 0)
            {
                token.ThrowIfCancellationRequested();
            }
            Span<byte> word = output[offset..];
            uint index = (uint)offset / 4;
            uint cell = Endian.ReadUInt32(word);
            Endian.WriteUInt32(word, state ^ cell);
            state = unchecked(index * index ^ (state + cell + index));
        }
    }

    internal static void DecodeWords(Span<byte> data, uint key, int rotation, CancellationToken token)
    {
        for (int offset = 0; offset <= data.Length - 4; offset += 4)
        {
            if ((offset & 0xFFFF) == 0)
            {
                token.ThrowIfCancellationRequested();
            }
            Span<byte> word = data[offset..];
            uint index = (uint)offset / 4;
            uint decoded = unchecked(BitOperations.RotateRight(Endian.ReadUInt32(word) ^ key, rotation) - index);
            Endian.WriteUInt32(word, decoded);
            key = unchecked(key + index);
        }
    }

    internal static void DecodeBytes(Span<byte> data, byte seed, int shift, CancellationToken token)
    {
        unchecked
        {
            for (int index = 0; index < data.Length; index++, seed++)
            {
                if ((index & 0xFFFF) == 0)
                {
                    token.ThrowIfCancellationRequested();
                }
                byte next = (byte)(seed + 1);
                byte interim = (byte)(Rotate(data[index], shift) ^ next);
                data[index] = Rotate((byte)(Rotate(interim, shift) ^ seed), shift);
            }
        }
    }

    internal static void DecodeBytecode(Span<byte> bytes)
    {
        if (bytes.Length > BytecodeKey.Length)
        {
            throw new InvalidDataException("PE bytecode block exceeds the LFSR key length.");
        }
        for (int index = 0; index < bytes.Length; index++)
        {
            bytes[index] ^= BytecodeKey[index];
        }
    }

    internal static void DecodeName(Span<byte> data, byte key)
    {
        int end = data.IndexOf((byte)0);
        if (end < 0)
        {
            throw new InvalidDataException("PE encoded name is missing its terminator.");
        }
        unchecked
        {
            for (int index = 0; index < end; index++)
            {
                byte value = (byte)(Rotate(data[index], 4) - key);
                data[index] = value == 0 ? (byte)-key : value;
                key += 67;
            }
        }
    }

    internal static void DecodePages(Span<byte> data, uint key, int shift, CancellationToken token)
    {
        for (int offset = 0; offset <= data.Length - 16; offset += 16)
        {
            if ((offset & 0xFFFF) == 0)
            {
                token.ThrowIfCancellationRequested();
            }
            uint index = (uint)offset / 16;
            uint mixed = unchecked(BitOperations.RotateRight(key, shift) + index);
            key = unchecked(mixed + index);
            if (offset != 0)
            {
                data[offset + (int)(mixed & 15)] ^= (byte)key;
            }
        }
    }

    internal static uint AppendCrc(uint initial, ReadOnlySpan<byte> bytes)
    {
        uint crc = ~initial;
        foreach (byte value in bytes)
        {
            crc = CrcTable[(byte)(crc ^ value)] ^ (crc >> 8);
        }
        return ~crc;
    }

    internal static byte Rotate(byte value, int shift) => (byte)((value << (shift & 7)) | (value >> ((-shift) & 7)));

    private static byte[] MakeBytecodeKey()
    {
        byte[] result = new byte[256];
        int state = 1;
        for (int index = 0; index < result.Length; index++)
        {
            for (int bit = 0; bit < 8; bit++)
            {
                result[index] |= (byte)((state & 1) << bit);
                state <<= 1;
                if ((state & 0x8000) != 0)
                {
                    state ^= 0x8003;
                }
            }
        }
        return result;
    }

    private static uint[] MakeCrcTable()
    {
        uint[] table = new uint[256];
        for (uint entry = 0; entry < (uint)table.Length; entry++)
        {
            uint value = entry;
            for (int bit = 0; bit < 8; bit++)
            {
                value = (value >> 1) ^ ((value & 1) == 0 ? 0 : 0xEDB88320U);
            }
            table[entry] = value;
        }
        return table;
    }
}
