using System.Security.Cryptography;
using K4os.Compression.LZ4;

namespace BinaryTools.NProtect;

internal static class BlockCipher
{
    internal static byte[] Aes(ReadOnlySpan<byte> source, ReadOnlySpan<byte> key, CancellationToken token)
    {
        if (key.Length != 16 || source.Length % 16 != 0)
        {
            throw new InvalidDataException("Invalid AES-128 key or ECB block length.");
        }
        byte[] output = new byte[source.Length];
        using System.Security.Cryptography.Aes aes = System.Security.Cryptography.Aes.Create();
        aes.Key = key.ToArray();
        for (int offset = 0; offset < source.Length; offset += 65536)
        {
            token.ThrowIfCancellationRequested();
            int size = Math.Min(65536, source.Length - offset);
            aes.DecryptEcb(source.Slice(offset, size), output.AsSpan(offset, size), PaddingMode.None);
        }
        return output;
    }

    internal static void Xor(Span<byte> data, ReadOnlySpan<byte> key, CancellationToken token)
    {
        if (key.Length == 0)
        {
            throw new InvalidDataException("XOR key must not be empty.");
        }
        for (int offset = 0; offset < data.Length; offset++)
        {
            if ((offset & 65535) == 0)
            {
                token.ThrowIfCancellationRequested();
            }
            data[offset] ^= key[offset % key.Length];
        }
    }

    // The protected tables pad an LZ4 block to an AES boundary. Locate its consumed
    // bytes from the declared decoded size before handing it to the shared decoder.
    internal static byte[] Lz4(ReadOnlySpan<byte> source, int size, CancellationToken token)
    {
        int cursor = 0;
        int decoded = 0;
        while (decoded < size)
        {
            token.ThrowIfCancellationRequested();
            byte command = ReadByte(source, ref cursor);
            int literals = Length(source, ref cursor, command >> 4);
            cursor = BinaryImage.End(cursor, literals);
            decoded = BinaryImage.End(decoded, literals);
            if (cursor > source.Length || decoded > size)
            {
                throw new InvalidDataException("LZ4 literal range exceeds its block.");
            }
            if (decoded == size)
            {
                break;
            }
            int distance = ReadByte(source, ref cursor) | (ReadByte(source, ref cursor) << 8);
            if (distance == 0 || distance > decoded)
            {
                throw new InvalidDataException("LZ4 match references bytes outside its decoded prefix.");
            }
            decoded = BinaryImage.End(decoded, BinaryImage.End(Length(source, ref cursor, command & 15), 4));
            if (decoded > size)
            {
                throw new InvalidDataException("LZ4 match exceeds the declared decoded length.");
            }
        }
        ArgumentOutOfRangeException.ThrowIfNegative(size);
        byte[] result = new byte[size];
        int written = LZ4Codec.Decode(source[..cursor], result);
        if (written != size)
        {
            throw new InvalidDataException($"LZ4 produced {written} bytes; expected {size}.");
        }
        token.ThrowIfCancellationRequested();
        return result;
    }

    private static int Length(ReadOnlySpan<byte> source, ref int cursor, int value)
    {
        if (value == 15)
        {
            byte extra;
            do
            {
                extra = ReadByte(source, ref cursor);
                value = BinaryImage.End(value, extra);
            } while (extra == 255);
        }
        return value;
    }

    private static byte ReadByte(ReadOnlySpan<byte> source, ref int cursor)
    {
        if (cursor >= source.Length)
        {
            throw new InvalidDataException("Truncated LZ4 block.");
        }
        return source[cursor++];
    }
}
