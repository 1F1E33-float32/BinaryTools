using System.Security.Cryptography;
using System.Text;
using BinaryTools.IO;

namespace BinaryTools.ACEAndroid;

internal static class RegionCipher
{
    internal static ReadOnlySpan<byte> Iv => [2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17];

    internal static byte XorByte(uint seed) => (byte)(seed >> 16) is byte value && value != 0 ? value : (byte)0x87;

    // The native key registry renders the seed twice as lowercase hexadecimal.
    internal static void DecryptAes(Span<byte> data, uint seed)
    {
        if (data.Length != 0x4000)
        {
            throw new InvalidDataException("ACE AES window must contain 0x4000 bytes.");
        }
        using Aes aes = Aes.Create();
        aes.Key = Encoding.ASCII.GetBytes($"{seed:x8}{seed:x8}");
        for (int offset = 0; offset < data.Length; offset += 0x800)
        {
            Span<byte> chunk = data.Slice(offset, 0x800);
            aes.DecryptCbc(chunk, Iv, chunk, PaddingMode.None);
        }
    }

    internal static void Xor(Span<byte> data, byte value)
    {
        foreach (ref byte item in data)
        {
            item ^= value;
        }
    }

    internal static void Transform(
        BinaryData source,
        Stream output,
        long offset,
        long size,
        ulong address,
        uint seed,
        uint mode,
        uint? permutation,
        CancellationToken token
    )
    {
        _ = source.Slice(offset, size);
        if (mode > 2)
        {
            throw new NotSupportedException($"ACE region at 0x{offset:X} uses unsupported mode {mode}.");
        }
        byte xor = XorByte(seed);
        if (size < 0x100000)
        {
            XorRange(source, output, offset, size, xor, token);
            return;
        }
        long skip = 0x2000 - (long)(address & 0xfff);
        offset += skip;
        size -= skip;
        if (mode == 0)
        {
            XorRange(source, output, offset, size, xor, token);
            return;
        }
        byte[] aes = source.Slice(offset, 0x4000).ReadBytes();
        DecryptAes(aes, seed);
        output.Position = offset;
        output.Write(aes);
        if (mode == 2)
        {
            XorRange(source, output, offset + 0x4000, size - 0x4000, xor, token);
        }
        else
        {
            Sparse(source, output, offset + 0x10000, size - 0x10000, xor, permutation, token);
        }
    }

    internal static void XorRange(BinaryData source, Stream output, long offset, long size, byte xor, CancellationToken token)
    {
        byte[] buffer = new byte[(int)Math.Min(size, 0x10000)];
        for (long done = 0; done < size; done += buffer.Length)
        {
            token.ThrowIfCancellationRequested();
            Span<byte> chunk = buffer.AsSpan(0, (int)Math.Min(buffer.Length, size - done));
            source.ReadExactly(offset + done, chunk);
            Xor(chunk, xor);
            output.Position = offset + done;
            output.Write(chunk);
        }
    }

    internal static void Sparse(BinaryData source, Stream output, long offset, long size, byte xor, uint? permutation, CancellationToken token)
    {
        if (permutation is uint value && !IsPermutation(value))
        {
            throw new InvalidDataException($"ACE sparse permutation 0x{value:X8} must contain each nibble from 0 to 7.");
        }
        long units = size / 0x10000;
        byte[] group = new byte[8 * 0x4000];
        for (long first = 0; first < units; first += 8)
        {
            token.ThrowIfCancellationRequested();
            int count = (int)Math.Min(8, units - first);
            for (int i = 0; i < count; i++)
            {
                Span<byte> block = group.AsSpan(i * 0x4000, 0x4000);
                source.ReadExactly(offset + ((first + i) * 0x10000), block);
                Xor(block, xor);
            }
            for (int i = 0; i < count; i++)
            {
                int destination = count == 8 && permutation is uint order ? (int)((order >> ((7 - i) * 4)) & 15) : i;
                output.Position = offset + ((first + destination) * 0x10000);
                output.Write(group.AsSpan(i * 0x4000, 0x4000));
            }
        }
        XorRange(source, output, offset + (units * 0x10000), size % 0x10000, xor, token);
    }

    internal static bool IsPermutation(uint value)
    {
        int bits = 0;
        for (int i = 0; i < 8; i++)
        {
            int nibble = (int)((value >> (i * 4)) & 15);
            if (nibble > 7 || (bits & (1 << nibble)) != 0)
            {
                return false;
            }
            bits |= 1 << nibble;
        }
        return true;
    }
}
