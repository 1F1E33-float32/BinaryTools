using System.Security.Cryptography;
using BinaryTools.IO;

namespace BinaryTools.Senbei;

internal sealed record AndroidModuleCipher(uint HeaderSeed, uint Seed, byte[] Key, bool SkipAes)
{
    internal const uint ScheduleMarker = 0x000E0100;
    internal const int ScheduleLength = 0xF4;

    internal static AndroidModuleCipher Read(ReadOnlySpan<byte> image, bool embedded)
    {
        ReadOnlySpan<byte> pattern = [0x00, 0x01, 0x0E, 0x00];
        int marker = image.IndexOf(pattern);
        int required = embedded ? ScheduleLength : 0x241;
        if (marker < 8 || marker > image.Length - required || image[(marker + 1)..].IndexOf(pattern) >= 0)
        {
            throw new InvalidDataException("Android module AES schedule is missing, truncated or ambiguous.");
        }
        if (Endian.ReadUInt32(image[(marker - 4)..]) is not (0 or ScheduleLength))
        {
            throw new InvalidDataException($"Android module AES schedule at 0x{marker:X} has an invalid size.");
        }

        // The native schedule stores the final decryption round and inverse-mixed penultimate round as reversed words.
        byte[] key = new byte[32];
        ReadOnlySpan<byte> rounds = image[(marker + 4)..];
        for (int offset = 0; offset < 16; offset += 4)
        {
            uint last = Endian.ReadUInt32(rounds[(14 * 16 + offset)..], ByteOrder.BigEndian);
            Endian.WriteUInt32(key.AsSpan(offset), last);
            ReadOnlySpan<byte> column = rounds[(13 * 16 + offset)..];
            byte a = column[3];
            byte b = column[2];
            byte c = column[1];
            byte d = column[0];
            key[16 + offset] = (byte)(Double(a) ^ Double(b) ^ b ^ c ^ d);
            key[17 + offset] = (byte)(a ^ Double(b) ^ Double(c) ^ c ^ d);
            key[18 + offset] = (byte)(a ^ b ^ Double(c) ^ Double(d) ^ d);
            key[19 + offset] = (byte)(Double(a) ^ a ^ b ^ c ^ Double(d));
        }
        uint headerSeed = Endian.ReadUInt32(image[(marker - 8)..]);
        uint seed = embedded ? headerSeed : Endian.ReadUInt32(image[(marker + 0x100)..]);
        return new(headerSeed, seed, key, !embedded && image[marker + 0x240] != 0);
    }

    internal static uint Multiply(uint value)
    {
        uint result = 0;
        for (uint factor = 0x94511DD2; factor != 0; factor >>= 1)
        {
            if ((factor & 1) != 0)
            {
                result ^= value;
            }
            value = (value << 1) ^ ((value & 0x80000000) != 0 ? 0x579357EBU : 0);
        }
        return result;
    }

    internal void Transform(Span<byte> segment, bool skipAes, CancellationToken cancellationToken)
    {
        uint state = Seed;
        uint left = 0xE34EAC63;
        uint right = 0x07B48238;
        unchecked
        {
            for (int offset = 0; offset <= segment.Length - 4; offset += 4)
            {
                if ((offset & 0xFFFF) == 0)
                {
                    cancellationToken.ThrowIfCancellationRequested();
                }
                uint index = (uint)offset / 4;
                left = (state + 0x72F6FCBE + (left + 0x4F8B1BCA) * left) >> (int)(index * index & 0xF);
                right = (state - 0x71B6A98D + (right - 0x1605A81C) * right) << (int)(index & 7);
                state = left ^ right;
                Span<byte> word = segment[offset..];
                uint value = (Endian.ReadUInt32(word) + 0xB43B9BAF * (index & 0xD)) ^ (0xAF57F7FB * (index & 3));
                Endian.WriteUInt32(word, (value - state) ^ state);
            }
        }
        if (SkipAes || skipAes)
        {
            return;
        }
        using Aes aes = Aes.Create();
        aes.Key = Key;
        Span<byte> previous = stackalloc byte[16];
        previous.Clear();
        Span<byte> ciphertext = stackalloc byte[16];
        for (int offset = 0; offset <= segment.Length - 16; )
        {
            cancellationToken.ThrowIfCancellationRequested();
            int size = Math.Min(64 * 1024, (segment.Length - offset) & ~15);
            Span<byte> blocks = segment.Slice(offset, size);
            blocks[^16..].CopyTo(ciphertext);
            _ = aes.DecryptCbc(blocks, previous, blocks, PaddingMode.None);
            ciphertext.CopyTo(previous);
            offset += size;
        }
    }

    private static byte Double(byte value) => (byte)((value << 1) ^ ((value & 0x80) != 0 ? 0x1B : 0));
}
