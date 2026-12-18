using System.IO.Compression;
using System.Numerics;
using System.Security.Cryptography;
using BinaryTools.IO;

namespace BinaryTools.ACEWindows;

internal static class ConfigurationCipher
{
    private static ReadOnlySpan<byte> Key => [0x91, 0xdf, 0x36, 0x16, 0x82, 0x47, 0x4f, 0x3a, 0xbf, 0xd8, 0xee, 0x8a, 0xd6, 0xe3, 0xd5, 0x96];

    // Native sealed-container header and default VM key construction.
    private static ReadOnlySpan<byte> HeaderKey =>
        [
            0x57,
            0x48,
            0x83,
            0xec,
            0x20,
            0x49,
            0x8b,
            0xf8,
            0x8b,
            0xda,
            0x48,
            0xaa,
            0x55,
            0xaa,
            0x55,
            0xbc,
            0xde,
            0xf0,
            0x12,
            0x34,
            0x5c,
            0x24,
            0x9a,
            0xbc,
            0xde,
            0x74,
            0xff,
            0xff,
            0xeb,
            0x05,
            0xfe,
            0xdc,
            0xba,
            0x98,
            0x76,
            0x54,
            0x32,
            0x10,
            0xfe,
            0xdc,
            0x48,
            0x8b,
            0xf1,
            0x85,
            0xd2,
            0x74,
            0x0c,
            0x83,
            0xfa,
            0x03,
            0x85,
            0x62,
        ];
    internal static ReadOnlySpan<byte> DefaultKey =>
        [
            0x04,
            0x49,
            0x87,
            0x22,
            0x98,
            0x0c,
            0x4e,
            0x62,
            0x51,
            0x81,
            0xc6,
            0xdc,
            0xd3,
            0xcc,
            0xfc,
            0x58,
            0xd8,
            0x4c,
            0xc6,
            0x26,
            0x55,
            0x14,
            0xd1,
            0xdd,
            0x36,
            0x2a,
            0x2c,
            0xbb,
            0xc9,
            0x3d,
            0x22,
            0xeb,
        ];

    internal static BinaryData Decrypt(BinaryData config, CancellationToken token)
    {
        byte[] digest = config.Slice(0, 16).ReadBytes();
        uint length = config.ReadUInt32(16);
        if (length == 0 || length % 16 != 0 || length != config.Length - 20)
        {
            throw new InvalidDataException("ACE encrypted configuration length is invalid.");
        }
        byte[] bytes = config.Slice(20, length).ReadBytes();
        if (!MD5.HashData(bytes).AsSpan().SequenceEqual(digest))
        {
            throw new InvalidDataException("ACE configuration MD5 mismatch.");
        }
        using Aes aes = Aes.Create();
        aes.Key = Key.ToArray();
        for (int at = 0; at < bytes.Length; at += 16)
        {
            token.ThrowIfCancellationRequested();
            int index = at + ((at / 16) & 15);
            bytes[index] = unchecked((byte)(bytes[index] - 0x16));
        }
        aes.DecryptEcb(bytes, bytes, PaddingMode.None);
        using MemoryStream source = new(bytes, writable: false);
        using ZLibStream decoder = new(source, CompressionMode.Decompress);
        using MemoryStream output = new();
        byte[] buffer = new byte[0x4000];
        for (int read = decoder.Read(buffer); read != 0; read = decoder.Read(buffer))
        {
            token.ThrowIfCancellationRequested();
            if (output.Length + read > 64 * 1024 * 1024)
            {
                throw new InvalidDataException("ACE configuration expands beyond 64 MiB.");
            }
            output.Write(buffer, 0, read);
        }
        return BinaryData.FromBytes(output.ToArray());
    }

    internal static BinaryData OpenSealed(BinaryData container, CancellationToken token) => OpenSealed(container, DefaultKey, token);

    internal static BinaryData OpenSealed(BinaryData container, ReadOnlySpan<byte> key, CancellationToken token)
    {
        byte[] header = container.Slice(0, 88).ReadBytes();
        Rc4(header, HeaderKey);
        BinaryData data = BinaryData.FromBytes(header);
        if (data.ReadUInt64(0) != 0x0000000781f7c9d5 || data.ReadUInt32(8) != 88 || data.ReadUInt32(12) != container.Length - 88)
        {
            throw new InvalidDataException("ACE sealed configuration header or extent is invalid.");
        }
        byte[] bytes = container.Slice(88, container.Length - 88).ReadBytes();
        byte state = (byte)data.ReadUInt64(28);
        Span<byte> masks = stackalloc byte[256];
        for (int i = 0; i < masks.Length; i++)
        {
            state = unchecked((byte)((state * 45) + 1));
            masks[i] = state;
        }
        for (int i = 0; i < bytes.Length; i++)
        {
            if ((i & 0xffff) == 0)
            {
                token.ThrowIfCancellationRequested();
            }
            bytes[i] ^= masks[i & 255];
        }
        ChaCha(bytes, key, data.Slice(16, 12).ReadBytes(), token);
        return BinaryData.FromBytes(bytes);
    }

    private static void Rc4(Span<byte> bytes, ReadOnlySpan<byte> key)
    {
        Span<byte> state = stackalloc byte[256];
        for (int i = 0; i < 256; i++)
        {
            state[i] = (byte)i;
        }
        int j = 0;
        for (int i = 0; i < 256; i++)
        {
            j = (j + state[i] + key[i % key.Length]) & 255;
            (state[i], state[j]) = (state[j], state[i]);
        }
        int cursor = 0;
        j = 0;
        foreach (ref byte value in bytes)
        {
            cursor = (cursor + 1) & 255;
            j = (j + state[cursor]) & 255;
            (state[cursor], state[j]) = (state[j], state[cursor]);
            value ^= state[(state[cursor] + state[j]) & 255];
        }
    }

    internal static void ChaCha(Span<byte> data, ReadOnlySpan<byte> key, ReadOnlySpan<byte> nonce, CancellationToken token)
    {
        if (key.Length != 32 || nonce.Length != 12)
        {
            throw new InvalidDataException("ACE sealed configuration key or nonce length is invalid.");
        }
        Span<uint> state = stackalloc uint[16];
        ReadOnlySpan<byte> constant = "expand 32-byte k"u8;
        for (int i = 0; i < 4; i++)
        {
            state[i] = Endian.ReadUInt32(constant[(i * 4)..]);
        }
        for (int i = 0; i < 8; i++)
        {
            state[i + 4] = Endian.ReadUInt32(key[(i * 4)..]);
        }
        state[12] = 0;
        for (int i = 0; i < 3; i++)
        {
            state[i + 13] = Endian.ReadUInt32(nonce[(i * 4)..]);
        }
        Span<uint> work = stackalloc uint[16];
        Span<byte> stream = stackalloc byte[64];
        for (int offset = 0; offset < data.Length; offset += 64)
        {
            token.ThrowIfCancellationRequested();
            state.CopyTo(work);
            for (int round = 0; round < 10; round++)
            {
                Quarter(work, 0, 4, 8, 12);
                Quarter(work, 1, 5, 9, 13);
                Quarter(work, 2, 6, 10, 14);
                Quarter(work, 3, 7, 11, 15);
                Quarter(work, 0, 5, 10, 15);
                Quarter(work, 1, 6, 11, 12);
                Quarter(work, 2, 7, 8, 13);
                Quarter(work, 3, 4, 9, 14);
            }
            for (int i = 0; i < 16; i++)
            {
                Endian.WriteUInt32(stream[(i * 4)..], unchecked(work[i] + state[i]));
            }
            for (int i = 0; i < Math.Min(64, data.Length - offset); i++)
            {
                data[offset + i] ^= stream[i];
            }
            state[12] = unchecked(state[12] + 1);
        }
    }

    private static void Quarter(Span<uint> x, int a, int b, int c, int d)
    {
        unchecked
        {
            x[a] += x[b];
            x[d] = BitOperations.RotateLeft(x[d] ^ x[a], 16);
            x[c] += x[d];
            x[b] = BitOperations.RotateLeft(x[b] ^ x[c], 12);
            x[a] += x[b];
            x[d] = BitOperations.RotateLeft(x[d] ^ x[a], 8);
            x[c] += x[d];
            x[b] = BitOperations.RotateLeft(x[b] ^ x[c], 7);
        }
    }
}
