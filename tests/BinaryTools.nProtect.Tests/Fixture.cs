using System.Buffers.Binary;
using System.Security.Cryptography;

namespace BinaryTools.NProtect.Tests;

internal static class Fixture
{
    internal static LibraryInfo EmptyInfo => new(false, new(0, 0), new(0, 0), new(0, 0), new(0, 0), new(0, 0), 0, [], 0, 0);

    internal static void W16(byte[] data, int offset, ushort value) => BinaryPrimitives.WriteUInt16LittleEndian(data.AsSpan(offset), value);

    internal static void W32(byte[] data, int offset, uint value) => BinaryPrimitives.WriteUInt32LittleEndian(data.AsSpan(offset), value);

    internal static void W64(byte[] data, int offset, ulong value) => BinaryPrimitives.WriteUInt64LittleEndian(data.AsSpan(offset), value);

    internal static byte[] Metadata(byte[] plain, bool compressed)
    {
        byte[] key = [1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16];
        byte[] rawPacked = compressed ? Literals(plain) : plain;
        int packedLength = rawPacked.Length;
        byte[] packed = [.. rawPacked];
        Array.Resize(ref packed, (packed.Length + 15) & ~15);
        byte[] input = new byte[31 + packed.Length];
        "AEI"u8.CopyTo(input);
        W32(input, 3, (uint)plain.Length);
        W32(input, 7, (uint)packed.Length);
        W32(input, 11, compressed ? (uint)packedLength : 0);
        byte[] wrapper = [0xB5, 0xC8, 0xC2, 0xCB, 0x9A, 0xA6, 0xF6, 0xE6, 0x8D, 0xCC, 0xD1, 0x79, 0xE1, 0x7B, 0x91, 0xA8];
        Encrypt(key, wrapper).CopyTo(input, 15);
        Encrypt(packed, key).CopyTo(input, 31);
        return input;
    }

    internal static byte[] Library(int contextSize)
    {
        int contextAt = 0x900;
        byte[] input = new byte[contextAt + contextSize + 25];
        "\u007fELF\x02\x01\x01"u8.CopyTo(input);
        W16(input, 16, 3);
        W16(input, 18, 183);
        W32(input, 20, 1);
        W64(input, 32, 64);
        W16(input, 52, 64);
        W16(input, 54, 56);
        W16(input, 56, 2);
        Program(input, 64, 1, 5, 0, 0x500, 0x1000);
        Program(input, 120, 2, 6, 0x300, 0x140, 0x140);
        W32(input, 0x100, 0x90000008);
        W32(input, 0x104, 0xF9400000U | (0x450U / 8) << 10 | 8U << 5 | 8);
        W32(input, 0x108, 0xF9400102);
        W32(input, 0x10C, 0xD65F03C0);
        W64(input, 0x480, 0xA0001765);
        byte[] context = new byte[contextSize];
        W64(context, 0x28, 0x300);
        W64(context, 0x30, 0x100);
        byte[] relative = new byte[24];
        W64(relative, 0, 0x450);
        W64(relative, 8, 0x403);
        W64(relative, 16, 0x480);
        (int TargetField, int SourceField, int SizeField, int PackedField, int Target, byte[] Data)[] records =
        [
            (0x68, 0x70, 0x78, 0x7C, 0x180, new byte[24]),
            (0x50, 0x58, 0x60, 0x64, 0x1A0, [0]),
            (0xA0, 0xA8, 0xB0, 0xB4, 0x1C0, relative),
            (0xB8, 0xC0, 0xC8, 0xCC, 0x1E0, new byte[24]),
        ];
        int source = 0x600;
        foreach ((int targetField, int sourceField, int sizeField, int packedField, int target, byte[] plain) in records)
        {
            byte[] packed = Literals(plain);
            Array.Resize(ref packed, (packed.Length + 15) & ~15);
            Encrypt(packed, new byte[16]).CopyTo(input, source);
            W64(context, targetField, (ulong)target);
            W64(context, sourceField, (ulong)source);
            W32(context, sizeField, (uint)plain.Length);
            W32(context, packedField, (uint)packed.Length);
            source += packed.Length;
        }
        Encrypt(context, new byte[16]).CopyTo(input, contextAt);
        W32(input, input.Length - 24, 1);
        LibraryContext.Marker.CopyTo(input.AsSpan(input.Length - 20));
        return input;
    }

    internal static ulong Dynamic(byte[] image, ulong tag)
    {
        for (int offset = 0x300; offset < 0x440; offset += 16)
        {
            if (BinaryPrimitives.ReadUInt64LittleEndian(image.AsSpan(offset)) == tag)
            {
                return BinaryPrimitives.ReadUInt64LittleEndian(image.AsSpan(offset + 8));
            }
        }
        throw new InvalidDataException("Missing synthetic dynamic tag.");
    }

    private static void Program(byte[] image, int offset, uint kind, uint flags, int address, int fileSize, int memorySize)
    {
        W32(image, offset, kind);
        W32(image, offset + 4, flags);
        W64(image, offset + 8, (ulong)address);
        W64(image, offset + 16, (ulong)address);
        W64(image, offset + 24, (ulong)address);
        W64(image, offset + 32, (ulong)fileSize);
        W64(image, offset + 40, (ulong)memorySize);
        W64(image, offset + 48, 0x1000);
    }

    private static byte[] Literals(byte[] plain)
    {
        List<byte> result = [(byte)(Math.Min(15, plain.Length) << 4)];
        if (plain.Length >= 15)
        {
            int extra = plain.Length - 15;
            while (extra >= 255)
            {
                result.Add(255);
                extra -= 255;
            }
            result.Add((byte)extra);
        }
        result.AddRange(plain);
        return [.. result];
    }

    private static byte[] Encrypt(byte[] plain, byte[] key)
    {
        using Aes aes = Aes.Create();
        aes.Key = key;
        return aes.EncryptEcb(plain, PaddingMode.None);
    }

    internal static (byte[] Image, int Target, byte[] Plain) Catalog(int shift, bool descriptor)
    {
        byte[] image = new byte[0x2000 + shift];
        int catalog = (descriptor ? 0xA00 : 0x80) + shift;
        int stride = descriptor ? 32 : 24;
        int key = 0x1200 + shift;
        int target = 0x1300 + shift;
        byte[] plain = [.. Enumerable.Range(0, 64).Select(static index => (byte)(index * 3))];
        byte[] keyBytes = [.. Enumerable.Range(1, descriptor ? 16 : 32).Select(static index => (byte)index)];
        keyBytes.CopyTo(image, key);
        for (int index = 0; index < 64; index++)
        {
            image[target + index] = (byte)(plain[index] ^ keyBytes[index % keyBytes.Length]);
        }
        for (int index = 0; index < 2; index++)
        {
            int start = index == 0 ? key : target;
            W64(image, catalog + index * stride, (ulong)start);
            W64(image, catalog + index * stride + 8, (ulong)(start + 64));
            W64(image, catalog + index * stride + 16, 64);
        }
        if (!descriptor)
        {
            uint[] words =
            [
                Load(22, 19, 24),
                Load(25, 19, 40),
                Mov(2, 32),
                Mov(3, 73),
                Load(1, 19, 0),
                Call(0x214 + shift, 0x500 + shift),
                0xAA0003E1U | 22U << 16,
                0xAA0003E2U | 22U << 16,
                0x927CEC03U | 25U << 5,
                Call(0x224 + shift, 0x540 + shift),
            ];
            WriteWords(image, 0x200 + shift, words);
        }
        else
        {
            int owner = 0x200 + shift;
            int bootstrap = 0x1000 + shift;
            int description = 0x700 + shift;
            int cipherSource = 0x800 + shift;
            W64(image, 0x100 + shift, 12);
            W64(image, 0x108 + shift, (ulong)owner);
            W64(image, description, (ulong)owner);
            W64(image, description + 8, 0x200);
            W64(image, description + 16, 0x200);
            W64(image, description + 24, (ulong)bootstrap);
            W64(image, description + 32, 0x200);
            W64(image, description + 40, 0x104);
            W64(image, 0x600 + shift, (ulong)description);
            W64(image, 0x608 + shift, (ulong)cipherSource);
            W64(image, 0x620 + shift, (ulong)(0x900 + shift));
            WriteWords(image, owner, [Page(owner, shift, 8), Load(9, 8, 0x600), Load(10, 8, 0x608)]);
            byte[] prefix = new byte[0x100];
            uint[] words =
            [
                0xA9BC7BFD,
                0xA9016FFC,
                0xA90267FA,
                Page(bootstrap + 12, shift, 8),
                Load(9, 8, 0x620),
                Load(9, 9, 0),
                Load(22, 9, 32),
                Load(23, 9, 48),
                0xB4000000U | 3U << 5,
                0x910003E9,
                0x14000009,
                Load(24, 9, 0),
                Mov(10, 16),
                0xB9000000U | 17U << 10 | 25U << 5 | 10,
                0xF9000000U | 8U << 10 | 31U << 5 | 24,
                Load(26, 31, 64),
                Call(bootstrap + 64, bootstrap + 0x80),
                0xD65F03C0,
            ];
            WriteWords(prefix, 0, words);
            WriteWords(prefix, 0x80, [0x38606800U | 12U << 16 | 26U << 5 | 11, 0x38206800U | 12U << 16 | 25U << 5 | 11, 0xD65F03C0]);
            byte[] bootstrapKey = [.. Enumerable.Range(32, 16).Select(static value => (byte)value)];
            bootstrapKey.CopyTo(image, bootstrap);
            Encrypt(prefix, bootstrapKey).CopyTo(image, cipherSource);
        }
        return (image, target, plain);
    }

    private static uint Page(int source, int target, uint register)
    {
        int delta = ((target & ~4095) - (source & ~4095)) >> 12;
        uint immediate = (uint)delta & 0x1FFFFF;
        return 0x90000000 | (immediate & 3) << 29 | (immediate >> 2) << 5 | register;
    }

    private static uint Load(uint register, uint pointer, uint offset) => 0xF9400000 | (offset / 8) << 10 | pointer << 5 | register;

    private static uint Mov(uint register, uint value) => 0x52800000 | value << 5 | register;

    private static uint Call(int source, int target) => 0x94000000 | (uint)((target - source) / 4) & 0x3FFFFFF;

    private static void WriteWords(byte[] image, int offset, uint[] words)
    {
        for (int index = 0; index < words.Length; index++)
        {
            W32(image, offset + index * 4, words[index]);
        }
    }
}
