using System.Text;
using BinaryTools.IO;

namespace BinaryTools.ACEWindows.Tests;

internal static partial class PeFixture
{
    internal static byte[] Create(bool protectedCode = false)
    {
        byte[] bytes = new byte[0x4a00 + 7];
        "MZ"u8.CopyTo(bytes);
        U32(bytes, 0x3c, 0x80);
        "PE\0\0"u8.CopyTo(bytes.AsSpan(0x80));
        U16(bytes, 0x84, 0x8664);
        U16(bytes, 0x86, 3);
        U16(bytes, 0x94, 0xf0);
        U16(bytes, 0x96, 0x22);
        U16(bytes, 0x98, 0x20b);
        U32(bytes, 0xa8, protectedCode ? 0x3000U : 0x1000U);
        U64(bytes, 0xb0, 0x140000000);
        U32(bytes, 0xb8, 0x1000);
        U32(bytes, 0xbc, 0x200);
        U32(bytes, 0xd0, 0x7000);
        U32(bytes, 0xd4, 0x400);
        U16(bytes, 0xde, 0x60);
        U32(bytes, 0x104, 16);
        Section(bytes, 0, ".text", 0x200, 0x1000, 0x200, 0x400, 0x60000020);
        Section(bytes, 1, ".idata", 0x400, 0x2000, 0x400, 0x600, 0xc0000040);
        Section(bytes, 2, ".shell", 0x4000, 0x3000, 0x4000, 0xa00, 0x60000020);
        bytes.AsSpan(0x400, 0x200).Fill(0x90);
        bytes[0x5ff] = 0xc3;
        if (protectedCode)
        {
            bytes.AsSpan(0x400, 0x200).Clear();
            CodeWrapper.CopyTo(bytes, 0x400);
            RecipeWrapper.CopyTo(bytes, 0xb00);
            for (int i = 0; i < 32; i++)
            {
                U64(bytes, 0x600 + (i * 8), 0x8000000000000000 | (uint)(i + 1));
            }
        }
        "overlay"u8.CopyTo(bytes.AsSpan(0x4a00));
        return bytes;
    }

    internal static byte[] Protector()
    {
        byte[] bytes = Create();
        bytes.AsSpan(0x400, 0x200).Clear();
        MetadataWrapper.CopyTo(bytes, 0x400);
        return bytes;
    }

    internal static byte[] Exports(string name)
    {
        byte[] bytes = Create();
        U32(bytes, 0x108, 0x2000);
        U32(bytes, 0x10c, 0x100);
        U32(bytes, 0x614, 1);
        U32(bytes, 0x618, 1);
        U32(bytes, 0x61c, 0x2040);
        U32(bytes, 0x620, 0x2044);
        U32(bytes, 0x624, 0x2048);
        U32(bytes, 0x640, 0x1000);
        U32(bytes, 0x644, 0x2060);
        Encoding.ASCII.GetBytes(name + '\0').CopyTo(bytes, 0x660);
        return bytes;
    }

    internal static void Section(byte[] bytes, int index, string name, uint virtualSize, uint address, uint rawSize, uint offset, uint flags)
    {
        int at = 0x188 + (index * 40);
        Encoding.ASCII.GetBytes(name).CopyTo(bytes, at);
        U32(bytes, at + 8, virtualSize);
        U32(bytes, at + 12, address);
        U32(bytes, at + 16, rawSize);
        U32(bytes, at + 20, offset);
        U32(bytes, at + 36, flags);
    }

    internal static void U16(byte[] bytes, int offset, ushort value) => Endian.WriteUInt16(bytes.AsSpan(offset), value);

    internal static void U32(byte[] bytes, int offset, uint value) => Endian.WriteUInt32(bytes.AsSpan(offset), value);

    internal static void U64(byte[] bytes, int offset, ulong value) => Endian.WriteUInt64(bytes.AsSpan(offset), value);
}
