using System.Text;
using BinaryTools.IO;

namespace BinaryTools.ACEAndroid.Tests;

internal static class ElfFixture
{
    internal static byte[] Create(bool initSection = true)
    {
        byte[] bytes = new byte[0x4000];
        "\u007fELF"u8.CopyTo(bytes);
        bytes[4] = 2;
        bytes[5] = 1;
        bytes[6] = 1;
        U16(bytes, 16, 3);
        U16(bytes, 18, 183);
        U32(bytes, 20, 1);
        U64(bytes, 32, 64);
        U64(bytes, 40, 0xa00);
        U16(bytes, 52, 64);
        U16(bytes, 54, 56);
        U16(bytes, 56, 4);
        U16(bytes, 58, 64);
        U16(bytes, 60, (ushort)(initSection ? 5 : 4));
        U16(bytes, 62, 3);
        Segment(bytes, 0, 1, 7, 0, 0, 0x2000);
        Segment(bytes, 1, 2, 6, 0x400, 0x400, 0x100);
        Segment(bytes, 2, 6, 4, 64, 64, 3 * 56);
        Segment(bytes, 3, 1, 7, 0x2000, 0x8000, 0x2000);
        Dynamic(bytes, [(5, 0x700), (10, 32), (6, 0x600), (4, 0x800), (12, 0x1100), (25, 0x1810), (27, 8), (0, 0)]);
        "\0!restored\0"u8.CopyTo(bytes.AsSpan(0x700));
        U32(bytes, 0x618, 1);
        bytes[0x61c] = 0x12;
        U16(bytes, 0x61e, 1);
        new byte[] { 0, 0, 0, 0, 0, 0x10, 0x20, 0x80 }.CopyTo(bytes, 0x620);
        U32(bytes, 0x800, 1);
        U32(bytes, 0x804, 2);
        "\0.text\0.dynsym\0.shstrtab\0.init_array\0"u8.CopyTo(bytes.AsSpan(0x900));
        Section(bytes, 1, 1, 1, 6, 0x1000, 0x1000, 0x100, 0);
        Section(bytes, 2, 7, 11, 2, 0x600, 0x600, 48, 24);
        Section(bytes, 3, 15, 3, 0, 0, 0x900, 37, 0);
        if (initSection)
        {
            Section(bytes, 4, 25, 14, 3, 0x1810, 0x1810, 8, 8);
        }
        for (int i = 0; i < 0x100; i++)
        {
            bytes[0x1000 + i] = (byte)(i * 3);
        }
        return bytes;
    }

    internal static byte[] Loader()
    {
        byte[] bytes = Create();
        U32(bytes, 0x618, 0);
        byte[] iv = [2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17];
        iv.CopyTo(bytes, 0x1000);
        U32(bytes, 0x2000, 0x01234567);
        return bytes;
    }

    internal static void Embedded(byte[] bytes)
    {
        Encoding.ASCII.GetBytes(".text").CopyTo(bytes, 0x2000);
        U32(bytes, 0x2010, 0x1000);
        U32(bytes, 0x2014, 0x1000);
        U32(bytes, 0x2018, 0x100);
        U32(bytes, 0x2028, 5);
        U32(bytes, 0x2030, 1);
        U32(bytes, 0x21a0, 1);
        U32(bytes, 0x21a4, 2);
        Encoding.ASCII.GetBytes("Xlp2V35+fn9+fn5/zdBKhM3QSoU=").CopyTo(bytes, 0x21c0);
        "BBMG311ENC12IAI"u8.CopyTo(bytes.AsSpan(0x2200));
        U32(bytes, 0x2210, 0x1800);
        U32(bytes, 0x2214, 2);
        for (int i = 0; i < 0x100; i++)
        {
            bytes[0x1000 + i] ^= 0xae;
        }
    }

    internal static void Descriptor(byte[] loader, byte[] module)
    {
        const int start = 0x2400;
        "bm0\0"u8.CopyTo(loader.AsSpan(start));
        "libgame.so\0"u8.CopyTo(loader.AsSpan(start + 0x10));
        U32(loader, start + 0x50, 0x1100);
        U32(loader, start + 0x54, 24);
        U32(loader, start + 0x5c, 0x4000);
        ".text\0"u8.CopyTo(loader.AsSpan(start + 0x84));
        U32(loader, start + 0x94, 0x1000);
        U32(loader, start + 0x98, 0x1000);
        U32(loader, start + 0x9c, 0x100);
        Encoding.ASCII.GetBytes("Xlp2V35+fn9+fn5/zdBKhM3QSoU=").CopyTo(loader, start + 0x224);
        "BB0G311ENC12IAI\0"u8.CopyTo(loader.AsSpan(start + 0x434));
        U32(loader, start + 0x444, 0x1800);
        U32(loader, start + 0x448, 2);
        "EE0G311ENC12IAI\0"u8.CopyTo(loader.AsSpan(start + 0x44c));
        U32(module, 0x1100, 0xa9bf7ffe);
        U32(module, 0x1110, 0xd61f0200);
        for (int i = 0; i < 0x100; i++)
        {
            module[0x1000 + i] ^= 0xae;
        }
    }

    internal static void Dynamic(byte[] bytes, (ulong Tag, ulong Value)[] entries)
    {
        bytes.AsSpan(0x400, 0x100).Clear();
        for (int i = 0; i < entries.Length; i++)
        {
            U64(bytes, 0x400 + (i * 16), entries[i].Tag);
            U64(bytes, 0x408 + (i * 16), entries[i].Value);
        }
    }

    internal static void Segment(byte[] bytes, int index, uint type, uint flags, ulong offset, ulong address, ulong size)
    {
        int at = 64 + (index * 56);
        U32(bytes, at, type);
        U32(bytes, at + 4, flags);
        U64(bytes, at + 8, offset);
        U64(bytes, at + 16, address);
        U64(bytes, at + 24, address);
        U64(bytes, at + 32, size);
        U64(bytes, at + 40, size);
        U64(bytes, at + 48, 0x1000);
    }

    internal static void Section(byte[] bytes, int index, uint name, uint type, ulong flags, ulong address, ulong offset, ulong size, ulong entrySize)
    {
        int at = 0xa00 + (index * 64);
        U32(bytes, at, name);
        U32(bytes, at + 4, type);
        U64(bytes, at + 8, flags);
        U64(bytes, at + 16, address);
        U64(bytes, at + 24, offset);
        U64(bytes, at + 32, size);
        U64(bytes, at + 48, 8);
        U64(bytes, at + 56, entrySize);
    }

    internal static void U16(byte[] bytes, int offset, ushort value) => Endian.WriteUInt16(bytes.AsSpan(offset), value);

    internal static void U32(byte[] bytes, int offset, uint value) => Endian.WriteUInt32(bytes.AsSpan(offset), value);

    internal static void U64(byte[] bytes, int offset, ulong value) => Endian.WriteUInt64(bytes.AsSpan(offset), value);
}
