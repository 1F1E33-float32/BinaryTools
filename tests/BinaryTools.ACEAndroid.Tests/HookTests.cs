using System.Text;
using BinaryTools.ACEAndroid;
using BinaryTools.IO;
using Xunit;

namespace BinaryTools.ACEAndroid.Tests;

public sealed class HookTests
{
    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public void RestoresExportThroughInstallerOrValidatedFallback(bool fallback)
    {
        byte[] target = Target();
        byte[] loader = Loader();
        if (fallback)
        {
            Words(loader, 0x1000, [0xd65f03c0]);
        }
        using MemoryStream output = new();
        output.Write(target);
        using BinarySourceReader source = new(output, leaveOpen: true);
        ElfImage image = new(source.Data, default);
        ElfImage protector = new(BinaryData.FromBytes(loader), default);
        (IReadOnlyList<string> restored, IReadOnlyList<string> warnings) = new ElfHookRestorer(image, protector, default).Restore(output);
        Assert.Equal(["hooked"], restored);
        Assert.Empty(warnings);
        byte[] bytes = output.ToArray();
        Assert.Equal(0xa9bf7bf3U, Endian.ReadUInt32(bytes.AsSpan(0x1000)));
        Assert.Equal(0xaa0003f3U, Endian.ReadUInt32(bytes.AsSpan(0x1004)));
        Assert.Equal(0xaa1303e0U, Endian.ReadUInt32(bytes.AsSpan(0x1008)));
        Assert.Equal(0x52800020U, Endian.ReadUInt32(bytes.AsSpan(0x100c)));
        Assert.Empty(new ElfHookRestorer(image, protector, default).Restore(output).Restored);
    }

    [Fact]
    public void LeavesUnsupportedSavedLiteralUntouchedAndReportsWarning()
    {
        byte[] target = Target();
        Words(target, 0x2004, [0x58000000]);
        using MemoryStream output = new();
        output.Write(target);
        ElfImage image = new(BinaryData.FromBytes(target), default);
        (IReadOnlyList<string> restored, IReadOnlyList<string> warnings) = new ElfHookRestorer(
            image,
            new(BinaryData.FromBytes(Loader()), default),
            default
        ).Restore(output);
        Assert.Empty(restored);
        Assert.Contains("cannot be relocated", Assert.Single(warnings));
        Assert.Equal(target, output.ToArray());
    }

    private static byte[] Target()
    {
        byte[] bytes = ElfFixture.Create();
        ElfFixture.Segment(bytes, 3, 1, 7, 0x2000, 0x2000, 0x2000);
        string strings = "\0hooked\0g_tprt_pfn_array\0g_tprt_ori_array\0";
        bytes.AsSpan(0x600, 0x200).Clear();
        Encoding.ASCII.GetBytes(strings).CopyTo(bytes, 0x700);
        ElfFixture.Section(bytes, 2, 7, 11, 2, 0x600, 0x600, 4 * 24, 24);
        Symbol(bytes, 1, strings.IndexOf("hooked", StringComparison.Ordinal), 0x1000, 0, 1, 0x12);
        Symbol(bytes, 2, strings.IndexOf("g_tprt_pfn_array", StringComparison.Ordinal), 0, 0, 0, 0x10);
        Symbol(bytes, 3, strings.IndexOf("g_tprt_ori_array", StringComparison.Ordinal), 0, 0, 0, 0x10);
        ElfFixture.Dynamic(bytes, [(5, 0x700), (10, (ulong)strings.Length), (6, 0x600), (7, 0x500), (8, 72), (0, 0)]);
        Relocation(bytes, 0x500, 0x1800, 1025, 2, 0);
        Relocation(bytes, 0x518, 0x1810, 1025, 3, 0);
        Relocation(bytes, 0x530, 0x1820, 1027, 0, 0x2004);
        Words(bytes, 0x1000, [0xb0000010, 0x91010210, 0xd61f0200, 0x52800020, 0xd65f03c0]);
        Words(bytes, 0x2000, [0xd65f03c0, 0xa9bf7bf3, 0xaa0003f3, 0xaa1303e0, 0xf0fffff0, 0x91003210, 0xd61f0200]);
        Words(bytes, 0x2040, [0xf0ffffe8, 0xf9440108, 0xf9400501, 0xd61f0020]);
        Words(bytes, 0x2060, [0xf0ffffe8, 0xf0ffffe9, 0xf9440929, 0xf9441108, 0xf9000128, 0xd65f03c0]);
        return bytes;
    }

    private static byte[] Loader()
    {
        byte[] bytes = ElfFixture.Create();
        ElfFixture.Segment(bytes, 3, 1, 7, 0x2000, 0x2000, 0x2000);
        string strings = "\0g_tprt_pfn_array\0g_tprt_ori_array\0";
        bytes.AsSpan(0x600, 0x200).Clear();
        Encoding.ASCII.GetBytes(strings).CopyTo(bytes, 0x700);
        ElfFixture.Section(bytes, 2, 7, 11, 2, 0x600, 0x600, 3 * 24, 24);
        Symbol(bytes, 1, 1, 0x3000, 16, 1, 0x11);
        Symbol(bytes, 2, strings.IndexOf("g_tprt_ori_array", StringComparison.Ordinal), 0x3100, 8, 1, 0x11);
        ElfFixture.Dynamic(bytes, [(5, 0x700), (10, (ulong)strings.Length), (6, 0x600), (7, 0x500), (8, 48), (0, 0)]);
        Relocation(bytes, 0x500, 0x3008, 1027, 0, 0x1000);
        Relocation(bytes, 0x518, 0x3200, 1027, 0, 0x3100);
        Words(bytes, 0x1000, [0xd0000008, 0xaa0003e0, 0xf9410108, 0xf9400101, 0xd61f0020]);
        return bytes;
    }

    private static void Words(byte[] bytes, int offset, uint[] words)
    {
        for (int i = 0; i < words.Length; i++)
        {
            ElfFixture.U32(bytes, offset + (i * 4), words[i]);
        }
    }

    private static void Symbol(byte[] bytes, int index, int name, ulong address, ulong size, ushort section, byte info)
    {
        int at = 0x600 + (index * 24);
        ElfFixture.U32(bytes, at, (uint)name);
        bytes[at + 4] = info;
        ElfFixture.U16(bytes, at + 6, section);
        ElfFixture.U64(bytes, at + 8, address);
        ElfFixture.U64(bytes, at + 16, size);
    }

    private static void Relocation(byte[] bytes, int offset, ulong address, uint type, uint symbol, ulong addend)
    {
        ElfFixture.U64(bytes, offset, address);
        ElfFixture.U64(bytes, offset + 8, ((ulong)symbol << 32) | type);
        ElfFixture.U64(bytes, offset + 16, addend);
    }
}
