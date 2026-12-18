using BinaryTools.ACEWindows;
using BinaryTools.IO;
using Xunit;

namespace BinaryTools.ACEWindows.Tests;

public sealed class LayoutTests
{
    [Fact]
    public void RestoresXorCodeWithExactCoverageAndPreservesUncompressedLayout()
    {
        byte[] plain = PeFixture.Create();
        byte[] bytes = (byte[])plain.Clone();
        const uint seed = 0x1234567;
        for (int i = 0; i < 0x200; i += 8)
        {
            uint recordRva = i < 0x100 ? 0x1000U : 0x1100U;
            ulong key = unchecked(((((ulong)seed + recordRva + (uint)((i % 0x100) / 8)) * 0x54c81ea2) - 0x9468d8b4) * seed);
            PeFixture.U64(bytes, 0x400 + i, Endian.ReadUInt64(bytes.AsSpan(0x400 + i)) ^ key);
        }
        using MemoryStream stream = new();
        stream.Write(bytes);
        PeImage image = new(stream, default);
        CodeLayout layout = new(0x200, seed, [new(0x1000, 0x100), new(0x1100, 0x100)], [], 1 << 26);
        SectionRestorer.Restore(image, layout, default);
        Assert.Equal(plain, stream.ToArray());
        Assert.Throws<InvalidDataException>(() =>
            SectionRestorer.Restore(image, layout with { Regions = [new(0x1000, 0x100), new(0x1080, 0x100)] }, default)
        );
        Assert.Equal(plain, stream.ToArray());
    }

    [Fact]
    public void HandlesPackedAndIndexedCompressedChunks()
    {
        byte[] bytes = PeFixture.Create();
        PeFixture.U32(bytes, 0x190, 0x400);
        PeFixture.CodeWrapper.CopyTo(bytes, 0x400);
        PeFixture.CodeWrapper.CopyTo(bytes, 0x400 + PeFixture.CodeWrapper.Length + 8);
        using MemoryStream stream = new();
        stream.Write(bytes);
        PeImage image = new(stream, default);
        IReadOnlyList<CompressedChunk> chunks = SectionRestorer.Plan(
            image,
            0x400,
            0x20000,
            [(uint)PeFixture.CodeWrapper.Length + 8, (uint)PeFixture.CodeWrapper.Length],
            default
        );
        SectionRestorer.Restore(image, new(0x400, null, [], chunks, 1 << 24), default);
        Assert.Equal(0x400U, image.Sections[0].RawSize);
        Assert.Equal(0x800U, image.Sections[1].Offset);
        Assert.Equal(image.Read(0x1000, 0x200).ReadBytes(), image.Read(0x1200, 0x200).ReadBytes());
        Assert.Equal("overlay"u8.ToArray(), image.Data.Slice(image.Data.Length - 7, 7).ReadBytes());
        image.Write(image.Map(0x1000, 0x200), new byte[0x200]);
        image.Write(image.Map(0x1200, 0x200), new byte[0x200]);
        image.Write(image.Map(0x1000, PeFixture.CodeWrapper.Length), PeFixture.CodeWrapper);
        image.Write(image.Map(0x1200, PeFixture.CodeWrapper.Length), PeFixture.CodeWrapper);
        chunks = SectionRestorer.Plan(image, 0x400, 0x200, [0x1200, 0x1000], default);
        Assert.Equal(0x200U, chunks[0].Output);
        SectionRestorer.Restore(image, new(0x400, null, [], chunks, 1 << 26), default);
        Assert.Equal(0x90, image.Read(0x1000, 1).ReadByte(0));
        Assert.Equal(0xc3, image.Read(0x13ff, 1).ReadByte(0));
        Assert.Throws<InvalidDataException>(() => SectionRestorer.Plan(image, 0x400, 0x200, [0x1000, 0x1000], default));
    }

    [Fact]
    public void RebuildsNamedAndOrdinalImportsWithoutOverwritingTlsCallbackArray()
    {
        byte[] bytes = PeFixture.Create();
        PeFixture.U32(bytes, 0x108 + (9 * 8), 0x2200);
        PeFixture.U32(bytes, 0x10c + (9 * 8), 40);
        PeFixture.U64(bytes, 0x818, 0x140002240);
        PeFixture.U64(bytes, 0x840, 0x140001000);
        using MemoryStream stream = new();
        stream.Write(bytes);
        PeImage image = new(stream, default);
        ResolvedImport[] imports = [new(0x2000, "first.dll", "Named", 0), new(0x2008, "first.dll", null, 7), new(0x2020, "second.dll", "Other", 0)];
        ImportRebuilder.Rebuild(image, imports, 0x1000, default);
        Assert.Equal((0x2000U, 0x30U), image.Directory(12));
        Assert.Equal(0UL, image.Read(0x2218, 8).ReadUInt64(0));
        Assert.Equal(0x140001000UL, image.Read(0x2240, 8).ReadUInt64(0));
        uint name = (uint)image.Read(0x2000, 8).ReadUInt64(0);
        Assert.Equal("Named", image.Text(name + 2));
        image.Write64(image.Map(0x2008, 8), 0);
        Assert.Throws<InvalidDataException>(() => ImportRebuilder.Verify(image, 0x1000, imports.ToDictionary(i => i.Slot), default));
    }

    [Fact]
    public void RejectsCrossSectionRvaAndOccupiedImportTerminator()
    {
        using MemoryStream stream = new();
        stream.Write(PeFixture.Create());
        PeImage image = new(stream, default);
        Assert.Throws<InvalidDataException>(() => image.Read(0x11ff, 2));
        ResolvedImport[] imports = [new(0x2000, "a.dll", null, 1), new(0x2008, "b.dll", null, 2)];
        Assert.Throws<InvalidDataException>(() => ImportRebuilder.Rebuild(image, imports, 0x1000, default));
        Assert.Equal(3, image.Sections.Count);
    }

    [Fact]
    public void TvmTailRestorationPreservesOverlayAndRepairsFilePointers()
    {
        byte[] bytes = PeFixture.Create();
        PeFixture.U32(bytes, 0x190, 0x400);
        PeFixture.U32(bytes, 0x8c, 0x4a00);
        PeFixture.U32(bytes, 0x108 + (6 * 8), 0x2200);
        PeFixture.U32(bytes, 0x10c + (6 * 8), 28);
        PeFixture.U32(bytes, 0x810, 8);
        PeFixture.U32(bytes, 0x814, 0x2240);
        PeFixture.U32(bytes, 0x818, 0x840);
        byte[] fragment = new byte[18];
        PeFixture.U32(fragment, 0, unchecked((0x1200U - 0x762105df) ^ 0x64d5e500));
        PeFixture.U32(fragment, 4, unchecked((0x1210U + 0x26bb8505) ^ 0x53820949));
        PeFixture.U32(fragment, 8, unchecked((0x1010U - 0x43734d1f) ^ 0xbf362745));
        PeFixture.U32(fragment, 12, unchecked((2U - 0x3e817d55) ^ 0x9496cc41));
        fragment[16] = 0x90;
        fragment[17] = 0x90;
        using MemoryStream stream = new();
        stream.Write(bytes);
        PeImage image = new(stream, default);
        TailRestorer.Restore(image, new("module.dll", 0x1200, 0x200), BinaryData.FromBytes(fragment), default);
        Assert.Equal(new byte[] { 0xff, 0x25, 10, 0, 0, 0 }, image.Read(0x1200, 6).ReadBytes());
        uint helper = (uint)(image.Read(0x1210, 8).ReadUInt64(0) - image.ImageBase);
        Assert.Equal(".acetvm", image.Section(helper)?.Name);
        Assert.Equal(new byte[] { 0x48, 0x8d, 0x64, 0x24, 8, 0x90, 0x90 }, image.Read(helper, 7).ReadBytes());
        Assert.Equal(0x140001010UL, image.Read(helper + 13, 8).ReadUInt64(0));
        Assert.Equal((uint)image.Map(0x2240, 8), image.Read(0x2218, 4).ReadUInt32(0));
        uint overlay = image.Sections.Max(s => s.Offset + s.RawSize);
        Assert.Equal(overlay, image.Data.ReadUInt32(0x8c));
        Assert.Equal("overlay"u8.ToArray(), image.Data.Slice(overlay, 7).ReadBytes());
        (uint reloc, uint size) = image.Directory(5);
        BinaryDataReader reader = new(image.Read(reloc, size));
        HashSet<uint> pointers = [];
        while (reader.Remaining > 0)
        {
            uint page = reader.ReadUInt32();
            uint length = reader.ReadUInt32();
            for (int i = 0; i < (length - 8) / 2; i++)
            {
                ushort entry = reader.ReadUInt16();
                if (entry >> 12 == 10)
                {
                    pointers.Add(page + (uint)(entry & 0xfff));
                }
            }
        }
        Assert.Contains(0x1210U, pointers);
        Assert.Contains(helper + 13, pointers);
        Assert.Equal(0, image.Data.ReadUInt16(image.Optional - 2) & 1);
    }
}
