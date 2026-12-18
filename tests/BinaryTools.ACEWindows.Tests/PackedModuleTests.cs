using System.Numerics;
using System.Text;
using BinaryTools.ACEWindows;
using BinaryTools.IO;
using SharpCompress.Compressors.LZMA;
using Xunit;

namespace BinaryTools.ACEWindows.Tests;

public sealed class PackedModuleTests
{
    [Theory]
    [InlineData(false, false)]
    [InlineData(false, true)]
    [InlineData(true, false)]
    [InlineData(true, true)]
    public void RestoresPackedDependenciesBeforeResolvingExports(bool encoded, bool is64)
    {
        byte[] bytes = Create(encoded, is64);
        byte[] original = (byte[])bytes.Clone();
        ushort machine = is64 ? (ushort)0x8664 : (ushort)0x14c;
        ImportRecord named = new(ImportResolver.Hash("OnlyAfterUnpack"), 0, 0x2000, ImportResolver.Hash("fixture.dll"), 13UL << 32);
        ImportRecord ordinal = named with { Ordinal = 1, Slot = 0x2008 };
        IReadOnlyList<ResolvedImport> imports = ImportResolver.Resolve(
            [ordinal, named],
            [new AceModuleSource("fixture.dll", BinaryData.FromBytes(bytes))],
            machine,
            default
        );
        Assert.Equal(1U, imports[0].Ordinal);
        Assert.Equal("OnlyAfterUnpack", imports[1].Name);
        Assert.Equal(original, bytes);
        using MemoryFile output = new();
        Assert.True(PackedModuleRestorer.Restore(new(BinaryData.FromBytes(bytes), default), output, default));
        using BinarySourceReader source = new(output, leaveOpen: true);
        PeImage restored = new(source.Data, default);
        Assert.Equal(0x6000, source.Length);
        Assert.Equal("OnlyAfterUnpack", restored.Text(0x2060));
        Assert.All(restored.Sections, static s => Assert.Equal(s.Address, s.Offset));
    }

    [Fact]
    public void DetectsRenamedSectionsAndPreservesOrdinaryImages()
    {
        byte[] packed = Create(true, true);
        packed.AsSpan(0x188 + (3 * 40), 8).Clear();
        ".random"u8.CopyTo(packed.AsSpan(0x188 + (3 * 40)));
        using MemoryFile output = new();
        Assert.True(PackedModuleRestorer.Restore(new(BinaryData.FromBytes(packed), default), output, default));
        using MemoryFile ordinary = new();
        Assert.False(PackedModuleRestorer.Restore(new(BinaryData.FromBytes(PeFixture.Create()), default), ordinary, default));
        Assert.Equal(0L, ordinary.Length);
    }

    [Fact]
    public void ReportsUnpackFailuresBeforeOrdinalImportsAndPreservesModulePriority()
    {
        byte[] packed = Create(true, true);
        PeFixture.U32(packed, 0xd0, 0x20);
        ImportRecord ordinal = new(0, 1, 0x2000, ImportResolver.Hash("fixture.dll"), 13UL << 32);
        AceModuleSource[] modules =
        [
            new("fixture.dll", BinaryData.FromBytes(packed)),
            new("fixture.dll", BinaryData.FromBytes(PeFixture.Exports("OnlyAfterUnpack"))),
        ];
        InvalidDataException error = Assert.Throws<InvalidDataException>(() => ImportResolver.Resolve([ordinal], modules, 0x8664, default));
        Assert.Contains("VMP", error.Message);
        Assert.Contains("fixture.dll", error.Message);
        byte[] invalidTable = Create(true, true);
        invalidTable.AsSpan(0x4a0, 24).Clear();
        using MemoryFile output = new();
        Assert.Throws<InvalidDataException>(() => PackedModuleRestorer.Restore(new(BinaryData.FromBytes(invalidTable), default), output, default));
        Assert.Equal(0L, output.Length);
        using CancellationTokenSource cancellation = new();
        cancellation.Cancel();
        Assert.Throws<OperationCanceledException>(() => ImportResolver.Resolve([ordinal], modules, 0x8664, cancellation.Token));
    }

    private static byte[] Create(bool encoded, bool is64)
    {
        byte[] bytes = new byte[0x1400];
        PeFixture.Create().AsSpan(0, 0x400).CopyTo(bytes);
        PeFixture.U16(bytes, 0x86, 4);
        PeFixture.U32(bytes, 0xa8, 0x4000);
        PeFixture.U32(bytes, 0xd0, 0x6000);
        int directory = is64 ? 0x108 : 0xf8;
        if (!is64)
        {
            PeFixture.U16(bytes, 0x84, 0x14c);
            PeFixture.U16(bytes, 0x98, 0x10b);
            PeFixture.U32(bytes, 0xb4, 0x400000);
            PeFixture.U32(bytes, 0xf4, 16);
        }
        bytes.AsSpan(directory, 16 * 8).Clear();
        PeFixture.U32(bytes, directory, 0x2000);
        PeFixture.U32(bytes, directory + 4, 0x100);
        bytes.AsSpan(0x188, 4 * 40).Clear();
        PeFixture.Section(bytes, 0, ".code", 0x400, 0x1000, 0, 0, 0x60000020);
        PeFixture.Section(bytes, 1, ".data", 0x400, 0x2000, 0, 0, 0xc0000040);
        PeFixture.Section(bytes, 2, ".extra", 0x200, 0x3000, 0, 0, 0xc0000040);
        PeFixture.Section(bytes, 3, ".vmp0", 0x1000, 0x4000, 0x1000, 0x400, 0x60000060);
        new Random(17).NextBytes(bytes.AsSpan(0x400));
        byte[] code = [.. Enumerable.Repeat((byte)0x90, 0x400)];
        byte[] exports = new byte[0x400];
        PeFixture.U32(exports, 20, 1);
        PeFixture.U32(exports, 24, 1);
        PeFixture.U32(exports, 28, 0x2040);
        PeFixture.U32(exports, 32, 0x2044);
        PeFixture.U32(exports, 36, 0x2048);
        PeFixture.U32(exports, 0x40, 0x1000);
        PeFixture.U32(exports, 0x44, 0x2060);
        Encoding.ASCII.GetBytes("OnlyAfterUnpack\0").CopyTo(exports, 0x60);
        byte[][] blocks = [code, exports, new byte[0x200]];
        for (int i = 0; i < blocks.Length; i++)
        {
            using MemoryStream compressed = new();
            using (LzmaStream encoder = new(new LzmaEncoderProperties(true, 1 << 26), false, compressed))
            {
                encoder.Write(blocks[i]);
                encoder.Properties.CopyTo(bytes, 0x410);
            }
            int offset = 0x600 + (i * 0x200);
            compressed.ToArray().CopyTo(bytes, offset);
            PeFixture.U32(bytes, 0x4a0 + (i * 8), (uint)(offset - 0x400 + 0x4000));
            uint destination = (uint)((i + 1) * 0x1000);
            PeFixture.U32(bytes, 0x4a4 + (i * 8), encoded ? destination ^ BitOperations.RotateLeft(0x61d4a293, 7 * i) : destination);
        }
        if (!encoded)
        {
            PeFixture.U32(bytes, 0x498, 0x4010);
        }
        return bytes;
    }
}
