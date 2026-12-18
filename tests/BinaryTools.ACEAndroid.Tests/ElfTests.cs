using BinaryTools.ACEAndroid;
using BinaryTools.IO;
using Xunit;

namespace BinaryTools.ACEAndroid.Tests;

public sealed class ElfTests
{
    [Theory]
    [InlineData(true, true)]
    [InlineData(true, false)]
    [InlineData(false, true)]
    [InlineData(false, false)]
    public void RestoresBothDescriptorLayoutsAndConstructorSection(bool embedded, bool initSection)
    {
        byte[] plain = ElfFixture.Create(initSection);
        byte[] module = (byte[])plain.Clone();
        byte[] loader = ElfFixture.Loader();
        if (embedded)
        {
            ElfFixture.Embedded(module);
        }
        else
        {
            ElfFixture.Descriptor(loader, module);
        }
        using MemoryStream output = new();
        List<StageProgress> progress = [];
        ModuleRestoreResult result = AceModuleRestorer.Restore(
            BinaryData.FromBytes(module),
            BinaryData.FromBytes(loader),
            "libgame.so",
            output,
            progress.Add,
            default
        );
        byte[] restored = output.ToArray();
        Assert.Equal(plain.AsSpan(0x1000, 0x100).ToArray(), restored.AsSpan(0x1000, 0x100).ToArray());
        Assert.Equal(1, result.RestoredSymbols);
        Assert.Empty(result.Warnings);
        ElfImage image = new(BinaryData.FromBytes(restored), default);
        Assert.Null(image.Dynamic(12));
        Assert.Equal(0x1800UL, image.Dynamic(25));
        Assert.Equal(16UL, image.Dynamic(27));
        Assert.Equal(0x1020UL, image.Symbols().Single().Address);
        Assert.Equal("restored", image.Symbols().Single().Name);
        ElfSection init = Assert.Single(image.Sections, s => s.Type == 14);
        Assert.Equal(0x1800UL, init.Offset);
        Assert.Equal(16UL, init.Size);
        Assert.Equal(".init_array", image.SectionName(init));
        Assert.Equal(4, image.Segments.Count);
        Assert.Equal("Restore ACE module", progress[0].Stage);
        Assert.Equal("Restore ACE module", progress[^1].Stage);
        Assert.Equal(progress[^1].Total, progress[^1].Current);
        Assert.Contains(progress, static item => item.Stage == "Decrypt ACE regions" && item.Parent == "Restore ACE module");
        Assert.Equal(module.AsSpan(0x2300, 0x100).ToArray(), restored.AsSpan(0x2300, 0x100).ToArray());
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public void ProbesProtectedAndPlainModules(bool embedded)
    {
        byte[] plain = ElfFixture.Create(initSection: true);
        byte[] module = (byte[])plain.Clone();
        byte[] loader = ElfFixture.Loader();
        if (embedded)
        {
            ElfFixture.Embedded(module);
        }
        else
        {
            ElfFixture.Descriptor(loader, module);
        }
        BinaryData loaderData = BinaryData.FromBytes(loader);
        AceLoaderProfile profile = AceModuleRestorer.InspectLoader(loaderData);
        AceModuleProbe? probe = AceModuleRestorer.Probe(BinaryData.FromBytes(module), "libgame.so", [profile]);
        Assert.NotNull(probe);
        Assert.Equal(embedded, probe.IsEmbedded);
        Assert.True(AceModuleRestorer.IsProtected(BinaryData.FromBytes(module), loaderData, "libgame.so"));
        Assert.Null(AceModuleRestorer.Probe(BinaryData.FromBytes(plain), "libgame.so", [profile]));
        Assert.False(AceModuleRestorer.IsProtected(BinaryData.FromBytes([1, 2, 3, 4]), loaderData, "libgame.so"));
    }

    [Fact]
    public void RestoresEmptyConstructorArraysAndPreservesAdjacentData()
    {
        foreach (bool embedded in new[] { false, true })
        {
            foreach (bool initSection in new[] { false, true })
            {
                byte[] module = ElfFixture.Create(initSection);
                byte[] loader = ElfFixture.Loader();
                if (embedded)
                {
                    ElfFixture.Embedded(module);
                    ElfFixture.U32(module, 0x2214, 0);
                }
                else
                {
                    ElfFixture.Descriptor(loader, module);
                    ElfFixture.U32(loader, 0x2400 + 0x448, 0);
                }
                module.AsSpan(0x1800, 32).Fill(0xa5);
                using MemoryStream output = new();
                AceModuleRestorer.Restore(BinaryData.FromBytes(module), BinaryData.FromBytes(loader), "libgame.so", output);
                byte[] bytes = output.ToArray();
                ElfImage restored = new(BinaryData.FromBytes(bytes), default);
                Assert.Null(restored.Dynamic(12));
                Assert.Equal(0x1800UL, restored.Dynamic(25));
                Assert.Equal(0UL, restored.Dynamic(27));
                ElfSection section = Assert.Single(restored.Sections, s => s.Type == 14);
                Assert.Equal(0UL, section.Size);
                Assert.Equal(module.AsSpan(0x1800, 32).ToArray(), bytes.AsSpan(0x1800, 32).ToArray());
            }
        }
    }

    [Theory]
    [InlineData(0x5000U, 0U)]
    [InlineData(0x2ff8U, 2U)]
    [InlineData(0x1800U, 1000001U)]
    public void RejectsInvalidSavedConstructorRanges(uint address, uint count)
    {
        byte[] module = ElfFixture.Create();
        ElfFixture.Embedded(module);
        ElfFixture.U32(module, 0x2210, address);
        ElfFixture.U32(module, 0x2214, count);
        using MemoryStream output = new();
        Assert.Throws<InvalidDataException>(() =>
            AceModuleRestorer.Restore(BinaryData.FromBytes(module), BinaryData.FromBytes(ElfFixture.Loader()), "libgame.so", output)
        );
        Assert.Equal(0L, output.Length);
    }

    [Fact]
    public void RejectsTruncatedTablesAndWrongArchitecture()
    {
        byte[] bytes = ElfFixture.Create();
        ElfFixture.U64(bytes, 40, ulong.MaxValue);
        Assert.Throws<InvalidDataException>(() => new ElfImage(BinaryData.FromBytes(bytes), default));
        bytes = ElfFixture.Create();
        ElfFixture.U16(bytes, 18, 62);
        Assert.Throws<NotSupportedException>(() => new ElfImage(BinaryData.FromBytes(bytes), default));
        bytes = ElfFixture.Create();
        ElfFixture.U64(bytes, 64 + 32, 0x5000);
        Assert.Throws<InvalidDataException>(() => new ElfImage(BinaryData.FromBytes(bytes), default));
    }

    [Fact]
    public void DerivesGnuHashCountAndRejectsUnterminatedChain()
    {
        byte[] bytes = ElfFixture.Create();
        ElfFixture.U32(bytes, 0xa00 + (2 * 64) + 4, 1);
        ElfFixture.Dynamic(bytes, [(5, 0x700), (10, 32), (6, 0x600), (0x6ffffef5, 0x800), (0, 0)]);
        ElfFixture.U32(bytes, 0x800, 1);
        ElfFixture.U32(bytes, 0x804, 1);
        ElfFixture.U32(bytes, 0x808, 1);
        ElfFixture.U32(bytes, 0x818, 1);
        ElfFixture.U32(bytes, 0x81c, 0x123);
        ElfImage image = new(BinaryData.FromBytes(bytes), default);
        Assert.Equal(2, image.SymbolCount());
        ElfFixture.U32(bytes, 0x81c, 0x122);
        ElfFixture.Section(bytes, 1, 1, 1, 2, 0x800, 0x800, 32, 0);
        image = new(BinaryData.FromBytes(bytes), default);
        Assert.Throws<InvalidDataException>(() => image.SymbolCount());
    }

    [Theory]
    [InlineData(0xa9bf7bf3U, 0xa9bf7bf3U)]
    [InlineData(0xaa0003f3U, 0xaa0003f3U)]
    [InlineData(0x17fffc00U, 0x14000000U)]
    public void RelocatesSavedInstructions(uint instruction, uint expected)
    {
        Assert.Equal(expected, Arm64Instructions.Relocate(instruction, 0x2000, 0x1000));
        Assert.Null(Arm64Instructions.Relocate(0x58000000, 0x2000, 0x1000));
        Assert.Null(Arm64Instructions.Relocate(0x14000000, 0x100000000, 0));
    }
}
