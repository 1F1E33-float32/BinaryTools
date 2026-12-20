using System.Security.Cryptography;
using BinaryTools.ACEWindows;
using BinaryTools.IO;
using Xunit;

namespace BinaryTools.ACEWindows.Tests;

public sealed class RustParityTests
{
    [Fact]
    public void SealedArchiveUsesTheLastValueAtEachNativePath()
    {
        BinaryData valid = BinaryData.FromBytes(ConfigurationFixture.Properties(RustFixture.Read("sealed-duplicate-overwrite")));
        Assert.Equal(0x1000U, ConfigurationReader.Read(valid, false, default).Entry);
        BinaryData invalid = BinaryData.FromBytes(ConfigurationFixture.Properties(RustFixture.Read("sealed-duplicate-invalid")));
        Assert.Throws<InvalidDataException>(() => ConfigurationReader.Read(invalid, false, default));
    }

    [Theory]
    [InlineData("vmp-legacy32", "33a1f774c3ac49570f06e6884e395cfd")]
    [InlineData("vmp-encoded32", "76e68e00f3825dd4d0fa67260aacb102")]
    [InlineData("vmp-legacy64", "6a294945c67b9b53c8e323f385e49479")]
    [InlineData("vmp-encoded64", "3b656a24a4b396031f92e312a6bb4401")]
    public void PackedModuleImagesMatchOriginalRustDigests(string fixture, string digest)
    {
        using MemoryFile output = new();
        Assert.True(PackedModuleRestorer.Restore(new(BinaryData.FromBytes(RustFixture.Read(fixture)), default), output, default));
        using BinarySourceReader reader = new(output, leaveOpen: true);
        Assert.Equal(0x6000, reader.Length);
        Assert.Equal(digest, Convert.ToHexString(MD5.HashData(reader.Data.ReadBytes())).ToLowerInvariant());
    }

    [Fact]
    public void EveryRecipeLaneMatchesTheOriginalRustImplementation()
    {
        BinaryData input = BinaryData.FromBytes(RustFixture.Read("recipe-lanes-input"));
        BinaryData expected = BinaryData.FromBytes(RustFixture.Read("recipe-lanes-expected"));
        for (int i = 0; i < 128; i++)
        {
            Assert.Equal(expected.ReadUInt32(i * 4), RecipeLanes.Word(input, i));
        }
    }

    [Theory]
    [InlineData("legacy", false, true)]
    [InlineData("standard", false, false)]
    [InlineData("standard-tvm", true, false)]
    [InlineData("scs2-current", false, false)]
    public void ReadsOriginalRustVersionFixtures(string version, bool tail, bool compressed)
    {
        byte[] raw = compressed ? RustFixture.Read("legacy-code") : new byte[0x200];
        using MemoryFile output = new();
        output.Write(RustFixture.Pe(raw, 0x200));
        PeImage image = new(output, default);
        ImageMetadata metadata = MetadataReader.Decode(
            image,
            BinaryData.FromBytes(RustFixture.Read(version + "-metadata")),
            default,
            RustFixture.Protector
        );
        Assert.Equal(compressed ? 0x1264U : 0x1234U, metadata.EntryPoint);
        Assert.Equal(tail, metadata.Tail is not null);
        Assert.Equal(compressed ? null : (uint?)0x11223344, metadata.Code.XorSeed);
        Assert.Equal(compressed ? 1U << 24 : 1U << 26, metadata.Code.Dictionary);
        SectionRestorer.Restore(image, metadata.Code, default);
        if (compressed)
        {
            Assert.Equal(Enumerable.Repeat((byte)'A', 129), image.Read(0x1000, 129).ReadBytes());
        }
        if (tail)
        {
            using MemoryFile module = new();
            module.Write(RustFixture.Pe(new byte[0x200], 0x3200));
            PeImage moduleImage = new(module, default);
            TailRestorer.Restore(moduleImage, metadata.Tail!, metadata.Fragments!, default);
            Assert.Equal(".acetvm", moduleImage.Sections[^1].Name);
            Assert.Equal(new byte[] { 0xff, 0x25 }, moduleImage.Read(metadata.Tail!.Address, 2).ReadBytes());
        }
    }

    [Fact]
    public void ExtractsCurrentKeyProgramAndAuthenticatesItsContainer()
    {
        Scs2KeyWrapper wrapper = Scs2KeyWrapper.Read(RustFixture.Protector, default).Single();
        // Wrapping zero bytes exposes the independently recorded mask/xor/rotation.
        byte[] wrapped = Enumerable.Repeat((byte)0xc2, 32).ToArray();
        Assert.Equal(Convert.FromHexString("c3bf5944f59566dcdc01bd35e27b8ba76e98504f1c1e39907a5997b36f2bd3c4"), wrapper.Unwrap(wrapped));
        byte[] program = RustFixture.Read("scs2-key-program");
        program[4] ^= 1;
        Assert.Throws<InvalidDataException>(() => Scs2KeyWrapper.Read(new(BinaryData.FromBytes(RustFixture.Pe(program, 4096)), default), default));
        byte[] pe = RustFixture.Pe(RustFixture.Read("scs2-key-program"), 4096);
        PeFixture.U32(pe, 0x1ac, 0x40000040);
        Assert.Throws<InvalidDataException>(() => Scs2KeyWrapper.Read(new(BinaryData.FromBytes(pe), default), default));
    }

    [Theory]
    [InlineData("scs2-compressed")]
    [InlineData("scs2-uncompressed")]
    [InlineData("scs2-sealed")]
    public void PreservesHistoricalAuthenticatedVectors(string fixture)
    {
        Scs2KeyWrapper historical = new(Convert.FromHexString("fc370642e39a6651db8741c543f86edf00f2d7a6afcc4fef8288de24aa6c1416"), 0x31, 3);
        BinaryData plain = Scs2Cipher.Decrypt(BinaryData.FromBytes(RustFixture.Read(fixture)), historical, default);
        (ulong? seed, uint entry, TailTarget? tail) = ConfigurationReader.ReadScs2(plain, false, historical, default);
        Assert.Equal(0x11223344UL, seed);
        Assert.Equal(0x1234U, entry);
        Assert.Null(tail);
    }
}
