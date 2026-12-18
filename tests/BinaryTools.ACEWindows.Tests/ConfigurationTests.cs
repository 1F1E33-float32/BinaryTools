using BinaryTools.ACEWindows;
using BinaryTools.IO;
using Xunit;

namespace BinaryTools.ACEWindows.Tests;

public sealed class ConfigurationTests
{
    [Theory]
    [InlineData(0x12345678UL, 0x1000UL)]
    [InlineData(0xfffffffeUL, 0xfffffff0UL)]
    public void ReadsTypedImageIntegersAndRequiresExactPropertyExtent(ulong seed, ulong entry)
    {
        using MemoryStream body = new();
        using (BinaryDataWriter writer = new(body, leaveOpen: true))
        {
            writer.WriteUInt32(9);
            writer.WriteUInt64(1);
            writer.WriteUInt64(0x48a151668018010c);
            writer.WriteUInt32(9);
            writer.WriteUInt64(1);
            writer.WriteUInt64(0xdd0dc94a202541e0);
            writer.WriteUInt32(9);
            writer.WriteUInt64(2);
            ConfigurationFixture.Integer(writer, 0xe765f77f5e6df18d, seed);
            ConfigurationFixture.Integer(writer, 0x61e0fb3d42b4473d, entry);
        }
        using MemoryStream stream = new();
        using BinaryDataWriter header = new(stream, leaveOpen: true);
        header.WriteUInt32(0x2be438e4);
        header.WriteUInt32(0x10000001);
        header.Write(new byte[0x108]);
        header.WriteUInt32((uint)body.Length);
        header.Write(body.ToArray());
        (ulong? actualSeed, uint actualEntry, TailTarget? tail) = ConfigurationReader.Read(BinaryData.FromBytes(stream.ToArray()), false, default);
        Assert.Equal(seed, actualSeed);
        Assert.Equal((uint)entry, actualEntry);
        Assert.Null(tail);
        header.WriteByte(0);
        Assert.Throws<InvalidDataException>(() => ConfigurationReader.Read(BinaryData.FromBytes(stream.ToArray()), false, default));
    }

    [Fact]
    public void ReadsEncryptedConfigurationWithSealedImageAndTvmProperties()
    {
        byte[] properties = ConfigurationFixture.Properties(SealedFixture.Container);
        byte[] encrypted = ConfigurationFixture.Encrypt(properties);
        BinaryData plain = ConfigurationCipher.Decrypt(BinaryData.FromBytes(encrypted), default);
        (ulong? seed, uint entry, TailTarget? tail) = ConfigurationReader.Read(plain, true, default);
        Assert.Equal(0x12345678UL, seed);
        Assert.Equal(0x1000U, entry);
        Assert.Equal(new TailTarget("module.dll", 0x1200, 0x200), tail);
        encrypted[^1] ^= 1;
        Assert.Throws<InvalidDataException>(() => ConfigurationCipher.Decrypt(BinaryData.FromBytes(encrypted), default));
    }

    [Fact]
    public void RejectsTruncatedSealedArchiveAndDuplicateProperties()
    {
        byte[] container = SealedFixture.Container;
        Assert.Throws<InvalidDataException>(() =>
            ConfigurationReader.Read(BinaryData.FromBytes(ConfigurationFixture.Properties(container[..^1])), true, default)
        );
        container[8] ^= 1;
        Assert.Throws<InvalidDataException>(() => ConfigurationCipher.OpenSealed(BinaryData.FromBytes(container), default));
        byte[] properties = ConfigurationFixture.Properties(SealedFixture.Container);
        // The second property in the main dictionary must not repeat the sealed-data key.
        int keyOffset = 0x114 + 20 + 12 + 8 + 4 + 16 + 16 + SealedFixture.Container.Length;
        Endian.WriteUInt64(properties.AsSpan(keyOffset), 0x5e777148b746d0ff);
        Assert.Throws<InvalidDataException>(() => ConfigurationReader.Read(BinaryData.FromBytes(properties), true, default));
    }

    [Theory]
    [InlineData(0xf04d23b6U, 0x1264U)]
    [InlineData(0U, 0x3e32f626U)]
    [InlineData(0x80000000U, 0xbe32f626U)]
    [InlineData(0xffffffffU, 0x3e32f65dU)]
    public void DecodesFlatEntryWithNativeWrappingArithmetic(uint encoded, uint expected)
    {
        byte[] bytes = new byte[0x240];
        PeFixture.U32(bytes, 0x24, 0xdb4a4e5b);
        PeFixture.U32(bytes, 0xc0, encoded);
        PeFixture.U32(bytes, 0x64, encoded ^ 0xdb4a4e5b);
        Assert.Equal(expected, MetadataReader.FlatEntry(BinaryData.FromBytes(bytes)));
        bytes[0xc0] ^= 1;
        Assert.Throws<InvalidDataException>(() => MetadataReader.FlatEntry(BinaryData.FromBytes(bytes)));
    }

    [Fact]
    public void ValidatesMetadataDirectoryAndApiSetBounds()
    {
        byte[] blob = WrapperDecoder.Decode(BinaryData.FromBytes(PeFixture.MetadataWrapper), 0, 1 << 26, default);
        PeImage image = new(BinaryData.FromBytes(PeFixture.Create(true)), default);
        Assert.Equal(0x1000U, MetadataReader.Decode(image, BinaryData.FromBytes(blob), default).EntryPoint);
        PeFixture.U32(blob, 16, Endian.ReadUInt32(blob.AsSpan(8)));
        Assert.Throws<InvalidDataException>(() => MetadataReader.Decode(image, BinaryData.FromBytes(blob), default));
        byte[] schema = new byte[256];
        PeFixture.U32(schema, 0, 6);
        PeFixture.U32(schema, 4, 256);
        PeFixture.U32(schema, 12, 1);
        PeFixture.U32(schema, 16, 28);
        string name = "api-fixture-2";
        string host = "fixture.dll";
        PeFixture.U32(schema, 32, 80);
        PeFixture.U32(schema, 36, (uint)name.Length * 2);
        PeFixture.U32(schema, 40, (uint)(name.Length - 2) * 2);
        PeFixture.U32(schema, 44, 52);
        PeFixture.U32(schema, 48, 1);
        PeFixture.U32(schema, 64, 128);
        PeFixture.U32(schema, 68, (uint)host.Length * 2);
        System.Text.Encoding.Unicode.GetBytes(name).CopyTo(schema, 80);
        System.Text.Encoding.Unicode.GetBytes(host).CopyTo(schema, 128);
        IReadOnlyList<(string Name, string Host)> aliases = ImportResolver.ApiSets(BinaryData.FromBytes(schema), default);
        Assert.Equal([("api-fixture-2.dll", "fixture.dll"), ("api-fixture-0.dll", "fixture.dll"), ("api-fixture-1.dll", "fixture.dll")], aliases);
        PeFixture.U32(schema, 36, 255);
        Assert.Throws<InvalidDataException>(() => ImportResolver.ApiSets(BinaryData.FromBytes(schema), default));
    }
}
