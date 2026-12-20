using BinaryTools.ACEWindows;
using BinaryTools.IO;
using Xunit;

namespace BinaryTools.ACEWindows.Tests;

public sealed class Acr3Tests
{
    [Theory]
    [InlineData(1U, "acr3-chacha-vector")]
    [InlineData(2U, "acr3-aes-vector")]
    public void AuthenticatesIndependentRustVectorsAndEveryAadByte(uint algorithm, string fixture)
    {
        byte[] key = [.. Enumerable.Range(0, 32).Select(i => (byte)i)];
        byte[] aad = [.. Enumerable.Range(0, 60).Select(i => (byte)i)];
        byte[] cipher = RustFixture.Read(fixture);
        Assert.Equal("ACR3 independent authenticated vector"u8.ToArray(), Acr3Cipher.Decrypt(algorithm, key, 0x12345678, 3, aad, cipher));
        for (int i = 0; i < aad.Length; i++)
        {
            byte[] changed = (byte[])aad.Clone();
            changed[i] ^= 1;
            Assert.Throws<InvalidDataException>(() => Acr3Cipher.Decrypt(algorithm, key, 0x12345678, 3, changed, cipher));
        }
        cipher[^1] ^= 1;
        Assert.Throws<InvalidDataException>(() => Acr3Cipher.Decrypt(algorithm, key, 0x12345678, 3, aad, cipher));
    }

    [Fact]
    public void UnwrapsMasterAndDerivesIndependentRegionKey()
    {
        byte[] record = RustFixture.Read("acr3-key-record");
        Scs2KeyWrapper wrapper = Scs2KeyWrapper.Read(RustFixture.Protector, default).Single();
        (byte[] build, byte[] master) = Acr3Cipher.ReadKey(BinaryData.FromBytes(record), wrapper);
        Assert.Equal(Convert.FromHexString("c18bcf234c8b4f1c25750f85f758a48e51daa285ccc013c240680013f4d5bc42"), master);
        Assert.Equal(
            Convert.FromHexString("2b5d8cfbce3b7fde90da8998f6997fb7da8e361c6649efa344a8c2c84f142978"),
            Acr3Cipher.RegionKey(build, master, 1, 0)
        );
        foreach (int at in new[] { 4, 8, 24, 56 })
        {
            byte[] changed = (byte[])record.Clone();
            changed[at] ^= 1;
            Assert.Throws<InvalidDataException>(() => Acr3Cipher.ReadKey(BinaryData.FromBytes(changed), wrapper));
        }
    }

    [Fact]
    public void RestoresInlineAuthenticatedLzmaAndRejectsMalformedManifests()
    {
        using MemoryFile file = InlineImage();
        PeImage image = new(file, default);
        byte[] manifest = Manifest();
        AuthenticatedArchive archive = Read(manifest, image);
        Acr3Restorer.Restore(image, archive, default);
        Assert.Equal(RustFixture.Read("acr3-inline-plain"), image.Read(0x0a55e000, 512).ReadBytes());
        foreach (int at in new[] { 4, 6, 8, 12, 16, 32, 36, 40, 52, 56, 76, 88, 92, 100, 112 })
        {
            byte[] changed = (byte[])manifest.Clone();
            changed[at] ^= 4;
            using MemoryFile original = InlineImage();
            Assert.Throws<InvalidDataException>(() => Read(changed, new(original, default)));
        }
        for (int length = 0; length < manifest.Length; length++)
        {
            Assert.Throws<InvalidDataException>(() => Read(manifest[..length], image));
        }
    }

    [Fact]
    public void FailedAuthenticationPreservesAllOriginalBytes()
    {
        using MemoryFile file = InlineImage();
        PeImage image = new(file, default);
        AuthenticatedArchive archive = Read(Manifest(), image);
        image.Write(0x400, [(byte)(image.Data.ReadByte(0x400) ^ 1)]);
        byte[] before = image.Data.ReadBytes();
        Assert.Contains("authentication", Assert.Throws<InvalidDataException>(() => Acr3Restorer.Restore(image, archive, default)).Message);
        Assert.Equal(before, image.Data.ReadBytes());
    }

    [Fact]
    public void DetachedAplibMaterializesEmptySectionWithoutDamagingHeadersOrCiphertext()
    {
        byte[] cipher = RustFixture.Read("acr3-first-cipher");
        using MemoryFile file = new();
        file.Write(RustFixture.Pe(cipher, 4096));
        PeImage image = new(file, default);
        image.Materialize(0);
        uint payload = image.Append(".packed", cipher, 0x40000040);
        image.Write(0x198, new byte[8]);
        image = new(file, default);
        byte[] manifest = Manifest();
        foreach (
            (int offset, uint value) in new (int, uint)[]
            {
                (44, (uint)cipher.Length),
                (48, payload),
                (64, 0),
                (68, 0x1000),
                (72, 4096),
                (84, 0x65dc27ff),
                (88, 1),
                (96, 0x1000),
                (100, 4096),
                (104, 1613),
                (112, 2),
            }
        )
        {
            PeFixture.U32(manifest, offset, value);
        }
        Acr3Restorer.Restore(image, Read(manifest, image), default);
        Assert.Equal(RustFixture.Read("acr3-first-page"), image.Read(0x1000, 4096).ReadBytes());
        Assert.Equal(cipher, image.Read(payload, cipher.Length).ReadBytes());
        Assert.Equal("MZ"u8.ToArray(), image.Data.Slice(0, 2).ReadBytes());
    }

    [Fact]
    public void RoutesAuthenticatedCodeThroughTheMetadataAndSectionPipeline()
    {
        using MemoryFile file = InlineImage();
        PeImage image = new(file, default);
        (uint Id, byte[] Data)[] records =
        [
            (1, Manifest()),
            (2, Scs2Tests.Container(Scs2Tests.Tree(), true)),
            (12, RustFixture.Read("acr3-key-record")),
        ];
        using MemoryStream stream = new();
        using (BinaryDataWriter writer = new(stream, leaveOpen: true))
        {
            writer.WriteUInt32(0x9856d69a);
            writer.WriteUInt32(unchecked((3U - 0xb6208be5) ^ 0xeca953dc));
            foreach ((uint id, byte[] data) in records)
            {
                writer.WriteUInt32(unchecked((id - 0x129dc4e3) ^ 0x9a50c090));
                writer.WriteUInt32(unchecked(((uint)data.Length - 0x3ca1095a) ^ 0x00670c3d));
            }
            foreach ((uint _, byte[] data) in records)
            {
                writer.Write(data);
            }
        }
        ImageMetadata metadata = MetadataReader.Decode(image, BinaryData.FromBytes(stream.ToArray()), default, RustFixture.Protector);
        Assert.NotNull(metadata.Code.Authenticated);
        SectionRestorer.Restore(image, metadata.Code, default);
        Assert.Equal(RustFixture.Read("acr3-inline-plain"), image.Read(0x0a55e000, 512).ReadBytes());
    }

    [Fact]
    public void ValidatesAplibOutputAndCompleteInputExtent()
    {
        byte[] input = RustFixture.Read("acr3-aplib");
        Assert.Equal(RustFixture.Read("acr3-first-page"), AplibReader.Decode(input, 4096, default));
        foreach (uint size in new[] { 0U, 4095U, 4097U })
        {
            Assert.Throws<InvalidDataException>(() => AplibReader.Decode(input, size, default));
        }
        Assert.Throws<InvalidDataException>(() => AplibReader.Decode([.. input, 0], 4096, default));
        Assert.Throws<InvalidDataException>(() => AplibReader.Decode(input[..^1], 4096, default));
    }

    private static AuthenticatedArchive Read(byte[] manifest, PeImage image) =>
        Acr3Reader.Read(
            BinaryData.FromBytes(manifest),
            BinaryData.FromBytes(RustFixture.Read("acr3-key-record")),
            Scs2KeyWrapper.Read(RustFixture.Protector, default).Single(),
            image,
            default
        );

    private static MemoryFile InlineImage()
    {
        byte[] image = RustFixture.Pe(RustFixture.Read("acr3-inline-cipher"), 512);
        PeFixture.U32(image, 0x194, 0x0a55e000);
        MemoryFile file = new();
        file.Write(image);
        return file;
    }

    private static byte[] Manifest()
    {
        using MemoryStream stream = new();
        using BinaryDataWriter writer = new(stream, leaveOpen: true);
        writer.Write("ACR3\x01\x00\x40\x00"u8);
        writer.WriteUInt32(0);
        writer.WriteUInt32(2);
        writer.Write(RustFixture.Read("acr3-key-record").AsSpan(8, 16));
        foreach (
            uint value in new[]
            {
                1U,
                1U,
                52U,
                0U,
                0U,
                116U,
                0U,
                0U,
                4U,
                0x0a55e000U,
                512U,
                0U,
                1U,
                0xe259a671U,
                0x100U,
                0U,
                0x0a55e000U,
                512U,
                27U,
                0U,
                1U,
            }
        )
        {
            writer.WriteUInt32(value);
        }
        return stream.ToArray();
    }
}
