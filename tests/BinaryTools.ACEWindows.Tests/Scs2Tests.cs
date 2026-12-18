using System.IO.Compression;
using System.Security.Cryptography;
using BinaryTools.ACEWindows;
using BinaryTools.IO;
using Xunit;

namespace BinaryTools.ACEWindows.Tests;

public sealed class Scs2Tests
{
    private static ReadOnlySpan<byte> WrappingKey =>
        [
            0xfc,
            0x37,
            0x06,
            0x42,
            0xe3,
            0x9a,
            0x66,
            0x51,
            0xdb,
            0x87,
            0x41,
            0xc5,
            0x43,
            0xf8,
            0x6e,
            0xdf,
            0x00,
            0xf2,
            0xd7,
            0xa6,
            0xaf,
            0xcc,
            0x4f,
            0xef,
            0x82,
            0x88,
            0xde,
            0x24,
            0xaa,
            0x6c,
            0x14,
            0x16,
        ];

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public void ReadsAuthenticatedTreesAndRoutesMetadataBySignature(bool compressed)
    {
        byte[] tree = Tree();
        byte[] container = Container(tree, compressed);
        BinaryData plain = Scs2Cipher.Decrypt(BinaryData.FromBytes(container), default);
        Assert.Equal(tree, plain.ReadBytes());
        (ulong? seed, uint entry, TailTarget? tail) = ConfigurationReader.ReadScs2(plain, false, default);
        Assert.Equal(0x11223344UL, seed);
        Assert.Equal(0x1000U, entry);
        Assert.Null(tail);
        PeImage image = new(BinaryData.FromBytes(PeFixture.Create()), default);
        using MemoryStream layout = new();
        using (BinaryDataWriter writer = new(layout, leaveOpen: true))
        {
            writer.WriteUInt32(1);
            writer.WriteUInt32(0x1000);
            writer.WriteUInt32(0x200);
            writer.WriteUInt32(0x200);
            writer.WriteUInt32(1);
            writer.WriteUInt32(0x1000);
            writer.WriteUInt32(0x200);
        }
        ImageMetadata metadata = MetadataReader.Decode(image, BinaryData.FromBytes(Metadata(layout.ToArray(), container)), default);
        Assert.Equal(0x1000U, metadata.EntryPoint);
        Assert.Equal(0x11223344U, metadata.Code.XorSeed);
        Assert.Single(metadata.Code.Regions);
    }

    [Fact]
    public void AuthenticatesHeaderPayloadAndTag()
    {
        byte[] valid = Container(Tree(), true);
        foreach (int offset in new[] { 0x20, 0x34, 0x54, 0x60, 0x80, valid.Length - 1 })
        {
            byte[] invalid = (byte[])valid.Clone();
            invalid[offset] ^= 1;
            InvalidDataException error = Assert.Throws<InvalidDataException>(() => Scs2Cipher.Decrypt(BinaryData.FromBytes(invalid), default));
            Assert.Contains("authentication", error.Message);
        }
        using CancellationTokenSource cancellation = new();
        cancellation.Cancel();
        Assert.Throws<OperationCanceledException>(() => Scs2Cipher.Decrypt(BinaryData.FromBytes(valid), cancellation.Token));
    }

    [Fact]
    public void ValidatesAuthenticatedDeclaredLengthsAndCompressedStreamExtent()
    {
        byte[] tree = Tree();
        Assert.Throws<InvalidDataException>(() => Scs2Cipher.Decrypt(BinaryData.FromBytes(Container(tree, false, (uint)tree.Length + 1)), default));
        Assert.Throws<InvalidDataException>(() => Scs2Cipher.Decrypt(BinaryData.FromBytes(Container(tree, true, (uint)tree.Length - 1)), default));
        Assert.Throws<InvalidDataException>(() => Scs2Cipher.Decrypt(BinaryData.FromBytes(Container(tree, true, (uint)tree.Length + 1)), default));
        Assert.Throws<InvalidDataException>(() => Scs2Cipher.Decrypt(BinaryData.FromBytes(Container(tree, true, trailingByte: true)), default));
        byte[] invalid = Container(tree, false);
        PeFixture.U16(invalid, 4, 3);
        Assert.Throws<NotSupportedException>(() => Scs2Cipher.Decrypt(BinaryData.FromBytes(invalid), default));
        invalid = Container(tree, false);
        PeFixture.U32(invalid, 0x10, (1 << 26) + 1);
        Assert.Throws<InvalidDataException>(() => Scs2Cipher.Decrypt(BinaryData.FromBytes(invalid), default));
    }

    [Fact]
    public void UnwrapsInnerArchiveKeysAndIgnoresUnselectedBinaryTailProperties()
    {
        byte[] properties = ConfigurationFixture.Properties(SealedFixture.Container);
        byte[] tree = properties[0x114..];
        byte[] wrapped = Wrap(ConfigurationCipher.DefaultKey);
        using MemoryStream encoded = new();
        using (BinaryDataWriter writer = new(encoded, leaveOpen: true))
        {
            ConfigurationFixture.Encoded(writer, wrapped);
        }
        byte[] bytes = encoded.ToArray();
        bytes.AsSpan(16).CopyTo(tree.AsSpan(tree.Length - 32));
        BinaryData plain = Scs2Cipher.Decrypt(BinaryData.FromBytes(Container(tree, true)), default);
        (ulong? seed, uint entry, TailTarget? tail) = ConfigurationReader.ReadScs2(plain, true, default);
        Assert.Equal(0x12345678UL, seed);
        Assert.Equal(0x1000U, entry);
        Assert.Equal(new TailTarget("module.dll", 0x1200, 0x200), tail);

        byte[] binary = Tree(binaryTail: true);
        Assert.Null(ConfigurationReader.ReadScs2(BinaryData.FromBytes(binary), false, default).Tail);
        Assert.Throws<InvalidDataException>(() => ConfigurationReader.ReadScs2(BinaryData.FromBytes(binary), true, default));
    }

    [Fact]
    public void ReadsDeepPropertyTreesWithoutRecursionAndRejectsTruncation()
    {
        byte[] tree = Tree(depth: 1024);
        Assert.Equal(0x1000U, ConfigurationReader.ReadScs2(BinaryData.FromBytes(tree), false, default).Entry);
        Assert.Throws<InvalidDataException>(() => ConfigurationReader.ReadScs2(BinaryData.FromBytes(tree[..^1]), false, default));
    }

    private static byte[] Tree(int depth = 0, bool binaryTail = false)
    {
        using MemoryStream stream = new();
        using BinaryDataWriter writer = new(stream, leaveOpen: true);
        writer.WriteUInt32(9);
        writer.WriteUInt64(1);
        writer.WriteUInt64(0x48a151668018010c);
        writer.WriteUInt32(9);
        writer.WriteUInt64((ulong)(1 + (depth > 0 ? 1 : 0) + (binaryTail ? 1 : 0)));
        writer.WriteUInt64(0xdd0dc94a202541e0);
        writer.WriteUInt32(9);
        writer.WriteUInt64(2);
        ConfigurationFixture.Integer(writer, 0xe765f77f5e6df18d, 0x11223344);
        ConfigurationFixture.Integer(writer, 0x61e0fb3d42b4473d, 0x1000);
        if (depth > 0)
        {
            writer.WriteUInt64(0x100);
            for (int i = 0; i < depth; i++)
            {
                writer.WriteUInt32(9);
                writer.WriteUInt64(1);
                writer.WriteUInt64((ulong)i);
            }
            writer.WriteUInt32(8);
            writer.WriteUInt16(1);
        }
        if (binaryTail)
        {
            writer.WriteUInt64(0x76cb8d3b8516e54f);
            writer.WriteUInt32(9);
            writer.WriteUInt64(1);
            writer.WriteUInt64(0x29b5533182ef7d79);
            writer.WriteUInt32(12);
            ConfigurationFixture.Encoded(writer, []);
            ConfigurationFixture.Encoded(writer, [1, 2, 3]);
        }
        return stream.ToArray();
    }

    private static byte[] Wrap(ReadOnlySpan<byte> key)
    {
        byte[] wrapped = new byte[32];
        for (int i = 0; i < wrapped.Length; i++)
        {
            byte value = (byte)(key[i] ^ WrappingKey[i]);
            wrapped[i] = (byte)(((value << 3) | (value >> 5)) ^ 0x31);
        }
        return wrapped;
    }

    private static byte[] Container(byte[] tree, bool compressed, uint? declaredSize = null, bool trailingByte = false)
    {
        byte[] payload = tree;
        if (compressed)
        {
            using MemoryStream stream = new();
            using (ZLibStream encoder = new(stream, CompressionLevel.SmallestSize, leaveOpen: true))
            {
                encoder.Write(tree);
            }
            if (trailingByte)
            {
                stream.WriteByte(0);
            }
            payload = stream.ToArray();
        }
        byte[] result = new byte[0x80 + payload.Length + 16];
        "SCS2"u8.CopyTo(result);
        PeFixture.U16(result, 4, 2);
        PeFixture.U16(result, 6, 0x80);
        PeFixture.U32(result, 8, compressed ? 1U : 0U);
        PeFixture.U32(result, 16, declaredSize ?? (uint)tree.Length);
        PeFixture.U32(result, 20, 1);
        PeFixture.U64(result, 24, (ulong)result.Length);
        byte[] key = [.. Enumerable.Range(0, 32).Select(static i => (byte)i)];
        Wrap(key).CopyTo(result, 0x34);
        using ChaCha20Poly1305 cipher = new(key);
        cipher.Encrypt(
            result.AsSpan(0x54, 12),
            payload,
            result.AsSpan(0x80, payload.Length),
            result.AsSpan(result.Length - 16),
            result.AsSpan(0, 0x80)
        );
        return result;
    }

    private static byte[] Metadata(byte[] layout, byte[] configuration)
    {
        using MemoryStream stream = new();
        using BinaryDataWriter writer = new(stream, leaveOpen: true);
        writer.WriteUInt32(0x9856d69a);
        writer.WriteUInt32(unchecked((2U - 0xb6208be5) ^ 0xeca953dc));
        foreach ((uint id, byte[] data) in new (uint, byte[])[] { (1, layout), (2, configuration) })
        {
            writer.WriteUInt32(unchecked((id - 0x129dc4e3) ^ 0x9a50c090));
            writer.WriteUInt32(unchecked(((uint)data.Length - 0x3ca1095a) ^ 0x00670c3d));
        }
        writer.Write(layout);
        writer.Write(configuration);
        return stream.ToArray();
    }
}
