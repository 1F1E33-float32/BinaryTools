using BinaryTools.ACEWindows;
using BinaryTools.IO;
using Org.BouncyCastle.Crypto.Engines;
using Org.BouncyCastle.Crypto.Parameters;
using Xunit;

namespace BinaryTools.ACEWindows.Tests;

public sealed class MetadataTests
{
    [Fact]
    public void RestoresEmbeddedNamesAndPreservesStringLiteralDataAndPartialBlock()
    {
        byte[] input = ResourceImage();
        using MemoryFile output = new();
        AceMetadataRestorer.Restore(BinaryData.FromBytes(input), output);
        using BinarySourceReader reader = new(output, leaveOpen: true);
        Assert.Equal(RustFixture.Read("embedded-metadata-plain"), reader.Data.ReadBytes());
        Assert.Equal("literal bytes unchanged\0"u8.ToArray(), reader.Data.Slice(0x20, 24).ReadBytes());
        Assert.Equal(0x40U, reader.Data.ReadUInt32(0x18));
        Assert.Equal("names\0types\0fields\0!"u8.ToArray(), reader.Data.Slice(0x40, 20).ReadBytes());
    }

    [Fact]
    public void InvalidResourcesAndCiphertextDoNotModifyOutput()
    {
        foreach (int at in new[] { 0xa14, 0xa54, 0xa74, 0xa80 })
        {
            byte[] input = ResourceImage();
            input[at] ^= 0x80;
            using MemoryFile output = new();
            output.Write([1, 2, 3]);
            Assert.Throws<InvalidDataException>(() => AceMetadataRestorer.Restore(BinaryData.FromBytes(input), output));
            using BinarySourceReader reader = new(output, leaveOpen: true);
            Assert.Equal(new byte[] { 1, 2, 3 }, reader.Data.ReadBytes());
        }
        using CancellationTokenSource cancellation = new();
        cancellation.Cancel();
        using MemoryFile cancelled = new();
        Assert.Throws<OperationCanceledException>(() =>
            AceMetadataRestorer.Restore(BinaryData.FromBytes(ResourceImage()), cancelled, cancellationToken: cancellation.Token)
        );
    }

    [Fact]
    public void RejectsInvalidStringRangesWithoutDecryptingLiteralTables()
    {
        byte[] data = RustFixture.Read("embedded-metadata-plain");
        PeFixture.U32(data, 0x18, (uint)data.Length - 1);
        Assert.Throws<InvalidDataException>(() => MetadataCipher.DecryptStrings(data, default));
        Assert.Throws<InvalidDataException>(() => MetadataCipher.Decrypt(BinaryData.FromBytes([1, 2, 3]), default));
    }

    [Theory]
    [InlineData(false, false)]
    [InlineData(false, true)]
    [InlineData(true, false)]
    [InlineData(true, true)]
    public void DetectsNamesAndLiteralEncryptionIndependentlyAndDoesNotDoubleDecrypt(bool namesEncrypted, bool literalsEncrypted)
    {
        byte[] plain = PlainMetadata();
        byte[] protectedData = (byte[])plain.Clone();
        if (namesEncrypted)
        {
            BlowfishEngine cipher = new();
            cipher.Init(true, new KeyParameter(protectedData.AsSpan(0x18, 8).ToArray()));
            byte[] block = new byte[8];
            for (int at = 0x180; at < 0x1c0; at += 8)
            {
                Endian.WriteUInt32(block, Endian.ReadUInt32(protectedData.AsSpan(at)), ByteOrder.BigEndian);
                Endian.WriteUInt32(block.AsSpan(4), Endian.ReadUInt32(protectedData.AsSpan(at + 4)), ByteOrder.BigEndian);
                cipher.ProcessBlock(block, 0, block, 0);
                Endian.WriteUInt32(protectedData.AsSpan(at), Endian.ReadUInt32(block, ByteOrder.BigEndian));
                Endian.WriteUInt32(protectedData.AsSpan(at + 4), Endian.ReadUInt32(block.AsSpan(4), ByteOrder.BigEndian));
            }
        }
        if (literalsEncrypted)
        {
            for (int at = 0x40; at < 0x60; at += 8)
            {
                int length = (int)Endian.ReadUInt32(protectedData.AsSpan(at));
                int index = (int)Endian.ReadUInt32(protectedData.AsSpan(at + 4));
                for (int i = 0; i < length; i++)
                {
                    protectedData[0x80 + index + i] ^= (byte)(length ^ 0x2e);
                }
            }
        }
        byte[] image = ResourceImage(protectedData);
        byte[] original = (byte[])image.Clone();
        Assert.True(AceMetadataRestorer.IsProtected(BinaryData.FromBytes(image)));
        Assert.Equal(plain, AceMetadataRestorer.Restore(BinaryData.FromBytes(image)));
        Assert.Equal(original, image);
        Assert.Equal(plain, AceMetadataRestorer.Restore(BinaryData.FromBytes(ResourceImage(plain))));
    }

    [Fact]
    public void MissingUnityLiteralDoesNotCorruptPlaintextAndDuplicateDescriptorsArePatchedOnce()
    {
        byte[] plain = PlainMetadata();
        "ordinary literal text"u8.CopyTo(plain.AsSpan(0x80));
        Assert.Equal(plain, MetadataCipher.Decrypt(BinaryData.FromBytes(plain), default));
        byte[] duplicate = PlainMetadata();
        PeFixture.U32(duplicate, 12, 16);
        duplicate.AsSpan(0x40, 8).CopyTo(duplicate.AsSpan(0x48));
        byte[] encrypted = (byte[])duplicate.Clone();
        int length = (int)Endian.ReadUInt32(encrypted.AsSpan(0x40));
        for (int i = 0; i < length; i++)
        {
            encrypted[0x80 + i] ^= (byte)(length ^ 0x2e);
        }
        Assert.Equal(duplicate, MetadataCipher.Decrypt(BinaryData.FromBytes(encrypted), default));
    }

    [Fact]
    public void RestoresClearlyEncryptedLiteralsWithoutAUnityMarker()
    {
        byte[] plain = PlainMetadata();
        PeFixture.U32(plain, 12, 8);
        PeFixture.U32(plain, 0x40, 128);
        plain.AsSpan(0x80, 128).Fill((byte)'a');
        Assert.Equal(plain, MetadataCipher.Decrypt(BinaryData.FromBytes(plain), default));
        byte[] encrypted = (byte[])plain.Clone();
        for (int i = 0; i < 128; i++)
        {
            encrypted[0x80 + i] ^= 0xae;
        }
        Assert.Equal(plain, MetadataCipher.Decrypt(BinaryData.FromBytes(encrypted), default));
    }

    [Fact]
    public void CorruptLiteralDescriptorLeavesCallerOutputUnchanged()
    {
        byte[] plain = PlainMetadata();
        PeFixture.U32(plain, 0x44, 0x1000);
        using MemoryFile output = new();
        output.Write([1, 2, 3]);
        Assert.Throws<InvalidDataException>(() => AceMetadataRestorer.Restore(BinaryData.FromBytes(ResourceImage(plain)), output));
        output.Position = 0;
        byte[] unchanged = new byte[3];
        output.ReadExactly(unchanged);
        Assert.Equal(new byte[] { 1, 2, 3 }, unchanged);
    }

    private static byte[] PlainMetadata()
    {
        byte[] data = new byte[0x200];
        PeFixture.U32(data, 0, 0xfab11baf);
        PeFixture.U32(data, 4, 31);
        PeFixture.U32(data, 8, 0x40);
        PeFixture.U32(data, 12, 0x20);
        PeFixture.U32(data, 16, 0x80);
        PeFixture.U32(data, 20, 0x80);
        PeFixture.U32(data, 24, 0x180);
        PeFixture.U32(data, 28, 0x40);
        byte[][] literals = ["UnityEngine.CoreModule"u8.ToArray(), "你好世界"u8.ToArray(), "Hi!"u8.ToArray(), new byte[46]];
        int index = 0;
        for (int i = 0; i < literals.Length; i++)
        {
            PeFixture.U32(data, 0x40 + i * 8, (uint)literals[i].Length);
            PeFixture.U32(data, 0x44 + i * 8, (uint)index);
            literals[i].CopyTo(data, 0x80 + index);
            index += literals[i].Length;
        }
        "<Module>\0System.String\0UnityEngine.Object\0"u8.CopyTo(data.AsSpan(0x180));
        return data;
    }

    internal static byte[] ResourceImage(byte[]? resource = null)
    {
        byte[] bytes = PeFixture.Create();
        PeFixture.U32(bytes, 0x118, 0x3000);
        PeFixture.U32(bytes, 0x11c, 0x200);
        bytes.AsSpan(0xa00, 0x200).Clear();
        PeFixture.U16(bytes, 0xa0c, 1);
        PeFixture.U32(bytes, 0xa10, 0x80000060);
        PeFixture.U32(bytes, 0xa14, 0x80000020);
        PeFixture.U16(bytes, 0xa2e, 1);
        PeFixture.U32(bytes, 0xa30, 130);
        PeFixture.U32(bytes, 0xa34, 0x80000040);
        PeFixture.U16(bytes, 0xa4e, 1);
        PeFixture.U32(bytes, 0xa50, 2052);
        PeFixture.U32(bytes, 0xa54, 0x70);
        PeFixture.U16(bytes, 0xa60, 3);
        "C\0F\0G\0"u8.CopyTo(bytes.AsSpan(0xa62));
        byte[] cipher = resource ?? RustFixture.Read("embedded-metadata-cipher");
        if (cipher.Length + 0x80 > 0x200)
        {
            PeFixture.U32(bytes, 0x11c, 0x400);
        }
        PeFixture.U32(bytes, 0xa70, 0x3080);
        PeFixture.U32(bytes, 0xa74, (uint)cipher.Length);
        cipher.CopyTo(bytes, 0xa80);
        return bytes;
    }
}
