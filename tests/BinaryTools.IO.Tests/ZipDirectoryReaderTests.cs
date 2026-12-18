using System.IO.Compression;
using System.Text.Json;
using BinaryTools.Tests.Fixtures;
using Xunit;

namespace BinaryTools.IO.Tests;

public sealed class ZipDirectoryReaderTests
{
    [Fact]
    public void StoredNestedApkHeadersDoNotReadUnrelatedPayloads()
    {
        string versionAssetPath = "assets/version.json";
        byte[] metadata = JsonSerializer.SerializeToUtf8Bytes(new { Version = "fixture-version" });
        byte[] apk = ZipFixture.Zip(
            [("assets/unused.bundle", new byte[4 * 1024 * 1024]), (versionAssetPath, metadata)],
            CompressionLevel.NoCompression
        );
        byte[] package = ZipFixture.Zip([("UnityDataAssetPack.apk", apk)], CompressionLevel.NoCompression);
        using CountingStream stream = new(package);
        using BinarySourceReader source = new(stream, leaveOpen: true);
        ZipEntry outer = ZipDirectoryReader.Read(source.Data, default)["UnityDataAssetPack.apk"];
        ZipEntry inner = ZipDirectoryReader.Read(outer.Compressed, default)[versionAssetPath];
        Assert.Equal(metadata, inner.Compressed.ReadBytes());
        Assert.InRange(stream.BytesRead, 1, 4096);
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public void ReadsAndRejectsCorruptZip64EndRecords(bool extendedEntry)
    {
        byte[] payload = "zip64 payload"u8.ToArray();
        const string name = "entry.bin";
        using MemoryStream output = new();
        using BinaryDataWriter writer = new(output, leaveOpen: true);
        const uint crc = 0x12345678u;
        writer.WriteUInt32(0x04034b50);
        writer.WriteUInt16(20);
        writer.WriteUInt16(0);
        writer.WriteUInt16(0);
        writer.WriteUInt32(0);
        writer.WriteUInt32(crc);
        writer.WriteUInt32(extendedEntry ? uint.MaxValue : (uint)payload.Length);
        writer.WriteUInt32(extendedEntry ? uint.MaxValue : (uint)payload.Length);
        writer.WriteUInt16((ushort)name.Length);
        writer.WriteUInt16(extendedEntry ? (ushort)20 : (ushort)0);
        writer.WriteUtf8(name);
        long extra = writer.Position;
        if (extendedEntry)
        {
            writer.WriteUInt16(1);
            writer.WriteUInt16(16);
            writer.WriteUInt64((ulong)payload.Length);
            writer.WriteUInt64((ulong)payload.Length);
        }
        writer.Write(payload);
        long directory = writer.Position;
        writer.WriteUInt32(0x02014b50);
        writer.WriteUInt16(20);
        writer.WriteUInt16(20);
        writer.WriteUInt16(0);
        writer.WriteUInt16(0);
        writer.WriteUInt32(0);
        writer.WriteUInt32(crc);
        writer.WriteUInt32((uint)payload.Length);
        writer.WriteUInt32((uint)payload.Length);
        writer.WriteUInt16((ushort)name.Length);
        writer.WriteUInt16(extendedEntry ? (ushort)12 : (ushort)0);
        writer.Write(new byte[10]);
        writer.WriteUInt32(extendedEntry ? uint.MaxValue : 0);
        writer.WriteUtf8(name);
        if (extendedEntry)
        {
            writer.WriteUInt16(1);
            writer.WriteUInt16(8);
            writer.WriteUInt64(0);
        }
        long zip64 = writer.Position;
        writer.WriteUInt32(0x06064b50);
        writer.WriteUInt64(44);
        writer.WriteUInt16(45);
        writer.WriteUInt16(45);
        writer.WriteUInt64(0);
        writer.WriteUInt64(1);
        writer.WriteUInt64(1);
        writer.WriteUInt64((ulong)(zip64 - directory));
        writer.WriteUInt64((ulong)directory);
        writer.WriteUInt32(0x07064b50);
        writer.WriteUInt32(0);
        writer.WriteUInt64((ulong)zip64);
        writer.WriteUInt32(1);
        writer.WriteUInt32(0x06054b50);
        writer.WriteUInt32(0);
        writer.WriteUInt16(1);
        writer.WriteUInt16(1);
        writer.WriteUInt32((uint)(zip64 - directory));
        writer.WriteUInt32((uint)directory);
        writer.WriteUInt16(0);
        byte[] zip = output.ToArray();
        ZipEntry entry = ZipDirectoryReader.Read(BinaryData.FromBytes(zip), default)[name];
        Assert.Equal(payload, entry.Compressed.ReadBytes());
        if (extendedEntry)
        {
            byte[] badLength = (byte[])zip.Clone();
            badLength[extra + 4] ^= 1;
            Assert.Throws<InvalidDataException>(() => ZipDirectoryReader.Read(BinaryData.FromBytes(badLength), default));
            byte[] badOffset = (byte[])zip.Clone();
            badOffset[zip64 - 1] = 0xFF;
            Assert.Throws<InvalidDataException>(() => ZipDirectoryReader.Read(BinaryData.FromBytes(badOffset), default));
        }
        byte[] broken = (byte[])zip.Clone();
        broken[^6] ^= 1;
        Assert.Throws<InvalidDataException>(() => ZipDirectoryReader.Read(BinaryData.FromBytes(broken), default));
    }

    private sealed class CountingStream(byte[] bytes) : ReadOnlySeekableStreamReader(bytes.Length)
    {
        public long BytesRead { get; private set; }

        protected override void ReadAt(long position, Span<byte> buffer)
        {
            bytes.AsSpan((int)position, buffer.Length).CopyTo(buffer);
            BytesRead += buffer.Length;
        }
    }
}
