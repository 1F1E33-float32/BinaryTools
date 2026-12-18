using System.IO.Compression;
using BinaryTools.Tests.Fixtures;
using Xunit;

namespace BinaryTools.IO.Tests;

public sealed class ZipArchiveReaderTests
{
    [Theory]
    [InlineData(CompressionLevel.NoCompression)]
    [InlineData(CompressionLevel.Optimal)]
    public void MountsDirectoryAndReadsOnlyTheRequestedPayload(CompressionLevel compression)
    {
        byte[] selected = "selected payload"u8.ToArray();
        byte[] unused = new byte[4 * 1024 * 1024];
        new Random(7).NextBytes(unused);
        byte[] bytes = ZipFixture.Zip([("unused.bin", unused), ("assets/selected.dat", selected), ("empty", [])], compression);
        using CountingStream stream = new(bytes);
        using BinarySourceReader source = new(stream, leaveOpen: true);
        using (ZipArchiveReader archive = new(source.Data, "fixture.apk"))
        {
            Assert.Equal(3, archive.Entries.Count);
            Assert.InRange(stream.BytesRead, 1, 4096);
            Assert.Equal(selected, archive.ReadBytes("assets/selected.dat", selected.Length));
            Assert.Empty(archive.ReadBytes("empty", 0));
            Assert.Equal(selected, archive.ReadBytes("assets/selected.dat", selected.Length));
            Assert.InRange(stream.BytesRead, 1, 8192);
            Assert.Throws<InvalidDataException>(() => archive.ReadBytes("assets/selected.dat", selected.Length - 1));
            InvalidDataException missing = Assert.Throws<InvalidDataException>(() => archive.ReadBytes("Assets/selected.dat", 128));
            Assert.Contains("fixture.apk", missing.Message);
            Assert.Contains("Assets/selected.dat", missing.Message);
        }
        Assert.Equal(0x04034b50U, source.Data.ReadUInt32(0));
    }

    [Fact]
    public void ValidatesCrcAndCancellationAndReleasesTheOwnedFile()
    {
        string root = Path.Combine(Path.GetTempPath(), "BinaryTools.IO.Tests", Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(root);
        string path = Path.Combine(root, "fixture.apk");
        try
        {
            byte[] bytes = ZipFixture.Zip([("file", "payload"u8.ToArray())], CompressionLevel.NoCompression);
            using (ZipArchiveReader view = new(BinaryData.FromBytes(bytes), path))
            {
                bytes[view.Entries["file"].Compressed.Offset] ^= 1;
                InvalidDataException error = Assert.Throws<InvalidDataException>(() => view.ReadBytes("file", 128));
                Assert.Contains("CRC32", error.Message);
                Assert.Contains(path, error.Message);
                using CancellationTokenSource cancelled = new();
                cancelled.Cancel();
                Assert.Throws<OperationCanceledException>(() => view.ReadBytes("file", 128, cancelled.Token));
            }
            File.WriteAllBytes(path, bytes);
            ZipArchiveReader archive = ZipArchiveReader.Open(path);
            archive.Dispose();
            Assert.Throws<ObjectDisposedException>(() => archive.ReadBytes("file", 128));
            using Stream exclusive = StorageFile.Open(path, FileMode.Open, FileAccess.ReadWrite, FileShare.None);
        }
        finally
        {
            Directory.Delete(root, true);
        }
    }

    [Fact]
    public void RejectsTruncatedInflationAndSupportsIndependentCursors()
    {
        byte[] content = [.. Enumerable.Range(0, 2000).Select(index => (byte)index)];
        byte[] bytes = ZipFixture.Zip([("file", content)], CompressionLevel.Optimal);
        using ZipArchiveReader archive = new(BinaryData.FromBytes(bytes), "fixture.zip");
        ZipEntry entry = archive.Entries["file"];
        using ZipPayloadReader first = new(entry, 4096, default);
        using ZipPayloadReader second = new(entry, 4096, default);
        first.Position = 990;
        byte[] middle = new byte[10];
        first.ReadExactly(middle);
        Assert.Equal(content[990..1000], middle);
        Assert.Equal(content[0], second.ReadByte());
        first.Position = 0;
        byte[] complete = new byte[content.Length];
        first.ReadExactly(complete);
        first.VerifyEnd();
        Assert.Equal(content, complete);
        using ZipPayloadReader truncated = new(entry with { Size = entry.Size + 1 }, 4096, default);
        Assert.Throws<InvalidDataException>(() => truncated.ReadExactly(new byte[content.Length + 1]));
    }

    private sealed class CountingStream(byte[] bytes) : ReadOnlySeekableStreamReader(bytes.Length)
    {
        internal long BytesRead { get; private set; }

        protected override void ReadAt(long position, Span<byte> buffer)
        {
            bytes.AsSpan((int)position, buffer.Length).CopyTo(buffer);
            BytesRead += buffer.Length;
        }
    }
}
