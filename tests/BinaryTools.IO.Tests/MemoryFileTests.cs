using Xunit;

namespace BinaryTools.IO.Tests;

public sealed class MemoryFileTests
{
    [Fact]
    public void SparseRewriteAndTruncationNeverExposeOldBytes()
    {
        using MemoryFile file = new();
        long boundary = 3L << 30;
        file.Position = boundary - 2;
        file.Write([1, 2, 3, 4]);
        file.Position = boundary - 1;
        file.Write([7, 8]);
        file.Seek(-5, SeekOrigin.End);
        byte[] bytes = new byte[5];
        file.ReadExactly(bytes);
        Assert.Equal(new byte[] { 0, 1, 7, 8, 4 }, bytes);
        file.SetLength(boundary - 1);
        file.SetLength(boundary + 2);
        file.Seek(-5, SeekOrigin.End);
        file.ReadExactly(bytes);
        Assert.Equal(new byte[] { 0, 1, 0, 0, 0 }, bytes);
        file.SetLength(0);
        file.SetLength(boundary + 2);
        file.Seek(-5, SeekOrigin.End);
        file.ReadExactly(bytes);
        Assert.Equal(new byte[5], bytes);
    }

    [Fact]
    public void ReplacementTransfersOwnershipAndInvalidatesBorrowedReadsOnDisposal()
    {
        using MemoryFile file = new();
        file.Write([1, 2, 3, 4]);
        using (MemoryFile replacement = new())
        {
            replacement.Write([5, 6]);
            file.ReplaceWith(replacement);
            Assert.Equal(0, replacement.Length);
            replacement.Write([9]);
        }
        using BinarySourceReader source = new(file, leaveOpen: true);
        Assert.Equal(new byte[] { 5, 6 }, source.Data.ReadBytes());
        file.Dispose();
        Assert.Throws<ObjectDisposedException>(() => source.Data.ReadByte(0));
        Assert.Throws<ObjectDisposedException>(() => file.Seek(-1, SeekOrigin.Begin));
        using MemoryFile other = new();
        Assert.Throws<ObjectDisposedException>(() => file.ReplaceWith(other));
    }

    [Fact]
    public void RejectsInvalidBufferArguments()
    {
        using MemoryFile file = new();
        byte[] buffer = new byte[4];
        Assert.Throws<ArgumentOutOfRangeException>(() => file.Read(buffer, 3, 2));
        Assert.Throws<ArgumentOutOfRangeException>(() => file.Write(buffer, 3, 2));
        Assert.Throws<ArgumentOutOfRangeException>(() => file.Read(buffer, -1, 1));
        Assert.Throws<ArgumentOutOfRangeException>(() => file.Write(buffer, 0, -1));
    }

    [Fact]
    public void PublishingIncludesHolesAndPreservesTheCursorAndPreviousFileOnCancellation()
    {
        string root = Path.Combine(Path.GetTempPath(), "BinaryTools.IO.Tests", Guid.NewGuid().ToString("N"));
        string path = Path.Combine(root, "result");
        try
        {
            using MemoryFile file = new();
            file.Position = 150000;
            file.WriteByte(7);
            file.Position = 42;
            file.Save(path, default);
            Assert.Equal(42, file.Position);
            file.SetLength(0);
            Assert.Throws<OperationCanceledException>(() => file.Save(path, new CancellationToken(true)));
            byte[] expected = new byte[150001];
            expected[^1] = 7;
            Assert.Equal(expected, StorageFile.ReadAllBytes(path));
        }
        finally
        {
            if (Directory.Exists(root))
            {
                Directory.Delete(root, true);
            }
        }
    }
}
