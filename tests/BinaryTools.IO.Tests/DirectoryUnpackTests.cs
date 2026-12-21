using BinaryTools.IO;
using Xunit;

namespace BinaryTools.IO.Tests;

public sealed class DirectoryUnpackTests
{
    [Fact]
    public void PreservesFirstOutputAndReportsConflictingDestinationsAndScanSkips()
    {
        string root = Path.Combine(Path.GetTempPath(), "BinaryTools.IO.Tests", Guid.NewGuid().ToString("N"));
        try
        {
            AtomicFileWriter.WriteBytes(Path.Combine(root, "source.dat"), [1]);
            AtomicFileWriter.WriteBytes(Path.Combine(root, "sub", "nested.dat"), [2]);
            AtomicFileWriter.WriteBytes(Path.Combine(root, "sub", "unpack", "ignored.dat"), [2]);
            AtomicFileWriter.WriteBytes(Path.Combine(root, "notes.i64"), [3]);
            DirectoryUnpackContext context = new(root);
            Assert.Equal(Path.Combine(root, "source.dat"), Assert.Single(context.Inputs));
            context.Process(
                "first",
                () => context.Publish("first", "file.dat", "metadata", destination => AtomicFileWriter.WriteBytes(destination, [4]))
            );
            context.Process(
                "second",
                () => context.Publish("second", "file.dat", "metadata", destination => AtomicFileWriter.WriteBytes(destination, [5]))
            );
            context.Process("third", () => context.Publish("third", "../escape.dat", "metadata", static _ => throw new IOException("must not run")));
            DirectoryUnpackResult result = context.Result("test");
            Assert.Single(result.Files);
            Assert.Equal(2, result.Failures.Count);
            Assert.Equal(new byte[] { 4 }, StorageFile.ReadAllBytes(Path.Combine(root, "unpack", "file.dat")));
            Assert.Contains("Multiple inputs", result.Failures[0].Error, StringComparison.Ordinal);
        }
        finally
        {
            Directory.Delete(root, true);
        }
    }

    [Fact]
    public void RejectsOccupiedOutputAndPropagatesCancellation()
    {
        string root = Path.Combine(Path.GetTempPath(), "BinaryTools.IO.Tests", Guid.NewGuid().ToString("N"));
        try
        {
            AtomicFileWriter.WriteBytes(Path.Combine(root, "unpack"), [1]);
            Assert.Throws<IOException>(() => new DirectoryUnpackContext(root));
            using CancellationTokenSource cancellation = new();
            cancellation.Cancel();
            Assert.Throws<OperationCanceledException>(() => new DirectoryUnpackContext(Path.GetDirectoryName(root) ?? root, cancellation.Token));
        }
        finally
        {
            Directory.Delete(root, true);
        }
    }
}
