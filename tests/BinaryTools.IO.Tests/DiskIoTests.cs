using System.Buffers.Binary;
using System.Collections.Concurrent;
using BinaryTools.IO;
using Microsoft.Win32.SafeHandles;
using Xunit;

namespace BinaryTools.IO.Tests;

public sealed class DiskIoTests
{
    private const int Mb = 1024 * 1024;

    [Fact]
    public void ExtentLocationsFollowAllocationAcrossFragmentedAndSparseRuns()
    {
        if (!OperatingSystem.IsWindows())
        {
            return;
        }
        byte[] extent = new byte[32];
        BinaryPrimitives.WriteUInt32LittleEndian(extent, 1);
        BinaryPrimitives.WriteInt64LittleEndian(extent.AsSpan(16), 8);
        BinaryPrimitives.WriteInt64LittleEndian(extent.AsSpan(24), 200);
        Assert.Equal((1867776L, 0L, 32768L), WindowsDiskLayout.DecodeExtent(extent, 3, 4096, 1048576));
        BinaryPrimitives.WriteInt64LittleEndian(extent.AsSpan(8), 8);
        BinaryPrimitives.WriteInt64LittleEndian(extent.AsSpan(16), 12);
        BinaryPrimitives.WriteInt64LittleEndian(extent.AsSpan(24), 20);
        Assert.Equal((1130496L, 32768L, 16384L), WindowsDiskLayout.DecodeExtent(extent, 10, 4096, 1048576));
        BinaryPrimitives.WriteInt64LittleEndian(extent.AsSpan(24), -1);
        Assert.Equal(((long?)null, 32768L, 16384L), WindowsDiskLayout.DecodeExtent(extent, 10, 4096, 1048576));
        BinaryPrimitives.WriteInt64LittleEndian(extent.AsSpan(24), long.MaxValue);
        Assert.Null(WindowsDiskLayout.DecodeExtent(extent, 10, 4096, 1048576).Position);
        BinaryPrimitives.WriteInt64LittleEndian(extent.AsSpan(16), 8);
        Assert.Equal(((long?)null, 0L, 0L), WindowsDiskLayout.DecodeExtent(extent, 10, 4096, 1048576));
        Assert.Equal(((long?)null, 0L, 0L), WindowsDiskLayout.DecodeExtent(extent.AsSpan(0, 24), 10, 4096, 1048576));
    }

    [Fact]
    public void FileAreaKeepsClusterSizeWhenTheRetrievalBaseIsUnavailable()
    {
        if (!OperatingSystem.IsWindows())
        {
            return;
        }
        Assert.Equal((4096L, 1048576L), WindowsDiskLayout.ResolveFileArea(8, 512, null, 1048576));
        Assert.Equal((4096L, 1048576L + 2048 * 512), WindowsDiskLayout.ResolveFileArea(8, 512, 2048, 1048576));
        Assert.Equal((4096L, 1048576L), WindowsDiskLayout.ResolveFileArea(8, 512, -1, 1048576));
        Assert.Equal((0L, 1048576L), WindowsDiskLayout.ResolveFileArea(0, 512, 0, 1048576));
        Assert.Equal((4096L, 1048576L), WindowsDiskLayout.ResolveFileArea(8, 512, long.MaxValue, 1048576));
    }

    [Fact]
    public async Task PendingDiskRequestsPreferTheEndOfTheGrantedTransferAndKeepUnknownLocations()
    {
        DiskIoQueue disk = new();
        using IDisposable first = await disk.EnterAsync(100, 400);
        Task<IDisposable> far = disk.EnterAsync(1000, 1).AsTask();
        Task<IDisposable> unknown = disk.EnterAsync(null, 1).AsTask();
        // Nearer to where the first transfer started, but the head has moved on to its end at 500.
        Task<IDisposable> behind = disk.EnterAsync(110, 1).AsTask();
        Task<IDisposable> continuation = disk.EnterAsync(520, 1).AsTask();
        Assert.False(far.IsCompleted);
        Assert.False(unknown.IsCompleted);
        Assert.False(behind.IsCompleted);
        Assert.False(continuation.IsCompleted);
        // Another physical disk does not share this queue.
        using IDisposable independent = await new DiskIoQueue().EnterAsync(0, 1);
        first.Dispose();
        using IDisposable second = await continuation.WaitAsync(TimeSpan.FromSeconds(5));
        Assert.False(behind.IsCompleted);
        second.Dispose();
        using IDisposable third = await behind.WaitAsync(TimeSpan.FromSeconds(5));
        Assert.False(far.IsCompleted);
        third.Dispose();
        using IDisposable fourth = await far.WaitAsync(TimeSpan.FromSeconds(5));
        Assert.False(unknown.IsCompleted);
        fourth.Dispose();
        using IDisposable last = await unknown.WaitAsync(TimeSpan.FromSeconds(5));
    }

    [Fact]
    public async Task UnknownLocationsCannotBeStarvedByNearbyReads()
    {
        DiskIoQueue disk = new();
        using IDisposable first = await disk.EnterAsync(0, 1);
        Task<IDisposable> unknown = disk.EnterAsync(null, 1).AsTask();
        Task<IDisposable>[] reads = [.. Enumerable.Range(0, 40).Select(_ => disk.EnterAsync(0, 1).AsTask())];
        first.Dispose();
        for (int i = 0; i < 32; i++)
        {
            using IDisposable read = await reads[i].WaitAsync(TimeSpan.FromSeconds(5));
            Assert.False(unknown.IsCompleted);
        }
        using IDisposable unknownLease = await unknown.WaitAsync(TimeSpan.FromSeconds(5));
        Assert.False(reads[32].IsCompleted);
        unknownLease.Dispose();
        for (int i = 32; i < reads.Length; i++)
        {
            using IDisposable read = await reads[i].WaitAsync(TimeSpan.FromSeconds(5));
        }
    }

    [Fact]
    public async Task CancellationRemovesWaitingRequestWithoutBlockingTheDisk()
    {
        DiskIoQueue disk = new();
        using IDisposable first = await disk.EnterAsync(0, 1);
        using CancellationTokenSource cancellation = new();
        Task<IDisposable> cancelled = disk.EnterAsync(1, 1, cancellation.Token).AsTask();
        Task<IDisposable> next = disk.EnterAsync(2, 1).AsTask();
        cancellation.Cancel();
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => cancelled);
        Assert.False(next.IsCompleted);
        first.Dispose();
        using IDisposable lease = await next.WaitAsync(TimeSpan.FromSeconds(5));
    }

    [Fact]
    public void DiskSourcesGrowSequentialWindowsAndKeepSeparateIndexAndPayloadWindows()
    {
        string root = CreateRoot();
        string path = Path.Combine(root, "archive.bin");
        byte[] bytes = Pattern(8 * Mb + 73);
        try
        {
            File.WriteAllBytes(path, bytes);
            ConcurrentQueue<long> reads = [];
            SafeFileHandle handle = File.OpenHandle(path, FileMode.Open, FileAccess.Read, FileShare.Read, FileOptions.RandomAccess);
            BinarySourceReader source = new(handle, new DiskFile(handle, new(), Log(reads)));
            using (source)
            {
                foreach (int offset in new[] { 0, 20, 2, 127, 31 })
                {
                    Assert.Equal(BinaryPrimitives.ReadUInt32LittleEndian(bytes.AsSpan(offset)), source.Data.ReadUInt32(offset));
                }
                Assert.Equal([0L], reads);
                byte[] chunk = new byte[64 * 1024];
                for (int offset = 0; offset < 8 * Mb; offset += chunk.Length)
                {
                    source.Data.ReadExactly(offset, chunk);
                    Assert.True(bytes.AsSpan(offset, chunk.Length).SequenceEqual(chunk));
                }
                Assert.Equal([0L, Mb, 3L * Mb, 7L * Mb], reads);
                // An index read elsewhere replaces only the older window; the payload window stays usable.
                Assert.Equal(BinaryPrimitives.ReadUInt32LittleEndian(bytes.AsSpan(100)), source.Data.ReadUInt32(100));
                Assert.Equal(BinaryPrimitives.ReadUInt32LittleEndian(bytes.AsSpan(7 * Mb + 10)), source.Data.ReadUInt32(7 * Mb + 10));
                Assert.Equal(BinaryPrimitives.ReadUInt32LittleEndian(bytes.AsSpan(200)), source.Data.ReadUInt32(200));
                Assert.Equal(BinaryPrimitives.ReadUInt32LittleEndian(bytes.AsSpan(7 * Mb + 20)), source.Data.ReadUInt32(7 * Mb + 20));
                Assert.Equal(5, reads.Count);
                byte[] boundary = new byte[20];
                source.Data.ReadExactly(Mb + 90, boundary);
                Assert.Equal(bytes.AsSpan(Mb + 90, 20).ToArray(), boundary);
                Assert.Equal([0L, Mb, 3L * Mb, 7L * Mb, 100L, Mb + 100L], reads);
                byte[] tail = new byte[3];
                source.Data.ReadExactly(bytes.Length - 3, tail);
                Assert.Equal(bytes[^3..], tail);
                Assert.Throws<InvalidDataException>(() => source.Data.ReadUInt32(bytes.Length - 3));
            }
            Assert.True(handle.IsClosed);
            Assert.Throws<ObjectDisposedException>(() => source.Data.ReadUInt32(0));
        }
        finally
        {
            Directory.Delete(root, true);
        }
    }

    [Fact]
    public async Task WorkersSharingADiskSourceKeepTheirOwnWindows()
    {
        const int workers = 4;
        string root = CreateRoot();
        string path = Path.Combine(root, "archive.bin");
        byte[] bytes = Pattern(workers * 2 * Mb);
        try
        {
            File.WriteAllBytes(path, bytes);
            ConcurrentQueue<long> reads = [];
            SafeFileHandle handle = File.OpenHandle(path, FileMode.Open, FileAccess.Read, FileShare.Read, FileOptions.RandomAccess);
            using BinarySourceReader source = new(handle, new DiskFile(handle, new(), Log(reads)));
            byte[][] results = [.. Enumerable.Range(0, workers).Select(static _ => new byte[2 * Mb])];
            await Task.WhenAll(
                Enumerable
                    .Range(0, workers)
                    .Select(worker =>
                        Task.Factory.StartNew(
                            () =>
                            {
                                for (int offset = 0; offset < 2 * Mb; offset += 64 * 1024)
                                {
                                    source.Data.ReadExactly(worker * 2L * Mb + offset, results[worker].AsSpan(offset, 64 * 1024));
                                }
                            },
                            CancellationToken.None,
                            TaskCreationOptions.LongRunning,
                            TaskScheduler.Default
                        )
                    )
            );
            for (int worker = 0; worker < workers; worker++)
            {
                Assert.True(bytes.AsSpan(worker * 2 * Mb, 2 * Mb).SequenceEqual(results[worker]));
            }
            // Each worker refills once for its first window and once for the doubled continuation.
            Assert.Equal(2 * workers, reads.Count);
        }
        finally
        {
            Directory.Delete(root, true);
        }
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task DiskStreamsGrowSequentialReadsAndSeekWithoutTakingTheDisk(bool asynchronous)
    {
        string root = CreateRoot();
        string path = Path.Combine(root, "resource.bin");
        byte[] bytes = Pattern(4 * Mb + 5);
        Stream? stream = null;
        try
        {
            File.WriteAllBytes(path, bytes);
            ConcurrentQueue<long> reads = [];
            FileStream file = new(path, FileMode.Open, FileAccess.Read, FileShare.Read, 1, asynchronous);
            stream = new DiskReadStream(file, new DiskFile(file.SafeFileHandle, new(), Log(reads)));
            using MemoryStream copy = new();
            if (asynchronous)
            {
                await stream.CopyToAsync(copy, 64 * 1024);
            }
            else
            {
                stream.CopyTo(copy, 64 * 1024);
            }
            Assert.Equal(bytes, copy.ToArray());
            Assert.Equal([0L, Mb, 3L * Mb], reads);
            Assert.Equal(bytes.Length, stream.Length);
            stream.Seek(-4, SeekOrigin.End);
            stream.Position = 10;
            Assert.Equal(3, reads.Count);
            byte[] small = new byte[4];
            if (asynchronous)
            {
                await stream.ReadExactlyAsync(small);
            }
            else
            {
                stream.ReadExactly(small);
            }
            Assert.Equal(bytes[10..14], small);
            Assert.Equal([0L, Mb, 3L * Mb, 10L], reads);
            // A request of at least one window is a single transfer into the destination.
            stream.Position = 0;
            byte[] all = new byte[bytes.Length];
            stream.ReadExactly(all);
            Assert.Equal(bytes, all);
            Assert.Equal(5, reads.Count);
            Assert.Equal(0, stream.Read(new byte[1]));
            stream.Dispose();
            Assert.False(stream.CanRead);
        }
        finally
        {
            stream?.Dispose();
            Directory.Delete(root, true);
        }
    }

    [Fact]
    public async Task DiskReadsReleaseTheDiskAfterErrorsAndCancellation()
    {
        string root = CreateRoot();
        string path = Path.Combine(root, "resource.bin");
        try
        {
            File.WriteAllBytes(path, [1, 2, 3]);
            DiskIoQueue queue = new();
            SafeFileHandle handle = File.OpenHandle(path, FileMode.Open, FileAccess.Read, FileShare.Read, FileOptions.Asynchronous);
            DiskFile file = new(handle, queue, static offset => offset);
            using (IDisposable lease = await queue.EnterAsync(0, 1))
            {
                using CancellationTokenSource cancellation = new();
                Task<int> read = file.ReadAsync(0, new byte[1], cancellation.Token).AsTask();
                Assert.False(read.IsCompleted);
                cancellation.Cancel();
                await Assert.ThrowsAnyAsync<OperationCanceledException>(() => read);
            }
            handle.Dispose();
            Assert.Throws<ObjectDisposedException>(() => file.Read(0, new byte[1]));
            using IDisposable next = await queue.EnterAsync(0, 1).AsTask().WaitAsync(TimeSpan.FromSeconds(5));
        }
        finally
        {
            Directory.Delete(root, true);
        }
    }

    [Fact]
    public async Task ReadAheadFollowsPhysicalOrderAndServesTheItemsReadsFromMemory()
    {
        string root = CreateRoot();
        byte[] bytes = Pattern(4096);
        DiskIoQueue queue = new();
        int workerReads = 0;
        Func<long, long?>[] positions = [static offset => 2 * offset, static offset => 2 * offset + 1, static _ => null];
        List<BinarySourceReader> sources = [];
        try
        {
            foreach (Func<long, long?> position in positions)
            {
                string path = Path.Combine(root, $"{sources.Count}.bin");
                File.WriteAllBytes(path, bytes);
                sources.Add(OpenDisk(path, queue, Workers(position, () => Interlocked.Increment(ref workerReads))));
            }
            (int Source, long Offset)[] items = [.. new[] { 3, 9, 0, 6, 11, 1, 4, 10, 7, 2, 8, 5 }.Select(static i => (i % 3, 1000L * (i / 3)))];
            List<(int Source, long Offset)> order = [];
            List<long> progress = [];
            BinaryData? kept = null;
            await Task.Run(() =>
            {
                ParallelWork.WorkerCount = 1;
                ParallelWork.ForEach(
                    items,
                    item => sources[item.Source].Data.Slice(item.Offset, 100),
                    (item, data) =>
                    {
                        Assert.Equal(item.Offset, data.Offset);
                        Assert.Equal(bytes.AsSpan((int)item.Offset, 100).ToArray(), data.ReadBytes());
                        Assert.Equal(bytes.AsSpan((int)item.Offset + 10, 5).ToArray(), data.Slice(10, 5).ReadBytes());
                        order.Add(item);
                        kept ??= data;
                    },
                    stage: "test",
                    total: items.Length,
                    report: report => progress.Add(report.Current)
                );
            });
            // Interleaved known positions first; the source without a known allocation follows in offset order.
            Assert.Equal(
                [(0, 0), (1, 0), (0, 1000), (1, 1000), (0, 2000), (1, 2000), (0, 3000), (1, 3000), (2, 0), (2, 1000), (2, 2000), (2, 3000)],
                order
            );
            Assert.Equal(Enumerable.Range(0, items.Length + 1).Select(static i => (long)i), progress);
            Assert.Equal(0, workerReads);
            // Views stay usable after the pass; reads outside a pass take the disk again.
            Assert.NotNull(kept);
            await Task.Run(() =>
            {
                Assert.Equal(bytes[500], sources[0].Data.ReadByte(500));
                Assert.Equal(bytes[99], kept.ReadByte(99));
            });
            Assert.NotEqual(0, workerReads);
        }
        finally
        {
            foreach (BinarySourceReader source in sources)
            {
                source.Dispose();
            }
            Directory.Delete(root, true);
        }
    }

    [Fact]
    public async Task ReadAheadStaysWithinItsBudgetAndFollowsReadsOfLargeRanges()
    {
        const int budget = (int)(DiskReader.MaxAhead / DiskReader.ChunkSize);
        string root = CreateRoot();
        string path = Path.Combine(root, "archive.bin");
        string large = Path.Combine(root, "large.bin");
        byte[] bytes = Pattern(3 * DiskReader.ChunkSize + 77);
        List<BinarySourceReader> sources = [];
        try
        {
            File.WriteAllBytes(path, bytes);
            using (FileStream file = File.Create(large))
            {
                file.SetLength(2 * DiskReader.MaxAhead);
            }
            DiskIoQueue queue = new();
            int readerReads = 0;
            int workerReads = 0;
            long? Position(long offset)
            {
                Interlocked.Increment(ref Thread.CurrentThread.IsThreadPoolThread ? ref workerReads : ref readerReads);
                return offset;
            }
            sources.Add(OpenDisk(large, queue, Position));
            sources.Add(OpenDisk(path, queue, Position));
            await Task.Run(() =>
            {
                ParallelWork.WorkerCount = 1;
                ParallelWork.ForEach(
                    [0, 1],
                    i => sources[i].Data,
                    (i, data) =>
                    {
                        if (i == 0)
                        {
                            // An item that never reads its range holds the reader at the budget until it ends; one position lookup
                            // per item precedes the chunk reads.
                            Assert.True(SpinWait.SpinUntil(() => Volatile.Read(ref readerReads) >= 2 + budget, TimeSpan.FromSeconds(10)));
                            Thread.Sleep(100);
                            Assert.Equal(2 + budget, Volatile.Read(ref readerReads));
                            return;
                        }
                        // A directory read at the end, served from memory or the disk depending on the reader's progress, leaves
                        // the read-ahead of the entries in place.
                        byte[] tail = new byte[22];
                        data.ReadExactly(bytes.Length - tail.Length, tail);
                        Assert.Equal(bytes[^22..], tail);
                        int afterTail = Volatile.Read(ref workerReads);
                        Assert.True(afterTail <= 1);
                        // Another open of the same file through a different spelling of its path shares the read-ahead.
                        using BinarySourceReader other = OpenDisk(path.ToUpperInvariant(), queue, Position);
                        byte[] piece = new byte[64 * 1024];
                        for (int offset = 0; offset + piece.Length <= bytes.Length; offset += piece.Length)
                        {
                            (offset / Mb % 2 == 0 ? data : other.Data).ReadExactly(offset, piece);
                            Assert.True(bytes.AsSpan(offset, piece.Length).SequenceEqual(piece));
                        }
                        Assert.Equal(afterTail, Volatile.Read(ref workerReads));
                    }
                );
            });
            Assert.Equal(2 + budget + 3 + 1, readerReads);
        }
        finally
        {
            foreach (BinarySourceReader source in sources)
            {
                source.Dispose();
            }
            Directory.Delete(root, true);
        }
    }

    [Fact]
    public async Task ReadsAheadOfTheReaderWithinTheBudgetWaitForIt()
    {
        string root = CreateRoot();
        string path = Path.Combine(root, "archive.bin");
        byte[] bytes = Pattern(3 * DiskReader.ChunkSize + 77);
        try
        {
            File.WriteAllBytes(path, bytes);
            int workerReads = 0;
            using BinarySourceReader source = OpenDisk(
                path,
                new(),
                offset =>
                {
                    if (Thread.CurrentThread.IsThreadPoolThread)
                    {
                        Interlocked.Increment(ref workerReads);
                    }
                    return offset;
                }
            );
            await Task.Run(() =>
                ParallelWork.ForEach(
                    [0],
                    _ => source.Data,
                    (_, data) =>
                    {
                        // Entries read out of order, as listed by a directory, still come from the read-ahead.
                        foreach (int chunk in new[] { 2, 0, 3, 1 })
                        {
                            int offset = chunk * DiskReader.ChunkSize;
                            byte[] piece = new byte[Math.Min(64 * 1024, bytes.Length - offset)];
                            data.ReadExactly(offset, piece);
                            Assert.True(bytes.AsSpan(offset, piece.Length).SequenceEqual(piece));
                        }
                    }
                )
            );
            Assert.Equal(0, workerReads);
        }
        finally
        {
            Directory.Delete(root, true);
        }
    }

    [Fact]
    public async Task FailedReadAheadLeavesTheErrorToTheWorker()
    {
        string root = CreateRoot();
        string path = Path.Combine(root, "archive.bin");
        try
        {
            File.WriteAllBytes(path, Pattern(4096));
            using BinarySourceReader source = OpenDisk(path, new(), static offset => offset, FileAccess.Write);
            BinaryData[] views = [source.Data.Slice(0, 100), source.Data.Slice(1000, 100)];
            Exception expected = Assert.ThrowsAny<Exception>(() => views[0].ReadBytes());
            Exception? error = await Record.ExceptionAsync(() =>
                Task.Run(() => ParallelWork.ForEach(Enumerable.Range(0, views.Length), i => views[i], (_, data) => data.ReadBytes()))
            );
            Assert.NotNull(error);
            Assert.Equal(expected.GetType(), error.GetType());
        }
        finally
        {
            Directory.Delete(root, true);
        }
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task StoppedPassesJoinTheReader(bool cancel)
    {
        const int items = 200;
        string root = CreateRoot();
        string path = Path.Combine(root, "archive.bin");
        try
        {
            File.WriteAllBytes(path, Pattern(items * 1024));
            int calls = 0;
            using BinarySourceReader source = OpenDisk(
                path,
                new(),
                offset =>
                {
                    // The first lookups locate the items; a slow disk then keeps the reader busy long after the pass stops.
                    if (!Thread.CurrentThread.IsThreadPoolThread && Interlocked.Increment(ref calls) > items)
                    {
                        Thread.Sleep(1);
                    }
                    return offset;
                }
            );
            using CancellationTokenSource cancellation = new();
            Exception? error = await Record.ExceptionAsync(() =>
                Task.Run(() =>
                {
                    ParallelWork.WorkerCount = 1;
                    ParallelWork.ForEach(
                        Enumerable.Range(0, items),
                        i => source.Data.Slice(i * 1024L, 1024),
                        (_, _) =>
                        {
                            if (cancel)
                            {
                                cancellation.Cancel();
                                cancellation.Token.ThrowIfCancellationRequested();
                            }
                            throw new InvalidDataException("broken entry");
                        },
                        cancellation.Token
                    );
                })
            );
            Assert.IsType(cancel ? typeof(OperationCanceledException) : typeof(InvalidDataException), error);
            int stopped = Volatile.Read(ref calls);
            await Task.Delay(100);
            Assert.Equal(stopped, Volatile.Read(ref calls));
            Assert.True(stopped < 2 * items);
        }
        finally
        {
            Directory.Delete(root, true);
        }
    }

    [Fact]
    public async Task FileEntryPointsPreserveAppendPartialLengthAndDeleteOnClose()
    {
        string root = CreateRoot();
        string path = Path.Combine(root, "resource.download");
        try
        {
            await AtomicFileWriter.WriteBytesAsync(path, [1, 2, 3]);
            await using (Stream file = StorageFile.Open(path, FileMode.Append, FileAccess.Write, FileShare.None, 128 * 1024, true, 1024 * 1024))
            {
                Assert.Equal(3, file.Length);
                await file.WriteAsync(new byte[] { 4, 5 });
            }
            Assert.Equal(new byte[] { 1, 2, 3, 4, 5 }, await StorageFile.ReadAllBytesAsync(path));
            Assert.Equal(new byte[] { 1, 2, 3, 4, 5 }, StorageFile.ReadAllBytes(path));
            string temporary = Path.Combine(root, "decoded");
            using (
                Stream file = StorageFile.Open(
                    temporary,
                    FileMode.CreateNew,
                    FileAccess.ReadWrite,
                    FileShare.None,
                    128 * 1024,
                    FileOptions.DeleteOnClose
                )
            )
            {
                file.Write([7, 8, 9]);
                file.Position = 0;
                Assert.Equal(7, file.ReadByte());
            }
            Assert.False(File.Exists(temporary));
            using CancellationTokenSource cancelled = new();
            cancelled.Cancel();
            await Assert.ThrowsAnyAsync<OperationCanceledException>(() => StorageFile.ReadAllBytesAsync(path, cancelled.Token));
        }
        finally
        {
            Directory.Delete(root, true);
        }
    }

    [Fact]
    public async Task ReadOnlyFilesAreMadeWritableBeforeTheyAreReplacedWrittenOrDeleted()
    {
        string root = CreateRoot();
        string target = Path.Combine(root, "manifest.ini");
        string source = target + ".updating";
        try
        {
            await AtomicFileWriter.WriteBytesAsync(target, [1, 2, 3]);
            File.SetAttributes(target, File.GetAttributes(target) | FileAttributes.ReadOnly);
            await AtomicFileWriter.WriteBytesAsync(target, [4, 5, 6]);
            Assert.Equal(new byte[] { 4, 5, 6 }, File.ReadAllBytes(target));
            Assert.False(new FileInfo(target).IsReadOnly);

            File.SetAttributes(target, File.GetAttributes(target) | FileAttributes.ReadOnly);
            using (Stream stream = StorageFile.Open(target, FileMode.Append, FileAccess.Write, FileShare.None))
            {
                stream.WriteByte(7);
            }
            Assert.Equal(new byte[] { 4, 5, 6, 7 }, File.ReadAllBytes(target));

            File.WriteAllBytes(source, [8]);
            File.SetAttributes(target, File.GetAttributes(target) | FileAttributes.ReadOnly);
            StorageFile.Move(source, target);
            Assert.Equal(new byte[] { 8 }, File.ReadAllBytes(target));
            Assert.False(new FileInfo(target).IsReadOnly);

            IOException missing = Assert.Throws<IOException>(() => StorageFile.Move(source, target));
            Assert.Contains(target, missing.Message, StringComparison.Ordinal);

            File.SetAttributes(target, File.GetAttributes(target) | FileAttributes.ReadOnly);
            StorageFile.Delete(target);
            Assert.False(File.Exists(target));
        }
        finally
        {
            foreach (string file in Directory.EnumerateFiles(root))
            {
                File.SetAttributes(file, FileAttributes.Normal);
            }
            Directory.Delete(root, true);
        }
    }

    private static string CreateRoot()
    {
        string root = Path.Combine(Path.GetTempPath(), "BinaryTools.IO.Tests", Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(root);
        return root;
    }

    private static byte[] Pattern(int length) => [.. Enumerable.Range(0, length).Select(static i => (byte)(i % 251))];

    private static BinarySourceReader OpenDisk(string path, DiskIoQueue queue, Func<long, long?> position, FileAccess access = FileAccess.Read)
    {
        SafeFileHandle handle = File.OpenHandle(path, FileMode.Open, access, FileShare.ReadWrite, FileOptions.RandomAccess);
        return new(handle, new DiskFile(handle, queue, position));
    }

    // Physical positions equal logical offsets; every disk read asks for its position exactly once.
    private static Func<long, long?> Log(ConcurrentQueue<long> reads) =>
        offset =>
        {
            reads.Enqueue(offset);
            return offset;
        };

    // Read-ahead readers run on dedicated threads, so lookups on pool threads are the workers' own disk reads.
    private static Func<long, long?> Workers(Func<long, long?> position, Action read) =>
        offset =>
        {
            if (Thread.CurrentThread.IsThreadPoolThread)
            {
                read();
            }
            return position(offset);
        };
}
