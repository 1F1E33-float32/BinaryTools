using System.Buffers;
using System.Runtime.Versioning;
using Microsoft.Win32.SafeHandles;

namespace BinaryTools.IO;

/// <summary>
/// Reads the declared ranges of one physical disk's items ahead of their workers, one item at a time in physical order, into pooled
/// chunks it owns. A worker reading inside its own item's ranges copies from those chunks and never takes the disk. The chunks held
/// ahead of the workers stay within <see cref="MaxAhead"/>, except that a worker waiting on the range being read lets it continue.
/// </summary>
/// <remarks>
/// Deadlock freedom: a worker waits only on the range the reader is reading, and only for bytes less than one budget beyond the
/// reader; the reader never waits on a budget while a worker waits on it. Chunks are released when workers pass them or their item
/// ends, and all items holding chunks have been delivered to the workers.
/// </remarks>
internal sealed class DiskReader(DiskIoQueue queue) : IDisposable
{
    internal const int ChunkSize = DiskReadWindow.MaxSize;

    /// <summary>Bytes one reader may hold ahead of the workers, about a third of a second of sequential transfer.</summary>
    internal const long MaxAhead = 64L * 1024 * 1024;

    private readonly Lock _gate = new();
    private readonly ManualResetEventSlim _wake = new(true);
    private TaskCompletionSource _progress = new(TaskCreationOptions.RunContinuationsAsynchronously);
    private long _held;
    private bool _stopped;
    private Range? _current;

    internal DiskIoQueue Queue => queue;
    internal List<Item> Items { get; } = [];

    /// <summary>Delivers every item when its reading starts, until the reader is stopped.</summary>
    internal void Run(Action<Item> deliver)
    {
        // Positions are resolved here rather than by the caller, so direct items and other disks start meanwhile.
        List<Item> planned = [];
        Locator? locator = OperatingSystem.IsWindows() ? new() : null;
        try
        {
            foreach (Item item in LocateOrder())
            {
                if (IsStopped())
                {
                    return;
                }
                item.Ranges.RemoveAll(range => !range.Resolve(locator));
                if (item.Ranges.Count == 0)
                {
                    deliver(item);
                }
                else
                {
                    planned.Add(item);
                }
            }
        }
        finally
        {
            if (OperatingSystem.IsWindows())
            {
                locator?.Dispose();
            }
        }
        planned.Sort(static (x, y) => Compare(x.Ranges[0], x.Index, y.Ranges[0], y.Index));
        foreach (Item item in planned)
        {
            if (!Admit(item, null))
            {
                return;
            }
            for (int i = 0; i < item.Ranges.Count; i++)
            {
                Warm(item, item.Ranges[i], i == 0 ? () => deliver(item) : null);
            }
        }
    }

    internal void Stop()
    {
        lock (_gate)
        {
            _stopped = true;
            Signal();
        }
    }

    /// <summary>Copies bytes of <paramref name="file"/> at <paramref name="offset"/> from the item's chunks; -1 when the caller reads the disk.</summary>
    internal int TryRead(Item item, DiskFile file, long offset, Span<byte> destination)
    {
        while (true)
        {
            int read = Take(item, file, offset, destination, out Range? range, out Task? progress);
            if (range is null || progress is null)
            {
                return read;
            }
            try
            {
                progress.GetAwaiter().GetResult();
            }
            finally
            {
                EndWait(range);
            }
        }
    }

    internal async ValueTask<int> TryReadAsync(Item item, DiskFile file, long offset, Memory<byte> destination)
    {
        while (true)
        {
            int read = Take(item, file, offset, destination.Span, out Range? range, out Task? progress);
            if (range is null || progress is null)
            {
                return read;
            }
            try
            {
                await progress.ConfigureAwait(false);
            }
            finally
            {
                EndWait(range);
            }
        }
    }

    /// <summary>Stops reading ahead <paramref name="path"/> for the item and returns once the reader no longer has it open.</summary>
    internal async ValueTask FinishAsync(Item item, string path)
    {
        while (true)
        {
            Task progress;
            lock (_gate)
            {
                bool reading = false;
                foreach (Range range in item.Ranges)
                {
                    if (range.Path is not null && string.Equals(range.Path, path, StringComparison.OrdinalIgnoreCase))
                    {
                        range.Abandoned = true;
                        Release(item, range);
                        reading |= range == _current;
                    }
                }
                if (!reading)
                {
                    return;
                }
                _wake.Set();
                progress = _progress.Task;
            }
            await progress.ConfigureAwait(false);
        }
    }

    /// <summary>Releases the item's chunks once its action has returned; later reads of its ranges take the disk.</summary>
    internal void End(Item item)
    {
        lock (_gate)
        {
            item.Ended = true;
            foreach (Range range in item.Ranges)
            {
                Release(item, range);
            }
            Signal();
        }
    }

    public void Dispose()
    {
        foreach (Item item in Items)
        {
            End(item);
        }
        _wake.Dispose();
    }

    private bool IsStopped()
    {
        lock (_gate)
        {
            return _stopped;
        }
    }

    /// <summary>
    /// Items in file record order of their first named file, so locating thousands of small files reads their records nearly
    /// sequentially instead of seeking once per file. Items of open views keep their order ahead of them.
    /// </summary>
    private List<Item> LocateOrder()
    {
        Dictionary<string, Dictionary<string, long>?> directories = new(StringComparer.OrdinalIgnoreCase);
        List<(long Record, Item Item)> order = new(Items.Count);
        foreach (Item item in Items)
        {
            long record = -1;
            if (OperatingSystem.IsWindows() && item.Ranges[0].Path is string path && Path.GetDirectoryName(path) is string directory)
            {
                if (!directories.TryGetValue(directory, out Dictionary<string, long>? records))
                {
                    records = WindowsDiskLayout.ListFileRecords(directory);
                    directories.Add(directory, records);
                }
                record = records?.GetValueOrDefault(Path.GetFileName(path), long.MaxValue) ?? long.MaxValue;
            }
            order.Add((record, item));
        }
        // A stable sort keeps the source order among items without a record.
        return [.. order.OrderBy(static pair => pair.Record).Select(static pair => pair.Item)];
    }

    /// <summary>Waits until another chunk fits the budget or a worker waits on <paramref name="range"/>; false when reading should end.</summary>
    private bool Admit(Item item, Range? range)
    {
        while (true)
        {
            lock (_gate)
            {
                if (_stopped || item.Ended || range is { Abandoned: true } || (range is not null && range.Warmed >= range.End))
                {
                    return false;
                }
                if (_held == 0 || _held + ChunkSize <= MaxAhead)
                {
                    return true;
                }
                if (range is { Waiters: > 0 })
                {
                    if (range.WaitFrom < range.Warmed + ChunkSize)
                    {
                        // The worker caught up after skipping the chunks below its wait, so they make room before the next one is read;
                        // a later read of them takes the disk. Without this, its own skipped chunks would hold the reader forever.
                        range.Frontier = Math.Max(range.Frontier, range.WaitFrom);
                        Release(item, range);
                    }
                    else
                    {
                        // A worker waiting further ahead may still come back to the chunks it has not read, so only the oldest make room.
                        Evict(item);
                    }
                    return true;
                }
                // Releases and stops set the event under this lock, so one between here and the wait is not lost.
                _wake.Reset();
            }
            _wake.Wait();
        }
    }

    /// <summary><paramref name="started"/> delivers the item once its first range is current, so its first reads find it.</summary>
    private void Warm(Item item, Range range, Action? started)
    {
        bool skip;
        lock (_gate)
        {
            skip = _stopped || item.Ended || range.Abandoned;
            if (!skip)
            {
                _current = range;
            }
        }
        started?.Invoke();
        if (skip)
        {
            return;
        }
        SafeFileHandle? owned = null;
        try
        {
            DiskFile? file = range.Source ?? Open(range, out owned);
            if (file is null)
            {
                return;
            }
            lock (_gate)
            {
                // A file replaced since planning is a different file; the worker opening it now sees the same one.
                range.Key = file.Key;
            }
            while (Admit(item, range) && ReadChunk(item, range, file)) { }
        }
        // The worker reads a failed range again itself, so the error surfaces with the worker's context.
        catch (Exception error) when (error is IOException or UnauthorizedAccessException or ObjectDisposedException) { }
        finally
        {
            // Closing before the range stops being current lets a worker that replaces the file wait for it.
            owned?.Dispose();
            lock (_gate)
            {
                _current = null;
                Signal();
            }
        }
    }

    /// <summary>Reads the next chunk through the disk queue; false when the range ends with it.</summary>
    private bool ReadChunk(Item item, Range range, DiskFile file)
    {
        long start;
        int size;
        lock (_gate)
        {
            start = range.Warmed;
            size = (int)Math.Min(ChunkSize, range.End - start);
        }
        byte[] chunk = ArrayPool<byte>.Shared.Rent(size);
        bool kept = false;
        try
        {
            int filled = 0;
            while (filled < size)
            {
                int read = file.Read(start + filled, chunk.AsSpan(filled, size - filled));
                if (read == 0)
                {
                    // The file shrank; the worker meets the short read itself.
                    return false;
                }
                filled += read;
            }
            lock (_gate)
            {
                if (_stopped || item.Ended || range.Abandoned)
                {
                    return false;
                }
                range.Chunks.Add(chunk);
                range.Warmed += size;
                _held += size;
                kept = true;
                Signal();
                return range.Warmed < range.End;
            }
        }
        finally
        {
            if (!kept)
            {
                ArrayPool<byte>.Shared.Return(chunk);
            }
        }
    }

    private DiskFile? Open(Range range, out SafeFileHandle? owned)
    {
        owned = null;
        if (!OperatingSystem.IsWindows() || range.Path is null || range.Layout is not WindowsDiskLayout layout)
        {
            return null;
        }
        // Random access keeps the system from reading ahead outside the queue.
        owned = File.OpenHandle(range.Path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete, FileOptions.RandomAccess);
        return new(owned, queue, layout.CreatePositionReader(owned));
    }

    /// <summary>
    /// Returns the bytes copied, or -1 for a disk read. When the bytes are about to be read, returns the range and the progress to
    /// wait for before trying again; the caller then calls <see cref="EndWait"/>.
    /// </summary>
    private int Take(Item item, DiskFile file, long offset, Span<byte> destination, out Range? waiting, out Task? progress)
    {
        waiting = null;
        progress = null;
        lock (_gate)
        {
            Range? range = Find(item, file, offset);
            if (range is null)
            {
                return -1;
            }
            int index = (int)((offset - range.Start) / ChunkSize);
            if (offset < range.Warmed && index >= range.Released)
            {
                // Copying under the lock costs far less than the disk transfer it replaces and keeps chunks from being released meanwhile.
                long chunkStart = range.Start + (long)index * ChunkSize;
                int count = (int)Math.Min(destination.Length, Math.Min(chunkStart + ChunkSize, range.Warmed) - offset);
                range.Chunks[index].AsSpan((int)(offset - chunkStart), count).CopyTo(destination);
                // Only reads that continue the worker's sequential progress release chunks; a directory read at the end of an
                // archive must not release the entries the worker reads next.
                if (offset <= range.Frontier)
                {
                    range.Frontier = Math.Max(range.Frontier, offset + count);
                    Release(item, range);
                }
                return count;
            }
            // Released chunks, finished ranges and reads beyond what the reader reaches within its budget take the disk. A read the
            // reader reaches sooner waits for it, since a disk read would wait behind the reader's nearer reads anyway.
            if (offset < range.Warmed || range != _current || _stopped || offset >= range.Warmed + MaxAhead)
            {
                return -1;
            }
            range.WaitFrom = range.Waiters == 0 ? offset : Math.Min(range.WaitFrom, offset);
            range.Waiters++;
            _wake.Set();
            waiting = range;
            progress = _progress.Task;
            return 0;
        }
    }

    private void EndWait(Range range)
    {
        lock (_gate)
        {
            range.Waiters--;
        }
    }

    private static Range? Find(Item item, DiskFile file, long offset)
    {
        if (item.Ended)
        {
            return null;
        }
        foreach (Range range in item.Ranges)
        {
            if (!range.Abandoned && range.Key is { } key && key == file.Key && offset >= range.Start && offset < range.End)
            {
                return range;
            }
        }
        return null;
    }

    /// <summary>Returns the chunks the workers have passed, or every chunk once the range or its item is finished. Holds the lock.</summary>
    private void Release(Item item, Range range)
    {
        bool all = item.Ended || range.Abandoned;
        bool released = false;
        while (range.Released < range.Chunks.Count)
        {
            long start = range.Start + (long)range.Released * ChunkSize;
            long end = Math.Min(start + ChunkSize, range.Warmed);
            if (!all && end > range.Frontier)
            {
                break;
            }
            DropOldest(range);
            released = true;
        }
        if (released)
        {
            _wake.Set();
        }
    }

    /// <summary>Returns the item's oldest chunks until another chunk fits the budget. Holds the lock.</summary>
    private void Evict(Item item)
    {
        foreach (Range range in item.Ranges)
        {
            while (_held + ChunkSize > MaxAhead && range.Released < range.Chunks.Count)
            {
                DropOldest(range);
            }
        }
    }

    /// <summary>Returns the oldest chunk still held for <paramref name="range"/>. Holds the lock.</summary>
    private void DropOldest(Range range)
    {
        long start = range.Start + (long)range.Released * ChunkSize;
        if (range.Chunks[range.Released] is byte[] chunk)
        {
            ArrayPool<byte>.Shared.Return(chunk);
        }
        range.Chunks[range.Released] = null;
        range.Released++;
        _held -= Math.Min(start + ChunkSize, range.Warmed) - start;
    }

    /// <summary>Wakes the reader and every waiting worker. Holds the lock.</summary>
    private void Signal()
    {
        _progress.TrySetResult();
        _progress = new(TaskCreationOptions.RunContinuationsAsynchronously);
        _wake.Set();
    }

    /// <summary>Known positions first; unknown ones follow by file and offset, which is still close to sequential.</summary>
    private static int Compare(Range x, int xIndex, Range y, int yIndex)
    {
        if (x.Position is long left && y.Position is long right)
        {
            int order = left.CompareTo(right);
            return order != 0 ? order : xIndex.CompareTo(yIndex);
        }
        if (x.Position.HasValue != y.Position.HasValue)
        {
            return x.Position.HasValue ? -1 : 1;
        }
        int location = string.CompareOrdinal(x.Path, y.Path);
        if (location == 0)
        {
            location = (x.Source?.Id ?? 0).CompareTo(y.Source?.Id ?? 0);
        }
        if (location == 0)
        {
            location = x.Start.CompareTo(y.Start);
        }
        return location != 0 ? location : xIndex.CompareTo(yIndex);
    }

    /// <summary>Keeps the last located file open, since consecutive ranges usually share one.</summary>
    [SupportedOSPlatform("windows")]
    internal sealed class Locator : IDisposable
    {
        private string? _path;
        private WindowsDiskLayout.LocatedFile? _file;

        internal WindowsDiskLayout.LocatedFile? Open(string path, WindowsDiskLayout layout)
        {
            if (!string.Equals(path, _path, StringComparison.Ordinal))
            {
                _file?.Dispose();
                _file = layout.OpenLocated(path);
                _path = path;
            }
            return _file;
        }

        public void Dispose() => _file?.Dispose();
    }

    /// <summary>One item of a pass, with the ranges this reader reads for it.</summary>
    internal sealed class Item(DiskReader reader, int index)
    {
        internal DiskReader Reader { get; } = reader;
        internal int Index { get; } = index;
        internal List<Range> Ranges { get; } = [];

        /// <summary>Guarded by the reader's lock.</summary>
        internal bool Ended { get; set; }

        internal void End() => Reader.End(this);
    }

    /// <summary>A declared range and the chunks read of it. Mutable state is guarded by the reader's lock.</summary>
    internal sealed class Range
    {
        private readonly long _length;

        internal Range(DiskFile source, long offset, long length)
        {
            Source = source;
            Key = source.Key;
            Start = offset;
            _length = length;
        }

        internal Range(string path, WindowsDiskLayout layout, long offset, long length)
        {
            Path = path;
            Layout = layout;
            Start = offset;
            _length = length;
        }

        internal DiskFile? Source { get; }
        internal string? Path { get; }
        internal WindowsDiskLayout? Layout { get; }
        internal long Start { get; }
        internal long End { get; private set; }
        internal long? Position { get; private set; }
        internal (ulong Volume, ulong Index)? Key { get; set; }
        internal long Warmed { get; set; }
        internal long Frontier { get; set; }
        internal int Released { get; set; }
        internal List<byte[]?> Chunks { get; } = [];
        internal int Waiters { get; set; }

        /// <summary>The lowest offset a waiting worker reads.</summary>
        internal long WaitFrom { get; set; }
        internal bool Abandoned { get; set; }

        /// <summary>Whether this declaration already covers <paramref name="other"/>, judged before either is resolved.</summary>
        internal bool Includes(Range other) =>
            (Source is not null ? Source == other.Source : Path is not null && string.Equals(Path, other.Path, StringComparison.OrdinalIgnoreCase))
            && Start <= other.Start
            && (_length < 0 || (other._length >= 0 && other.Start + other._length <= Start + _length));

        /// <summary>Finds the end and physical position on the reader's thread; false when nothing is left to read.</summary>
        internal bool Resolve(Locator? locator)
        {
            End = Start;
            if (Source is not null)
            {
                End = Start + _length;
                Position = Source.GetPosition(Start);
            }
            else if (
                OperatingSystem.IsWindows()
                && locator is not null
                && Layout is WindowsDiskLayout layout
                && Path is string path
                && locator.Open(path, layout) is { } located
            )
            {
                End = _length < 0 || _length > located.Length - Start ? located.Length : Start + _length;
                Position = located.GetPosition(Start);
                // Known before the item starts, so its first reads find the range while the reader is still opening the file.
                Key = located.Key;
            }
            Warmed = Start;
            Frontier = Start;
            return End > Start;
        }
    }
}
