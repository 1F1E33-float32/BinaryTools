using System.Runtime.ExceptionServices;
using System.Threading.Channels;

namespace BinaryTools.IO;

/// <summary>
/// Runs a pass whose items declare the file ranges they read. Items with ranges on a seek-penalty disk go to that disk's
/// <see cref="DiskReader"/>, which reads them ahead in physical order and hands each item to the workers as its reading starts;
/// other items go to the workers directly. Declared ranges are planned on the calling thread before any item runs.
/// </summary>
internal sealed class DiskReadAhead<T> : IDisposable
{
    private readonly List<T> _items = [];
    private readonly List<int> _direct = [];
    private readonly List<DiskReader> _readers = [];
    private readonly Channel<Work> _ready = Channel.CreateUnbounded<Work>();
    private readonly CancellationTokenSource _stop;
    private readonly CancellationTokenRegistration _stopping;
    private Task[] _tasks = [];
    private int _running;
    private int _nextDirect;
    private ExceptionDispatchInfo? _fault;

    internal DiskReadAhead(IEnumerable<T> items, Func<T, IEnumerable<DiskRead>> readAhead, CancellationToken cancellation)
    {
        Dictionary<DiskIoQueue, DiskReader> disks = [];
        Dictionary<string, WindowsDiskLayout?>? directories = null;
        foreach (T item in items)
        {
            cancellation.ThrowIfCancellationRequested();
            int index = _items.Count;
            _items.Add(item);
            DiskReader.Item? planned = null;
            foreach (DiskRead read in readAhead(item))
            {
                if (Plan(read, ref directories) is not { } resolved)
                {
                    continue;
                }
                (DiskIoQueue queue, DiskReader.Range range) = resolved;
                if (planned is null)
                {
                    if (!disks.TryGetValue(queue, out DiskReader? reader))
                    {
                        reader = new(queue);
                        disks.Add(queue, reader);
                        _readers.Add(reader);
                    }
                    planned = new(reader, index);
                    reader.Items.Add(planned);
                }
                // One reader serves an item; its ranges on other disks are read on demand. Repeated declarations, such as two assets of
                // one bundle, are read once.
                if (planned.Reader.Queue == queue && !planned.Ranges.Exists(existing => existing.Includes(range)))
                {
                    planned.Ranges.Add(range);
                }
            }
            if (planned is null)
            {
                _direct.Add(index);
            }
        }
        _stop = CancellationTokenSource.CreateLinkedTokenSource(cancellation);
        _stopping = _stop.Token.Register(() =>
        {
            foreach (DiskReader reader in _readers)
            {
                reader.Stop();
            }
        });
    }

    internal int Count => _items.Count;

    /// <summary>Starts the readers and returns the items as they become ready. Enumerate it from one thread at a time.</summary>
    internal IEnumerable<Work> Start()
    {
        Launch();
        return Take();
    }

    internal IAsyncEnumerable<Work> StartAsync()
    {
        Launch();
        return TakeAsync();
    }

    /// <summary>Runs one item with its ranges in scope, then releases what was read ahead for it.</summary>
    internal void Execute(Work work, Action<int, T> action)
    {
        DiskReader.Item? previous = DiskReadScope.Enter(work.Plan);
        try
        {
            action(work.Index, _items[work.Index]);
        }
        catch
        {
            // Readers stop with the loop instead of filling their budget for items that will never run.
            _stop.Cancel();
            throw;
        }
        finally
        {
            DiskReadScope.Exit(previous);
            work.Plan?.End();
        }
    }

    internal async ValueTask ExecuteAsync(Work work, Func<T, CancellationToken, ValueTask> action, CancellationToken cancellation)
    {
        DiskReader.Item? previous = DiskReadScope.Enter(work.Plan);
        try
        {
            await action(_items[work.Index], cancellation).ConfigureAwait(false);
        }
        catch
        {
            _stop.Cancel();
            throw;
        }
        finally
        {
            DiskReadScope.Exit(previous);
            work.Plan?.End();
        }
    }

    /// <summary>Waits for the readers and rethrows a reader failure that ended the items early.</summary>
    internal void Complete()
    {
        Task.WaitAll(_tasks);
        _fault?.Throw();
    }

    public void Dispose()
    {
        _stop.Cancel();
        // A reader may be inside one disk read, which cannot be cancelled; the sources stay open until it returns.
        Task.WaitAll(_tasks);
        while (_ready.Reader.TryRead(out Work work))
        {
            work.Plan?.End();
        }
        foreach (DiskReader reader in _readers)
        {
            reader.Dispose();
        }
        _stopping.Dispose();
        _stop.Dispose();
    }

    private static (DiskIoQueue Queue, DiskReader.Range Range)? Plan(DiskRead read, ref Dictionary<string, WindowsDiskLayout?>? directories)
    {
        if (read.Disk is DiskFile file)
        {
            return read.Length > 0 ? (file.Queue, new(file, read.Offset, read.Length)) : null;
        }
        if (read.Path is null || read.Length == 0 || !OperatingSystem.IsWindows())
        {
            return null;
        }
        string path = Path.GetFullPath(read.Path);
        if (Path.GetDirectoryName(path) is not string directory)
        {
            return null;
        }
        // One query per directory settles disks without a seek penalty, so their files are never opened here.
        directories ??= new(StringComparer.OrdinalIgnoreCase);
        if (!directories.TryGetValue(directory, out WindowsDiskLayout? layout))
        {
            layout = WindowsDiskLayout.FindDirectory(directory);
            directories.Add(directory, layout);
        }
        return layout is null ? null : (layout.Queue, new(path, layout, read.Offset, read.Length));
    }

    private void Launch()
    {
        _running = _readers.Count;
        if (_running == 0)
        {
            _ready.Writer.TryComplete();
        }
        // Readers run outside any worker's scope, so their own reads always take the disk.
        using (ExecutionContext.SuppressFlow())
        {
            _tasks =
            [
                .. _readers.Select(reader =>
                    Task.Factory.StartNew(() => Run(reader), CancellationToken.None, TaskCreationOptions.LongRunning, TaskScheduler.Default)
                ),
            ];
        }
    }

    private void Run(DiskReader reader)
    {
        try
        {
            reader.Run(item => _ready.Writer.TryWrite(new(item.Index, item)));
        }
        catch (Exception error)
        {
            // The remaining items would otherwise be skipped silently; Complete rethrows this after the workers stop.
            Interlocked.CompareExchange(ref _fault, ExceptionDispatchInfo.Capture(error), null);
            _stop.Cancel();
        }
        finally
        {
            if (Interlocked.Decrement(ref _running) == 0)
            {
                _ready.Writer.TryComplete();
            }
        }
    }

    private IEnumerable<Work> Take()
    {
        while (true)
        {
            // Started items come first, so their chunks are released before the workers read anything themselves.
            if (_ready.Reader.TryRead(out Work work) || TakeDirect(out work))
            {
                yield return work;
            }
            else if (!Wait().AsTask().GetAwaiter().GetResult())
            {
                yield break;
            }
        }
    }

    private async IAsyncEnumerable<Work> TakeAsync()
    {
        while (true)
        {
            if (_ready.Reader.TryRead(out Work work) || TakeDirect(out work))
            {
                yield return work;
            }
            else if (!await Wait().ConfigureAwait(false))
            {
                yield break;
            }
        }
    }

    private bool TakeDirect(out Work work)
    {
        if (_nextDirect < _direct.Count)
        {
            work = new(_direct[_nextDirect++], null);
            return true;
        }
        work = default;
        return false;
    }

    /// <summary>False once every item was delivered or the pass stopped; the loop then reports what stopped it.</summary>
    private async ValueTask<bool> Wait()
    {
        try
        {
            return await _ready.Reader.WaitToReadAsync(_stop.Token).ConfigureAwait(false);
        }
        catch (OperationCanceledException) when (_stop.IsCancellationRequested)
        {
            return false;
        }
    }

    /// <summary>An item by its source index, and its plan when a reader reads ahead for it.</summary>
    internal readonly record struct Work(int Index, DiskReader.Item? Plan);
}
