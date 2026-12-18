using System.Collections.Concurrent;
using System.Runtime.ExceptionServices;

namespace BinaryTools.IO;

/// <summary>Runs package I/O and decoding with a configurable worker limit shared by mounting and audio export.</summary>
public static class ParallelWork
{
    public const int DefaultWorkerCount = 10;
    public const int MaxWorkerCount = 32;
    private static readonly AsyncLocal<int> ConfiguredWorkerCount = new();

    /// <summary>
    /// Defaults to <see cref="DefaultWorkerCount"/> workers. Configure before starting an export. The value flows with the
    /// async context, so exports started from separate tasks keep their own limit.
    /// </summary>
    public static int WorkerCount
    {
        get => ConfiguredWorkerCount.Value > 0 ? ConfiguredWorkerCount.Value : DefaultWorkerCount;
        set
        {
            ArgumentOutOfRangeException.ThrowIfLessThan(value, 1);
            ArgumentOutOfRangeException.ThrowIfGreaterThan(value, MaxWorkerCount);
            ConfiguredWorkerCount.Value = value;
        }
    }

    public static void ForEach<T>(
        IEnumerable<T> items,
        Action<T> action,
        CancellationToken cancellation = default,
        string stage = "",
        long total = 0,
        Action<StageProgress>? report = null
    )
    {
        cancellation.ThrowIfCancellationRequested();
        using ProgressScope scope = ProgressTracker.Begin(stage, report, total);
        try
        {
            Parallel.ForEach(items, Options(cancellation), Track(action, scope, report));
        }
        catch (AggregateException error)
        {
            Rethrow(error);
        }
    }

    /// <summary>
    /// Runs <paramref name="action"/> on the payload <paramref name="data"/> selects for each item, reading the payloads ahead as
    /// in <see cref="ForEach{T}(IEnumerable{T}, Func{T, IEnumerable{DiskRead}}, Action{T}, CancellationToken, string, long, Action{StageProgress}?)"/>.
    /// <paramref name="data"/> runs on the calling thread for every item before any action, and its sources must stay open until
    /// this returns.
    /// </summary>
    public static void ForEach<T>(
        IEnumerable<T> items,
        Func<T, BinaryData> data,
        Action<T, BinaryData> action,
        CancellationToken cancellation = default,
        string stage = "",
        long total = 0,
        Action<StageProgress>? report = null
    )
    {
        List<(T Item, BinaryData Data)> selected = [];
        foreach (T item in items)
        {
            cancellation.ThrowIfCancellationRequested();
            selected.Add((item, data(item)));
        }
        ForEach(selected, static pair => [pair.Data], pair => action(pair.Item, pair.Data), cancellation, stage, total, report);
    }

    /// <summary>
    /// Runs <paramref name="action"/> for every item. On seek-penalty disks one additional reader per physical disk reads the
    /// ranges <paramref name="readAhead"/> declares, in physical order, while the workers process earlier items; the item's own
    /// reads of them through <see cref="StorageFile"/> or <see cref="BinarySourceReader.Open"/> are then served from memory.
    /// <paramref name="readAhead"/> runs on the calling thread for every item before any action. Items run in the order their reads
    /// become ready, not in source order.
    /// </summary>
    public static void ForEach<T>(
        IEnumerable<T> items,
        Func<T, IEnumerable<DiskRead>> readAhead,
        Action<T> action,
        CancellationToken cancellation = default,
        string stage = "",
        long total = 0,
        Action<StageProgress>? report = null
    )
    {
        cancellation.ThrowIfCancellationRequested();
        using ProgressScope scope = ProgressTracker.Begin(stage, report, total);
        using DiskReadAhead<T> pass = new(items, readAhead, cancellation);
        Run(pass, (_, item) => action(item), cancellation, scope, report);
    }

    /// <summary>
    /// Like <see cref="ForEach{T}(IEnumerable{T}, Func{T, IEnumerable{DiskRead}}, Action{T}, CancellationToken, string, long, Action{StageProgress}?)"/>,
    /// but returns the results in source order once every item has finished.
    /// </summary>
    public static TResult[] SelectToArray<T, TResult>(
        IEnumerable<T> items,
        Func<T, IEnumerable<DiskRead>> readAhead,
        Func<T, TResult> select,
        CancellationToken cancellation = default,
        string stage = "",
        long total = 0,
        Action<StageProgress>? report = null
    )
    {
        cancellation.ThrowIfCancellationRequested();
        using ProgressScope scope = ProgressTracker.Begin(stage, report, total);
        using DiskReadAhead<T> pass = new(items, readAhead, cancellation);
        TResult[] results = new TResult[pass.Count];
        Run(pass, (index, item) => results[index] = select(item), cancellation, scope, report);
        return results;
    }

    /// <summary>
    /// The asynchronous form of
    /// <see cref="ForEach{T}(IEnumerable{T}, Func{T, IEnumerable{DiskRead}}, Action{T}, CancellationToken, string, long, Action{StageProgress}?)"/>,
    /// with <paramref name="workerCount"/> actions in flight, or <see cref="WorkerCount"/> when it is null.
    /// </summary>
    public static async Task ForEachAsync<T>(
        IEnumerable<T> items,
        Func<T, IEnumerable<DiskRead>> readAhead,
        Func<T, CancellationToken, ValueTask> action,
        CancellationToken cancellation = default,
        string stage = "",
        long total = 0,
        Action<StageProgress>? report = null,
        int? workerCount = null
    )
    {
        cancellation.ThrowIfCancellationRequested();
        if (workerCount is int count)
        {
            ArgumentOutOfRangeException.ThrowIfNegativeOrZero(count);
        }
        using ProgressScope scope = ProgressTracker.Begin(stage, report, total);
        using DiskReadAhead<T> pass = new(items, readAhead, cancellation);
        try
        {
            await Parallel
                .ForEachAsync(
                    pass.StartAsync(),
                    new ParallelOptions { MaxDegreeOfParallelism = workerCount ?? WorkerCount, CancellationToken = cancellation },
                    async (work, token) =>
                    {
                        await pass.ExecuteAsync(work, action, token).ConfigureAwait(false);
                        scope.Advance();
                    }
                )
                .ConfigureAwait(false);
        }
        catch (AggregateException error)
        {
            Rethrow(error);
        }
        cancellation.ThrowIfCancellationRequested();
        pass.Complete();
    }

    /// <summary>Stops reading <paramref name="path"/> ahead for the current item, so the item can replace or delete it.</summary>
    public static ValueTask FinishReadAheadAsync(string path) => DiskReadScope.FinishAsync(path);

    /// <summary>Decodes concurrently, but delivers results in source order to keep merges deterministic.</summary>
    public static IEnumerable<TResult> SelectOrdered<T, TResult>(
        IEnumerable<T> items,
        Func<T, TResult> select,
        CancellationToken cancellation = default
    )
    {
        cancellation.ThrowIfCancellationRequested();
        using IEnumerator<TResult> results = items
            .AsParallel()
            .AsOrdered()
            .WithDegreeOfParallelism(WorkerCount)
            .WithExecutionMode(ParallelExecutionMode.ForceParallelism)
            .WithCancellation(cancellation)
            .WithMergeOptions(ParallelMergeOptions.NotBuffered)
            .Select(select)
            .GetEnumerator();
        while (true)
        {
            bool next;
            try
            {
                next = results.MoveNext();
            }
            catch (AggregateException error)
            {
                Rethrow(error);
                throw;
            }
            if (!next)
            {
                yield break;
            }
            cancellation.ThrowIfCancellationRequested();
            yield return results.Current;
        }
    }

    private static ParallelOptions Options(CancellationToken cancellation) =>
        new() { MaxDegreeOfParallelism = WorkerCount, CancellationToken = cancellation };

    private static void Run<T>(
        DiskReadAhead<T> pass,
        Action<int, T> action,
        CancellationToken cancellation,
        ProgressScope scope,
        Action<StageProgress>? report
    )
    {
        try
        {
            // Workers take one ready item at a time, in the order the readers deliver them.
            Parallel.ForEach(
                Partitioner.Create(pass.Start(), EnumerablePartitionerOptions.NoBuffering),
                Options(cancellation),
                Track((DiskReadAhead<T>.Work work) => pass.Execute(work, action), scope, report)
            );
        }
        catch (AggregateException error)
        {
            Rethrow(error);
        }
        cancellation.ThrowIfCancellationRequested();
        pass.Complete();
    }

    private static Action<T> Track<T>(Action<T> action, ProgressScope scope, Action<StageProgress>? report) =>
        report is null
            ? action
            : item =>
            {
                action(item);
                scope.Advance();
            };

    private static void Rethrow(AggregateException error)
    {
        // Preserve the serial API's original error type even if several workers fail.
        ExceptionDispatchInfo.Capture(error.Flatten().InnerExceptions[0]).Throw();
    }
}
