using BinaryTools.IO;
using Xunit;

namespace BinaryTools.IO.Tests;

public sealed class ParallelWorkTests
{
    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public void RunsConfiguredWorkersAndOrderedReadsKeepSourceOrder(bool ordered)
    {
        int workers = Math.Min(ParallelWork.WorkerCount, 40);
        using CountdownEvent started = new(workers);
        using ManualResetEventSlim release = new();
        int active = 0;
        int maximum = 0;
        int completed = 0;
        int entered = 0;
        List<long> progress = [];
        int Work(int item)
        {
            int current = Interlocked.Increment(ref active);
            int previous;
            do
            {
                previous = Volatile.Read(ref maximum);
            } while (current > previous && Interlocked.CompareExchange(ref maximum, current, previous) != previous);
            if (Interlocked.Increment(ref entered) <= workers)
            {
                started.Signal();
                if (started.IsSet)
                {
                    release.Set();
                }
                Assert.True(release.Wait(TimeSpan.FromSeconds(10)), "Configured workers must be able to run simultaneously.");
            }
            Interlocked.Increment(ref completed);
            Interlocked.Decrement(ref active);
            return item * 2;
        }

        if (ordered)
        {
            Assert.Equal(Enumerable.Range(0, 40).Select(static i => i * 2), ParallelWork.SelectOrdered(Enumerable.Range(0, 40), Work));
        }
        else
        {
            ParallelWork.ForEach(Enumerable.Range(0, 40), i => Work(i), stage: "test", total: 40, report: p => progress.Add(p.Current));
            Assert.Equal(Enumerable.Range(0, 41).Select(static i => (long)i), progress);
        }
        Assert.Equal(workers, maximum);
        Assert.Equal(40, completed);
        Assert.Equal(0, active);
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public void CancellationWaitsForWorkersAndKeepsOriginalExceptionType(bool ordered)
    {
        using CancellationTokenSource cancellation = new();
        int active = 0;
        int Work(int item)
        {
            Interlocked.Increment(ref active);
            try
            {
                cancellation.Cancel();
                cancellation.Token.ThrowIfCancellationRequested();
                return item;
            }
            finally
            {
                Interlocked.Decrement(ref active);
            }
        }
        Assert.Throws<OperationCanceledException>(() =>
        {
            if (ordered)
            {
                _ = ParallelWork.SelectOrdered(Enumerable.Range(0, 20), Work, cancellation.Token).ToArray();
            }
            else
            {
                ParallelWork.ForEach(Enumerable.Range(0, 20), i => Work(i), cancellation.Token);
            }
        });
        Assert.Equal(0, active);
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public void MultipleDataFailuresKeepOriginalExceptionType(bool ordered)
    {
        static int Fail(int _) => throw new InvalidDataException("broken package");
        InvalidDataException error = Assert.Throws<InvalidDataException>(() =>
        {
            if (ordered)
            {
                _ = ParallelWork.SelectOrdered(Enumerable.Range(0, 40), Fail).ToArray();
            }
            else
            {
                ParallelWork.ForEach(Enumerable.Range(0, 40), static i => Fail(i));
            }
        });
        Assert.Equal("broken package", error.Message);
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task ReadAheadPassesKeepResultsInSourceOrderAndLimitWorkers(bool asynchronous)
    {
        string root = Path.Combine(Path.GetTempPath(), "BinaryTools.IO.Tests", Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(root);
        try
        {
            string[] paths = [.. Enumerable.Range(0, 20).Select(i => Path.Combine(root, $"{i}.bin"))];
            for (int i = 0; i < paths.Length; i++)
            {
                await File.WriteAllBytesAsync(paths[i], [(byte)i]);
            }
            List<long> progress = [];
            int active = 0;
            int maximum = 0;
            int[] results = new int[paths.Length];
            Lock gate = new();
            if (asynchronous)
            {
                await ParallelWork.ForEachAsync(
                    Enumerable.Range(0, paths.Length),
                    i => [DiskRead.File(paths[i])],
                    async (i, token) =>
                    {
                        int current = Interlocked.Increment(ref active);
                        lock (gate)
                        {
                            maximum = Math.Max(maximum, current);
                        }
                        await Task.Delay(5, token);
                        results[i] = (await StorageFile.ReadAllBytesAsync(paths[i], token))[0] * 2;
                        Interlocked.Decrement(ref active);
                    },
                    stage: "test",
                    total: paths.Length,
                    report: p => progress.Add(p.Current),
                    workerCount: 3
                );
            }
            else
            {
                results = await Task.Run(() =>
                    ParallelWork.SelectToArray(
                        Enumerable.Range(0, paths.Length),
                        i => [DiskRead.File(paths[i]), DiskRead.Range(paths[i], 0, 1)],
                        i => StorageFile.ReadAllBytes(paths[i])[0] * 2,
                        stage: "test",
                        total: paths.Length,
                        report: p => progress.Add(p.Current)
                    )
                );
            }
            Assert.Equal(Enumerable.Range(0, paths.Length).Select(static i => i * 2), results);
            Assert.Equal(Enumerable.Range(0, paths.Length + 1).Select(static i => (long)i), progress);
            if (asynchronous)
            {
                Assert.InRange(maximum, 1, 3);
            }
            await Assert.ThrowsAsync<InvalidDataException>(() =>
                ParallelWork.ForEachAsync(Enumerable.Range(0, 5), static _ => [], static (_, _) => throw new InvalidDataException("broken"))
            );
        }
        finally
        {
            Directory.Delete(root, true);
        }
    }
}
