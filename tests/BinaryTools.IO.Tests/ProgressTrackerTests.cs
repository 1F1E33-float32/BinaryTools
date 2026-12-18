using System.Collections.Concurrent;
using Xunit;

namespace BinaryTools.IO.Tests;

public sealed class ProgressTrackerTests
{
    [Fact]
    public async Task AutomaticallyNestsStagesAcrossSyncAsyncAndParallelCalls()
    {
        ConcurrentQueue<StageProgress> values = new();
        Action<StageProgress> report = values.Enqueue;
        using (ProgressScope download = ProgressTracker.Begin("Download", report, 2))
        {
            await Task.Yield();
            foreach (int item in ProgressTracker.Track([1, 2], "Catalog", 2, report))
            {
                if (item == 1)
                {
                    await ParallelWork.ForEachAsync(
                        [10, 20],
                        static _ => [],
                        async (value, _) =>
                        {
                            await Task.Yield();
                            report.Report($"Decode {value}", 1, 1);
                        },
                        CancellationToken.None,
                        "Decode batch",
                        2,
                        report,
                        2
                    );
                }
            }
            download.Complete();
        }
        report.Report("Sibling", 1, 1);

        StageProgress[] recorded = [.. values];
        StageProgress catalog = recorded.First(static value => value.Stage == "Catalog" && value.Current == 0);
        Assert.Equal("Download", catalog.Parent);
        Assert.Null(catalog.Ancestors);

        StageProgress batch = recorded.First(static value => value.Stage == "Decode batch" && value.Current == 2);
        Assert.Equal("Catalog", batch.Parent);
        Assert.Equal(new StagePath("Download"), batch.Ancestors);

        StageProgress leaf = recorded.Single(static value => value.Stage == "Decode 10");
        Assert.Equal("Decode batch", leaf.Parent);
        Assert.Equal(new StagePath("Catalog", new("Download")), leaf.Ancestors);

        StageProgress sibling = recorded.Single(static value => value.Stage == "Sibling");
        Assert.Null(sibling.Parent);
        Assert.Null(sibling.Ancestors);
    }

    [Fact]
    public void CompleteExitsScopeImmediatelyAndDisposeRestoresWithoutCompleting()
    {
        List<StageProgress> values = [];
        Action<StageProgress> report = values.Add;
        using (ProgressScope first = ProgressTracker.Begin("First", report))
        {
            first.Complete();
            report.Report("After first", 1, 1);
        }
        using (ProgressScope second = ProgressTracker.Begin("Second", report, 2))
        {
            second.Advance();
        }
        report.Report("After second", 1, 1);

        Assert.Equal(
            [new("First", 0, 1), new("First", 1, 1), new("After first", 1, 1), new("Second", 0, 2), new("Second", 1, 2), new("After second", 1, 1)],
            values
        );
    }

    [Fact]
    public void RenameAppliesOnlyToStagesEnteredInsideItsScopeInInnerToOuterOrder()
    {
        List<StageProgress> values = [];
        Action<StageProgress> report = values.Add;
        using (ProgressScope outer = ProgressTracker.Begin("Extract archives", report, 1))
        {
            using (ProgressTracker.Rename(static stage => "JP " + stage))
            {
                using ProgressScope middle = ProgressTracker.Begin("Read catalog", report);
                using (ProgressTracker.Rename(static stage => stage + " (a)"))
                {
                    report.Report("Decode", 1, 1);
                }
                middle.Complete();
            }
            outer.Complete();
        }

        StageProgress middleStart = values.First(static value => value.Stage == "JP Read catalog");
        Assert.Equal("Extract archives", middleStart.Parent);
        Assert.Null(middleStart.Ancestors);

        StageProgress leaf = values.Single(static value => value.Stage == "JP Decode (a)");
        Assert.Equal("JP Read catalog", leaf.Parent);
        Assert.Equal(new StagePath("Extract archives"), leaf.Ancestors);
    }

    [Fact]
    public void HandlesOutOfOrderDisposalAndNullCallbacksSafely()
    {
        List<StageProgress> values = [];
        Action<StageProgress> report = values.Add;
        ProgressScope first = ProgressTracker.Begin("First", report);
        ProgressScope second = ProgressTracker.Begin("Second", report);
        first.Dispose();
        report.Report("Inside second", 1, 1);
        second.Dispose();
        report.Report("Top level", 1, 1);

        StageProgress insideSecond = values.Single(static value => value.Stage == "Inside second");
        Assert.Equal("Second", insideSecond.Parent);
        Assert.Null(insideSecond.Ancestors);

        StageProgress topLevel = values.Single(static value => value.Stage == "Top level");
        Assert.Null(topLevel.Parent);
        Assert.Null(topLevel.Ancestors);

        using ProgressScope none = ProgressTracker.Begin("Ignored", null);
        Assert.Same(ProgressScope.None, none);
        none.Advance();
        none.Report(1, 2);
        none.Complete();
        ((Action<StageProgress>?)null).Report("Ignored", 0, 1);
    }
}
