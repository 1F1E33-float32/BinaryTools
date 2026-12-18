namespace BinaryTools.IO;

public static class ProgressTracker
{
    internal sealed record ContextFrame(long Id, string? Stage, Func<string, string>? Rename, ContextFrame? Parent);

    private static readonly AsyncLocal<ContextFrame?> Current = new();
    private static long s_nextId;

    /// <summary>
    /// Counts completed source items, including items the consumer skips, while enclosing the loop body so nested stages attach automatically.
    /// </summary>
    public static IEnumerable<T> Track<T>(IEnumerable<T> items, string stage, long total, Action<StageProgress>? report)
    {
        using ProgressScope scope = Begin(stage, report, total);
        foreach (T item in items)
        {
            yield return item;
            scope.Advance();
        }
    }

    /// <summary>
    /// Starts a scoped stage on the current async call chain, reports initial zero progress and attaches nested stages until
    /// <see cref="ProgressScope.Complete"/> or <see cref="ProgressScope.Dispose"/> runs.
    /// </summary>
    public static ProgressScope Begin(string stage, Action<StageProgress>? report, long total = 1, bool isBytes = false)
    {
        if (report is null || stage.Length == 0)
        {
            return ProgressScope.None;
        }
        ProgressScope scope = Push(stage, report, total, isBytes);
        report(scope.Create(0, total, isBytes: isBytes));
        return scope;
    }

    /// <summary>
    /// Enters a stage scope without emitting an initial report, for custom emitters such as byte transfer trackers that report through
    /// <see cref="ProgressScope.Create"/>.
    /// </summary>
    public static ProgressScope Enter(string stage) => stage.Length == 0 ? ProgressScope.None : Push(stage);

    /// <summary>
    /// Transforms stage names entered within this scope (such as region prefixes or parallel archive suffixes) without altering already active
    /// enclosing ancestors.
    /// </summary>
    public static IDisposable Rename(Func<string, string> rename)
    {
        ContextFrame? outer = Current.Value;
        ContextFrame frame = new(Interlocked.Increment(ref s_nextId), null, rename, outer);
        Current.Value = frame;
        return new ContextExit(frame, outer);
    }

    /// <summary>Reports a single leaf progress sample bound to the current active stage path and name transforms.</summary>
    public static void Report(
        this Action<StageProgress>? report,
        string stage,
        long current,
        long total,
        double? bytesPerSecond = null,
        bool isBytes = false
    )
    {
        if (report is null)
        {
            return;
        }
        (string resolved, string? parent, StagePath? ancestors, ContextFrame? _) = Resolve(stage);
        report(new(resolved, current, total, bytesPerSecond, isBytes, parent) { Ancestors = ancestors });
    }

    internal static void Pop(ContextFrame? frame, ContextFrame? outer)
    {
        ContextFrame? current = Current.Value;
        if (ReferenceEquals(current, frame))
        {
            Current.Value = outer;
        }
        else if (frame is not null && current is not null)
        {
            Current.Value = Remove(current, frame.Id);
        }
    }

    private static ProgressScope Push(string stage, Action<StageProgress>? report = null, long total = 0, bool isBytes = false)
    {
        (string resolved, string? parent, StagePath? ancestors, ContextFrame? outer) = Resolve(stage);
        ContextFrame frame = new(Interlocked.Increment(ref s_nextId), resolved, null, outer);
        Current.Value = frame;
        return new(resolved, parent, ancestors, frame, outer, report, total, isBytes);
    }

    private static (string Stage, string? Parent, StagePath? Ancestors, ContextFrame? Outer) Resolve(string stage)
    {
        ContextFrame? outer = Current.Value;
        string resolved = ApplyRenames(stage, outer);
        StagePath? path = ExtractPath(outer);
        return (resolved, path?.Stage, path?.Parent, outer);
    }

    private static string ApplyRenames(string stage, ContextFrame? frame)
    {
        string result = stage;
        for (ContextFrame? cursor = frame; cursor is not null; cursor = cursor.Parent)
        {
            if (cursor.Rename is not null)
            {
                result = cursor.Rename(result);
            }
        }
        return result;
    }

    private static StagePath? ExtractPath(ContextFrame? frame)
    {
        while (frame is not null && frame.Stage is null)
        {
            frame = frame.Parent;
        }
        return frame?.Stage is string stage ? new(stage, ExtractPath(frame.Parent)) : null;
    }

    private static ContextFrame? Remove(ContextFrame? current, long targetId)
    {
        if (current is null)
        {
            return null;
        }
        if (current.Id == targetId)
        {
            return current.Parent;
        }
        ContextFrame? parent = Remove(current.Parent, targetId);
        return ReferenceEquals(parent, current.Parent) ? current : current with { Parent = parent };
    }

    private sealed class ContextExit(ContextFrame frame, ContextFrame? outer) : IDisposable
    {
        private bool _disposed;

        public void Dispose()
        {
            if (!_disposed)
            {
                _disposed = true;
                Pop(frame, outer);
            }
        }
    }
}
