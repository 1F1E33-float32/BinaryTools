namespace BinaryTools.IO;

/// <summary>
/// Tracks one active stage on the current async call chain so nested progress reports inherit it automatically until
/// <see cref="Complete"/> or <see cref="Dispose"/> exits the scope.
/// </summary>
public sealed class ProgressScope : IDisposable
{
    public static readonly ProgressScope None = new();

    private readonly string _stage;
    private readonly string? _parent;
    private readonly StagePath? _ancestors;
    private readonly Action<StageProgress>? _report;
    private readonly long _total;
    private readonly bool _isBytes;
    private readonly ProgressTracker.ContextFrame? _frame;
    private readonly ProgressTracker.ContextFrame? _outer;
    private readonly Lock _gate = new();
    private long _current;
    private bool _completed;
    private bool _exited;

    private ProgressScope()
    {
        _stage = "";
        _exited = true;
    }

    internal ProgressScope(
        string stage,
        string? parent,
        StagePath? ancestors,
        ProgressTracker.ContextFrame frame,
        ProgressTracker.ContextFrame? outer,
        Action<StageProgress>? report = null,
        long total = 0,
        bool isBytes = false
    )
    {
        _stage = stage;
        _parent = parent;
        _ancestors = ancestors;
        _frame = frame;
        _outer = outer;
        _report = report;
        _total = total;
        _isBytes = isBytes;
    }

    /// <summary>Creates a <see cref="StageProgress"/> bound to this stage's resolved name and enclosing path.</summary>
    public StageProgress Create(long current, long total, double? bytesPerSecond = null, bool isBytes = false) =>
        new(_stage, current, total, bytesPerSecond, isBytes, _parent) { Ancestors = _ancestors };

    /// <summary>Reports an explicit counter value for this stage.</summary>
    public void Report(long current) => Report(current, _total);

    /// <summary>Reports explicit current and total counters for stages whose total grows dynamically.</summary>
    public void Report(long current, long total)
    {
        if (_report is null)
        {
            return;
        }
        lock (_gate)
        {
            _current = current;
            _report(Create(current, total, isBytes: _isBytes));
        }
    }

    /// <summary>Increments the completed item count and reports the updated progress in monotonic order.</summary>
    public void Advance()
    {
        if (_report is null)
        {
            return;
        }
        lock (_gate)
        {
            _report(Create(++_current, _total, isBytes: _isBytes));
        }
    }

    /// <summary>Reports completion and exits the enclosing stage scope so subsequent sibling stages do not nest under it.</summary>
    public void Complete()
    {
        if (_report is not null)
        {
            lock (_gate)
            {
                if (!_completed)
                {
                    _completed = true;
                    _current = _total;
                    _report(Create(_total, _total, isBytes: _isBytes));
                }
            }
        }
        Dispose();
    }

    /// <summary>Exits the enclosing stage scope without reporting completion on early return, failure or cancellation.</summary>
    public void Dispose()
    {
        if (!_exited)
        {
            _exited = true;
            ProgressTracker.Pop(_frame, _outer);
        }
    }
}
