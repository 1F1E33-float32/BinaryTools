using BinaryTools.IO;

namespace BinaryTools.CLI;

internal sealed class ConsoleProgressRenderer(TextWriter errorWriter, bool isInteractive, bool quiet) : IDisposable
{
    private readonly Lock _gate = new();
    private string? _lastStage;
    private string? _lastLine;
    private int _lastPercent = -1;
    private int _lastRenderedLength;
    private bool _hasOpenLine;
    private bool _disposed;

    internal Action<StageProgress>? CreateCallback() => quiet ? null : Report;

    internal void Report(StageProgress progress)
    {
        if (quiet)
        {
            return;
        }
        lock (_gate)
        {
            if (_disposed)
            {
                return;
            }
            string line = FormatLine(progress);
            if (isInteractive)
            {
                if (line == _lastLine)
                {
                    return;
                }
                int padding = Math.Max(0, _lastRenderedLength - line.Length);
                errorWriter.Write('\r');
                errorWriter.Write(line);
                if (padding > 0)
                {
                    errorWriter.Write(new string(' ', padding));
                }
                errorWriter.Flush();
                _lastRenderedLength = line.Length;
                _lastLine = line;
                _lastStage = progress.Stage;
                _hasOpenLine = true;
                return;
            }

            if (!ShouldEmitLine(progress, line))
            {
                return;
            }
            errorWriter.WriteLine(line);
            errorWriter.Flush();
            _lastStage = progress.Stage;
            _lastLine = line;
            _lastPercent = progress.Total > 0 ? ComputePercent(progress.Current, progress.Total) : -1;
        }
    }

    internal void Finish()
    {
        lock (_gate)
        {
            if (_hasOpenLine)
            {
                errorWriter.WriteLine();
                errorWriter.Flush();
                _hasOpenLine = false;
                _lastRenderedLength = 0;
            }
        }
    }

    public void Dispose()
    {
        lock (_gate)
        {
            if (_disposed)
            {
                return;
            }
            _disposed = true;
            if (_hasOpenLine)
            {
                errorWriter.WriteLine();
                errorWriter.Flush();
                _hasOpenLine = false;
                _lastRenderedLength = 0;
            }
        }
    }

    internal static string FormatLine(StageProgress progress)
    {
        if (progress.Total > 0)
        {
            int percent = ComputePercent(progress.Current, progress.Total);
            return $"[{progress.Stage}] {progress.Current}/{progress.Total} ({percent}%)";
        }
        return progress.Current > 0 ? $"[{progress.Stage}] {progress.Current}" : $"[{progress.Stage}]";
    }

    private bool ShouldEmitLine(StageProgress progress, string line)
    {
        if (line == _lastLine)
        {
            return false;
        }
        if (progress.Stage != _lastStage)
        {
            return true;
        }
        if (progress.Total <= 0)
        {
            return true;
        }
        if (progress.Current >= progress.Total)
        {
            return true;
        }
        int percent = ComputePercent(progress.Current, progress.Total);
        return progress.Total <= 10 || percent - _lastPercent >= 10;
    }

    private static int ComputePercent(long current, long total) => (int)Math.Clamp(current * 100L / total, 0L, 100L);
}
