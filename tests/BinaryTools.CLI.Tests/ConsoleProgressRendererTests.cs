using BinaryTools.IO;
using Xunit;

namespace BinaryTools.CLI.Tests;

public sealed class ConsoleProgressRendererTests
{
    [Fact]
    public void FormatsDeterminateAndIndeterminateStages()
    {
        Assert.Equal("[Restore] 3/10 (30%)", ConsoleProgressRenderer.FormatLine(new("Restore", 3, 10)));
        Assert.Equal("[Scan]", ConsoleProgressRenderer.FormatLine(new("Scan", 0, 0)));
        Assert.Equal("[Scan] 5", ConsoleProgressRenderer.FormatLine(new("Scan", 5, 0)));
    }

    [Fact]
    public void NonInteractiveModeSuppressesDuplicatesAndThrottlesDenseUpdates()
    {
        using StringWriter stderr = new();
        using (ConsoleProgressRenderer renderer = new(stderr, isInteractive: false, quiet: false))
        {
            renderer.Report(new("Scan", 0, 100));
            renderer.Report(new("Scan", 0, 100));
            renderer.Report(new("Scan", 3, 100));
            renderer.Report(new("Scan", 10, 100));
            renderer.Report(new("Scan", 100, 100));
            renderer.Report(new("Restore", 0, 1));
            renderer.Report(new("Restore", 1, 1));
        }

        string[] lines = stderr.ToString().Split(Environment.NewLine, StringSplitOptions.RemoveEmptyEntries);
        Assert.Equal(["[Scan] 0/100 (0%)", "[Scan] 10/100 (10%)", "[Scan] 100/100 (100%)", "[Restore] 0/1 (0%)", "[Restore] 1/1 (100%)"], lines);
    }

    [Fact]
    public void InteractiveModeOverwritesLineAndTerminatesWithNewlineOnDispose()
    {
        using StringWriter stderr = new();
        using (ConsoleProgressRenderer renderer = new(stderr, isInteractive: true, quiet: false))
        {
            renderer.Report(new("Long stage name", 0, 2));
            renderer.Report(new("Done", 1, 1));
        }

        string text = stderr.ToString();
        Assert.Contains("\r[Long stage name] 0/2 (0%)", text, StringComparison.Ordinal);
        Assert.Contains("\r[Done] 1/1 (100%)", text, StringComparison.Ordinal);
        Assert.EndsWith(Environment.NewLine, text, StringComparison.Ordinal);
    }

    [Fact]
    public void QuietModeSuppressesAllOutputAndReturnsNullCallback()
    {
        using StringWriter stderr = new();
        using ConsoleProgressRenderer renderer = new(stderr, isInteractive: false, quiet: true);
        Assert.Null(renderer.CreateCallback());
        renderer.Report(new("Scan", 1, 1));
        renderer.Finish();
        Assert.Equal(string.Empty, stderr.ToString());
    }
}
