namespace BinaryTools.IO;

/// <summary>The item whose declared ranges the current worker reads, while a read-ahead pass runs the item's action.</summary>
internal static class DiskReadScope
{
    private static readonly AsyncLocal<DiskReader.Item?> Current = new();

    /// <summary>Returns the previous item, which <see cref="Exit"/> restores; workers run many items on one context.</summary>
    internal static DiskReader.Item? Enter(DiskReader.Item? item)
    {
        DiskReader.Item? previous = Current.Value;
        Current.Value = item;
        return previous;
    }

    internal static void Exit(DiskReader.Item? previous) => Current.Value = previous;

    /// <summary>Copies read-ahead bytes; -1 when the read is outside the current item's ranges or must take the disk.</summary>
    internal static int TryRead(DiskFile file, long offset, Span<byte> destination) =>
        Current.Value is DiskReader.Item item ? item.Reader.TryRead(item, file, offset, destination) : -1;

    internal static ValueTask<int> TryReadAsync(DiskFile file, long offset, Memory<byte> destination) =>
        Current.Value is DiskReader.Item item ? item.Reader.TryReadAsync(item, file, offset, destination) : ValueTask.FromResult(-1);

    internal static ValueTask FinishAsync(string path) =>
        Current.Value is DiskReader.Item item ? item.Reader.FinishAsync(item, Path.GetFullPath(path)) : ValueTask.CompletedTask;
}
