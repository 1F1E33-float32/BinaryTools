using Microsoft.Win32.SafeHandles;

namespace BinaryTools.IO;

/// <summary>Positional reads of one file on a seek-penalty disk, each queued with the disk's other reads. Borrows the handle.</summary>
internal sealed class DiskFile(SafeFileHandle handle, DiskIoQueue queue, Func<long, long?> getPosition)
{
    private static long s_lastId;

    /// <summary>Identifies buffered windows without keeping the file alive; never reused within the process.</summary>
    internal long Id { get; } = Interlocked.Increment(ref s_lastId);

    /// <summary>
    /// Identifies the file itself, so separate opens of it through any name share its read-ahead. Without a system identity, each
    /// open counts as a separate file.
    /// </summary>
    internal (ulong Volume, ulong Index) Key { get; } =
        (OperatingSystem.IsWindows() ? WindowsDiskLayout.GetIdentity(handle) : null) ?? (ulong.MaxValue, (ulong)Interlocked.Increment(ref s_lastId));

    internal long Length => RandomAccess.GetLength(handle);

    internal DiskIoQueue Queue => queue;

    internal long? GetPosition(long offset) => getPosition(offset);

    internal int Read(long offset, Span<byte> destination)
    {
        using IDisposable lease = queue.Enter(getPosition(offset), destination.Length);
        return RandomAccess.Read(handle, destination, offset);
    }

    internal async ValueTask<int> ReadAsync(long offset, Memory<byte> destination, CancellationToken cancellationToken)
    {
        using IDisposable lease = await queue.EnterAsync(getPosition(offset), destination.Length, cancellationToken).ConfigureAwait(false);
        return await RandomAccess.ReadAsync(handle, destination, offset, cancellationToken).ConfigureAwait(false);
    }
}
