namespace BinaryTools.IO;

/// <summary>
/// Per-thread windows for sources on seek-penalty disks. Each worker keeps its own buffer, so workers reading different regions of
/// one archive do not discard each other's data, and buffered reads never wait for the disk. Two windows let a worker alternate
/// between an index and its payload without refilling. Windows hold file identifiers rather than references.
/// </summary>
internal static class DiskReadCache
{
    [ThreadStatic]
    private static DiskReadWindow? s_recent;

    [ThreadStatic]
    private static DiskReadWindow? s_previous;

    internal static void ReadExactly(DiskFile file, long offset, Span<byte> destination)
    {
        while (!destination.IsEmpty)
        {
            int read = Select(file, offset).Read(file, offset, destination);
            if (read == 0)
            {
                throw new EndOfStreamException($"Short read at 0x{offset:X}.");
            }
            offset += read;
            destination = destination[read..];
        }
    }

    private static DiskReadWindow Select(DiskFile file, long offset)
    {
        DiskReadWindow recent = s_recent ??= new();
        DiskReadWindow previous = s_previous ??= new();
        if (recent.Covers(file, offset) || (recent.Continues(file, offset) && !previous.Covers(file, offset)))
        {
            return recent;
        }
        // The least recently used window either already holds or continues this range, or is the one replaced.
        s_recent = previous;
        s_previous = recent;
        return previous;
    }
}
