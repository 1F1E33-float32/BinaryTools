namespace BinaryTools.IO;

/// <summary>
/// A file range that one item of a parallel pass is going to read. On Windows seek-penalty disks the pass reads the declared ranges
/// ahead, one physical disk at a time in physical order, and the item's own reads of them are then served from memory. Elsewhere a
/// declaration has no effect. The item still opens and reads the data itself; reads outside its ranges take the disk as usual.
/// </summary>
public readonly struct DiskRead
{
    private DiskRead(string? path, DiskFile? disk, long offset, long length)
    {
        Path = path;
        Disk = disk;
        Offset = offset;
        Length = length;
    }

    internal string? Path { get; }
    internal DiskFile? Disk { get; }
    internal long Offset { get; }

    /// <summary>Negative for the rest of the file.</summary>
    internal long Length { get; }

    /// <summary>The whole file; a missing file declares nothing.</summary>
    public static DiskRead File(string path)
    {
        ArgumentException.ThrowIfNullOrEmpty(path);
        return new(path, null, 0, -1);
    }

    /// <summary>Bytes from <paramref name="offset"/>; the part beyond the end of the file declares nothing.</summary>
    public static DiskRead Range(string path, long offset, long length)
    {
        ArgumentException.ThrowIfNullOrEmpty(path);
        ArgumentOutOfRangeException.ThrowIfNegative(offset);
        ArgumentOutOfRangeException.ThrowIfNegative(length);
        return new(path, null, offset, length);
    }

    /// <summary>The bytes behind a view. Views of memory, of streams and of other disks declare nothing.</summary>
    public static implicit operator DiskRead(BinaryData data) => new(null, data.Disk, data.Offset, data.Length);
}
