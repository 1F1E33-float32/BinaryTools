using System.Buffers.Binary;
using System.Collections.Concurrent;
using System.Runtime.InteropServices;
using System.Runtime.Versioning;
using System.Text;
using Microsoft.Win32.SafeHandles;

namespace BinaryTools.IO;

/// <summary>Queries seek penalty and allocated file extents; unsupported layouts retain ordinary I/O.</summary>
[SupportedOSPlatform("windows")]
internal sealed class WindowsDiskLayout(DiskIoQueue queue, long clusterSize, long physicalStart)
{
    private const uint StorageQueryProperty = 0x2D1400;
    private static readonly ConcurrentDictionary<string, Lazy<WindowsDiskLayout?>> Volumes = new(StringComparer.OrdinalIgnoreCase);
    private static readonly ConcurrentDictionary<uint, DiskIoQueue> Disks = new();

    internal DiskIoQueue Queue { get; } = queue;
    private long ClusterSize { get; } = clusterSize;
    private long PhysicalStart { get; } = physicalStart;

    internal static WindowsDiskLayout? Find(SafeFileHandle file)
    {
        // VOLUME_NAME_GUID resolves junctions, mounted volumes and SUBST through the opened file, rather than its drive letter.
        StringBuilder path = new(512);
        uint length = GetFinalPathNameByHandleW(file, path, (uint)path.Capacity, 1);
        if (length >= path.Capacity)
        {
            path.EnsureCapacity(checked((int)length + 1));
            length = GetFinalPathNameByHandleW(file, path, (uint)path.Capacity, 1);
        }
        if (length == 0 || length >= path.Capacity)
        {
            return null;
        }
        string resolved = path.ToString();
        int end = resolved.IndexOf('}');
        if (!resolved.StartsWith(@"\\?\Volume{", StringComparison.OrdinalIgnoreCase) || end < 0)
        {
            return null;
        }
        string volume = resolved[..(end + 1)];
        return Volumes.GetOrAdd(volume, static value => new(() => QueryVolume(value))).Value;
    }

    private static WindowsDiskLayout? QueryVolume(string volume)
    {
        using SafeFileHandle handle = CreateFileW(volume, 0, 7, 0, 3, 0, 0);
        byte[] extents = new byte[32];
        // VOLUME_DISK_EXTENTS contains an aligned DISK_EXTENT at offset 8. RAID/spanned layouts have no single physical order.
        if (
            handle.IsInvalid
            || !DeviceIoControl(handle, 0x560000, null, 0, extents, extents.Length, out int returned, 0)
            || returned < extents.Length
            || BinaryPrimitives.ReadUInt32LittleEndian(extents) != 1
        )
        {
            return null;
        }
        uint diskNumber = BinaryPrimitives.ReadUInt32LittleEndian(extents.AsSpan(8));
        long start = BinaryPrimitives.ReadInt64LittleEndian(extents.AsSpan(16));
        using SafeFileHandle disk = CreateFileW($@"\\.\PhysicalDrive{diskNumber}", 0, 7, 0, 3, 0, 0);
        if (disk.IsInvalid || !HasSeekPenalty(disk) || start < 0)
        {
            return null;
        }
        long clusterSize = 0;
        if (GetDiskFreeSpaceW(volume + '\\', out uint sectors, out uint sectorBytes, out _, out _))
        {
            byte[] pointerBase = new byte[8];
            // FSCTL_GET_RETRIEVAL_POINTER_BASE reports the file area offset in sectors, relative to the volume. A zero-access
            // volume handle is a device open that never reaches the file system, so NTFS rejects it with ERROR_INVALID_FUNCTION.
            long? baseSectors =
                DeviceIoControl(handle, 0x90234, null, 0, pointerBase, pointerBase.Length, out returned, 0) && returned >= 8
                    ? BinaryPrimitives.ReadInt64LittleEndian(pointerBase)
                    : null;
            (clusterSize, start) = ResolveFileArea(sectors, sectorBytes, baseSectors, start);
        }
        return new(Disks.GetOrAdd(diskNumber, static _ => new()), clusterSize, start);
    }

    /// <summary>
    /// NTFS cluster 0 starts at the volume start. A FAT/exFAT cluster heap offset that cannot be queried shifts every position on
    /// the volume equally, so ordering within the volume is unaffected.
    /// </summary>
    internal static (long ClusterSize, long PhysicalStart) ResolveFileArea(
        uint sectorsPerCluster,
        uint bytesPerSector,
        long? baseSectors,
        long volumeStart
    )
    {
        if (sectorsPerCluster == 0 || bytesPerSector == 0 || sectorsPerCluster > long.MaxValue / bytesPerSector)
        {
            return (0, volumeStart);
        }
        long start =
            baseSectors is long value && value >= 0 && value <= (long.MaxValue - volumeStart) / bytesPerSector
                ? volumeStart + value * bytesPerSector
                : volumeStart;
        return ((long)sectorsPerCluster * bytesPerSector, start);
    }

    private static bool HasSeekPenalty(SafeFileHandle disk)
    {
        byte[] query = new byte[12];
        // STORAGE_PROPERTY_QUERY: StorageDeviceSeekPenaltyProperty, PropertyStandardQuery.
        BinaryPrimitives.WriteUInt32LittleEndian(query, 7);
        byte[] descriptor = new byte[12];
        return DeviceIoControl(disk, StorageQueryProperty, query, query.Length, descriptor, descriptor.Length, out int returned, 0)
            && returned >= 9
            && BinaryPrimitives.ReadUInt32LittleEndian(descriptor.AsSpan(4)) >= 9
            && descriptor[8] == 1;
    }

    /// <summary>The returned lookup is thread-safe, because workers sharing one source refill their windows concurrently.</summary>
    internal Func<long, long?> CreatePositionReader(SafeFileHandle file) => new FilePositionReader(this, file).GetPosition;

    private (long? Position, long Offset, long Length) GetExtent(SafeFileHandle file, long offset)
    {
        if (ClusterSize == 0)
        {
            return (null, 0, 0);
        }
        long requestedVcn = offset / ClusterSize;
        byte[] input = new byte[8];
        BinaryPrimitives.WriteInt64LittleEndian(input, requestedVcn);
        byte[] result = new byte[32];
        // FSCTL_GET_RETRIEVAL_POINTERS may return ERROR_MORE_DATA with a valid first extent.
        bool success = DeviceIoControl(file, 0x90073, input, input.Length, result, result.Length, out int returned, 0);
        if ((!success && Marshal.GetLastPInvokeError() != 234) || returned < 32 || BinaryPrimitives.ReadUInt32LittleEndian(result) == 0)
        {
            return (null, 0, 0);
        }
        return DecodeExtent(result, requestedVcn, ClusterSize, PhysicalStart);
    }

    internal static (long? Position, long Offset, long Length) DecodeExtent(
        ReadOnlySpan<byte> result,
        long requestedVcn,
        long clusterSize,
        long physicalStart
    )
    {
        if (result.Length < 32 || BinaryPrimitives.ReadUInt32LittleEndian(result) == 0)
        {
            return (null, 0, 0);
        }
        long vcn = BinaryPrimitives.ReadInt64LittleEndian(result[8..]);
        long nextVcn = BinaryPrimitives.ReadInt64LittleEndian(result[16..]);
        long lcn = BinaryPrimitives.ReadInt64LittleEndian(result[24..]);
        if (vcn < 0 || vcn > requestedVcn || nextVcn <= requestedVcn || nextVcn > long.MaxValue / clusterSize)
        {
            return (null, 0, 0);
        }
        long length = (nextVcn - vcn) * clusterSize;
        if (lcn < 0 || length > long.MaxValue - physicalStart || lcn > (long.MaxValue - physicalStart - length) / clusterSize)
        {
            return (null, vcn * clusterSize, length);
        }
        return (physicalStart + lcn * clusterSize, vcn * clusterSize, length);
    }

    private sealed class FilePositionReader(WindowsDiskLayout layout, SafeFileHandle file)
    {
        private readonly Lock _gate = new();
        private bool _available = true;
        private long? _physical;
        private long _offset;
        private long _length;

        internal long? GetPosition(long offset)
        {
            lock (_gate)
            {
                if (!_available)
                {
                    return null;
                }
                if (offset < _offset || offset - _offset >= _length)
                {
                    if (offset >= RandomAccess.GetLength(file))
                    {
                        return null;
                    }
                    (_physical, _offset, _length) = layout.GetExtent(file, offset);
                    _available = _length > 0;
                }
                // Fragmented and sparse files are queried per extent; logical offsets are never treated as physical offsets across a gap.
                return _physical + (offset - _offset);
            }
        }
    }

    /// <summary>The layout of the volume holding <paramref name="directory"/>; null when it is missing or not on a seek-penalty disk.</summary>
    internal static WindowsDiskLayout? FindDirectory(string directory)
    {
        // FILE_FLAG_BACKUP_SEMANTICS opens a directory; zero access needs no permission on it.
        using SafeFileHandle handle = CreateFileW(directory, 0, 7, 0, 3, 0x02000000, 0);
        return handle.IsInvalid ? null : Find(handle);
    }

    /// <summary>Opens a file for its length, identity and physical positions; null when it cannot be opened.</summary>
    internal LocatedFile? OpenLocated(string path)
    {
        // FILE_READ_ATTRIBUTES covers the length, identity and extent queries and does not conflict with the sharing of other opens.
        SafeFileHandle file = CreateFileW(path, 0x80, 7, 0, 3, 0, 0);
        if (file.IsInvalid || !GetFileSizeEx(file, out long length))
        {
            file.Dispose();
            return null;
        }
        return new(file, length, new FilePositionReader(this, file).GetPosition, GetIdentity(file));
    }

    internal sealed class LocatedFile(SafeFileHandle file, long length, Func<long, long?> position, (ulong Volume, ulong Index)? key) : IDisposable
    {
        internal long Length => length;
        internal (ulong Volume, ulong Index)? Key => key;

        internal long? GetPosition(long offset) => offset < length ? position(offset) : null;

        public void Dispose() => file.Dispose();
    }

    /// <summary>Volume serial number and file index, which stay the same across opens, names and links of one file.</summary>
    internal static (ulong Volume, ulong Index)? GetIdentity(SafeFileHandle file)
    {
        // BY_HANDLE_FILE_INFORMATION: dwVolumeSerialNumber at 28, nFileIndexHigh and nFileIndexLow at 44 and 48.
        byte[] information = new byte[52];
        if (!GetFileInformationByHandle(file, information))
        {
            return null;
        }
        ulong index =
            ((ulong)BinaryPrimitives.ReadUInt32LittleEndian(information.AsSpan(44)) << 32)
            | BinaryPrimitives.ReadUInt32LittleEndian(information.AsSpan(48));
        return (BinaryPrimitives.ReadUInt32LittleEndian(information.AsSpan(28)), index);
    }

    /// <summary>
    /// The file record numbers of the entries of <paramref name="directory"/>, read from its index without opening the files; null
    /// when the directory cannot be listed. Opening files in this order reads their records nearly sequentially.
    /// </summary>
    internal static Dictionary<string, long>? ListFileRecords(string directory)
    {
        // FILE_LIST_DIRECTORY with FILE_FLAG_BACKUP_SEMANTICS.
        using SafeFileHandle handle = CreateFileW(directory, 1, 7, 0, 3, 0x02000000, 0);
        if (handle.IsInvalid)
        {
            return null;
        }
        Dictionary<string, long> records = new(StringComparer.OrdinalIgnoreCase);
        byte[] buffer = new byte[64 * 1024];
        // FileIdBothDirectoryInfo continues the enumeration on every call until ERROR_NO_MORE_FILES.
        while (GetFileInformationByHandleEx(handle, 10, buffer, buffer.Length))
        {
            int entry = 0;
            while (true)
            {
                // FILE_ID_BOTH_DIR_INFO: NextEntryOffset at 0, FileNameLength at 60, FileId at 96, FileName at 104.
                int next = BinaryPrimitives.ReadInt32LittleEndian(buffer.AsSpan(entry));
                int nameLength = BinaryPrimitives.ReadInt32LittleEndian(buffer.AsSpan(entry + 60));
                if (entry + 104 + nameLength > buffer.Length)
                {
                    return null;
                }
                long id = BinaryPrimitives.ReadInt64LittleEndian(buffer.AsSpan(entry + 96));
                string name = Encoding.Unicode.GetString(buffer, entry + 104, nameLength);
                // The low 48 bits number the record; the high 16 bits are its reuse sequence.
                records[name] = id & 0xFFFF_FFFF_FFFF;
                if (next == 0)
                {
                    break;
                }
                entry += next;
            }
        }
        return Marshal.GetLastPInvokeError() == 18 ? records : null;
    }

    internal static void TryPreallocate(SafeFileHandle file, long length)
    {
        // FileAllocationInfo reserves clusters without extending EOF, so a cancelled .download remains resumable at its actual length.
        _ = SetFileInformationByHandle(file, 5, ref length, sizeof(long));
    }

    [DllImport("kernel32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool SetFileInformationByHandle(SafeFileHandle file, int informationClass, ref long information, int size);

    [DllImport("kernel32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool GetFileInformationByHandleEx(SafeFileHandle file, int informationClass, [Out] byte[] information, int size);

    [DllImport("kernel32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool GetFileSizeEx(SafeFileHandle file, out long size);

    [DllImport("kernel32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool GetFileInformationByHandle(SafeFileHandle file, [Out] byte[] information);

    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern SafeFileHandle CreateFileW(string name, uint access, uint share, nint security, uint creation, uint flags, nint template);

    [DllImport("kernel32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool DeviceIoControl(
        SafeFileHandle device,
        uint code,
        byte[]? input,
        int inputLength,
        [Out] byte[] output,
        int outputLength,
        out int returned,
        nint overlapped
    );

    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern uint GetFinalPathNameByHandleW(SafeFileHandle file, StringBuilder path, uint length, uint flags);

    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool GetDiskFreeSpaceW(string root, out uint sectors, out uint sectorBytes, out uint freeClusters, out uint clusters);
}
