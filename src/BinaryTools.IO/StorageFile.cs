using System.Text;

namespace BinaryTools.IO;

/// <summary>
/// Opens, replaces and deletes ordinary files. On Windows seek-penalty devices, reads are queued per physical disk through windows
/// that grow with sequential access, writes only coalesce small requests, and known final sizes are preallocated. A read-only file
/// is made writable before it is written, replaced or deleted.
/// </summary>
public static class StorageFile
{
    public static Stream OpenRead(string path) => Open(path, FileMode.Open, FileAccess.Read, FileShare.Read);

    public static Stream Create(string path) => Open(path, FileMode.Create, FileAccess.ReadWrite, FileShare.None);

    public static Stream Open(
        string path,
        FileMode mode,
        FileAccess access,
        FileShare share,
        int bufferSize = 4096,
        bool useAsync = false,
        long preallocationSize = 0
    ) => Open(path, mode, access, share, bufferSize, useAsync ? FileOptions.Asynchronous : FileOptions.None, preallocationSize);

    /// <summary>Preserves file mode, sharing and lifetime options; device queries never require elevation.</summary>
    public static Stream Open(
        string path,
        FileMode mode,
        FileAccess access,
        FileShare share,
        int bufferSize,
        FileOptions options,
        long preallocationSize = 0
    )
    {
        ArgumentOutOfRangeException.ThrowIfNegative(preallocationSize);
        if ((access & FileAccess.Write) != 0 && mode != FileMode.CreateNew)
        {
            MakeWritable(path);
        }
        FileStream file = new(path, mode, access, share, bufferSize, options);
        try
        {
            if (OperatingSystem.IsWindows() && WindowsDiskLayout.Find(file.SafeFileHandle) is WindowsDiskLayout layout)
            {
                if (access == FileAccess.Read)
                {
                    return new DiskReadStream(file, new(file.SafeFileHandle, layout.Queue, layout.CreatePositionReader(file.SafeFileHandle)));
                }
                if (preallocationSize > file.Length)
                {
                    WindowsDiskLayout.TryPreallocate(file.SafeFileHandle, preallocationSize);
                }
                // Cached writes reach the platter later through the system lazy writer, so queueing them with reads would only
                // delay downloads behind verification.
                return new BufferedStream(file, 64 * 1024);
            }
            return file;
        }
        catch
        {
            file.Dispose();
            throw;
        }
    }

    public static byte[] ReadAllBytes(string path)
    {
        using Stream stream = OpenRead(path);
        byte[] bytes = new byte[checked((int)stream.Length)];
        stream.ReadExactly(bytes);
        return bytes;
    }

    public static async Task<byte[]> ReadAllBytesAsync(string path, CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();
        await using Stream stream = Open(path, FileMode.Open, FileAccess.Read, FileShare.Read, 128 * 1024, true);
        byte[] bytes = new byte[checked((int)stream.Length)];
        await stream.ReadExactlyAsync(bytes, cancellationToken).ConfigureAwait(false);
        return bytes;
    }

    public static string ReadAllText(string path) => Encoding.UTF8.GetString(ReadAllBytes(path));

    /// <summary>Replaces <paramref name="target"/> with <paramref name="source"/>; Windows refuses to replace a read-only target.</summary>
    public static void Move(string source, string target)
    {
        if (OperatingSystem.IsWindows())
        {
            MakeWritable(target);
        }
        try
        {
            File.Move(source, target, overwrite: true);
        }
        catch (Exception error) when (error is IOException or UnauthorizedAccessException)
        {
            // Windows move failures name neither file, and access denial is not an IOException that per-file handlers record.
            throw new IOException($"Cannot move {source} to {target}: {ErrorMessage.DescribeCauses(error)}", error);
        }
    }

    /// <summary>Deletes <paramref name="path"/> if it exists; Windows refuses to delete a read-only file.</summary>
    public static void Delete(string path)
    {
        try
        {
            if (OperatingSystem.IsWindows())
            {
                MakeWritable(path);
            }
            File.Delete(path);
        }
        catch (IOException error) when (error is FileNotFoundException or DirectoryNotFoundException)
        {
            // The file or its parent directory is already gone.
        }
    }

    /// <summary>Clears the read-only attribute of an existing file, for writers that open it with their own handles.</summary>
    public static void MakeWritable(string path)
    {
        FileInfo file = new(path);
        if (file.Exists && file.IsReadOnly)
        {
            file.IsReadOnly = false;
        }
    }
}
