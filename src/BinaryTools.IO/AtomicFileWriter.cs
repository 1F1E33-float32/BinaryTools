namespace BinaryTools.IO;

/// <summary>Publishes a file only after a complete, cancellable temporary write.</summary>
public static class AtomicFileWriter
{
    /// <summary>Suffix of the temporary file that is renamed over the target.</summary>
    public const string TemporarySuffix = ".tmp";

    public static Task WriteBytesAsync(string path, byte[] bytes, CancellationToken cancellationToken = default) =>
        WriteAsync(path, (stream, token) => stream.WriteAsync(bytes, token).AsTask(), cancellationToken);

    public static void WriteBytes(string path, byte[] bytes, CancellationToken cancellationToken = default) =>
        Write(path, stream => stream.Write(bytes), cancellationToken);

    /// <summary>Streams <paramref name="write"/> into a temporary file and replaces <paramref name="path"/> once it completes.</summary>
    public static async Task WriteAsync(string path, Func<Stream, CancellationToken, Task> write, CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();
        string target = Path.GetFullPath(path);
        if (Path.GetDirectoryName(target) is string directory && directory.Length > 0)
        {
            Directory.CreateDirectory(directory);
        }
        string temporary = target + TemporarySuffix;
        try
        {
            await using (Stream stream = StorageFile.Open(temporary, FileMode.Create, FileAccess.Write, FileShare.None, 128 * 1024, true))
            {
                await write(stream, cancellationToken).ConfigureAwait(false);
            }
            cancellationToken.ThrowIfCancellationRequested();
            StorageFile.Move(temporary, target);
        }
        finally
        {
            StorageFile.Delete(temporary);
        }
    }

    /// <summary>Synchronous form of <see cref="WriteAsync"/> for CPU-bound converters.</summary>
    public static void Write(string path, Action<Stream> write, CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();
        string target = Path.GetFullPath(path);
        if (Path.GetDirectoryName(target) is string directory && directory.Length > 0)
        {
            Directory.CreateDirectory(directory);
        }
        string temporary = target + TemporarySuffix;
        try
        {
            using (Stream stream = StorageFile.Create(temporary))
            {
                write(stream);
            }
            cancellationToken.ThrowIfCancellationRequested();
            StorageFile.Move(temporary, target);
        }
        finally
        {
            StorageFile.Delete(temporary);
        }
    }
}
