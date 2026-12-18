namespace BinaryTools.IO;

/// <summary>Mounts a ZIP directory without loading file payloads and reads selected entries into bounded memory buffers.</summary>
public sealed class ZipArchiveReader : IDisposable
{
    private readonly BinarySourceReader? _owner;
    private readonly string _name;
    private bool _disposed;

    /// <summary>Entries borrow the archive source. Keep this archive and any external source owner alive while using them.</summary>
    public IReadOnlyDictionary<string, ZipEntry> Entries { get; }

    /// <summary>Mounts a borrowed ZIP view; disposing this archive leaves its source open.</summary>
    public ZipArchiveReader(BinaryData data, string name, CancellationToken cancellationToken = default)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(name);
        _name = name;
        cancellationToken.ThrowIfCancellationRequested();
        try
        {
            Entries = ZipDirectoryReader.Read(data, cancellationToken);
        }
        catch (Exception error) when (error is IOException or InvalidDataException or NotSupportedException)
        {
            string message = $"Cannot mount ZIP '{name}': {ErrorMessage.DescribeCauses(error)}";
            throw error is NotSupportedException ? new NotSupportedException(message, error) : new InvalidDataException(message, error);
        }
    }

    private ZipArchiveReader(BinarySourceReader owner, string name, CancellationToken cancellationToken)
        : this(owner.Data, name, cancellationToken)
    {
        _owner = owner;
    }

    /// <summary>Opens a ZIP or APK file. Dispose the archive to release its file handle.</summary>
    public static ZipArchiveReader Open(string path, CancellationToken cancellationToken = default)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(path);
        path = Path.GetFullPath(path);
        cancellationToken.ThrowIfCancellationRequested();
        BinarySourceReader? owner = null;
        try
        {
            owner = BinarySourceReader.Open(path);
            return new(owner, path, cancellationToken);
        }
        catch
        {
            owner?.Dispose();
            throw;
        }
    }

    /// <summary>Decodes one exact, case-sensitive entry name and verifies its length and CRC32. Other payloads remain unread.</summary>
    public byte[] ReadBytes(string name, int maximumSize, CancellationToken cancellationToken = default)
    {
        ObjectDisposedException.ThrowIf(_disposed, this);
        ArgumentOutOfRangeException.ThrowIfNegative(maximumSize);
        cancellationToken.ThrowIfCancellationRequested();
        try
        {
            if (!Entries.TryGetValue(name, out ZipEntry? entry))
            {
                throw new InvalidDataException($"ZIP entry '{name}' does not exist.");
            }
            using ZipPayloadReader stream = new(entry, Math.Min(maximumSize, Array.MaxLength), cancellationToken);
            byte[] bytes = new byte[entry.Size];
            stream.ReadExactly(bytes);
            stream.VerifyEnd();
            return bytes;
        }
        catch (Exception error) when (error is IOException or InvalidDataException or NotSupportedException)
        {
            string message = $"Cannot read ZIP '{_name}' entry '{name}': {ErrorMessage.DescribeCauses(error)}";
            throw error is NotSupportedException ? new NotSupportedException(message, error) : new InvalidDataException(message, error);
        }
    }

    public void Dispose()
    {
        if (!_disposed)
        {
            _disposed = true;
            _owner?.Dispose();
        }
    }
}
