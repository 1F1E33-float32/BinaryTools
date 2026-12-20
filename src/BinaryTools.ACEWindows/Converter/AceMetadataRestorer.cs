using BinaryTools.IO;

namespace BinaryTools.ACEWindows;

/// <summary>Restores embedded Windows IL2CPP metadata and its name-string table from the CFG/130 resource.</summary>
public static class AceMetadataRestorer
{
    /// <summary>Returns restored metadata entirely in memory, leaving the borrowed image unchanged.</summary>
    public static byte[] Restore(BinaryData image, Action<StageProgress>? progress = null, CancellationToken cancellationToken = default)
    {
        using MemoryFile output = new();
        Restore(image, output, progress, cancellationToken);
        output.Position = 0;
        byte[] bytes = new byte[checked((int)output.Length)];
        output.ReadExactly(bytes);
        return bytes;
    }

    /// <summary>Checks for a CFG/130 metadata resource without executing the image or writing files.</summary>
    public static bool IsProtected(BinaryData image, CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();
        if (image.Length < 64 || image.ReadUInt16(0) != 0x5a4d)
        {
            return false;
        }
        PeImage pe = new(image, cancellationToken);
        using MemoryFile unpacked = new();
        if (PackedModuleRestorer.Restore(pe, unpacked, cancellationToken))
        {
            pe = new(unpacked, cancellationToken);
        }
        return MetadataResourceReader.TryRead(pe, cancellationToken) is not null;
    }

    /// <summary>Reads a matching GameAssembly image and atomically saves contiguous metadata; the input image is never executed.</summary>
    public static void Restore(
        string imagePath,
        string outputPath,
        Action<StageProgress>? progress = null,
        CancellationToken cancellationToken = default
    )
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(imagePath);
        ArgumentException.ThrowIfNullOrWhiteSpace(outputPath);
        StringComparison comparison = OperatingSystem.IsWindows() ? StringComparison.OrdinalIgnoreCase : StringComparison.Ordinal;
        if (string.Equals(Path.GetFullPath(imagePath), Path.GetFullPath(outputPath), comparison))
        {
            throw new ArgumentException("ACE metadata output must differ from its input image.", nameof(outputPath));
        }
        try
        {
            using BinarySourceReader image = BinarySourceReader.Open(imagePath);
            using MemoryFile restored = new();
            Restore(image.Data, restored, progress, cancellationToken);
            restored.Save(outputPath, cancellationToken);
        }
        catch (Exception ex) when (ex is IOException or InvalidDataException or NotSupportedException)
        {
            throw new InvalidDataException($"Cannot restore ACE metadata from '{imagePath}': {ErrorMessage.DescribeCauses(ex)}", ex);
        }
    }

    /// <summary>Restores a borrowed PE view into a caller-owned writable, seekable stream, processing encrypted strings only when detected.</summary>
    public static void Restore(BinaryData image, Stream output, Action<StageProgress>? progress = null, CancellationToken cancellationToken = default)
    {
        if (!output.CanWrite || !output.CanSeek)
        {
            throw new ArgumentException("ACE metadata output must be writable and seekable.", nameof(output));
        }
        cancellationToken.ThrowIfCancellationRequested();
        using ProgressScope stage = ProgressTracker.Begin("Restore ACE embedded metadata", progress);
        PeImage pe = new(image, cancellationToken);
        using MemoryFile unpacked = new();
        if (PackedModuleRestorer.Restore(pe, unpacked, cancellationToken))
        {
            pe = new(unpacked, cancellationToken);
        }
        byte[] bytes = MetadataCipher.Decrypt(MetadataResourceReader.Read(pe, cancellationToken), cancellationToken);
        cancellationToken.ThrowIfCancellationRequested();
        output.Position = 0;
        output.SetLength(bytes.Length);
        output.Write(bytes);
        stage.Complete();
    }
}
