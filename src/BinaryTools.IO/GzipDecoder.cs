using System.IO.Compression;

namespace BinaryTools.IO;

/// <summary>Inflates gzip payloads from untrusted sources without letting their expansion exceed a caller limit.</summary>
public static class GzipDecoder
{
    /// <summary>Decompresses <paramref name="compressed"/>; <paramref name="what"/> names the payload in the size-limit error.</summary>
    public static byte[] Decompress(ReadOnlySpan<byte> compressed, long maximumLength, string what, CancellationToken cancellationToken = default)
    {
        using MemoryStream input = new(compressed.ToArray(), writable: false);
        return Decompress(input, maximumLength, what, cancellationToken);
    }

    /// <summary>Decompresses <paramref name="compressed"/> from its current position to the end of the gzip stream.</summary>
    public static byte[] Decompress(Stream compressed, long maximumLength, string what, CancellationToken cancellationToken = default)
    {
        using GZipStream gzip = new(compressed, CompressionMode.Decompress, leaveOpen: true);
        using MemoryStream output = new();
        byte[] buffer = new byte[64 * 1024];
        while (true)
        {
            cancellationToken.ThrowIfCancellationRequested();
            int read = gzip.Read(buffer);
            if (read == 0)
            {
                return output.ToArray();
            }
            if (output.Length + read > maximumLength)
            {
                throw new InvalidDataException($"{what} exceeds its decoded size limit of {maximumLength} bytes.");
            }
            output.Write(buffer, 0, read);
        }
    }
}
