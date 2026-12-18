using System.Buffers;
using BinaryTools.IO;

namespace BinaryTools.Senbei;

public static partial class MetadataRestorer
{
    /// <summary>
    /// Writes the known embedded metadata layout from a restored library to a caller-owned stream.
    /// Returns false when the complete embedded blob cannot be located.
    /// </summary>
    public static bool TryExtractEmbeddedMetadata(
        BinaryData image,
        Stream output,
        Action<StageProgress>? progress = null,
        CancellationToken cancellationToken = default
    )
    {
        const string searchStage = "Find Senbei embedded metadata";
        cancellationToken.ThrowIfCancellationRequested();
        int size = EmbeddedMetadataKeys.Segments[^1].End;
        if (image.Length < size)
        {
            return false;
        }
        using ProgressScope outer = ProgressTracker.Begin("Extract Senbei embedded metadata", progress);
        using ProgressScope search = ProgressTracker.Begin(searchStage, progress);
        byte[] buffer = ArrayPool<byte>.Shared.Rent(128 * 1024);
        try
        {
            // Both patched sanity and version must match at a word boundary before applying the recovered keystream.
            uint firstWord = 0x9732CA38 ^ EmbeddedMetadataKeys.Header[0];
            uint secondWord = 0xBAC4374F ^ EmbeddedMetadataKeys.Header[1];
            long lastStart = image.Length - size;
            long start = -1;
            for (long offset = 0; offset <= lastStart && start < 0; )
            {
                cancellationToken.ThrowIfCancellationRequested();
                int length = (int)Math.Min((lastStart - offset) / 4 * 4 + 8, buffer.Length & ~3);
                Span<byte> block = buffer.AsSpan(0, length);
                image.ReadExactly(offset, block);
                for (int index = 0; index <= length - 8; index += 4)
                {
                    if (Endian.ReadUInt32(block[index..]) == firstWord && Endian.ReadUInt32(block[(index + 4)..]) == secondWord)
                    {
                        start = offset + index;
                        break;
                    }
                }
                offset += length - 4;
            }
            search.Complete();
            if (start < 0)
            {
                outer.Complete();
                return false;
            }

            using (ProgressScope restore = ProgressTracker.Begin(RestoreStage, progress, size, isBytes: true))
            {
                cancellationToken.ThrowIfCancellationRequested();
                Span<byte> header = buffer.AsSpan(0, 0x100);
                image.ReadExactly(start, header);
                for (int index = 0; index < EmbeddedMetadataKeys.Header.Length; index++)
                {
                    Span<byte> word = header[(4 * index)..];
                    Endian.WriteUInt32(word, Endian.ReadUInt32(word) ^ EmbeddedMetadataKeys.Header[index]);
                }
                Endian.WriteUInt32(header, MetadataLayout.Magic);
                Endian.WriteUInt32(header[4..], 24);
                output.Write(header);

                int position = header.Length;
                foreach ((int end, uint key) in EmbeddedMetadataKeys.Segments)
                {
                    while (position < end)
                    {
                        cancellationToken.ThrowIfCancellationRequested();
                        Span<byte> chunk = buffer.AsSpan(0, Math.Min(buffer.Length & ~3, end - position));
                        image.ReadExactly(start + position, chunk);
                        for (int index = 0; index <= chunk.Length - 4; index += 4)
                        {
                            Span<byte> word = chunk[index..];
                            Endian.WriteUInt32(word, Endian.ReadUInt32(word) ^ key);
                        }
                        output.Write(chunk);
                        position += chunk.Length;
                        restore.Report(position);
                    }
                }
            }
            outer.Complete();
            return true;
        }
        finally
        {
            ArrayPool<byte>.Shared.Return(buffer, clearArray: true);
        }
    }
}
