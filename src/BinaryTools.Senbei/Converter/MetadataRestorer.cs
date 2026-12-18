using System.Buffers;
using BinaryTools.IO;

namespace BinaryTools.Senbei;

/// <summary>Recovers IL2CPP metadata and validates its method fields.</summary>
public static partial class MetadataRestorer
{
    private const uint MethodToken = 0x06000000;
    private const uint RowMask = 0x00FFFFFF;
    private const string ValidateStage = "Validate Senbei metadata layout";
    private const string RestoreStage = "Restore Senbei metadata methods";

    /// <summary>Reads the raw version from an IL2CPP header, or returns null when the header is absent.</summary>
    public static uint? Identify(BinaryData data) => data.Length >= 8 && data.ReadUInt32(0) == MetadataLayout.Magic ? data.ReadUInt32(4) : null;

    /// <summary>
    /// Restores method tokens into a caller-owned stream. Omit the seed for the structural v31 transform, or supply the application
    /// seed for a validated v29, v31 or v39 permutation. The input owner must remain open throughout the call.
    /// </summary>
    public static MetadataRecovery RestoreMethodTokens(
        BinaryData data,
        Stream output,
        uint? seed = null,
        Action<StageProgress>? progress = null,
        CancellationToken cancellationToken = default
    )
    {
        cancellationToken.ThrowIfCancellationRequested();
        using ProgressScope outer = ProgressTracker.Begin("Restore Senbei metadata", progress);
        using ProgressScope stageScope = ProgressTracker.Begin(ValidateStage, progress);
        uint version = Identify(data) ?? throw new InvalidDataException("Invalid IL2CPP global metadata header.");
        if (seed is null && version != 31)
        {
            throw new NotSupportedException($"IL2CPP metadata version {version} does not support structural method-token recovery.");
        }

        MetadataLayout layout = MetadataLayout.Read(data, version);
        IReadOnlyList<MethodRange> ranges = FindMethodRanges(layout, seed is not null, version, cancellationToken);
        List<Patch> patches = [];
        using Stream methods = layout.Methods.OpenRead(64 * 1024);
        foreach (MethodRange range in ranges)
        {
            ValidateTokens(methods, layout, data.Offset, range, seed, patches, cancellationToken);
        }
        stageScope.Complete();

        WritePatched(data, output, patches, progress, cancellationToken);
        outer.Complete();
        return new(version, layout.MethodCount, patches.Count);
    }

    /// <summary>Restores a metadata file and publishes the complete output atomically. The paths may identify the same file.</summary>
    public static MetadataRecovery RestoreMethodTokens(
        string inputPath,
        string outputPath,
        uint? seed = null,
        Action<StageProgress>? progress = null,
        CancellationToken cancellationToken = default
    )
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(inputPath);
        ArgumentException.ThrowIfNullOrWhiteSpace(outputPath);
        inputPath = Path.GetFullPath(inputPath);
        outputPath = Path.GetFullPath(outputPath);
        try
        {
            using MemoryFile output = new();
            MetadataRecovery recovery;
            using (BinarySourceReader source = BinarySourceReader.Open(inputPath))
            {
                recovery = RestoreMethodTokens(source.Data, output, seed, progress, cancellationToken);
            }
            output.Save(outputPath, cancellationToken);
            return recovery;
        }
        catch (Exception error) when (error is IOException or InvalidDataException or NotSupportedException or UnauthorizedAccessException)
        {
            string message = $"Cannot restore IL2CPP metadata from '{inputPath}' to '{outputPath}'. {ErrorMessage.DescribeCauses(error)}";
            throw error switch
            {
                InvalidDataException => new InvalidDataException(message, error),
                NotSupportedException => new NotSupportedException(message, error),
                _ => new IOException(message, error),
            };
        }
    }

    private static IReadOnlyList<MethodRange> FindMethodRanges(MetadataLayout layout, bool seeded, uint version, CancellationToken cancellationToken)
    {
        List<MethodRange> ranges = [];
        int methodCount = layout.MethodCount;
        long typeCount = layout.Types.Length / layout.TypeStride;
        long imageCount = layout.Images.Length / layout.ImageStride;
        using Stream images = layout.Images.OpenRead(64 * 1024);
        using Stream types = layout.Types.OpenRead(64 * 1024);
        Span<byte> image = stackalloc byte[layout.ImageStride];
        Span<byte> type = stackalloc byte[layout.TypeStride];
        for (int imageIndex = 0; imageIndex < imageCount; imageIndex++)
        {
            cancellationToken.ThrowIfCancellationRequested();
            images.ReadExactly(image);
            uint start = layout.TypeIndexWidth switch
            {
                1 => image[8],
                2 => Endian.ReadUInt16(image[8..]),
                _ => Endian.ReadUInt32(image[8..]),
            };
            uint count = Endian.ReadUInt32(image[(8 + layout.TypeIndexWidth)..]);
            if (count == 0)
            {
                continue;
            }
            if ((long)start + count > typeCount)
            {
                throw new InvalidDataException($"IL2CPP image {imageIndex} type range exceeds the type table.");
            }

            types.Position = (long)start * layout.TypeStride;
            int imageRangeStart = ranges.Count;
            int minimum = methodCount;
            int maximum = 0;
            long total = 0;
            for (int i = 0; i < count; i++)
            {
                cancellationToken.ThrowIfCancellationRequested();
                types.ReadExactly(type);
                uint first = Endian.ReadUInt32(type[layout.TypeMethodStart..]);
                ushort length = Endian.ReadUInt16(type[layout.TypeMethodCount..]);
                if (length == 0 || (first == uint.MaxValue && (!seeded || version == 39)))
                {
                    continue;
                }
                if ((long)first + length > methodCount)
                {
                    throw new InvalidDataException($"IL2CPP type {start + i} method range exceeds the method table.");
                }
                minimum = Math.Min(minimum, (int)first);
                maximum = Math.Max(maximum, (int)first + length);
                total += length;
                ranges.Add(new((int)first, (int)first + length, imageIndex, 0));
            }

            if (total == 0)
            {
                continue;
            }
            if (seeded && total != maximum - minimum)
            {
                throw new InvalidDataException($"IL2CPP image {imageIndex} method block is not contiguous.");
            }
            for (int i = imageRangeStart; i < ranges.Count; i++)
            {
                cancellationToken.ThrowIfCancellationRequested();
                ranges[i] = ranges[i] with { ImageFirst = minimum };
            }
        }

        ranges.Sort(static (left, right) => left.Start.CompareTo(right.Start));
        List<MethodRange> combined = [];
        int end = 0;
        foreach (MethodRange range in ranges)
        {
            cancellationToken.ThrowIfCancellationRequested();
            if (range.Start != end)
            {
                throw new InvalidDataException($"IL2CPP method {end} has missing or overlapping image ownership.");
            }
            if (combined.Count != 0 && combined[^1].Image == range.Image)
            {
                combined[^1] = combined[^1] with { End = range.End };
            }
            else
            {
                combined.Add(range);
            }
            end = range.End;
        }
        if (end != methodCount)
        {
            throw new InvalidDataException($"IL2CPP methods starting at {end} have no owner.");
        }
        return combined;
    }

    private static void ValidateTokens(
        Stream methods,
        MetadataLayout layout,
        long sourceOffset,
        MethodRange range,
        uint? seed,
        List<Patch> patches,
        CancellationToken cancellationToken
    )
    {
        if (range.End - range.ImageFirst > RowMask)
        {
            throw new InvalidDataException($"IL2CPP image {range.Image} has more methods than a MethodDef token can address.");
        }
        int count = range.End - range.Start;
        methods.Position = (long)range.Start * layout.MethodStride;
        Span<byte> record = stackalloc byte[layout.MethodStride];
        long outputBase = layout.Methods.Offset - sourceOffset + layout.MethodToken;
        if (seed is null)
        {
            for (int method = range.Start; method < range.End; method++)
            {
                cancellationToken.ThrowIfCancellationRequested();
                methods.ReadExactly(record);
                uint token = MethodToken | (uint)(method - range.ImageFirst + 1);
                if (Endian.ReadUInt32(record[layout.MethodToken..]) != token)
                {
                    patches.Add(new(outputBase + (long)method * layout.MethodStride, token));
                }
            }
            return;
        }

        uint minimum = RowMask;
        uint maximum = 0;
        uint[] rows = ArrayPool<uint>.Shared.Rent(count);
        try
        {
            bool clean = true;
            for (int i = 0; i < count; i++)
            {
                cancellationToken.ThrowIfCancellationRequested();
                methods.ReadExactly(record);
                uint token = Endian.ReadUInt32(record[layout.MethodToken..]);
                if ((token & ~RowMask) != MethodToken)
                {
                    throw new InvalidDataException($"IL2CPP method {range.Start + i} has an invalid MethodDef token 0x{token:X8}.");
                }
                uint row = token & RowMask;
                rows[i] = row;
                clean &= row == i + 1;
                minimum = Math.Min(minimum, row);
                maximum = Math.Max(maximum, row);
            }
            if (clean)
            {
                return;
            }
            if (count < 2 || maximum - minimum + 1 != count)
            {
                throw new InvalidDataException($"IL2CPP image {range.Image} has an invalid MethodDef row interval.");
            }
            uint key = seed.Value % ((uint)count / 2) + (uint)count / 4;
            for (int i = 0; i < count; i++)
            {
                cancellationToken.ThrowIfCancellationRequested();
                uint expected = (uint)i + 1;
                uint restored = unchecked(MethodTokenCipher.Restore(rows[i] - minimum, (uint)count, key) + minimum);
                if (restored != expected)
                {
                    throw new InvalidDataException($"IL2CPP method {range.Start + i} restored to row {restored}, expected {expected}.");
                }
                if (rows[i] != expected)
                {
                    patches.Add(new(outputBase + (long)(range.Start + i) * layout.MethodStride, MethodToken | expected));
                }
            }
        }
        finally
        {
            ArrayPool<uint>.Shared.Return(rows, clearArray: true);
        }
    }

    private static void WritePatched(
        BinaryData data,
        Stream output,
        List<Patch> patches,
        Action<StageProgress>? progress,
        CancellationToken cancellationToken
    )
    {
        const int blockSize = 128 * 1024;
        byte[] buffer = ArrayPool<byte>.Shared.Rent(blockSize + sizeof(uint));
        try
        {
            using ProgressScope restore = ProgressTracker.Begin(RestoreStage, progress, data.Length, isBytes: true);
            int patchIndex = 0;
            long offset = 0;
            while (offset < data.Length)
            {
                cancellationToken.ThrowIfCancellationRequested();
                long end = offset + Math.Min(blockSize, data.Length - offset);
                Span<byte> block = buffer.AsSpan(0, (int)(end - offset));
                data.ReadExactly(offset, block);
                while (patchIndex < patches.Count && patches[patchIndex].Offset < end)
                {
                    Patch patch = patches[patchIndex++];
                    int position = (int)(patch.Offset - offset);
                    if (end - patch.Offset < sizeof(uint))
                    {
                        data.ReadExactly(end, buffer.AsSpan(block.Length, (int)(patch.Offset + sizeof(uint) - end)));
                        end = patch.Offset + sizeof(uint);
                        block = buffer.AsSpan(0, (int)(end - offset));
                    }
                    Endian.WriteUInt32(block[position..], patch.Value);
                }
                output.Write(block);
                offset = end;
                restore.Report(offset);
            }
        }
        finally
        {
            ArrayPool<byte>.Shared.Return(buffer, clearArray: true);
        }
    }

    private readonly record struct MethodRange(int Start, int End, int Image, int ImageFirst);

    private readonly record struct Patch(long Offset, uint Value);
}
