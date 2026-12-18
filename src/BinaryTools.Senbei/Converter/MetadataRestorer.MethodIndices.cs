using System.Collections;
using BinaryTools.IO;

namespace BinaryTools.Senbei;

public static partial class MetadataRestorer
{
    private const int IndexVersion = 24;
    private const int MethodIndexStride = 0x34;
    private const int MethodIndexOffset = 0x14;
    private const int ExceptionCount = 256;

    /// <summary>
    /// Restores the v24.1 method-index permutation using the decoded module 0x0C from the same library.
    /// The input owner must remain open throughout the call.
    /// </summary>
    public static MetadataRecovery RestoreMethodIndices(
        BinaryData data,
        ReadOnlySpan<byte> module,
        Stream output,
        Action<StageProgress>? progress = null,
        CancellationToken cancellationToken = default
    )
    {
        cancellationToken.ThrowIfCancellationRequested();
        using ProgressScope outer = ProgressTracker.Begin("Restore Senbei metadata", progress);
        using ProgressScope stageScope = ProgressTracker.Begin(ValidateStage, progress);
        uint version = Identify(data) ?? throw new InvalidDataException("Invalid IL2CPP global metadata header.");
        if (version != IndexVersion)
        {
            throw new NotSupportedException($"IL2CPP metadata version {version} does not use the v24.1 method-index layout.");
        }

        BinaryData methods = MetadataLayout.ReadTable(data, 0x30, 0x38, MethodIndexStride, "method");
        int methodCount = (int)(methods.Length / MethodIndexStride);
        int[] indices = new int[methodCount];
        int activeCount = 0;
        Span<byte> record = stackalloc byte[MethodIndexStride];
        using Stream stream = methods.OpenRead(64 * 1024);
        for (int method = 0; method < indices.Length; method++)
        {
            cancellationToken.ThrowIfCancellationRequested();
            stream.ReadExactly(record);
            int index = unchecked((int)Endian.ReadUInt32(record[MethodIndexOffset..]));
            indices[method] = index;
            if (index >= 0)
            {
                activeCount++;
            }
        }

        List<Patch> patches = [];
        if (!IsPermutation(indices, activeCount, cancellationToken))
        {
            int[] restored = RecoverIndices(indices, activeCount, module, cancellationToken);
            long outputBase = methods.Offset - data.Offset + MethodIndexOffset;
            for (int method = 0; method < restored.Length; method++)
            {
                cancellationToken.ThrowIfCancellationRequested();
                if (indices[method] != restored[method])
                {
                    patches.Add(new(outputBase + method * (long)MethodIndexStride, (uint)restored[method]));
                }
            }
        }

        stageScope.Complete();
        WritePatched(data, output, patches, progress, cancellationToken);
        outer.Complete();
        return new(version, methodCount, patches.Count);
    }

    private static int[] RecoverIndices(int[] indices, int count, ReadOnlySpan<byte> module, CancellationToken cancellationToken)
    {
        if (count <= ExceptionCount)
        {
            throw new InvalidDataException($"IL2CPP v24.1 has {count} active methods, too few for the {ExceptionCount}-element exception table.");
        }

        // Module 0x0C stores the seed before the version tag and the table after the selector/count pair.
        List<int> tables = [];
        HashSet<uint> triedSeeds = [];
        for (int offset = 8; offset <= module.Length - ExceptionCount * 4; offset += 4)
        {
            cancellationToken.ThrowIfCancellationRequested();
            if (Endian.ReadUInt32(module[(offset - 8)..]) == 1 && Endian.ReadUInt32(module[(offset - 4)..]) == count - 1)
            {
                tables.Add(offset);
            }
        }
        int[] transformed = new int[indices.Length];
        int[] candidate = new int[indices.Length];
        int[]? accepted = null;
        for (int offset = 0; offset <= module.Length - 8 && tables.Count != 0; offset += 4)
        {
            cancellationToken.ThrowIfCancellationRequested();
            uint seed = Endian.ReadUInt32(module[offset..]);
            if (Endian.ReadUInt32(module[(offset + 4)..]) != IndexVersion || !triedSeeds.Add(seed))
            {
                continue;
            }

            uint key = seed % ((uint)count / 2) + (uint)count / 4;
            BitArray seen = new(count);
            int missing = count;
            for (int index = 0; index < indices.Length; index++)
            {
                cancellationToken.ThrowIfCancellationRequested();
                int value = indices[index];
                if (value >= 0)
                {
                    if ((uint)value >= 2U * (uint)count)
                    {
                        throw new InvalidDataException($"IL2CPP method {index} has an out-of-range protected index {value}.");
                    }
                    value = (int)MethodTokenCipher.Restore((uint)value, (uint)count, key);
                    if ((uint)value >= (uint)count)
                    {
                        missing = -1;
                        break;
                    }
                    if (!seen[value])
                    {
                        seen[value] = true;
                        missing--;
                    }
                }
                transformed[index] = value;
            }
            if (missing != ExceptionCount)
            {
                continue;
            }

            foreach (int table in tables)
            {
                cancellationToken.ThrowIfCancellationRequested();
                int entry = 0;
                for (int index = 0; index < transformed.Length; index++)
                {
                    cancellationToken.ThrowIfCancellationRequested();
                    int value = transformed[index];
                    if (value >= 0 && entry < ExceptionCount)
                    {
                        uint replacement = Endian.ReadUInt32(module[(table + entry * 4)..]);
                        if (replacement >= (uint)count || seen[(int)replacement])
                        {
                            break;
                        }
                        value = (int)replacement;
                        entry++;
                    }
                    candidate[index] = value;
                }
                if (entry != ExceptionCount || !IsPermutation(candidate, count, cancellationToken))
                {
                    continue;
                }
                if (accepted is not null)
                {
                    throw new InvalidDataException("IL2CPP v24.1 method-index profile is ambiguous in module 0x0C.");
                }
                accepted = (int[])candidate.Clone();
                break;
            }
        }
        return accepted ?? throw new InvalidDataException("No valid IL2CPP v24.1 method-index profile was found in module 0x0C.");
    }

    private static bool IsPermutation(int[] indices, int count, CancellationToken cancellationToken)
    {
        if (count == 0)
        {
            return false;
        }
        BitArray seen = new(count);
        foreach (int index in indices)
        {
            cancellationToken.ThrowIfCancellationRequested();
            if (index < 0)
            {
                continue;
            }
            if (index >= count || seen[index])
            {
                return false;
            }
            seen[index] = true;
        }
        return true;
    }
}
