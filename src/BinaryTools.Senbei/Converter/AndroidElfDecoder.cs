using System.Buffers;
using System.Collections.ObjectModel;
using BinaryTools.IO;

namespace BinaryTools.Senbei;

/// <summary>Decodes loader payloads and nested module streams in a protected Android shared library.</summary>
public static class AndroidElfDecoder
{
    private const int ParameterOffset = 0x23C;
    private const int ParameterArea = 0x1000;
    private const uint PrivateSection = 0x80000000;
    private const uint WordConstant = 0xBF20165D;
    private const string ValidateStage = "Validate Senbei Android loader";
    private const string DecodeStage = "Decode Senbei Android loader";

    /// <summary>
    /// Writes the initial loader payload to a caller-owned stream after checking its AES schedule header and section bounds.
    /// </summary>
    public static void DecodeLoader(
        BinaryData image,
        Stream output,
        Action<StageProgress>? progress = null,
        CancellationToken cancellationToken = default
    )
    {
        cancellationToken.ThrowIfCancellationRequested();
        using ProgressScope validate = ProgressTracker.Begin(ValidateStage, progress);
        Loader loader = ReadLoader(image, cancellationToken);
        BinaryData payload = loader.Payload;
        uint payloadKey = loader.Key;
        byte[] buffer = ArrayPool<byte>.Shared.Rent(64 * 1024);
        try
        {
            int bufferSize = buffer.Length & ~3;
            int chunkSize = bufferSize - 4;
            long marker = -1;
            for (long position = 0; position < payload.Length; position += chunkSize)
            {
                cancellationToken.ThrowIfCancellationRequested();
                Span<byte> block = buffer.AsSpan(0, (int)Math.Min(bufferSize, payload.Length - position));
                payload.ReadExactly(position, block);
                DecodeWords(block, payloadKey, (uint)(position / 4), cancellationToken);
                for (int index = 0; index < Math.Min(block.Length - 3, chunkSize); index++)
                {
                    if (Endian.ReadUInt32(block[index..]) != AndroidModuleCipher.ScheduleMarker)
                    {
                        continue;
                    }
                    if (marker >= 0)
                    {
                        throw new InvalidDataException($"ELF64 loader at 0x{payload.Offset:X} contains multiple AES schedule markers.");
                    }
                    marker = position + index;
                }
            }
            if (marker < 8 || marker + AndroidModuleCipher.ScheduleLength > payload.Length)
            {
                throw new InvalidDataException($"ELF64 loader at 0x{payload.Offset:X} has no complete AES schedule.");
            }

            long check = (marker - 4) & ~3L;
            Span<byte> scheduleHeader = buffer.AsSpan(0, 8);
            payload.ReadExactly(check, scheduleHeader);
            DecodeWords(scheduleHeader, payloadKey, (uint)(check / 4));
            if (Endian.ReadUInt32(scheduleHeader[(int)(marker - check - 4)..]) is not (0 or AndroidModuleCipher.ScheduleLength))
            {
                throw new InvalidDataException($"ELF64 loader AES schedule at 0x{payload.Offset + marker:X} has an invalid size.");
            }
            validate.Complete();

            using ProgressScope decode = ProgressTracker.Begin(DecodeStage, progress, payload.Length, isBytes: true);
            for (long position = 0; position < payload.Length; position += bufferSize)
            {
                cancellationToken.ThrowIfCancellationRequested();
                Span<byte> block = buffer.AsSpan(0, (int)Math.Min(bufferSize, payload.Length - position));
                payload.ReadExactly(position, block);
                DecodeWords(block, payloadKey, (uint)(position / 4), cancellationToken);
                output.Write(block);
                decode.Report(position + block.Length);
            }
        }
        finally
        {
            ArrayPool<byte>.Shared.Return(buffer, clearArray: true);
        }
    }

    /// <summary>Decodes the module registry without executing the ELF. The limit bounds all retained decoded payload bytes.</summary>
    public static IReadOnlyDictionary<uint, AndroidModule> ExtractModules(
        BinaryData image,
        long maxDecodedBytes = 8L << 30,
        Action<StageProgress>? progress = null,
        CancellationToken cancellationToken = default
    ) => new ReadOnlyDictionary<uint, AndroidModule>(ReadArtifacts(image, maxDecodedBytes, progress, cancellationToken).Modules);

    internal static AndroidArtifacts ReadArtifacts(
        BinaryData image,
        long maxDecodedBytes,
        Action<StageProgress>? progress,
        CancellationToken cancellationToken
    )
    {
        ArgumentOutOfRangeException.ThrowIfNegativeOrZero(maxDecodedBytes);
        cancellationToken.ThrowIfCancellationRequested();
        using ProgressScope stageScope = ProgressTracker.Begin(ValidateStage, progress);
        Loader loader = ReadLoader(image, cancellationToken);
        if (loader.Payload.Length > maxDecodedBytes || loader.Payload.Length > Array.MaxLength)
        {
            throw new InvalidDataException($"Android loader at 0x{loader.Payload.Offset:X} exceeds the decoded size limit.");
        }
        byte[] plaintext = loader.Payload.ReadBytes();
        DecodeWords(plaintext, loader.Key, 0, cancellationToken);
        AndroidModuleCipher cipher = AndroidModuleCipher.Read(plaintext, embedded: true);
        stageScope.Complete();

        Dictionary<uint, AndroidModule> modules = [];
        Dictionary<uint, BinaryData> direct = [];
        HashSet<(uint Id, long Offset, long Length)> visited = [];
        long remaining = maxDecodedBytes - plaintext.Length;
        int totalRecords = 0;
        const string stage = "Decode Senbei Android modules";
        using ProgressScope progressScope = ProgressTracker.Begin(stage, progress);
        ReadStream(loader.Bootstrap, 0xE2, cipher, 0);
        progressScope.Complete();
        return new(modules, direct);

        void ReadStream(BinaryData stream, uint id, AndroidModuleCipher configuration, int depth)
        {
            cancellationToken.ThrowIfCancellationRequested();
            if (depth > 32 || totalRecords >= 100_000)
            {
                throw new InvalidDataException($"Android stream 0x{id:X2} at 0x{stream.Offset:X} exceeds module count or nesting limits.");
            }
            if (!visited.Add((id, stream.Offset, stream.Length)))
            {
                return;
            }
            IReadOnlyList<AndroidRecordReader.Record> records = AndroidRecordReader.Read(stream, id, cancellationToken);
            totalRecords += records.Count;
            if (totalRecords > 100_000)
            {
                throw new InvalidDataException($"Android stream 0x{id:X2} at 0x{stream.Offset:X} exceeds the module count limit.");
            }
            AndroidContainerReader decoder = new(configuration, cancellationToken);
            HashSet<uint> localModules = [];
            foreach (AndroidRecordReader.Record record in records)
            {
                cancellationToken.ThrowIfCancellationRequested();
                byte[] metadata = record.MetadataSize == 0 ? [] : DecodePart(record.MetadataOffset, record.MetadataSize);
                if (record.Direct || record.ImageSize == 0)
                {
                    continue;
                }

                byte[] module = DecodePart(record.ImageOffset, record.ImageSize);
                if (modules.TryGetValue(record.Command, out AndroidModule? previous))
                {
                    if (!module.AsSpan().SequenceEqual(previous.Image.Span))
                    {
                        throw new InvalidDataException($"Android module 0x{record.Command:X2} has conflicting images.");
                    }
                }
                else
                {
                    modules.Add(record.Command, new(module, metadata, record.EntryPoint));
                }
                localModules.Add(record.Command);
            }
            foreach (AndroidRecordReader.Record record in records)
            {
                cancellationToken.ThrowIfCancellationRequested();
                if (!record.Direct || record.ImageSize == 0)
                {
                    continue;
                }
                BinaryData recordData = stream.Slice(record.ImageOffset, record.ImageSize);
                uint child = unchecked(record.Command - 0x10);
                if (!localModules.Contains(child))
                {
                    direct[record.Command] = recordData;
                    continue;
                }
                AndroidModuleCipher interpreter = AndroidModuleCipher.Read(modules[child].Image.Span, embedded: false);
                ReadStream(recordData, child, interpreter, depth + 1);
            }

            byte[] DecodePart(uint offset, uint size)
            {
                byte[] decoded = decoder.Decode(stream.Slice(offset, stream.Length - offset), size, remaining, maxDecodedBytes);
                remaining -= decoded.Length;
                return decoded;
            }
        }
    }

    private static Loader ReadLoader(BinaryData image, CancellationToken cancellationToken)
    {
        ElfInspection elf = ElfInspector.Inspect(image, cancellationToken);
        ElfSection? section = null;
        HashSet<string> names = new(StringComparer.Ordinal);
        foreach (ElfSection entry in elf.Sections)
        {
            cancellationToken.ThrowIfCancellationRequested();
            names.Add(entry.Name);
            if (entry.Type == PrivateSection)
            {
                if (section is not null)
                {
                    throw new InvalidDataException("ELF64 contains multiple private loader sections.");
                }
                section = entry;
            }
        }
        if (
            section is null
            || section.Size < ParameterOffset + ParameterArea
            || !names.IsSupersetOf([".dynsym", ".dynstr", ".gnu.version", ".gnu.version_r"])
            || (!names.Contains(".hash") && !names.Contains(".gnu.hash"))
        )
        {
            throw new InvalidDataException("ELF64 is missing the expected private loader or dynamic symbol sections.");
        }

        long headerOffset = section.FileOffset + ParameterOffset;
        Span<byte> header = stackalloc byte[32];
        image.ReadExactly(headerOffset, header);
        DecodeWords(header, Endian.ReadUInt32(header), 0);
        uint reserved = Endian.ReadUInt32(header[4..]);
        uint offset = Endian.ReadUInt32(header[8..]);
        uint size = Endian.ReadUInt32(header[12..]);
        uint payloadKey = Endian.ReadUInt32(header[16..]);
        uint entryOffset = Endian.ReadUInt32(header[20..]);
        uint protectSize = Endian.ReadUInt32(header[24..]);
        uint sizeCopy = Endian.ReadUInt32(header[28..]);
        if (
            reserved != 0
            || sizeCopy != size
            || offset < 32
            || size == 0
            || (size & 3) != 0
            || entryOffset >= size
            || protectSize > size
            || (long)offset + size > section.Size - ParameterOffset
        )
        {
            throw new InvalidDataException($"ELF64 loader parameters at 0x{headerOffset:X} have invalid payload bounds or size.");
        }
        BinaryData payload = image.Slice(headerOffset + offset, size);
        long bootstrap = headerOffset + (((long)offset + size + 3) & ~3L);
        long remaining = section.FileOffset + section.Size - bootstrap;
        if (remaining < 0)
        {
            throw new InvalidDataException($"ELF64 loader bootstrap offset 0x{bootstrap:X} exceeds the private section.");
        }
        return new(payload, image.Slice(bootstrap, remaining), payloadKey);
    }

    // The private loader's word decoder uses modular addition before applying the position-dependent XOR.
    private static void DecodeWords(Span<byte> block, uint key, uint index, CancellationToken cancellationToken = default)
    {
        for (int offset = 0; offset < block.Length; offset += 4, index++)
        {
            if ((offset & 0xFFFF) == 0)
            {
                cancellationToken.ThrowIfCancellationRequested();
            }
            Span<byte> word = block[offset..];
            uint decoded = unchecked(Endian.ReadUInt32(word) + (index + 3) * key) ^ unchecked(WordConstant * (index + 1));
            Endian.WriteUInt32(word, decoded);
        }
    }

    private sealed record Loader(BinaryData Payload, BinaryData Bootstrap, uint Key);

    internal sealed record AndroidArtifacts(Dictionary<uint, AndroidModule> Modules, Dictionary<uint, BinaryData> Direct)
    {
        internal BinaryData RequireDirect(uint id) =>
            Direct.TryGetValue(id, out BinaryData? data) ? data : throw new InvalidDataException($"Android ELF is missing direct record 0x{id:X2}.");

        internal AndroidModule RequireModule(uint id) =>
            Modules.TryGetValue(id, out AndroidModule? module) ? module : throw new InvalidDataException($"Android ELF is missing module 0x{id:X2}.");
    }
}
