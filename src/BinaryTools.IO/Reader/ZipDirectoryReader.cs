namespace BinaryTools.IO;

/// <summary>Reads bounded ZIP entries, including archives with ZIP64 end records.</summary>
public static class ZipDirectoryReader
{
    /// <summary>Validates directory and local headers without reading entry payloads.</summary>
    public static IReadOnlyDictionary<string, ZipEntry> Read(BinaryData data, CancellationToken cancellationToken)
    {
        long endOffset = -1;
        if (data.Length >= 22 && data.ReadUInt32(data.Length - 22) == 0x06054B50 && data.ReadUInt16(data.Length - 2) == 0)
        {
            endOffset = data.Length - 22;
        }
        else if (data.Length >= 22)
        {
            // A bounded tail avoids repeated backward reads when the source itself is a lazily decoded nested archive.
            int tailLength = (int)Math.Min(data.Length, 22 + ushort.MaxValue);
            byte[] tail = data.Slice(data.Length - tailLength, tailLength).ReadBytes();
            for (int offset = tail.Length - 22; offset >= 0; offset--)
            {
                cancellationToken.ThrowIfCancellationRequested();
                if (Endian.ReadUInt32(tail.AsSpan(offset)) == 0x06054B50 && offset + 22 + Endian.ReadUInt16(tail.AsSpan(offset + 20)) == tail.Length)
                {
                    endOffset = data.Length - tailLength + offset;
                    break;
                }
            }
        }
        if (endOffset < 0)
        {
            throw new InvalidDataException("ZIP end directory was not found.");
        }
        BinaryDataReader end = new(data.Slice(endOffset, 22));
        end.Skip(4);
        ushort disk = end.ReadUInt16();
        ushort directoryDisk = end.ReadUInt16();
        ushort diskCount = end.ReadUInt16();
        int count = end.ReadUInt16();
        long directorySize = end.ReadUInt32();
        long directoryOffset = end.ReadUInt32();
        long directoryEnd = endOffset;
        if (endOffset >= 20 && data.ReadUInt32(endOffset - 20) == 0x07064B50)
        {
            BinaryDataReader locator = new(data.Slice(endOffset - 16, 16));
            uint zip64Disk = locator.ReadUInt32();
            ulong zip64Offset = locator.ReadUInt64();
            uint totalDisks = locator.ReadUInt32();
            if (endOffset < 76 || zip64Offset > (ulong)(endOffset - 76) || zip64Disk != 0 || totalDisks != 1)
            {
                throw new InvalidDataException("ZIP64 locator has invalid bounds or disks.");
            }
            BinaryDataReader zip64 = new(data.Slice((long)zip64Offset, endOffset - 20 - (long)zip64Offset));
            if (zip64.ReadUInt32() != 0x06064B50 || zip64.ReadUInt64() != (ulong)zip64.Remaining)
            {
                throw new InvalidDataException("ZIP64 end directory has an invalid signature or size.");
            }
            zip64.Skip(4);
            if (zip64.ReadUInt32() != 0 || zip64.ReadUInt32() != 0)
            {
                throw new NotSupportedException("ZIP64 uses multiple disks.");
            }
            ulong entriesOnDisk = zip64.ReadUInt64();
            ulong entryCount = zip64.ReadUInt64();
            ulong size64 = zip64.ReadUInt64();
            ulong offset64 = zip64.ReadUInt64();
            if (entryCount != entriesOnDisk || entryCount > int.MaxValue || size64 > (ulong)data.Length || offset64 > (ulong)data.Length)
            {
                throw new InvalidDataException("ZIP64 directory has invalid counts or bounds.");
            }
            if (
                (count != ushort.MaxValue && count != (long)entryCount)
                || (directorySize != uint.MaxValue && directorySize != (long)size64)
                || (directoryOffset != uint.MaxValue && directoryOffset != (long)offset64)
            )
            {
                throw new InvalidDataException("ZIP and ZIP64 directory identities disagree.");
            }
            count = (int)entryCount;
            directorySize = (long)size64;
            directoryOffset = (long)offset64;
            directoryEnd = (long)zip64Offset;
        }
        else if (count == ushort.MaxValue || directoryOffset == uint.MaxValue || directorySize == uint.MaxValue)
        {
            throw new InvalidDataException("ZIP64 directory locator is missing.");
        }
        if (disk != 0 || directoryDisk != 0 || (diskCount != ushort.MaxValue && diskCount != count))
        {
            throw new NotSupportedException("ZIP uses multiple disks.");
        }
        if (directoryOffset + directorySize != directoryEnd || count > directorySize / 46)
        {
            throw new InvalidDataException("ZIP directory has invalid bounds.");
        }
        BinaryDataReader reader = new(data.Slice(directoryOffset, directorySize));
        Dictionary<string, ZipEntry> entries = new(StringComparer.Ordinal);
        for (int i = 0; i < count; i++)
        {
            cancellationToken.ThrowIfCancellationRequested();
            if (reader.ReadUInt32() != 0x02014B50)
            {
                throw new InvalidDataException($"ZIP directory entry {i} has an invalid signature.");
            }
            reader.Skip(4);
            ushort flags = reader.ReadUInt16();
            ushort method = reader.ReadUInt16();
            reader.Skip(4);
            uint crc = reader.ReadUInt32();
            uint compressed = reader.ReadUInt32();
            uint size = reader.ReadUInt32();
            ushort nameLength = reader.ReadUInt16();
            ushort extraLength = reader.ReadUInt16();
            ushort commentLength = reader.ReadUInt16();
            ushort startDisk = reader.ReadUInt16();
            reader.Skip(2);
            uint attributes = reader.ReadUInt32();
            long localOffset = reader.ReadUInt32();
            string name = reader.ReadUtf8(nameLength);
            BinaryData extra = reader.ReadData(extraLength);
            reader.Skip(commentLength);
            if ((attributes >> 16 & 0xF000) == 0xA000)
            {
                throw new NotSupportedException($"ZIP entry {name} is a symbolic link.");
            }
            if ((flags & 1) != 0 || startDisk != 0 || compressed == uint.MaxValue || size == uint.MaxValue)
            {
                throw new NotSupportedException($"ZIP entry {name} uses encryption, split storage or ZIP64.");
            }
            // ZIP64 extra fields contain only the values whose ordinary header slots are saturated.
            if (localOffset == uint.MaxValue)
            {
                BinaryDataReader offsets = ReadZip64Extra(extra, name);
                ulong value = offsets.ReadUInt64();
                offsets.RequireEnd();
                if (value >= (ulong)directoryOffset)
                {
                    throw new InvalidDataException($"ZIP entry {name} has an invalid ZIP64 offset.");
                }
                localOffset = (long)value;
            }
            if (localOffset >= directoryOffset)
            {
                throw new InvalidDataException($"ZIP entry {name} has an invalid local offset.");
            }
            BinaryDataReader local = new(data.Slice(localOffset, directoryOffset - localOffset));
            if (local.ReadUInt32() != 0x04034B50)
            {
                throw new InvalidDataException($"ZIP entry {name} has an invalid local signature.");
            }
            local.Skip(2);
            if (local.ReadUInt16() != flags || local.ReadUInt16() != method)
            {
                throw new InvalidDataException($"ZIP entry {name} has inconsistent flags or compression.");
            }
            local.Skip(4);
            uint localCrc = local.ReadUInt32();
            ulong localCompressed = local.ReadUInt32();
            ulong localSize = local.ReadUInt32();
            ushort localNameLength = local.ReadUInt16();
            ushort localExtraLength = local.ReadUInt16();
            if (!string.Equals(local.ReadUtf8(localNameLength), name, StringComparison.Ordinal))
            {
                throw new InvalidDataException($"ZIP entry {name} has an inconsistent local name.");
            }
            BinaryData localExtra = local.ReadData(localExtraLength);
            if ((flags & 8) == 0)
            {
                // Streaming writers may reserve ZIP64 lengths locally even for small entries.
                if (localSize == uint.MaxValue || localCompressed == uint.MaxValue)
                {
                    BinaryDataReader lengths = ReadZip64Extra(localExtra, name);
                    if (localSize == uint.MaxValue)
                    {
                        localSize = lengths.ReadUInt64();
                    }
                    if (localCompressed == uint.MaxValue)
                    {
                        localCompressed = lengths.ReadUInt64();
                    }
                    lengths.RequireEnd();
                }
                if (localCrc != crc || localCompressed != compressed || localSize != size)
                {
                    throw new InvalidDataException($"ZIP entry {name} has inconsistent local checksum or lengths.");
                }
            }
            if (method == 0 && compressed != size)
            {
                throw new InvalidDataException($"ZIP entry {name} has inconsistent stored lengths.");
            }
            ZipEntry entry = new(name, size, crc, method, local.ReadData(compressed));
            if (!entries.TryAdd(name, entry))
            {
                throw new InvalidDataException($"Duplicate ZIP entry {name}.");
            }
        }
        reader.RequireEnd();
        return entries;
    }

    private static BinaryDataReader ReadZip64Extra(BinaryData data, string name)
    {
        BinaryDataReader fields = new(data);
        BinaryData? found = null;
        while (fields.Remaining > 0)
        {
            ushort tag = fields.ReadUInt16();
            BinaryData value = fields.ReadData(fields.ReadUInt16());
            if (tag == 1)
            {
                if (found is not null)
                {
                    throw new InvalidDataException($"ZIP entry {name} has duplicate ZIP64 fields.");
                }
                found = value;
            }
        }
        return new(found ?? throw new InvalidDataException($"ZIP entry {name} has no ZIP64 field."));
    }
}
