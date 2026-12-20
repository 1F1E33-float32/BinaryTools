using BinaryTools.IO;

namespace BinaryTools.ACEWindows;

internal static class Acr3Reader
{
    internal static AuthenticatedArchive Read(BinaryData data, BinaryData keyRecord, Scs2KeyWrapper wrapper, PeImage image, CancellationToken token)
    {
        (byte[] build, byte[] master) = Acr3Cipher.ReadKey(keyRecord, wrapper);
        BinaryDataReader reader = new(data);
        if (reader.ReadUInt32() != 0x33524341 || reader.ReadUInt32() != 0x00400001 || reader.ReadUInt32() != 0)
        {
            throw new InvalidDataException("ACE ACR3 signature, version, header size or flags are invalid.");
        }
        uint algorithm = reader.ReadUInt32();
        if (algorithm is not (1 or 2) || !reader.ReadData(16).ReadBytes().AsSpan().SequenceEqual(build))
        {
            throw new InvalidDataException("ACE ACR3 cipher or PKV3 build identifier is invalid.");
        }
        uint regionCount = reader.ReadUInt32();
        uint chunkCount = reader.ReadUInt32();
        uint tableSize = reader.ReadUInt32();
        uint payloadSize = reader.ReadUInt32();
        uint payloadRva = reader.ReadUInt32();
        uint totalSize = reader.ReadUInt32();
        if (
            reader.ReadUInt64() != 0
            || regionCount == 0
            || chunkCount == 0
            || totalSize != data.Length
            || tableSize != data.Length - 64
            || (regionCount * 32UL) + (chunkCount * 20UL) != tableSize
        )
        {
            throw new InvalidDataException("ACE ACR3 manifest extent, counts or reserved fields are invalid.");
        }
        if (payloadSize != 0)
        {
            _ = image.Read(payloadRva, payloadSize);
        }
        List<AuthenticatedRegion> regions = [];
        List<uint> counts = [];
        HashSet<uint> ids = [];
        uint nextChunk = 0;
        for (uint i = 0; i < regionCount; i++)
        {
            token.ThrowIfCancellationRequested();
            uint id = reader.ReadUInt32();
            uint address = reader.ReadUInt32();
            uint size = reader.ReadUInt32();
            uint first = reader.ReadUInt32();
            uint count = reader.ReadUInt32();
            uint seed = reader.ReadUInt32();
            uint options = reader.ReadUInt32();
            uint reserved = reader.ReadUInt32();
            byte kind = (byte)options;
            byte storage = (byte)(options >> 8);
            PeSection section = image.Section(address) ?? throw new InvalidDataException("ACE ACR3 region is outside PE sections.");
            if (
                !ids.Add(id)
                || size == 0
                || count == 0
                || first != nextChunk
                || count > chunkCount - nextChunk
                || options >> 16 != 0
                || kind > 1
                || storage > 1
                || reserved != 0
                || address + (ulong)size > section.Address + (ulong)section.VirtualSize
                || regions.Any(r => address < r.Address + (ulong)r.Size && r.Address < address + (ulong)size)
            )
            {
                throw new InvalidDataException("ACE ACR3 region bounds, options or chunk coverage are invalid.");
            }
            nextChunk += count;
            regions.Add(new(id, section.Index, address, size, seed, kind, storage, Acr3Cipher.RegionKey(build, master, kind, id), []));
            counts.Add(count);
        }
        if (nextChunk != chunkCount)
        {
            throw new InvalidDataException("ACE ACR3 chunks are not covered exactly once.");
        }
        for (int i = 0; i < regions.Count; i++)
        {
            AuthenticatedRegion region = regions[i];
            ulong next = region.Address;
            List<AuthenticatedChunk> chunks = [];
            for (uint j = 0; j < counts[i]; j++)
            {
                token.ThrowIfCancellationRequested();
                uint address = reader.ReadUInt32();
                uint size = reader.ReadUInt32();
                uint packed = reader.ReadUInt32();
                uint offset = reader.ReadUInt32();
                uint compression = reader.ReadUInt32();
                if (
                    address != next
                    || size == 0
                    || packed == 0
                    || compression > 2
                    || next + size > region.Address + (ulong)region.Size
                    || (compression == 0 && packed != size)
                )
                {
                    throw new InvalidDataException("ACE ACR3 chunk bounds or compression are invalid.");
                }
                uint source;
                if (region.Storage == 0)
                {
                    if (offset + (ulong)packed + 16 > payloadSize)
                    {
                        throw new InvalidDataException("ACE ACR3 chunk exceeds its detached payload.");
                    }
                    source = PeImage.Address(payloadRva + (ulong)offset);
                }
                else
                {
                    source = PeImage.Address(address + (ulong)offset);
                }
                _ = image.Read(source, packed + 16L);
                next += size;
                chunks.Add(new(address, size, packed, offset, (byte)compression, source));
            }
            if (next != region.Address + (ulong)region.Size)
            {
                throw new InvalidDataException("ACE ACR3 chunks do not cover their region.");
            }
            regions[i] = region with { Chunks = chunks };
        }
        reader.RequireEnd();
        return new(algorithm, build, regions);
    }
}
