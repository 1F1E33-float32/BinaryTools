using BinaryTools.IO;

namespace BinaryTools.ACEWindows;

internal static class SectionRestorer
{
    internal static IReadOnlyList<CompressedChunk> Plan(
        PeImage image,
        uint size,
        uint blockSize,
        IReadOnlyList<uint> entries,
        CancellationToken token
    )
    {
        if (size == 0 || entries.Count == 0)
        {
            throw new InvalidDataException("ACE compressed code region is empty.");
        }
        PeSection section = image.Sections[0];
        List<CompressedChunk>? packed = null;
        List<CompressedChunk>? indexed = null;
        InvalidDataException? packedError = null;
        try
        {
            List<CompressedChunk> chunks = [];
            long input = section.Offset;
            uint output = 0;
            foreach (uint span in entries)
            {
                token.ThrowIfCancellationRequested();
                (uint decoded, uint compressed) =
                    WrapperDecoder.Sizes(image.Data, input) ?? throw new InvalidDataException($"ACE packed span at 0x{input:X} has no WWWT header.");
                _ = image.Data.Slice(input, span);
                if (span < compressed + 16UL || decoded == 0 || output + (ulong)decoded > size)
                {
                    throw new InvalidDataException("ACE packed span disagrees with its wrapper or output extent.");
                }
                chunks.Add(new(input, span, output, decoded));
                input += span;
                output += decoded;
            }
            if (output != size)
            {
                throw new InvalidDataException("ACE packed outputs do not cover the code region.");
            }
            packed = chunks;
        }
        catch (InvalidDataException ex)
        {
            packedError = ex;
        }
        try
        {
            if (blockSize == 0 || (ulong)entries.Count != (size + (ulong)blockSize - 1) / blockSize)
            {
                throw new InvalidDataException("ACE RVA block count disagrees with the code region.");
            }
            uint[] ordered = [.. entries.Order()];
            for (int i = 0; i < ordered.Length; i++)
            {
                if (ordered[i] != section.Address + ((ulong)i * blockSize))
                {
                    throw new InvalidDataException("ACE RVA blocks do not cover the region exactly once.");
                }
            }
            List<CompressedChunk> chunks = [];
            foreach (uint rva in entries)
            {
                token.ThrowIfCancellationRequested();
                uint output = rva - section.Address;
                long input = section.Offset + (long)output;
                (uint decoded, uint compressed) =
                    WrapperDecoder.Sizes(image.Data, input) ?? throw new InvalidDataException($"ACE RVA block at 0x{rva:X} has no WWWT header.");
                uint extent = Math.Min(blockSize, size - output);
                uint span = PeImage.Address(compressed + 16UL);
                if (decoded != extent || span > extent || output + (ulong)span > section.RawSize)
                {
                    throw new InvalidDataException("ACE RVA wrapper disagrees with its code region extent.");
                }
                chunks.Add(new(input, span, output, decoded));
            }
            indexed = chunks;
        }
        catch (InvalidDataException ex) when (packed is null)
        {
            throw new InvalidDataException($"ACE compressed storage is invalid: {packedError?.Message}; {ex.Message}", ex);
        }
        catch (InvalidDataException)
        {
            // Packed spans already validated independently of the RVA variant.
        }
        if (packed is not null && indexed is not null)
        {
            throw new InvalidDataException("ACE compressed region storage is ambiguous.");
        }
        return packed ?? indexed ?? throw new InvalidDataException("ACE compressed region contains no chunks.");
    }

    internal static void Restore(PeImage image, CodeLayout layout, CancellationToken token)
    {
        if (layout.Authenticated is AuthenticatedArchive archive)
        {
            Acr3Restorer.Restore(image, archive, token);
        }
        else if (layout.XorSeed is uint seed)
        {
            Decrypt(image, layout, seed, token);
        }
        else if (WrapperDecoder.Sizes(image.Data, image.Sections[0].Offset) is null)
        {
            throw new InvalidDataException("ACE compressed code section does not begin with a WWWT wrapper.");
        }
        Dictionary<int, IReadOnlyList<CompressedChunk>> decoded = [];
        long payloadEnd = 0;
        foreach (PeSection section in image.Sections)
        {
            token.ThrowIfCancellationRequested();
            if (section.RawSize < 16 || WrapperDecoder.Sizes(image.Data, section.Offset) is not (uint outputSize, uint inputSize))
            {
                continue;
            }
            IReadOnlyList<CompressedChunk> chunks =
                section.Index == 0 && layout.XorSeed is null
                    ? layout.Chunks
                    : [new(section.Offset, PeImage.Address(inputSize + 16UL), 0, outputSize)];
            decoded.Add(section.Index, chunks);
            payloadEnd = Math.Max(payloadEnd, chunks.Max(c => c.Input + c.Span));
        }
        if (decoded.Count == 0)
        {
            return;
        }
        PeSection[] old = [.. image.Sections];
        PeSection[] order = [.. old.Where(s => s.RawSize != 0).OrderBy(s => s.Offset)];
        uint first = order[0].Offset;
        uint header = image.Data.ReadUInt32(image.Optional + 60);
        if (image.SectionTable + (old.Length * 40L) > header || header > first)
        {
            throw new InvalidDataException("ACE PE headers overlap section data.");
        }
        Dictionary<int, (uint Offset, uint Size)> locations = [];
        uint cursor = first;
        long oldEnd = first;
        foreach (PeSection section in order)
        {
            if (section.Offset < oldEnd)
            {
                throw new InvalidDataException("ACE original raw sections overlap.");
            }
            oldEnd = section.Offset + (long)section.RawSize;
            uint size = decoded.ContainsKey(section.Index) ? PeImage.Align(section.VirtualSize, image.FileAlignment) : section.RawSize;
            cursor = PeImage.Align(cursor, image.FileAlignment);
            locations.Add(section.Index, (cursor, size));
            cursor = PeImage.Address(cursor + (ulong)size);
        }
        oldEnd = Math.Max(oldEnd, payloadEnd);
        _ = image.Data.Slice(oldEnd, image.Data.Length - oldEnd);
        image.Rewrite(stream =>
        {
            stream.SetLength(cursor);
            PeImage.Copy(image.Data.Slice(0, first), stream, token);
            using BinaryDataWriter writer = new(stream, leaveOpen: true);
            foreach (PeSection section in old)
            {
                token.ThrowIfCancellationRequested();
                (uint offset, uint size) = locations.GetValueOrDefault(section.Index);
                writer.Position = image.SectionTable + (section.Index * 40) + 16;
                writer.WriteUInt32(size);
                writer.WriteUInt32(offset);
                if (decoded.TryGetValue(section.Index, out IReadOnlyList<CompressedChunk>? chunks))
                {
                    foreach (CompressedChunk chunk in chunks)
                    {
                        byte[] bytes = WrapperDecoder.Decode(image.Data, chunk.Input, layout.Dictionary, token);
                        if (bytes.Length != chunk.Size)
                        {
                            throw new InvalidDataException($"ACE section '{section.Name}' chunk at 0x{chunk.Input:X} changed its decoded size.");
                        }
                        int keep = (int)Math.Min(bytes.LongLength, Math.Max(0, (long)section.VirtualSize - chunk.Output));
                        if (bytes.AsSpan(keep).ContainsAnyExcept((byte)0))
                        {
                            throw new InvalidDataException($"ACE section '{section.Name}' contains nonzero decoded bytes beyond VirtualSize.");
                        }
                        stream.Position = offset + (long)chunk.Output;
                        stream.Write(bytes.AsSpan(0, keep));
                    }
                }
                else if (size != 0)
                {
                    stream.Position = offset;
                    PeImage.Copy(image.Data.Slice(section.Offset, size), stream, token);
                }
            }
            stream.Position = cursor;
            PeImage.Copy(image.Data.Slice(oldEnd, image.Data.Length - oldEnd), stream, token);
        });
        image.UpdateSizes();
        image.RepairPointers(old, PeImage.Address((ulong)oldEnd), cursor);
    }

    private static void Decrypt(PeImage image, CodeLayout layout, uint seed, CancellationToken token)
    {
        PeSection section = image.Sections[0];
        ulong end = section.Address + (ulong)section.RawSize;
        ulong next = section.Address;
        foreach (CodeRegion record in layout.Regions)
        {
            if (
                record.Address != next
                || record.Size == 0
                || record.Size % 8 != 0
                || record.Address + (ulong)record.Size > end
                || seed + (ulong)record.Address + (record.Size / 8) - 1 > uint.MaxValue
            )
            {
                throw new InvalidDataException("ACE encrypted records do not cover the first section exactly once in whole qwords.");
            }
            next += record.Size;
        }
        if (section.RawSize == 0 || next != end || layout.Size != section.RawSize)
        {
            throw new InvalidDataException("ACE encrypted code coverage disagrees with the PE section.");
        }
        byte[] bytes = new byte[0x10000];
        foreach (CodeRegion record in layout.Regions)
        {
            long offset = image.Map(record.Address, record.Size);
            for (long done = 0; done < record.Size; done += bytes.Length)
            {
                token.ThrowIfCancellationRequested();
                Span<byte> block = bytes.AsSpan(0, (int)Math.Min(bytes.Length, record.Size - done));
                image.Data.ReadExactly(offset + done, block);
                for (int i = 0; i < block.Length; i += 8)
                {
                    ulong argument = seed + (ulong)record.Address + ((ulong)(done + i) / 8);
                    ulong key = unchecked(((argument * 0x54c81ea2) - 0x9468d8b4) * seed);
                    Endian.WriteUInt64(block[i..], Endian.ReadUInt64(block[i..]) ^ key);
                }
                image.Write(offset + done, block);
            }
        }
    }
}
