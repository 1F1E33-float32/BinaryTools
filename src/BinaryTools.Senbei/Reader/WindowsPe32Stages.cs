using BinaryTools.IO;

namespace BinaryTools.Senbei;

internal static class WindowsPe32Stages
{
    internal static Stages Decode(WindowsWorkingImage image, Action<StageProgress>? progress, CancellationToken token)
    {
        using ProgressScope decode = ProgressTracker.Begin("Decode Senbei PE32 executable loader", progress, 4);
        SecondStage? second = FindSecondStage(image, token);
        if (second is null && image.Payload.Length > image.Payload.EncryptedPrefixLength)
        {
            image.ReloadPrefix(image.Payload.Length);
            second = FindSecondStage(image, token);
        }
        if (second is null)
        {
            throw new InvalidDataException("PE32 loader has no validated compact or standard shell table.");
        }
        decode.Report(1);

        long shift = second.Shift;
        bool compact = second.Compact;
        long start = second.Address + shift;
        long thirdKey = start + (compact ? 0x950 : 0x968);
        long fourthKey = start + (compact ? 0x94C : 0x964);
        long checksums = start + (compact ? 0x954 : 0x96C);
        long blocks = start + (compact ? 0x9C4 : 0xA9C);
        long thirdDescriptor = start + (compact ? 0xAB4 : 0xB8C);
        long operations = DecodeThird(image, thirdDescriptor, image.Read32(thirdKey), token);
        WindowsExecutableStages.RestoreRanges(image, operations, token);
        WindowsExecutableStages.RestoreRanges(image, operations + 16, token);
        long keys = operations - 0x58;
        uint sectionHuffman = WindowsExecutableStages.DecodeRange(image, keys, token);
        uint blockHuffman = WindowsExecutableStages.DecodeRange(image, keys + 8, token);
        uint sectionAes = WindowsExecutableStages.DecodeRange(image, keys + 32, token);
        uint blockAes = WindowsExecutableStages.DecodeRange(image, keys + 40, token);
        decode.Report(2);

        uint headerChecksum = second.HeaderChecksum;
        uint fourth = AdvanceKey(image.Read32(fourthKey), CountHelpers(image, blocks));
        image.DecodeBlock(blocks + 0x40, headerChecksum ^ image.Checksum(second.Descriptor + 0x18) ^ fourth, blockHuffman, blockAes, []);
        uint fifth = image.Read32(ChecksumEnd(image, checksums, 4));
        image.DecodeBlock(blocks + 0x50, headerChecksum ^ image.Checksum(checksums) ^ fifth, blockHuffman, blockAes, []);
        uint fifthChecksum = image.Checksum(checksums + 8);
        uint seventhKey = ~image.Read32(ChecksumEnd(image, checksums + 8, compact ? 0xC : 0x10));
        long seventhDescriptor = blocks + 0x70;
        uint seventhSize = image.Read32(seventhDescriptor + 12);
        image.DecodeBlock(seventhDescriptor, headerChecksum ^ fifthChecksum ^ seventhKey, blockHuffman, blockAes, []);
        uint seventh = image.Read32(seventhDescriptor);
        decode.Report(3);

        long loader =
            FindLfsr(image, seventh, seventhSize, seventhSize / 2, backward: true, token)
            ?? FindLfsr(image, seventh, seventhSize, 0, backward: false, token)
            ?? throw new InvalidDataException("PE32 seventh stage has no validated custom decryptor.");
        byte[] lookup = image.ReadBytecode(loader, decode: true);
        long eighthDescriptor = blocks + 0xC0;
        uint eighthSize = image.Read32(eighthDescriptor + 12);
        uint eighth = DecodeEighth(
            image,
            eighthDescriptor,
            seventh,
            seventhSize,
            loader,
            blockHuffman,
            blockAes,
            lookup,
            headerChecksum ^ fifthChecksum ^ image.Checksum(checksums + 16),
            CountHelpers(image, blocks + 0x80),
            token
        );
        decode.Complete();
        return new(compact, shift, eighth, eighthSize, sectionHuffman, sectionAes);
    }

    private static SecondStage? FindSecondStage(WindowsWorkingImage image, CancellationToken token)
    {
        long shell = image.Payload.AnchorRva;
        long end = Math.Min(shell + 0x3000, image.Bytes.LongLength);
        for (long position = shell; position < end - 8; position += 4)
        {
            token.ThrowIfCancellationRequested();
            if (image.Read32(position) != shell)
            {
                continue;
            }
            uint shellSize = image.Read32(position + 4);
            if (shellSize is < 0x1001 or >= 0x100000 || shell + shellSize > image.Bytes.LongLength)
            {
                continue;
            }
            for (int layout = 0; layout < 2; layout++)
            {
                bool compact = layout == 1;
                int shellField = compact ? 0x78 : 0x88;
                long table = position - shellField;
                long descriptor = position + 16;
                long headerField = table + (compact ? 0x50 : 0x58);
                if (table < shell || table + 0xD0 > image.Bytes.LongLength)
                {
                    continue;
                }
                uint rva = image.Read32(descriptor);
                uint size = image.Read32(descriptor + 4);
                uint header = image.Read32(headerField);
                uint headerSize = image.Read32(headerField + 4);
                if (
                    rva < image.Payload.DestinationRva
                    || size < 4
                    || rva + (long)size > image.Bytes.LongLength
                    || header == 0
                    || headerSize == 0
                    || header + (long)headerSize > 0x1000
                )
                {
                    continue;
                }
                SecondStage? candidate = TrySecondStage(image, table, descriptor, headerField, rva, size, compact, token);
                if (candidate is not null)
                {
                    return candidate;
                }
            }
        }
        return null;
    }

    private static SecondStage? TrySecondStage(
        WindowsWorkingImage image,
        long table,
        long descriptor,
        long headerField,
        uint address,
        uint size,
        bool compact,
        CancellationToken token
    )
    {
        long shift = (long)size - (compact ? 0xAEC : 0xBC0);
        long thirdOffset = shift + (compact ? 0xAB4 : 0xB8C);
        if (thirdOffset < 0 || thirdOffset + 8 > size || descriptor + 0x28 > image.Bytes.Length || image.PeOffset + 0xB8 > 4096)
        {
            return null;
        }
        Span<byte> header = image.Slice(0, 4096);
        Span<byte> data = image.Slice(address, size);
        byte[] originalHeader = header.ToArray();
        byte[] originalData = data.ToArray();
        bool accepted = false;
        try
        {
            long pe = image.PeOffset;
            long resource = table + (compact ? 0xB0 : 0xC8);
            image.Write32(pe + 0x80, image.Read32(descriptor + 0x24));
            image.Write32(pe + 0x88, image.Read32(resource));
            image.Write32(pe + 0x8C, image.Read32(resource + 4));
            image.Write64(pe + 0xB0, 0);

            if (image.Read32(descriptor + 0x14) == 0)
            {
                return null;
            }
            uint firstChecksum = image.Checksum(descriptor + 0x10);
            uint seed = image.Read32(table + 0x40);
            for (int trial = 0; trial < 2; trial++)
            {
                token.ThrowIfCancellationRequested();
                if (trial != 0)
                {
                    image.Write64(pe + 0xA0, 0);
                }
                uint checksum = 0;
                bool foundEnd = false;
                for (long row = headerField; row + 8 <= descriptor - 16; row += 8)
                {
                    uint length = image.Read32(row + 4);
                    if (length == 0)
                    {
                        foundEnd = true;
                        break;
                    }
                    if (image.Read32(row) + (long)length > 4096)
                    {
                        return null;
                    }
                    checksum ^= image.Checksum(row);
                }
                if (!foundEnd)
                {
                    return null;
                }
                originalData.AsSpan().CopyTo(data);
                WindowsPayloadCipher.DecodeWords(data, checksum ^ firstChecksum ^ seed, 21, token);
                long third = image.Read32(address + thirdOffset);
                uint thirdSize = image.Read32(address + thirdOffset + 4);
                if (third > 0x1000 && thirdSize >= 4 && third + thirdSize <= image.Bytes.LongLength)
                {
                    accepted = true;
                    return new(compact, descriptor, address, shift, checksum);
                }
            }
            return null;
        }
        catch (InvalidDataException)
        {
            return null;
        }
        finally
        {
            if (!accepted)
            {
                originalHeader.AsSpan().CopyTo(header);
                originalData.AsSpan().CopyTo(data);
            }
        }
    }

    private static long DecodeThird(WindowsWorkingImage image, long descriptor, uint key, CancellationToken token)
    {
        uint start = image.Read32(descriptor);
        uint length = image.Read32(descriptor + 4);
        Span<byte> bytes = image.Slice(start, length);
        byte[] original = bytes.ToArray();
        foreach (int rotation in new[] { 19, 21, 17, 23, 15, 25, 13, 11 })
        {
            token.ThrowIfCancellationRequested();
            original.AsSpan().CopyTo(bytes);
            WindowsPayloadCipher.DecodeWords(bytes, key, rotation, token);
            for (int offset = 0; offset < bytes.Length - 32; offset += 4)
            {
                token.ThrowIfCancellationRequested();
                uint kind = Endian.ReadUInt32(bytes[offset..]);
                uint range = Endian.ReadUInt32(bytes[(offset + 4)..]);
                if (
                    kind is 1 or 0x11
                    && range > 0x1000
                    && range < image.Bytes.Length
                    && Endian.ReadUInt32(bytes[(offset + 16)..]) == 2
                    && start + (long)offset >= 0x58
                )
                {
                    return start + (long)offset;
                }
            }
        }
        throw new InvalidDataException($"PE32 third stage at 0x{start:X} has no valid operation table.");
    }

    private static uint DecodeEighth(
        WindowsWorkingImage image,
        long descriptor,
        uint seventh,
        uint seventhSize,
        long loader,
        uint huffman,
        uint schedule,
        ReadOnlySpan<byte> lookup,
        uint checksum,
        int rounds,
        CancellationToken token
    )
    {
        long loaderOffset = loader - seventh;
        List<long> candidates = [];
        HashSet<long> seen = [];
        foreach (int gap in new[] { 0xD0, 0xC0, 0xE0, 0xB0, 0xA0, 0xF0, 0x100 })
        {
            Add(seventhSize - (long)gap, allowPrintable: true);
        }
        foreach (int gap in new[] { 0x70, 0xD0, 0x28, 0x50, 0x48, 0x30, 0x40, 0x58, 0x60, 0x20, 0x38, 0x80, 0x90, 0xA0, 0xB0 })
        {
            Add(loaderOffset - gap, allowPrintable: true);
        }
        for (long offset = Math.Max(0, loaderOffset - 0x100); offset < loaderOffset; offset += 4)
        {
            Add(offset, allowPrintable: false);
        }
        uint source = image.Read32(descriptor);
        Span<byte> sourceBytes = image.Slice(source, image.Read32(descriptor + 4));
        Span<byte> output = image.Slice(image.Read32(descriptor + 8), image.Read32(descriptor + 12));
        Span<byte> row = image.Slice(descriptor, 16);
        byte[] originalSource = sourceBytes.ToArray();
        byte[] originalOutput = output.ToArray();
        byte[] originalRow = row.ToArray();
        foreach (long offset in candidates)
        {
            token.ThrowIfCancellationRequested();
            originalSource.AsSpan().CopyTo(sourceBytes);
            originalOutput.AsSpan().CopyTo(output);
            originalRow.AsSpan().CopyTo(row);
            try
            {
                image.DecodeBlock(descriptor, checksum ^ AdvanceKey(image.Read32(seventh + offset), rounds), huffman, schedule, lookup);
                uint address = image.Read32(descriptor);
                if (address > 0x1000 && address < image.Bytes.Length)
                {
                    return address;
                }
            }
            catch (InvalidDataException)
            {
                // Each trial starts from the original ciphertext and output.
            }
        }
        throw new InvalidDataException($"PE32 eighth stage at descriptor 0x{descriptor:X} has no validated key.");

        void Add(long offset, bool allowPrintable)
        {
            token.ThrowIfCancellationRequested();
            if (offset < 0 || offset > (long)seventhSize - 4 || !seen.Add(offset))
            {
                return;
            }
            Span<byte> word = image.Slice(seventh + offset, 4);
            uint value = Endian.ReadUInt32(word);
            if (value is not (0 or 0xCCCCCCCC) && (allowPrintable || word.IndexOfAnyExceptInRange((byte)32, (byte)126) >= 0))
            {
                candidates.Add(offset);
            }
        }
    }

    internal static long? FindLfsr(WindowsWorkingImage image, long start, uint size, long offset, bool backward, CancellationToken token)
    {
        long limit = (long)size - 96;
        if (offset < 0 || offset > limit)
        {
            return null;
        }
        Span<byte> buffer = stackalloc byte[95];
        for (long index = backward ? limit : offset; index >= offset && index <= limit; index += backward ? -1 : 1)
        {
            token.ThrowIfCancellationRequested();
            if (CompileLfsr(image, start + index, buffer, []))
            {
                return start + index;
            }
        }
        return null;
    }

    internal static bool CompileLfsr(WindowsWorkingImage image, long position, Span<byte> buffer, Span<byte> lookup)
    {
        int length = image.Read8(position + 95);
        if (length is < 10 or > 95)
        {
            return false;
        }
        image.Slice(position, length).CopyTo(buffer);
        WindowsPayloadCipher.DecodeBytecode(buffer[..length]);
        return WindowsBytecode.TryCompile(buffer[..length], lookup, out _);
    }

    private static long ChecksumEnd(WindowsWorkingImage image, long descriptor, int back)
    {
        uint length = image.Read32(descriptor + 4);
        return image.Read32(descriptor) + (long)length - back;
    }

    private static int CountHelpers(WindowsWorkingImage image, long table)
    {
        int count = 0;
        while (count < 4 && image.Read32(table + count * 16L + 4) > 4)
        {
            count++;
        }
        return count;
    }

    private static uint AdvanceKey(uint key, int rounds)
    {
        for (uint round = 1; round <= rounds; round++)
        {
            uint bound = round * 100;
            key = unchecked(key + bound * (bound + 1) / 2);
        }
        return key;
    }

    private sealed record SecondStage(bool Compact, long Descriptor, uint Address, long Shift, uint HeaderChecksum);

    internal sealed record Stages(bool Compact, long Shift, uint Start, uint Length, uint SectionHuffman, uint SectionAes);
}
