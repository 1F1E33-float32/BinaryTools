using BinaryTools.IO;

namespace BinaryTools.Senbei;

internal static class WindowsExecutableStages
{
    internal static Stages Decode(WindowsWorkingImage image, Action<StageProgress>? progress, CancellationToken token)
    {
        using ProgressScope decode = ProgressTracker.Begin("Decode Senbei PE32+ executable loader", progress, 5);
        long configuration = FindConfiguration(image, token);
        long extra = FindStageOffset(image, configuration);
        uint importRva = image.Read32(configuration + 8);
        uint importSize = image.Read32(configuration + 4);
        image.Write32(image.PeOffset + 144, importRva);
        image.Write32(image.PeOffset + 148, importSize);
        image.Write32(image.PeOffset + 152, image.Read32(configuration + 40 + extra));
        image.Write32(image.PeOffset + 156, image.Read32(configuration + 44 + extra));
        image.Write32(image.PeOffset + 176, 0);
        image.Write32(image.PeOffset + 180, 0);

        uint headerChecksum = 0;
        for (long row = configuration + 184 + extra; image.Read32(row + 4) != 0; row += 8)
        {
            token.ThrowIfCancellationRequested();
            headerChecksum ^= image.Checksum(row);
        }
        long firstDescriptor = configuration + 120 + extra;
        image.DecodeWords(firstDescriptor, headerChecksum ^ image.Checksum(configuration + 56 + extra) ^ image.Read32(configuration + 20), 21);
        uint first = image.Read32(firstDescriptor);
        long secondDescriptor = FindSecondDescriptor(image, first, image.Read32(firstDescriptor + 4), token);
        long checksums = FindChecksumTable(image, secondDescriptor, token);
        decode.Report(1);
        image.DecodeWords(secondDescriptor, image.Read32(checksums - 20), 19);
        uint second = image.Read32(secondDescriptor);
        long parameters = FindOperations(image, second, token);
        RestoreRanges(image, parameters + 32, token);
        RestoreRanges(image, parameters + 48, token);
        long keyTable = parameters - 56;
        uint sectionHuffman = DecodeRange(image, keyTable, token);
        uint blockHuffman = DecodeRange(image, keyTable + 8, token);
        uint sectionAes = DecodeRange(image, keyTable + 32, token);
        uint blockAes = DecodeRange(image, keyTable + 40, token);
        decode.Report(2);

        long thirdDescriptor = secondDescriptor + 88;
        uint third = image.Read32(thirdDescriptor);
        uint thirdSize = image.Read32(thirdDescriptor + 12);
        uint thirdSeed = image.Read32(checksums - 16);
        uint thirdChecksum = headerChecksum ^ image.Checksum(configuration + 48 + extra);
        DecodeCandidate(
            image,
            thirdDescriptor,
            blockHuffman,
            blockAes,
            [],
            thirdChecksum,
            thirdSeed,
            4,
            () => FindTrailingSeed(image, third, thirdSize) is not null,
            retryLimit: 16 * 1024 * 1024,
            token
        );
        long nextDescriptor = secondDescriptor + 104;
        uint thirdNext = image.Read32(nextDescriptor);
        uint thirdNextSize = image.Read32(nextDescriptor + 12);
        long thirdTail = FindTrailingSeed(image, third, thirdSize) ?? third + 4692L;
        image.DecodeBlock(nextDescriptor, headerChecksum ^ image.Checksum(checksums + 24) ^ image.Read32(thirdTail), blockHuffman, blockAes, []);
        decode.Report(3);

        uint fourthChecksum = image.Checksum(checksums + 16);
        long apiSeed = (FindBytes(image, thirdNext, thirdNextSize, "Virtual"u8) ?? thirdNext + 1968L) - 8;
        long fourthDescriptor = secondDescriptor + 136;
        uint fourth = image.Read32(fourthDescriptor);
        uint fourthSize = image.Read32(fourthDescriptor + 12);
        image.DecodeBlock(fourthDescriptor, headerChecksum ^ fourthChecksum ^ ~image.Read32(apiSeed), blockHuffman, blockAes, []);
        long fourthBytecode =
            FindBytecode(image, fourth, fourthSize, token)
            ?? Align16((FindBytes(image, fourth, fourthSize, "CheckRemoteDebuggerPresent"u8) ?? fourth + 3553L) + 27);
        byte[] lookup = image.ReadBytecode(fourthBytecode, decode: true);
        long seedLocation =
            FindSeedByJump(image, fourth, fourthSize) ?? (FindBytes(image, fourth, fourthSize, "IsDebuggerPresent"u8) ?? fourth + 3528L) - 24;
        decode.Report(4);

        long fifthDescriptor = secondDescriptor + 216;
        uint fifth = image.Read32(fifthDescriptor);
        uint fifthSize = image.Read32(fifthDescriptor + 12);
        DecodeCandidate(
            image,
            fifthDescriptor,
            blockHuffman,
            blockAes,
            lookup,
            headerChecksum ^ fourthChecksum ^ image.Checksum(checksums + 8),
            image.Read32(seedLocation),
            3,
            null,
            WindowsPayloadCipher.MaximumImageSize,
            token
        );
        long search = FindBytes(image, fifth, fifthSize, "pm\0\0cm\0\0"u8) ?? fifth;
        long? marker = FindBytes(image, search, fifth + (long)fifthSize - search, [0, 0, 0, 0x40, 1, 0, 0, 0]);
        decode.Complete();
        return new(
            new(configuration, first, second, third, fourth, fifth, marker is not null),
            search,
            marker,
            fifthSize,
            sectionHuffman,
            sectionAes,
            importRva,
            importSize
        );
    }

    internal static long? FindBytecode(WindowsWorkingImage image, long start, long length, CancellationToken token)
    {
        Span<byte> bytes = stackalloc byte[256];
        for (int pass = 1; pass <= 2; pass++)
        {
            long end = Math.Min(image.Bytes.LongLength, start + length * pass);
            for (long position = start + 16; position <= end - 96; position += 16)
            {
                token.ThrowIfCancellationRequested();
                int size = image.Read8(position + 95);
                if (size < 8 || position + size > end)
                {
                    continue;
                }
                Span<byte> candidate = bytes[..size];
                image.Slice(position, size).CopyTo(candidate);
                WindowsPayloadCipher.DecodeBytecode(candidate);
                if (WindowsBytecode.TryCompile(candidate, [], out int operations) && operations >= 4)
                {
                    return position;
                }
            }
        }
        return null;
    }

    private static long FindConfiguration(WindowsWorkingImage image, CancellationToken token)
    {
        long anchor = image.Payload.AnchorRva;
        long end = Math.Min(image.Bytes.LongLength, anchor + 8000);
        for (long position = anchor + 1000; position <= end - 12; position += 4)
        {
            token.ThrowIfCancellationRequested();
            long delta = anchor - image.Read32(position + 8);
            if (image.Read32(position) == image.Payload.DestinationRva && delta > 0 && delta <= 0x1000 && (delta & 0x1FF) == 0)
            {
                return position;
            }
        }
        throw new InvalidDataException("PE executable loader configuration was not found.");
    }

    private static int FindStageOffset(WindowsWorkingImage image, long configuration)
    {
        foreach (int shift in new[] { 0, 8 })
        {
            long descriptor = configuration + 120 + shift;
            if (descriptor + 8 > image.Bytes.LongLength)
            {
                break;
            }
            uint address = image.Read32(descriptor);
            uint size = image.Read32(descriptor + 4);
            if (address >= image.Payload.DestinationRva && size >= 16 && address + (long)size <= image.Bytes.LongLength)
            {
                return shift;
            }
        }
        throw new InvalidDataException($"PE first loader stage descriptor at 0x{configuration:X} is invalid.");
    }

    private static long FindSecondDescriptor(WindowsWorkingImage image, uint first, uint size, CancellationToken token)
    {
        uint start = image.Payload.DestinationRva;
        long end = start + (long)image.Payload.Length;
        for (long offset = 3000; offset < (long)size - 16; offset += 4)
        {
            token.ThrowIfCancellationRequested();
            long position = first + offset;
            uint rva = image.Read32(position);
            uint stored = image.Read32(position + 4);
            uint decoded = image.Read32(position + 12);
            if (rva == image.Read32(position + 8) && rva >= start && rva < end && stored > 0x10000 && decoded != 0 && decoded < stored)
            {
                return position;
            }
        }
        throw new InvalidDataException($"PE second loader stage was not found within the first stage at 0x{first:X}.");
    }

    private static long FindChecksumTable(WindowsWorkingImage image, long stage, CancellationToken token)
    {
        uint start = image.Payload.DestinationRva;
        long end = start + (long)image.Payload.Length;
        for (long position = stage - 200; position <= stage - 32; position += 4)
        {
            token.ThrowIfCancellationRequested();
            int count = 0;
            for (; count < 4; count++)
            {
                uint target = image.Read32(position + count * 8L);
                uint size = image.Read32(position + count * 8L + 4);
                if (target < start || target >= end || size == 0 || size >= 0x10000)
                {
                    break;
                }
            }
            if (count == 4)
            {
                return position;
            }
        }
        throw new InvalidDataException($"PE checksum table before the second stage descriptor at 0x{stage:X} was not found.");
    }

    private static long FindOperations(WindowsWorkingImage image, uint second, CancellationToken token)
    {
        long end = Math.Min(image.Bytes.LongLength, second + 12000L);
        for (long position = second + 8000L; position < end - 16; position += 4)
        {
            token.ThrowIfCancellationRequested();
            if (
                image.Read32(position) == 1
                && image.Read32(position + 4) == 0
                && image.Read32(position + 8) == image.Payload.DestinationRva
                && image.Read32(position + 12) == 0
            )
            {
                return position;
            }
        }
        throw new InvalidDataException($"PE second loader stage at 0x{second:X} is missing its operation table.");
    }

    internal static void RestoreRanges(WindowsWorkingImage image, long operation, CancellationToken token)
    {
        uint kind = image.Read32(operation);
        if ((kind & 15) == 1)
        {
            _ = DecodeRange(image, operation + 4, token);
        }
        else if (kind == 2)
        {
            for (long row = image.Read32(operation + 4); ; row += 16)
            {
                token.ThrowIfCancellationRequested();
                WindowsPayloadCipher.DecodeBytes(image.Slice(row, 16), (byte)row, 2, token);
                uint source = image.Read32(row);
                uint size = image.Read32(row + 4);
                uint target = image.Read32(row + 8);
                if (size == 0)
                {
                    break;
                }
                if (source != 0 && target != 0 && size == image.Read32(row + 12))
                {
                    image.Slice(source, size).CopyTo(image.Slice(target, size));
                }
            }
        }
    }

    internal static uint DecodeRange(WindowsWorkingImage image, long descriptor, CancellationToken token)
    {
        uint start = image.Read32(descriptor);
        WindowsPayloadCipher.DecodeBytes(image.Slice(start, image.Read32(descriptor + 4)), (byte)(start + (start >> 8)), 3, token);
        return start;
    }

    private static void DecodeCandidate(
        WindowsWorkingImage image,
        long descriptor,
        uint huffman,
        uint schedule,
        ReadOnlySpan<byte> lookup,
        uint checksum,
        uint seed,
        int preferred,
        Func<bool>? verifyFallback,
        int retryLimit,
        CancellationToken token
    )
    {
        uint source = image.Read32(descriptor);
        uint stored = image.Read32(descriptor + 4);
        uint target = image.Read32(descriptor + 8);
        uint decoded = image.Read32(descriptor + 12);
        Span<byte> encoded = image.Slice(source, stored);
        Span<byte> output = image.Slice(target, decoded);
        byte[]? sourceCopy = (long)stored + decoded <= retryLimit ? encoded.ToArray() : null;
        byte[]? targetCopy = sourceCopy is not null ? output.ToArray() : null;
        Span<uint> keys = stackalloc uint[9];
        keys[0] = seed;
        for (uint round = 1; round < keys.Length; round++)
        {
            uint bound = round * 100;
            keys[(int)round] = unchecked(keys[(int)round - 1] + bound * (bound + 1) / 2);
        }
        try
        {
            image.DecodeBlock(descriptor, checksum ^ keys[preferred], huffman, schedule, lookup);
        }
        catch (InvalidDataException firstError) when (sourceCopy is not null && targetCopy is not null)
        {
            for (int round = 0; round < keys.Length; round++)
            {
                token.ThrowIfCancellationRequested();
                if (round == preferred)
                {
                    continue;
                }
                sourceCopy.CopyTo(encoded);
                targetCopy.CopyTo(output);
                try
                {
                    image.DecodeBlock(descriptor, checksum ^ keys[round], huffman, schedule, lookup);
                    if (verifyFallback is null || verifyFallback())
                    {
                        return;
                    }
                }
                catch (InvalidDataException)
                {
                    // Rejected candidate. The original ciphertext is restored before trying the next recurrence.
                }
            }
            throw new InvalidDataException($"PE executable loader block at 0x{descriptor:X} has no valid checksum recurrence.", firstError);
        }
    }

    private static long? FindTrailingSeed(WindowsWorkingImage image, uint start, uint length)
    {
        Span<byte> bytes = image.Slice(start, length);
        int last = bytes.LastIndexOfAnyExcept((byte)0);
        long end = (start + (long)last + 4) & ~3L;
        return last >= 0 && end >= start + 8 && end <= start + (long)length && image.Read32(end - 8) == 0xCCCCCCC3 ? end - 4 : null;
    }

    private static long? FindSeedByJump(WindowsWorkingImage image, uint start, uint length)
    {
        Span<byte> bytes = image.Slice(start, length);
        ReadOnlySpan<byte> jump = [0x48, 0xEB, 0x01, 0xB9];
        int marker = bytes.LastIndexOf(jump);
        if (marker < 0)
        {
            return null;
        }
        int offset = marker + 4;
        while (offset < bytes.Length && bytes[offset] == 0xCC)
        {
            offset++;
        }
        return offset <= bytes.Length - 4 ? start + (long)offset : null;
    }

    private static long? FindBytes(WindowsWorkingImage image, long start, long length, ReadOnlySpan<byte> value)
    {
        int offset = image.Slice(start, length).IndexOf(value);
        return offset >= 0 ? start + offset : null;
    }

    private static long Align16(long value) => (value + 15) & ~15L;

    internal sealed record Stages(
        PeExecutableLoader Layout,
        long FifthSearch,
        long? SectionMarker,
        uint FifthSize,
        uint SectionHuffman,
        uint SectionAes,
        uint ImportRva,
        uint ImportSize
    );
}
