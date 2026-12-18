using System.Numerics;
using BinaryTools.IO;

namespace BinaryTools.Senbei;

internal static class Pe64TextTransform
{
    private const int PageSize = 4096;
    private const int Skip = -1;

    internal static void Restore(WindowsWorkingImage image, uint rva, uint length, CancellationToken token)
    {
        int shift = Choose(image, rva, length, token);
        if (shift == Skip)
        {
            return;
        }
        uint end = (rva + length) / PageSize;
        for (uint page = rva / PageSize; page < end; page++)
        {
            token.ThrowIfCancellationRequested();
            WindowsPayloadCipher.DecodePages(image.Slice(page * PageSize, PageSize), page << shift, 15, token);
        }
    }

    internal static uint DecodeWord(WindowsWorkingImage image, long address, CancellationToken token)
    {
        Span<byte> bytes = stackalloc byte[4];
        image.Slice(address, 4).CopyTo(bytes);
        WindowsPayloadCipher.DecodeBytes(bytes, (byte)address, 2, token);
        return Endian.ReadUInt32(bytes);
    }

    private static int Choose(WindowsWorkingImage image, uint rva, uint length, CancellationToken token)
    {
        Span<uint> entries = stackalloc uint[3];
        int entriesCount = 0;
        uint entry = image.Read32(image.PeOffset + 40);
        uint end = rva + length;
        if (entry >= rva && entry < end)
        {
            entries[entriesCount++] = entry;
        }
        long basis = image.Payload.DestinationRva;
        for (int offset = 32; offset <= 64; offset += 32)
        {
            if (basis + offset + 8 > image.Bytes.Length)
            {
                break;
            }
            if (DecodeWord(image, basis + offset + 4, token) == basis)
            {
                entry = DecodeWord(image, basis + offset, token);
                if (entry >= rva && entry < end && !entries[..entriesCount].Contains(entry))
                {
                    entries[entriesCount++] = entry;
                }
            }
        }
        foreach (uint candidate in entries[..entriesCount])
        {
            int none = ScoreEntry(image, rva, end, candidate, Skip);
            int shift0 = ScoreEntry(image, rva, end, candidate, 0);
            int shift15 = ScoreEntry(image, rva, end, candidate, 15);
            if (none >= 0 && shift0 >= 0 && shift15 >= 0)
            {
                if (none == 2 && shift0 < 2 && shift15 < 2)
                {
                    return Skip;
                }
                if (none < 2 && shift0 == 2 && shift15 < 2)
                {
                    return 0;
                }
                if (none < 2 && shift0 < 2 && shift15 == 2)
                {
                    return 15;
                }
            }
        }

        uint pages = length / PageSize;
        if (pages < 2)
        {
            return 0;
        }
        uint margin = pages <= 4 ? 0 : Math.Max(pages / 8, 1);
        uint step = Math.Max((pages - 2 * margin) / 4, 1);
        Span<int> fingerprint = stackalloc int[3];
        Span<int> padding = stackalloc int[3];
        fingerprint.Clear();
        padding.Clear();
        Span<byte> scratch = stackalloc byte[PageSize];
        for (uint sample = margin, count = 0; sample < pages && count < 4; sample += step, count++)
        {
            token.ThrowIfCancellationRequested();
            long position = rva + sample * (long)PageSize;
            if (position + PageSize > image.Bytes.Length)
            {
                continue;
            }
            Span<byte> bytes = image.Slice(position, PageSize);
            fingerprint[0] += ScorePadding(bytes);
            for (int block = 1; block < PageSize / 16; block++)
            {
                if (bytes[block * 16] == 0xCC)
                {
                    padding[0]++;
                }
            }
            for (int index = 1; index <= 2; index++)
            {
                int shift = index == 1 ? 0 : 15;
                uint page = rva / PageSize + sample;
                bytes.CopyTo(scratch);
                WindowsPayloadCipher.DecodePages(scratch, page << shift, 15, token);
                fingerprint[index] += ScorePadding(scratch);
                uint key = page << shift;
                for (uint block = 0; block < PageSize / 16; block++)
                {
                    uint mixed = unchecked(BitOperations.RotateRight(key, 15) + block);
                    key = unchecked(mixed + block);
                    if (block != 0 && scratch[(int)(block * 16 + (mixed & 15))] == 0xCC)
                    {
                        padding[index]++;
                    }
                }
            }
        }
        bool usesFingerprint = fingerprint.ContainsAnyExcept(0);
        ReadOnlySpan<int> scores = usesFingerprint ? fingerprint : padding;
        int best = scores[2] > scores[1] ? 2 : 1;
        int threshold = usesFingerprint ? scores[0] + 8 : Math.Max(scores[0] * 2, 8);
        return scores[best] > scores[0] && scores[best] >= threshold
            ? best == 1
                ? 0
                : 15
            : Skip;
    }

    private static int ScoreEntry(WindowsWorkingImage image, uint start, uint end, uint entry, int shift)
    {
        if (entry + 18L > Math.Min(end, image.Bytes.LongLength))
        {
            return -1;
        }
        Span<byte> stub = stackalloc byte[18];
        for (int index = 0; index < stub.Length; index++)
        {
            uint rva = entry + (uint)index;
            stub[index] = image.Read8(rva);
            if (shift == Skip)
            {
                continue;
            }
            uint key = (rva / PageSize) << shift;
            uint block = (rva & 0xFFF) >> 4;
            for (uint step = 0; step <= block; step++)
            {
                uint mixed = unchecked(BitOperations.RotateRight(key, 15) + step);
                key = unchecked(mixed + step);
                if (step != 0 && (rva & 0xF) == (mixed & 15) && step == block)
                {
                    stub[index] ^= (byte)key;
                }
            }
        }
        ReadOnlySpan<byte> prologue = [0x48, 0x83, 0xEC];
        ReadOnlySpan<byte> epilogue = [0x48, 0x83, 0xC4];
        if (
            !stub[..3].SequenceEqual(prologue)
            || stub[4] != 0xE8
            || !stub.Slice(9, 3).SequenceEqual(epilogue)
            || stub[12] != stub[3]
            || stub[13] != 0xE9
        )
        {
            return -1;
        }
        long call = entry + 9L + unchecked((int)Endian.ReadUInt32(stub[5..]));
        long jump = entry + 18L + unchecked((int)Endian.ReadUInt32(stub[14..]));
        return (call >= start && call < end ? 1 : 0) + (jump >= start && jump < end ? 1 : 0);
    }

    private static int ScorePadding(ReadOnlySpan<byte> bytes)
    {
        int result = 0;
        for (int index = 0; index < bytes.Length; index++)
        {
            if (bytes[index] == 0xC3)
            {
                int start = index + 1;
                int end = start;
                while (end < bytes.Length && bytes[end] == 0xCC)
                {
                    end++;
                }
                if (end - start >= 4)
                {
                    result += end - start;
                }
                index = end - 1;
            }
        }
        return result;
    }
}
