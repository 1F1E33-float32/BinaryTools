using System.Buffers;
using BinaryTools.IO;

namespace BinaryTools.Senbei;

internal static class AndroidPltImports
{
    internal static IReadOnlyList<(ulong Target, string Name)> Find(
        BinaryData image,
        ElfOutputLayout layout,
        ElfOutputLayout.Section plt,
        ulong firstSlot,
        ulong endSlot,
        IReadOnlyList<ElfRelocations.Relocation> relocations,
        CancellationToken token
    )
    {
        const int hiddenCount = 5;
        HashSet<ulong> occupied = [];
        foreach (ElfRelocations.Relocation relocation in relocations)
        {
            token.ThrowIfCancellationRequested();
            if (
                relocation.Target < firstSlot
                || relocation.Target >= endSlot
                || ((relocation.Target - firstSlot) & 7) != 0
                || !occupied.Add(relocation.Target)
            )
            {
                throw new InvalidDataException($"ELF PLT relocation at 0x{relocation.Target:X} has an invalid or duplicate GOT slot.");
            }
        }
        ulong slots = (endSlot - firstSlot) / 8;
        if ((ulong)occupied.Count == slots)
        {
            return [];
        }
        if ((ulong)occupied.Count + hiddenCount != slots || (ulong)plt.Size < 32 + slots * 16)
        {
            throw new InvalidDataException(
                $"ELF .got.plt has {slots - (ulong)occupied.Count} unresolved slots, expected {hiddenCount} hidden imports."
            );
        }

        Dictionary<ulong, Features> candidates = [];
        for (ulong slot = 0; slot < slots; slot++)
        {
            token.ThrowIfCancellationRequested();
            ulong got = firstSlot + slot * 8;
            if (!occupied.Contains(got))
            {
                candidates.Add(plt.Address + 32 + slot * 16, new(got));
            }
        }
        Dictionary<ulong, Features> targets = new(candidates);
        ScanExecutable(
            image,
            layout,
            (position, pc, instruction, segmentEnd) =>
            {
                uint register = instruction & 31;
                if (register is not (16 or 17) || (instruction & 0x9F000000) != 0x90000000 || position > segmentEnd - 12)
                {
                    return;
                }
                uint add = image.ReadUInt32(position + 4);
                if (
                    (add & 0xFFC003FF) == (0x91000000 | (register << 5) | register)
                    && image.ReadUInt32(position + 8) == (0xD61F0000 | (register << 5))
                )
                {
                    long target = AndroidSymbolSeed.PageAddress(instruction, (long)pc) + ((add >> 10) & 0xFFF);
                    if (target >= 0 && candidates.TryGetValue((ulong)target, out Features? features))
                    {
                        targets[pc] = features;
                    }
                }
            },
            token
        );

        ScanExecutable(
            image,
            layout,
            (position, pc, instruction, _) =>
            {
                if ((instruction & 0xFC000000) != 0x94000000)
                {
                    return;
                }
                long target = (long)pc + ((int)(instruction << 6) >> 4);
                if (target < 0 || !targets.TryGetValue((ulong)target, out Features? features))
                {
                    return;
                }
                features.Calls++;
                for (int back = 1; back <= 5; back++)
                {
                    if (GetWord(position - back * 4) is 0x2A1F03E1 or 0xAA1F03E1)
                    {
                        features.ZeroArg++;
                        break;
                    }
                }
                uint next = GetWord(position + 4);
                if (IsCompareBranch(next, false, 0))
                {
                    features.W0Branch++;
                }
                if (IsCompareBranch(next, true, 0) || (MovesX0(next) && IsCompareBranch(GetWord(position + 8), true, next & 31)))
                {
                    for (int back = 1; back <= 4; back++)
                    {
                        uint previous = GetWord(position - back * 4);
                        if ((previous & 31) == 1 && (previous & 0x7F800000) is 0x52800000 or 0x12800000 or 0x32000000)
                        {
                            features.PointerBranch++;
                            break;
                        }
                    }
                }
                for (int forward = 1; forward <= 3; forward++)
                {
                    uint following = GetWord(position + forward * 4);
                    if (MovesX0(following) && (following & 31) == 2)
                    {
                        features.MoveX2++;
                        break;
                    }
                }
            },
            token
        );

        List<Features> unclassified = [.. candidates.Values];
        List<(ulong Target, string Name)> result = [];
        Take("memset", static features => features.Calls != 0 && (long)features.ZeroArg * 2 > features.Calls);
        Take("strcmp", static features => features.Calls != 0 && (long)features.W0Branch * 2 > features.Calls);
        Take("strchr", static features => features.Calls != 0 && features.PointerBranch == features.Calls);
        Take("strlen", static features => features.MoveX2 != 0);
        Take("strcpy", static features => features.Calls != 0);
        result.Sort(static (left, right) => left.Target.CompareTo(right.Target));
        return result;

        uint GetWord(long position) => position >= 0 && position <= image.Length - 4 ? image.ReadUInt32(position) : 0;

        void Take(string name, Predicate<Features> predicate)
        {
            int index = unclassified.FindIndex(predicate);
            if (index < 0 || unclassified.FindIndex(index + 1, predicate) >= 0)
            {
                throw new InvalidDataException($"ELF hidden PLT import '{name}' cannot be resolved uniquely.");
            }
            result.Add((unclassified[index].Target, name));
            unclassified.RemoveAt(index);
        }
    }

    private static void ScanExecutable(BinaryData image, ElfOutputLayout layout, Action<long, ulong, uint, long> visit, CancellationToken token)
    {
        const int blockSize = 64 * 1024;
        byte[] buffer = ArrayPool<byte>.Shared.Rent(blockSize);
        try
        {
            foreach (ElfLoadSegment segment in layout.Segments)
            {
                if ((segment.Flags & 1) == 0)
                {
                    continue;
                }
                long end = segment.FileOffset + segment.FileSize;
                for (long position = segment.FileOffset; position < end; position += blockSize)
                {
                    token.ThrowIfCancellationRequested();
                    Span<byte> block = buffer.AsSpan(0, (int)Math.Min(blockSize, end - position));
                    image.ReadExactly(position, block);
                    ulong pc = segment.Address + (ulong)(position - segment.FileOffset);
                    for (int offset = 0; offset <= block.Length - 4; offset += 4)
                    {
                        visit(position + offset, pc + (uint)offset, Endian.ReadUInt32(block[offset..]), end);
                    }
                }
            }
        }
        finally
        {
            ArrayPool<byte>.Shared.Return(buffer, clearArray: true);
        }
    }

    private static bool IsCompareBranch(uint word, bool is64, uint register) =>
        (word & 0x7E00001F) == (0x34000000 | register) && ((word >> 31) != 0) == is64;

    private static bool MovesX0(uint word) => (word & 0xFFFF_FFE0) == 0xAA0003E0;

    private sealed class Features(ulong target)
    {
        internal ulong Target { get; } = target;
        internal int Calls { get; set; }
        internal int ZeroArg { get; set; }
        internal int W0Branch { get; set; }
        internal int PointerBranch { get; set; }
        internal int MoveX2 { get; set; }
    }
}
