using BinaryTools.IO;
using static BinaryTools.ACEAndroid.Arm64Instructions;

namespace BinaryTools.ACEAndroid;

internal sealed class ElfHookRestorer(ElfImage image, ElfImage loader, CancellationToken token)
{
    internal (IReadOnlyList<string> Restored, IReadOnlyList<string> Warnings) Restore(Stream output)
    {
        IReadOnlyList<(long Offset, long Size)> ranges = image.AppendedRanges();
        ElfSegment[] segments =
        [
            .. image.Segments.Where(s =>
                s.Type == 1
                && (s.Flags & 1) != 0
                && ranges.Any(r => (long)s.Offset >= r.Offset && s.FileSize <= (ulong)(r.Offset + r.Size - (long)s.Offset))
            ),
        ];
        List<string> restored = [];
        List<string> warnings = [];
        List<ElfSymbol> symbols = image.Symbols();
        List<ElfRelocation> relocations = image.Relocations();
        ulong? pfnGot = Got("g_tprt_pfn_array");
        ulong? oriGot = Got("g_tprt_ori_array");
        List<ElfSymbol> loaderSymbols = loader.Symbols();
        ElfSymbol? pfn = loaderSymbols.FirstOrDefault(s => s.Name == "g_tprt_pfn_array" && s.Section != 0);
        ElfSymbol? ori = loaderSymbols.FirstOrDefault(s => s.Name == "g_tprt_ori_array" && s.Section != 0);
        if (pfnGot is null || oriGot is null || pfn is null || ori is null || segments.Length == 0)
        {
            return (restored, warnings);
        }
        Dictionary<ulong, ulong> cells = Cells(relocations);
        Dictionary<ulong, ulong> loaderCells = Cells(loader.Relocations());
        long pfnEntry = loader.Map(loader.RequireDynamic(6), (ulong)(pfn.Index + 1) * 24) + (pfn.Index * 24L);
        ulong pfnSize = loader.Data.ReadUInt64(pfnEntry + 16);
        HashSet<ulong> seen = [];
        List<(long Offset, byte[] Bytes)> patches = [];
        foreach (ElfSymbol symbol in symbols.Where(s => ElfImage.IsExport(s) && (s.Info & 15) == 2).OrderBy(s => s.Address))
        {
            token.ThrowIfCancellationRequested();
            ulong entry = symbol.Address;
            if (
                !seen.Add(entry)
                || Trampoline(image, entry) is not ulong stub
                || !segments.Any(s => stub >= s.Address && stub - s.Address <= s.FileSize && 12 <= s.FileSize - (stub - s.Address))
            )
            {
                continue;
            }
            ulong? slot = Dispatch(stub, pfnGot.Value);
            if (slot is null || slot.Value * 8 >= pfnSize)
            {
                warnings.Add($"ACE hook '{symbol.Name}' at 0x{entry:X} has an invalid dispatch slot.");
                continue;
            }
            ulong handler = Cell(loader, loaderCells, pfn.Address + (slot.Value * 8)) ?? 0;
            ulong? index = OriginalIndex(handler, loaderCells, ori.Address);
            ulong? resume = index is ulong selected && Installer(segments, oriGot.Value, selected) is ulong cell ? Cell(image, cells, cell) : null;
            resume ??= FindResume(segments, entry);
            if (resume is null)
            {
                warnings.Add($"ACE hook '{symbol.Name}' at 0x{entry:X} has no saved entry.");
                continue;
            }
            try
            {
                byte[] bytes = BuildPatch(entry, resume.Value);
                patches.Add((image.Map(entry, (ulong)bytes.Length), bytes));
                restored.Add(symbol.Name);
            }
            catch (InvalidDataException ex)
            {
                warnings.Add($"ACE hook '{symbol.Name}' at 0x{entry:X}: {ex.Message}");
            }
        }
        foreach ((long offset, byte[] bytes) in patches)
        {
            token.ThrowIfCancellationRequested();
            output.Position = offset;
            output.Write(bytes);
        }
        return (restored, warnings);

        ulong? Got(string name) =>
            relocations.FirstOrDefault(r => r.Type == 1025 && symbols.Any(s => s.Index == r.Symbol && s.Name == name))?.Address;
    }

    private static Dictionary<ulong, ulong> Cells(IEnumerable<ElfRelocation> relocations)
    {
        Dictionary<ulong, ulong> result = [];
        foreach (ElfRelocation relocation in relocations.Where(r => r.Type == 1027 && r.Addend >= 0))
        {
            result[relocation.Address] = (ulong)relocation.Addend;
        }
        return result;
    }

    private static ulong? Cell(ElfImage source, Dictionary<ulong, ulong> cells, ulong address) =>
        cells.TryGetValue(address, out ulong value) ? value
        : source.TryMap(address, 8, out long offset) ? source.Data.ReadUInt64(offset)
        : null;

    private static uint? Word(ElfImage source, ulong address) => source.TryMap(address, 4, out long offset) ? source.Data.ReadUInt32(offset) : null;

    private static ulong? Trampoline(ElfImage source, ulong address)
    {
        if (
            Word(source, address) is uint a
            && Word(source, address + 4) is uint b
            && Word(source, address + 8) is uint c
            && Adrp(a, address) is (int register, ulong page)
            && Add(b) is (int rd, int rn, ulong offset)
            && rd == register
            && rn == register
            && Br(c) == register
        )
        {
            return page + offset;
        }
        return null;
    }

    private ulong? Dispatch(ulong address, ulong got)
    {
        if (
            Word(image, address) is uint a
            && Word(image, address + 4) is uint b
            && Word(image, address + 8) is uint c
            && Word(image, address + 12) is uint d
            && Adrp(a, address) is (int register, ulong page)
            && Load(b) is (int rd, int rn, ulong offset)
            && rd == register
            && rn == register
            && page + offset == got
            && Load(c) is (int target, int source, ulong slot)
            && source == register
            && Br(d) == target
        )
        {
            return slot / 8;
        }
        return null;
    }

    private ulong? OriginalIndex(ulong handler, Dictionary<ulong, ulong> cells, ulong array)
    {
        for (int hop = 0; hop < 4 && handler != 0; hop++)
        {
            if (Word(loader, handler) is uint first && Branch(first, handler) is (false, ulong branch))
            {
                handler = branch;
                continue;
            }
            for (uint i = 0; i < 0x60; i++)
            {
                token.ThrowIfCancellationRequested();
                ulong pc = handler + (i * 4);
                if (Word(loader, pc) is not uint word || Adrp(word, pc) is not (int register, ulong page))
                {
                    continue;
                }
                for (uint j = i + 1; j < Math.Min(i + 5, 0x60); j++)
                {
                    if (
                        Word(loader, handler + (j * 4)) is not uint load
                        || Load(load) is not (int rd, int rn, ulong offset)
                        || rd != register
                        || rn != register
                        || Cell(loader, cells, page + offset) != array
                    )
                    {
                        continue;
                    }
                    for (uint k = j + 1; k < Math.Min(j + 5, 0x60); k++)
                    {
                        if (Word(loader, handler + (k * 4)) is uint dispatch && Load(dispatch) is (_, int source, ulong slot) && source == register)
                        {
                            return slot / 8;
                        }
                    }
                }
            }
            return null;
        }
        return null;
    }

    private ulong? Installer(ElfSegment[] segments, ulong got, ulong index)
    {
        foreach (ElfSegment segment in segments)
        {
            (int Kind, ulong Value)[] registers = new (int, ulong)[32];
            for (ulong at = 0; at + 4 <= segment.FileSize; at += 4)
            {
                token.ThrowIfCancellationRequested();
                ulong pc = segment.Address + at;
                uint word = image.Data.ReadUInt32(ElfImage.Offset(segment.Offset + at));
                if (Adrp(word, pc) is (int register, ulong page))
                {
                    registers[register] = (1, page);
                }
                else if (Add(word) is (int rd, int rn, ulong immediate))
                {
                    registers[rd] = registers[rn].Kind == 1 ? (1, registers[rn].Value + immediate) : default;
                }
                else if (Load(word) is (int target, int source, ulong offset))
                {
                    ulong address = registers[source].Value + offset;
                    registers[target] = registers[source].Kind == 1 ? (address == got ? 3 : 2, address) : default;
                }
                else if ((word & 0xffc00000) is 0xa9000000 or 0xf9000000)
                {
                    int basis = (int)((word >> 5) & 31);
                    if (registers[basis].Kind != 3)
                    {
                        continue;
                    }
                    int first = (int)(word & 31);
                    bool pair = (word & 0xffc00000) == 0xa9000000;
                    long displacement = pair ? Sign((word >> 15) & 127, 7) * 8 : ((word >> 10) & 0xfff) * 8;
                    if (displacement >= 0 && (ulong)displacement == index * 8 && registers[first].Kind == 2)
                    {
                        return registers[first].Value;
                    }
                    int second = (int)((word >> 10) & 31);
                    if (pair && displacement >= 0 && (ulong)displacement + 8 == index * 8 && registers[second].Kind == 2)
                    {
                        return registers[second].Value;
                    }
                }
                else if (Branch(word, pc) is (bool link, _))
                {
                    Array.Clear(registers, 0, link ? 19 : 32);
                }
                else if ((word & 0xfffffc1f) == 0xd65f0000)
                {
                    Array.Clear(registers);
                }
                else if (WrittenRegister(word) is int written)
                {
                    registers[written] = default;
                }
            }
        }
        return null;
    }

    private ulong? Terminating(ulong address)
    {
        if (Word(image, address) is uint word && Branch(word, address) is (false, ulong target))
        {
            return target;
        }
        return Trampoline(image, address);
    }

    private ulong? FindResume(ElfSegment[] segments, ulong entry)
    {
        foreach (ElfSegment segment in segments)
        {
            ulong block = segment.Address;
            for (ulong at = 0; at + 4 <= segment.FileSize; at += 4)
            {
                token.ThrowIfCancellationRequested();
                ulong pc = segment.Address + at;
                uint word = image.Data.ReadUInt32(ElfImage.Offset(segment.Offset + at));
                if ((word & 0xfffffc1f) == 0xd65f0000)
                {
                    block = pc + 4;
                }
                else if (
                    Terminating(pc) is ulong target
                    && target >= entry + 12
                    && target <= entry + 64
                    && (target - entry) % 4 == 0
                    && pc - block == target - entry
                )
                {
                    return block;
                }
            }
        }
        return null;
    }

    private byte[] BuildPatch(ulong entry, ulong resume)
    {
        for (int count = 0; count < 0x20; count++)
        {
            if (
                Terminating(resume + (ulong)(count * 4)) is not ulong target
                || target < entry + 12
                || target > entry + 64
                || (target - entry) % 4 != 0
            )
            {
                continue;
            }
            if ((ulong)(count * 4) != target - entry)
            {
                throw new InvalidDataException($"Saved entry 0x{resume:X} has inconsistent instruction and overwrite lengths.");
            }
            byte[] bytes = new byte[count * 4];
            for (int i = 0; i < count; i++)
            {
                ulong oldPc = resume + (ulong)(i * 4);
                uint original = image.Data.ReadUInt32(image.Map(oldPc, 4));
                uint relocated =
                    Relocate(original, oldPc, entry + (ulong)(i * 4))
                    ?? throw new InvalidDataException($"Instruction 0x{original:X8} at 0x{oldPc:X} cannot be relocated.");
                Endian.WriteUInt32(bytes.AsSpan(i * 4, 4), relocated);
            }
            return bytes;
        }
        throw new InvalidDataException($"Saved entry 0x{resume:X} has no branch back to 0x{entry:X}.");
    }
}
