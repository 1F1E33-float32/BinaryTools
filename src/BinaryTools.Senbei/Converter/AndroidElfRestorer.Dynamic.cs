using System.Text;
using BinaryTools.IO;

namespace BinaryTools.Senbei;

public static partial class AndroidElfRestorer
{
    private const int SymbolSize = ElfSymbolTables.EntrySize;

    private static long RebuildDynamic(
        BinaryData protectedImage,
        Stream output,
        Recovery recovery,
        long limit,
        Action<StageProgress>? progress,
        CancellationToken token
    )
    {
        const string stage = "Rebuild Senbei ELF dynamic tables";
        using ProgressScope stageScope = ProgressTracker.Begin(stage, progress);
        ElfOutputLayout layout = recovery.Layout;
        Dictionary<string, int> indices = new(StringComparer.Ordinal);
        string[] tableNames = [".dynsym", ".gnu.version", ".gnu.version_r", ".gnu.hash", ".hash", ".dynstr", ".rela.dyn", ".rela.plt"];
        HashSet<string> supported = new(tableNames, StringComparer.Ordinal) { ".dynamic", ".got.plt", ".plt", ".init_array", ".fini_array" };
        for (int index = 0; index < layout.Sections.Length; index++)
        {
            string name = layout.Sections[index].Name;
            if (supported.Contains(name) && !indices.TryAdd(name, index))
            {
                throw new InvalidDataException($"ELF has multiple '{name}' sections.");
            }
        }

        byte[] auxiliaryBytes = recovery.Decoder.Decode(recovery.Auxiliary, limit);
        AndroidAuxiliaryImage auxiliary = AndroidAuxiliaryImage.Read(BinaryData.FromBytes(auxiliaryBytes));
        ReadOnlySpan<byte> patch = recovery.Artifacts.Direct.TryGetValue(0x9E, out BinaryData? patchData)
            ? ReadTable(patchData, "0x9E", limit)
            : recovery.Artifacts.RequireModule(0x9E).Image.Span;
        uint? seed = recovery.Artifacts.Modules.TryGetValue(0x96, out AndroidModule? module)
            ? AndroidSymbolSeed.Read(module.Image.Span, token)
            : null;

        using BinarySourceReader reader = new(output, leaveOpen: true);
        BinaryData primary = reader.Data;
        ElfOutputLayout.Section dynsym = Find(".dynsym");
        ElfOutputLayout.Section versym = Find(".gnu.version");
        ElfOutputLayout.Section dynamic = Find(".dynamic");
        ElfOutputLayout.Section got = Find(".got.plt");
        if (
            dynsym.EntrySize != SymbolSize
            || dynsym.Size < SymbolSize
            || dynsym.Size % SymbolSize != 0
            || versym.Size != dynsym.Size / SymbolSize * 2
            || got.Size < 24
            || (got.Size & 7) != 0
        )
        {
            throw new InvalidDataException("ELF dynamic symbol, version or PLT slot table has invalid entry sizes.");
        }
        byte[] oldSymbols = ReadTable(Range(dynsym), dynsym.Name, limit);
        byte[] oldStrings = ReadTable(Range(Find(".dynstr")), ".dynstr", limit);
        int originalCount = oldSymbols.Length / SymbolSize;
        int lastPatched = ElfSymbolTables.RestoreHidden(oldSymbols, oldStrings, patch, token);
        int baseCount = GetSymbolCount(oldSymbols, oldStrings, lastPatched, token);
        int auxCount = (int)(auxiliary.Symbols.Length / SymbolSize);
        int appendedCount = auxCount - 1;
        byte[] symbols = ElfSymbolTables.Allocate(((long)baseCount + appendedCount) * SymbolSize, limit, ".dynsym");
        byte[] strings = ElfSymbolTables.Allocate(oldStrings.Length + auxiliary.Strings.Length, limit, ".dynstr");
        byte[] versions = ElfSymbolTables.Allocate(((long)baseCount + appendedCount) * 2, limit, ".gnu.version");
        oldSymbols.AsSpan(0, baseCount * SymbolSize).CopyTo(symbols);
        oldStrings.CopyTo(strings, 0);
        auxiliary.Strings.ReadExactly(0, strings.AsSpan(oldStrings.Length));
        primary.ReadExactly(versym.Offset, versions.AsSpan(0, baseCount * 2));
        Span<byte> record = stackalloc byte[SymbolSize];
        for (int index = 1; index < auxCount; index++)
        {
            token.ThrowIfCancellationRequested();
            auxiliary.Symbols.ReadExactly(index * (long)SymbolSize, record);
            uint name = Endian.ReadUInt32(record);
            _ = ElfSymbolTables.ReadName(strings.AsSpan(oldStrings.Length), name);
            if (Endian.ReadUInt16(record[6..]) != 0)
            {
                throw new InvalidDataException($"ELF auxiliary symbol {index} is unexpectedly defined.");
            }
            int target = baseCount - 1 + index;
            Endian.WriteUInt32(record, (uint)oldStrings.Length + name);
            record.CopyTo(symbols.AsSpan(target * SymbolSize));
            Endian.WriteUInt16(versions.AsSpan(target * 2), 1);
        }

        uint[] dynamicKinds = [ElfRelocations.Relative, ElfRelocations.GlobalData, ElfRelocations.Absolute];
        List<ElfRelocations.Relocation> dynRelocs = [];
        List<ElfRelocations.Relocation> pltRelocs = [];
        List<ElfRelocations.Relocation> auxiliaryPlt = [];
        ElfRelocations.Add(dynRelocs, Relocations(".rela.dyn"), dynamicKinds, originalCount, baseCount, originalCount, null, ".rela.dyn", token);
        ElfRelocations.Add(
            pltRelocs,
            Relocations(".rela.plt"),
            [ElfRelocations.JumpSlot],
            originalCount,
            baseCount,
            originalCount,
            null,
            ".rela.plt",
            token
        );
        ConstructorProfile? constructors = recovery.Artifacts.Modules.TryGetValue(0x98, out AndroidModule? callbacks)
            ? ReadConstructors(callbacks, protectedImage, primary, layout, Find(".init_array"), Find(".fini_array"), dynRelocs, token)
            : null;
        ElfRelocations.Add(dynRelocs, auxiliary.Relocations, dynamicKinds, auxCount, baseCount, 0, seed, "auxiliary RELA", token);
        ElfRelocations.Add(
            auxiliaryPlt,
            auxiliary.PltRelocations,
            [ElfRelocations.Relative, ElfRelocations.JumpSlot],
            auxCount,
            baseCount,
            0,
            seed,
            "auxiliary PLT",
            token
        );
        ulong firstSlot = checked(got.Address + 24);
        ulong endSlot = checked(got.Address + (ulong)got.Size);
        foreach (ElfRelocations.Relocation relocation in pltRelocs)
        {
            if (relocation.Target < firstSlot || relocation.Target >= endSlot)
            {
                throw new InvalidDataException($"ELF PLT relocation at 0x{relocation.Target:X} is outside .got.plt.");
            }
        }
        foreach (ElfRelocations.Relocation relocation in auxiliaryPlt)
        {
            token.ThrowIfCancellationRequested();
            if (relocation.Target >= firstSlot && relocation.Target < endSlot)
            {
                pltRelocs.Add(relocation);
            }
            else if (dynamicKinds.Contains(relocation.Kind))
            {
                dynRelocs.Add(relocation);
            }
            else
            {
                throw new InvalidDataException($"ELF auxiliary PLT relocation at 0x{relocation.Target:X} is outside .got.plt.");
            }
        }
        if (pltRelocs.Count != (got.Size - 24) / 8)
        {
            IReadOnlyList<(ulong Target, string Name)> imports = AndroidPltImports.Find(
                primary,
                layout,
                Find(".plt"),
                firstSlot,
                endSlot,
                pltRelocs,
                token
            );
            AppendImports(imports, ref symbols, ref strings, ref versions, pltRelocs, limit, token);
        }
        pltRelocs.Sort(static (left, right) => left.Target.CompareTo(right.Target));
        for (int slot = 0; slot < pltRelocs.Count; slot++)
        {
            if (pltRelocs[slot].Target != firstSlot + (ulong)slot * 8)
            {
                throw new InvalidDataException($"ELF PLT relocation {slot} is duplicated or at the wrong target.");
            }
        }

        ElfRelocations.ConvertLocal(dynRelocs, symbols, token);
        ElfRelocations.Relocation[] sorted =
        [
            .. dynRelocs.OrderBy(static relocation => relocation.Kind != ElfRelocations.Relative).ThenBy(static relocation => relocation.Target),
        ];
        int relativeCount = sorted.Count(static relocation => relocation.Kind == ElfRelocations.Relative);
        if (constructors is not null)
        {
            WriteConstructors(output, layout, indices[".init_array"], indices[".fini_array"], constructors, sorted, token);
        }
        List<ElfTablePlacement.Table> tables =
        [
            new(".dynsym", symbols, 8),
            new(".gnu.version", versions, 2),
            new(".gnu.version_r", ReadTable(Range(Find(".gnu.version_r")), ".gnu.version_r", limit), 4),
        ];
        if (symbols.Length < 2 * SymbolSize || (!indices.ContainsKey(".gnu.hash") && !indices.ContainsKey(".hash")))
        {
            throw new InvalidDataException("ELF symbol hashing requires a hash section and at least one named symbol.");
        }
        if (indices.ContainsKey(".gnu.hash"))
        {
            tables.Add(new(".gnu.hash", ElfSymbolTables.BuildGnuHash(symbols, strings, limit, token), 8));
        }
        if (indices.ContainsKey(".hash"))
        {
            tables.Add(new(".hash", ElfSymbolTables.BuildSysvHash(symbols, strings, limit, token), 4));
        }
        tables.Add(new(".dynstr", strings, 1));
        tables.Add(new(".rela.dyn", ElfRelocations.Encode(sorted, ".rela.dyn", limit, token), 8));
        tables.Add(new(".rela.plt", ElfRelocations.Encode(pltRelocs, ".rela.plt", limit, token), 8));

        long end = ElfTablePlacement.Write(output, layout, tables, indices, dynsym.Offset, limit, token);
        Dictionary<ulong, ulong> tags = new()
        {
            [2] = (ulong)Find(".rela.plt").Size,
            [5] = Find(".dynstr").Address,
            [6] = Find(".dynsym").Address,
            [7] = Find(".rela.dyn").Address,
            [8] = (ulong)Find(".rela.dyn").Size,
            [10] = (ulong)strings.Length,
            [23] = Find(".rela.plt").Address,
            [0x6FFFFFF0] = Find(".gnu.version").Address,
            [0x6FFFFFFE] = Find(".gnu.version_r").Address,
        };
        if (indices.ContainsKey(".gnu.hash"))
        {
            tags.Add(0x6FFFFEF5, Find(".gnu.hash").Address);
        }
        if (indices.ContainsKey(".hash"))
        {
            tags.Add(4, Find(".hash").Address);
        }
        if (constructors is not null)
        {
            tags.Add(27, (ulong)Find(".init_array").Size);
            tags.Add(28, (ulong)Find(".fini_array").Size);
        }
        PatchDynamic(output, dynamic, tags, relativeCount, token);
        stageScope.Complete();
        return end;

        ElfOutputLayout.Section Find(string name) =>
            indices.TryGetValue(name, out int index) ? layout.Sections[index] : throw new InvalidDataException($"ELF is missing '{name}'.");

        BinaryData Range(ElfOutputLayout.Section section) => primary.Slice(section.Offset, section.Size);

        BinaryData Relocations(string name)
        {
            ElfOutputLayout.Section section = Find(name);
            if (section.EntrySize != ElfRelocations.EntrySize)
            {
                throw new InvalidDataException($"ELF '{name}' has an invalid relocation entry size.");
            }
            return Range(section);
        }
    }

    private static void AppendImports(
        IReadOnlyList<(ulong Target, string Name)> imports,
        ref byte[] symbols,
        ref byte[] strings,
        ref byte[] versions,
        List<ElfRelocations.Relocation> relocations,
        long limit,
        CancellationToken token
    )
    {
        int stringOffset = strings.Length;
        int symbolIndex = symbols.Length / SymbolSize;
        byte[] allSymbols = ElfSymbolTables.Allocate(symbols.Length + imports.Count * (long)SymbolSize, limit, ".dynsym");
        byte[] allStrings = ElfSymbolTables.Allocate(strings.Length + imports.Sum(static item => item.Name.Length + 1L), limit, ".dynstr");
        byte[] allVersions = ElfSymbolTables.Allocate(versions.Length + imports.Count * 2L, limit, ".gnu.version");
        symbols.CopyTo(allSymbols, 0);
        strings.CopyTo(allStrings, 0);
        versions.CopyTo(allVersions, 0);
        foreach ((ulong target, string name) in imports)
        {
            token.ThrowIfCancellationRequested();
            byte[] encoded = Encoding.ASCII.GetBytes(name);
            for (int offset = 0; offset < symbols.Length; offset += SymbolSize)
            {
                token.ThrowIfCancellationRequested();
                if (ElfSymbolTables.ReadName(strings, Endian.ReadUInt32(symbols.AsSpan(offset))).SequenceEqual(encoded))
                {
                    throw new InvalidDataException($"ELF already has a dynamic symbol for hidden import '{name}'.");
                }
            }
            encoded.CopyTo(allStrings, stringOffset);
            Span<byte> symbol = allSymbols.AsSpan(symbolIndex * SymbolSize, SymbolSize);
            Endian.WriteUInt32(symbol, (uint)stringOffset);
            symbol[4] = 0x12;
            Endian.WriteUInt16(allVersions.AsSpan(symbolIndex * 2), 1);
            relocations.Add(new(target, ElfRelocations.JumpSlot, (uint)symbolIndex, 0));
            symbolIndex++;
            stringOffset += encoded.Length + 1;
        }
        symbols = allSymbols;
        strings = allStrings;
        versions = allVersions;
    }

    private static int GetSymbolCount(byte[] symbols, byte[] strings, int lastPatch, CancellationToken token)
    {
        int count = symbols.Length / SymbolSize;
        for (int index = lastPatch + 1; index < count; index++)
        {
            token.ThrowIfCancellationRequested();
            ReadOnlySpan<byte> name = ElfSymbolTables.ReadName(strings, Endian.ReadUInt32(symbols.AsSpan(index * SymbolSize)));
            if (!name.SequenceEqual("dlerror"u8) && !name.SequenceEqual("__stack_chk_guard"u8) && !name.SequenceEqual("__stack_chk_fail"u8))
            {
                return count;
            }
        }
        return lastPatch + 1;
    }

    private static void PatchDynamic(
        Stream output,
        ElfOutputLayout.Section section,
        Dictionary<ulong, ulong> tags,
        int relativeCount,
        CancellationToken cancellationToken
    )
    {
        if (section.Size % 16 != 0)
        {
            throw new InvalidDataException("ELF .dynamic section is not entry-aligned.");
        }
        HashSet<ulong> updated = [];
        Span<byte> entry = stackalloc byte[16];
        for (long offset = section.Offset; offset < section.Offset + section.Size; offset += 16)
        {
            cancellationToken.ThrowIfCancellationRequested();
            output.Position = offset;
            output.ReadExactly(entry);
            ulong tag = Endian.ReadUInt64(entry);
            if (tag == 0)
            {
                if (tags.Count != 0)
                {
                    throw new InvalidDataException(
                        $"ELF .dynamic section lacks required tags {string.Join(", ", tags.Keys.Select(static value => $"0x{value:X}"))}."
                    );
                }
                return;
            }
            if (tag == 0x6FFFFFF9)
            {
                Endian.WriteUInt64(entry[8..], (ulong)relativeCount);
            }
            else if (tags.Remove(tag, out ulong value))
            {
                Endian.WriteUInt64(entry[8..], value);
            }
            else
            {
                if (updated.Contains(tag))
                {
                    throw new InvalidDataException($"ELF .dynamic section repeats tag 0x{tag:X}.");
                }
                continue;
            }
            if (!updated.Add(tag))
            {
                throw new InvalidDataException($"ELF .dynamic section repeats tag 0x{tag:X}.");
            }
            output.Position = offset + 8;
            output.Write(entry[8..]);
        }
        throw new InvalidDataException("ELF .dynamic section lacks a DT_NULL terminator.");
    }

    private static byte[] ReadTable(BinaryData data, string label, long limit)
    {
        byte[] bytes = ElfSymbolTables.Allocate(data.Length, limit, label);
        data.ReadExactly(0, bytes);
        return bytes;
    }
}
