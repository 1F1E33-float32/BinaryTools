using BinaryTools.IO;

namespace BinaryTools.Senbei;

internal static class ElfIntegrityReader
{
    internal static BinaryIntegrityReport Check(BinaryData data, CancellationToken token)
    {
        ElfInspection elf;
        try
        {
            elf = ElfInspector.Inspect(data, token);
        }
        catch (Exception error) when (error is InvalidDataException or NotSupportedException)
        {
            return new([new(BinaryFindingSeverity.Fatal, error.Message)]);
        }
        List<BinaryFinding> findings = [];
        if (elf.LoadSegments.Count == 0)
        {
            findings.Add(new(BinaryFindingSeverity.Fatal, "ELF has no PT_LOAD segment."));
        }
        if (elf.Sections.Any(static section => section.Type == 0x80000000))
        {
            findings.Add(new(BinaryFindingSeverity.Fatal, "ELF still contains the private loader section."));
        }

        Dictionary<string, ElfSection> sections = new(StringComparer.Ordinal);
        foreach (ElfSection section in elf.Sections)
        {
            token.ThrowIfCancellationRequested();
            if (section.Name.Length != 0 && !sections.TryAdd(section.Name, section))
            {
                Warn($"ELF contains more than one '{section.Name}' section.");
            }
            if (
                section.Size != 0
                && section.Address != 0
                && section.Type != 8
                && !elf.LoadSegments.Any(segment => Mapped(segment, section.Address, (ulong)section.Size, backed: true))
            )
            {
                Warn($"ELF section '{section.Name}' is outside the file-backed load segments.");
            }
        }
        if (elf.EntryPoint != 0 && !Executable(elf.EntryPoint))
        {
            Warn($"ELF entry point 0x{elf.EntryPoint:X} is outside executable load segments.");
        }

        Dictionary<ulong, ulong> tags = [];
        if (Find(".dynamic") is BinaryData dynamic)
        {
            bool terminated = false;
            for (long row = 0; row + 16 <= dynamic.Length && row < 65536; row += 16)
            {
                token.ThrowIfCancellationRequested();
                ulong tag = dynamic.ReadUInt64(row);
                if (tag == 0)
                {
                    terminated = true;
                    break;
                }
                if (tag != 1 && !tags.TryAdd(tag, dynamic.ReadUInt64(row + 8)))
                {
                    Warn($"ELF .dynamic repeats tag 0x{tag:X}.");
                }
            }
            if (!terminated)
            {
                Warn("ELF .dynamic has no DT_NULL terminator within its walk limit.");
            }
        }
        CheckTag(".dynsym", 6, null);
        CheckTag(".dynstr", 5, 10);
        CheckTag(".rela.dyn", 7, 8);
        CheckTag(".rela.plt", 23, 2);
        CheckTag(".gnu.version", 0x6FFFFFF0, null);
        CheckTag(".gnu.version_r", 0x6FFFFFFE, null);
        CheckTag(".hash", 4, null);
        CheckTag(".gnu.hash", 0x6FFFFEF5, null);
        CheckTag(".init_array", 25, 27);
        CheckTag(".fini_array", 26, 28);

        long symbols = 0;
        if (Find(".dynsym") is BinaryData sym)
        {
            const int symbolSize = ElfSymbolTables.EntrySize;
            if (sym.Length % symbolSize != 0 || sym.Length < symbolSize)
            {
                Warn("ELF .dynsym has an invalid size.");
            }
            symbols = sym.Length / symbolSize;
            if (Find(".dynstr") is BinaryData strings)
            {
                for (long index = 0; index < Math.Min(symbols, 1_000_000) && findings.Count < 64; index++)
                {
                    token.ThrowIfCancellationRequested();
                    uint name = sym.ReadUInt32(index * symbolSize);
                    if (name >= strings.Length)
                    {
                        Warn($"ELF dynamic symbol {index} name exceeds .dynstr.");
                    }
                }
            }
        }
        if (Find(".gnu.version") is BinaryData versions && versions.Length != symbols * 2)
        {
            Warn("ELF .gnu.version count differs from .dynsym.");
        }
        CheckRelocations(".rela.dyn", false);
        CheckRelocations(".rela.plt", true);
        if (
            Find(".hash") is BinaryData sysv
            && (sysv.Length < 8 || sysv.ReadUInt32(0) == 0 || sysv.ReadUInt32(4) != symbols || 8 + (sysv.ReadUInt32(0) + symbols) * 4 > sysv.Length)
        )
        {
            Warn("ELF SysV hash dimensions disagree with the dynamic symbol table.");
        }
        if (Find(".gnu.hash") is BinaryData gnu)
        {
            if (
                gnu.Length < 16
                || gnu.ReadUInt32(0) == 0
                || gnu.ReadUInt32(4) > symbols
                || gnu.ReadUInt32(8) == 0
                || gnu.ReadUInt32(12) >= 64
                || 16 + gnu.ReadUInt32(8) * 8L + (gnu.ReadUInt32(0) + symbols - gnu.ReadUInt32(4)) * 4 > gnu.Length
            )
            {
                Warn("ELF GNU hash dimensions disagree with the dynamic symbol table.");
            }
        }
        CheckArray(".init_array");
        CheckArray(".fini_array");
        return new(findings.AsReadOnly());

        BinaryData? Find(string name)
        {
            return sections.TryGetValue(name, out ElfSection? section) && section.Type != 8 ? data.Slice(section.FileOffset, section.Size) : null;
        }

        void CheckTag(string name, ulong addressTag, ulong? lengthTag)
        {
            if (!sections.TryGetValue(name, out ElfSection? section))
            {
                if (tags.ContainsKey(addressTag))
                {
                    Warn($"ELF .dynamic references missing section '{name}'.");
                }
                return;
            }
            if (tags.TryGetValue(addressTag, out ulong address) && address != section.Address)
            {
                Warn($"ELF .dynamic address 0x{address:X} for '{name}' differs from its section header.");
            }
            if (lengthTag is ulong sizeTag && tags.TryGetValue(sizeTag, out ulong length) && length != (ulong)section.Size)
            {
                Warn($"ELF .dynamic size 0x{length:X} for '{name}' differs from its section header.");
            }
        }

        void CheckRelocations(string name, bool plt)
        {
            if (Find(name) is not BinaryData relocs)
            {
                return;
            }
            const int entrySize = ElfRelocations.EntrySize;
            if (relocs.Length % entrySize != 0)
            {
                Warn($"ELF '{name}' has incomplete relocation entries.");
            }
            ulong relative = !plt && tags.TryGetValue(0x6FFFFFF9, out ulong count) ? count : 0;
            if (relative > (ulong)(relocs.Length / entrySize))
            {
                Warn($"ELF relative relocation count exceeds '{name}'.");
            }
            ulong previous = 0;
            for (long row = 0; row + entrySize <= relocs.Length && row < 24_000_000 && findings.Count < 64; row += entrySize)
            {
                token.ThrowIfCancellationRequested();
                ulong address = relocs.ReadUInt64(row);
                uint type = relocs.ReadUInt32(row + 8);
                uint symbol = relocs.ReadUInt32(row + 12);
                bool known = plt
                    ? type is ElfRelocations.JumpSlot or ElfRelocations.Relative
                    : type is ElfRelocations.Absolute or ElfRelocations.GlobalData or ElfRelocations.Relative;
                if (!known || symbol >= symbols || !elf.LoadSegments.Any(segment => Mapped(segment, address, 8, backed: false)))
                {
                    Warn($"ELF '{name}' record {row / entrySize} has an invalid type, symbol or target.");
                }
                if ((ulong)(row / entrySize) < relative && (type != ElfRelocations.Relative || symbol != 0))
                {
                    Warn($"ELF '{name}' record {row / entrySize} does not belong in the relative relocation prefix.");
                }
                if (plt && row != 0 && address <= previous)
                {
                    Warn($"ELF '{name}' has duplicate or unordered PLT targets.");
                }
                previous = address;
            }
        }

        void CheckArray(string name)
        {
            if (Find(name) is not BinaryData array)
            {
                return;
            }
            if (array.Length % 8 != 0)
            {
                Warn($"ELF '{name}' has an incomplete callback address.");
            }
            for (long row = 0; row + 8 <= array.Length && row < 32768 && findings.Count < 64; row += 8)
            {
                token.ThrowIfCancellationRequested();
                ulong address = array.ReadUInt64(row);
                if (address != 0 && address != ulong.MaxValue && !Executable(address))
                {
                    Warn($"ELF '{name}' callback at 0x{address:X} is outside executable load segments.");
                }
            }
        }

        bool Executable(ulong address) => elf.LoadSegments.Any(segment => (segment.Flags & 1) != 0 && Mapped(segment, address, 4, backed: true));

        void Warn(string message)
        {
            if (findings.Count < 64)
            {
                findings.Add(new(BinaryFindingSeverity.Warning, message));
            }
        }
    }

    private static bool Mapped(ElfLoadSegment segment, ulong address, ulong length, bool backed)
    {
        ulong size = backed ? (ulong)segment.FileSize : segment.MemorySize;
        return address >= segment.Address && length <= size && address - segment.Address <= size - length;
    }
}
