using BinaryTools.IO;

namespace BinaryTools.Senbei;

public static partial class AndroidElfRestorer
{
    private static ConstructorProfile ReadConstructors(
        AndroidModule module,
        BinaryData protectedImage,
        BinaryData primary,
        ElfOutputLayout layout,
        ElfOutputLayout.Section init,
        ElfOutputLayout.Section fini,
        IReadOnlyList<ElfRelocations.Relocation> relocations,
        CancellationToken token
    )
    {
        if (init.Size == 0 || init.Size % 8 != 0 || init.Size / 8 > int.MaxValue || fini.Size < 8)
        {
            throw new InvalidDataException("ELF constructor array sizes are invalid.");
        }
        int count = (int)(init.Size / 8);
        IReadOnlyList<ulong> callbacks = AndroidConstructorSelector.FindCallbacks(module, primary, layout, count, token);
        ulong end = checked(init.Address + (ulong)init.Size);
        Dictionary<ulong, ElfRelocations.Relocation> slots = [];
        foreach (ElfRelocations.Relocation relocation in relocations)
        {
            token.ThrowIfCancellationRequested();
            if ((relocation.Target >= init.Address && relocation.Target < end) || relocation.Target == fini.Address)
            {
                if (!slots.TryAdd(relocation.Target, relocation))
                {
                    throw new InvalidDataException($"ELF constructor slot 0x{relocation.Target:X} has multiple relocation records.");
                }
            }
        }
        if (slots.Count != count + 1)
        {
            throw new InvalidDataException("ELF constructor arrays do not have one relocation per slot.");
        }

        int bootstraps = 0;
        List<ulong> addresses = [];
        for (int index = 0; index < count; index++)
        {
            token.ThrowIfCancellationRequested();
            ulong address = ReadSlot(init.Address + (ulong)index * 8);
            if (AndroidConstructorSelector.IsBootstrap(protectedImage, layout, address))
            {
                bootstraps++;
                addresses.AddRange(callbacks);
            }
            else if (AndroidConstructorSelector.ReadCallback(primary, layout, address) != 0xD65F03C0)
            {
                addresses.Add(address);
            }
        }
        if (bootstraps != 1 || addresses.Count > count)
        {
            throw new InvalidDataException($"ELF constructor table has {bootstraps} bootstrap callbacks or exceeds its slot capacity.");
        }
        return new(addresses, ReadSlot(fini.Address));

        ulong ReadSlot(ulong target)
        {
            if (!slots.TryGetValue(target, out ElfRelocations.Relocation relocation) || !IsRelative(relocation) || relocation.Addend < 0)
            {
                throw new InvalidDataException($"ELF constructor slot 0x{target:X} has no valid relative relocation.");
            }
            return (ulong)relocation.Addend;
        }
    }

    private static void WriteConstructors(
        Stream output,
        ElfOutputLayout layout,
        int initIndex,
        int finiIndex,
        ConstructorProfile profile,
        ElfRelocations.Relocation[] relocations,
        CancellationToken token
    )
    {
        ElfOutputLayout.Section init = layout.Sections[initIndex];
        ElfOutputLayout.Section fini = layout.Sections[finiIndex];
        int count = profile.Init.Count;
        Dictionary<ulong, ulong> targets = new(count + 1) { [fini.Address] = profile.Fini };
        for (int index = 0; index < count; index++)
        {
            targets.Add(init.Address + (ulong)index * 8, profile.Init[index]);
        }
        HashSet<ulong> updated = new(count + 1);
        for (int index = 0; index < relocations.Length; index++)
        {
            token.ThrowIfCancellationRequested();
            ElfRelocations.Relocation relocation = relocations[index];
            if (!targets.TryGetValue(relocation.Target, out ulong address))
            {
                continue;
            }
            if (!updated.Add(relocation.Target) || !IsRelative(relocation) || address > long.MaxValue)
            {
                throw new InvalidDataException($"ELF constructor relocation at 0x{relocation.Target:X} is invalid or repeated.");
            }
            relocations[index] = relocation with { Addend = (long)address };
        }
        if (updated.Count != targets.Count)
        {
            throw new InvalidDataException("ELF merged relocation table is missing constructor slots.");
        }

        WriteValues(init, profile.Init);
        WriteValues(fini, [profile.Fini]);
        layout.Sections[initIndex] = init with { Size = count * 8L };
        layout.Sections[finiIndex] = fini with { Size = 8 };

        void WriteValues(ElfOutputLayout.Section section, IReadOnlyList<ulong> values)
        {
            output.Position = section.Offset;
            Span<byte> buffer = stackalloc byte[256];
            foreach (ulong address in values)
            {
                token.ThrowIfCancellationRequested();
                Endian.WriteUInt64(buffer, address);
                output.Write(buffer[..8]);
            }
            buffer.Clear();
            for (long remaining = section.Size - values.Count * 8L; remaining > 0; )
            {
                token.ThrowIfCancellationRequested();
                int length = (int)Math.Min(buffer.Length, remaining);
                output.Write(buffer[..length]);
                remaining -= length;
            }
        }
    }

    private static bool IsRelative(ElfRelocations.Relocation relocation) => relocation.Kind == ElfRelocations.Relative && relocation.Symbol == 0;

    private sealed record ConstructorProfile(IReadOnlyList<ulong> Init, ulong Fini);
}
