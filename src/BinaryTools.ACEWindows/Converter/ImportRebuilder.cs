using System.Text;
using BinaryTools.IO;

namespace BinaryTools.ACEWindows;

internal static class ImportRebuilder
{
    internal static void Rebuild(PeImage image, IReadOnlyList<ResolvedImport> imports, uint entryPoint, CancellationToken token)
    {
        if (imports.Count == 0)
        {
            throw new InvalidDataException("ACE cannot rebuild an empty import table.");
        }
        Dictionary<uint, ResolvedImport> slots = [];
        List<List<ResolvedImport>> runs = [];
        foreach (IGrouping<string, ResolvedImport> group in imports.OrderBy(i => i.Slot).GroupBy(i => i.Module))
        {
            List<ResolvedImport> run = [];
            foreach (ResolvedImport import in group)
            {
                token.ThrowIfCancellationRequested();
                ImportResolver.ValidateName(import.Module);
                if (import.Slot % 8 != 0 || !image.TryMap(import.Slot, 8, out _) || !slots.TryAdd(import.Slot, import))
                {
                    throw new InvalidDataException($"ACE import slot 0x{import.Slot:X} is duplicated, unaligned or not file-backed.");
                }
                if (import.Name is string name)
                {
                    if (name.Length == 0 || !Ascii.IsValid(name) || name.Contains('\0') || import.Ordinal != 0)
                    {
                        throw new InvalidDataException($"ACE import symbol '{name}' is invalid.");
                    }
                }
                else if (import.Ordinal is 0 or > 65535)
                {
                    throw new InvalidDataException($"ACE import ordinal {import.Ordinal} is outside 1..65535.");
                }
                if (run.Count != 0 && import.Slot != run[^1].Slot + 8UL)
                {
                    runs.Add(run);
                    run = [];
                }
                run.Add(import);
            }
            runs.Add(run);
        }
        uint rva = image.NextSection();
        using MemoryStream blob = new();
        using BinaryDataWriter writer = new(blob, leaveOpen: true);
        uint descriptors = PeImage.Address((ulong)(runs.Count + 1) * 20);
        uint intStart = PeImage.Align(descriptors, 8);
        long namesStart = PeImage.Align(intStart + (ulong)(imports.Count + runs.Count) * 8, 8);
        blob.SetLength(namesStart);
        blob.Position = namesStart;
        Dictionary<string, uint> names = new(StringComparer.Ordinal);
        foreach (ResolvedImport import in runs.SelectMany(static run => run))
        {
            if (import.Name is not string name || names.ContainsKey(name))
            {
                continue;
            }
            names.Add(name, PeImage.Address(rva + (ulong)blob.Position));
            writer.WriteUInt16(0);
            writer.WriteUtf8(name, nullTerminated: true);
            writer.Align(2);
        }
        Dictionary<string, uint> dlls = new(StringComparer.Ordinal);
        foreach (List<ResolvedImport> run in runs)
        {
            string dll = run[0].Module;
            if (dlls.TryAdd(dll, PeImage.Address(rva + (ulong)blob.Position)))
            {
                writer.WriteUtf8(dll, nullTerminated: true);
            }
        }
        _ = PeImage.Address(rva + (ulong)blob.Length);
        List<(uint Slot, ulong Value)> patches = [];
        long lookup = intStart;
        uint last = 0;
        for (int i = 0; i < runs.Count; i++)
        {
            token.ThrowIfCancellationRequested();
            List<ResolvedImport> run = runs[i];
            uint terminator = PeImage.Address(run[^1].Slot + 8UL);
            if (slots.ContainsKey(terminator) || image.Read(terminator, 8).ReadUInt64(0) != 0)
            {
                throw new InvalidDataException($"ACE IAT run for '{run[0].Module}' lacks a free zero terminator at 0x{terminator:X}.");
            }
            last = Math.Max(last, PeImage.Address(terminator + 8UL));
            writer.Position = i * 20L;
            writer.WriteUInt32(PeImage.Address(rva + (ulong)lookup));
            writer.WriteUInt32(0);
            writer.WriteUInt32(0);
            writer.WriteUInt32(dlls[run[0].Module]);
            writer.WriteUInt32(run[0].Slot);
            writer.Position = lookup;
            foreach (ResolvedImport import in run)
            {
                ulong value = import.Name is string name ? names[name] : ImportRecipeReader.OrdinalFlag | import.Ordinal;
                writer.WriteUInt64(value);
                patches.Add((import.Slot, value));
            }
            writer.WriteUInt64(0);
            lookup = writer.Position;
        }
        if (image.Append(".aceimp", blob.ToArray(), 0xc0000040) != rva)
        {
            throw new InvalidDataException("ACE import section address changed during reconstruction.");
        }
        foreach ((uint slot, ulong value) in patches)
        {
            image.Write64(image.Map(slot, 8), value);
        }
        image.SetDirectory(1, rva, descriptors);
        uint first = imports.Min(i => i.Slot);
        image.SetDirectory(12, first, last - first);
        image.SetDirectory(5, 0, 0);
        if (image.Directory(11) != (0, 0))
        {
            image.SetDirectory(11, 0, 0);
        }
        // The executable format supplies no relocations, so mark its preferred image base fixed.
        image.Write16(image.Optional - 2, (ushort)(image.Data.ReadUInt16(image.Optional - 2) | 1));
        image.Write16(image.Optional + 70, (ushort)(image.Data.ReadUInt16(image.Optional + 70) & ~0x60));
        image.Write32(image.Optional + 16, entryPoint);
        (uint tls, uint tlsSize) = image.Directory(9);
        if (tls != 0)
        {
            if (tlsSize < 40)
            {
                throw new InvalidDataException("ACE PE TLS directory is truncated.");
            }
            image.Write64(image.Map(tls, 40) + 24, 0);
        }
        Verify(image, entryPoint, slots, token);
    }

    internal static void Verify(PeImage image, uint entry, IReadOnlyDictionary<uint, ResolvedImport> expected, CancellationToken token)
    {
        if (
            image.EntryPoint != entry
            || image.Section(entry) is not PeSection code
            || (code.Flags & 0x20000000) == 0
            || !image.TryMap(entry, 1, out _)
        )
        {
            throw new InvalidDataException("ACE output entry point is not mapped executable code.");
        }
        uint alignment = image.Data.ReadUInt32(image.Optional + 32);
        _ = PeImage.Align(0, alignment);
        _ = PeImage.Align(0, image.FileAlignment);
        uint headers = image.Data.ReadUInt32(image.Optional + 60);
        if (image.SectionTable + (image.Sections.Count * 40L) > headers)
        {
            throw new InvalidDataException("ACE output section table exceeds SizeOfHeaders.");
        }
        List<(ulong Start, ulong End)> raw = [];
        List<(ulong Start, ulong End)> virtuals = [];
        foreach (PeSection section in image.Sections)
        {
            token.ThrowIfCancellationRequested();
            if (section.Address % alignment != 0)
            {
                throw new InvalidDataException($"ACE output section '{section.Name}' has an unaligned RVA.");
            }
            uint extent = Math.Max(section.RawSize, section.VirtualSize);
            if (extent != 0)
            {
                virtuals.Add((section.Address, section.Address + (ulong)extent));
            }
            if (section.RawSize != 0)
            {
                if (
                    section.Offset < headers
                    || section.Offset % image.FileAlignment != 0
                    || section.RawSize % image.FileAlignment != 0
                    || section.Offset + (ulong)section.RawSize > (ulong)image.Data.Length
                )
                {
                    throw new InvalidDataException($"ACE output section '{section.Name}' has invalid raw extent or alignment.");
                }
                raw.Add((section.Offset, section.Offset + (ulong)section.RawSize));
            }
        }
        foreach (List<(ulong Start, ulong End)> ranges in new[] { raw, virtuals })
        {
            ranges.Sort();
            for (int i = 1; i < ranges.Count; i++)
            {
                if (ranges[i - 1].End > ranges[i].Start)
                {
                    throw new InvalidDataException("ACE output sections overlap.");
                }
            }
        }
        uint imageSize = image.Data.ReadUInt32(image.Optional + 56);
        if (
            image.ImageBase % 0x10000 != 0
            || image.ImageBase > ulong.MaxValue - imageSize
            || imageSize % alignment != 0
            || (virtuals.Count != 0 && imageSize < virtuals[^1].End)
        )
        {
            throw new InvalidDataException("ACE output image base or SizeOfImage is invalid.");
        }
        foreach (int index in new[] { 2, 3, 10, 13 })
        {
            (uint address, uint length) = image.Directory(index);
            if (address != 0)
            {
                _ = image.Read(address, length);
            }
        }
        VerifyImports(image, expected, token);
        (uint tls, uint size) = image.Directory(9);
        if (tls != 0 && (size < 40 || image.Read(tls, 40).ReadUInt64(24) != 0))
        {
            throw new InvalidDataException("ACE output TLS callback entry point was not cleared.");
        }
        if (
            image.Directory(5) != (0, 0)
            || (image.Data.ReadUInt16(image.Optional - 2) & 1) == 0
            || (image.Data.ReadUInt16(image.Optional + 70) & 0x60) != 0
        )
        {
            throw new InvalidDataException("ACE output fixed-image relocation flags are inconsistent.");
        }
    }

    private static void VerifyImports(PeImage image, IReadOnlyDictionary<uint, ResolvedImport> expected, CancellationToken token)
    {
        (uint address, uint size) = image.Directory(1);
        if (address == 0 || size < 40 || size % 20 != 0 || size / 20 > expected.Count + 1)
        {
            throw new InvalidDataException("ACE output import directory has an invalid extent.");
        }
        BinaryData directory = image.Read(address, size);
        HashSet<uint> seen = [];
        uint first = uint.MaxValue;
        uint last = 0;
        for (uint i = 0; i < size; i += 20)
        {
            token.ThrowIfCancellationRequested();
            BinaryData descriptor = directory.Slice(i, 20);
            if (i + 20 == size)
            {
                if (descriptor.ReadBytes().Any(b => b != 0))
                {
                    throw new InvalidDataException("ACE output import directory lacks its null descriptor.");
                }
                break;
            }
            uint lookup = descriptor.ReadUInt32(0);
            uint name = descriptor.ReadUInt32(12);
            uint iat = descriptor.ReadUInt32(16);
            if (lookup == 0 || name == 0 || iat == 0 || descriptor.ReadUInt64(4) != 0)
            {
                throw new InvalidDataException("ACE output import descriptor is malformed.");
            }
            string dll = image.Text(name);
            first = Math.Min(first, iat);
            bool terminated = false;
            for (int j = 0; j <= expected.Count; j++)
            {
                uint slot = PeImage.Address(iat + ((ulong)j * 8));
                ulong value = image.Read(PeImage.Address(lookup + ((ulong)j * 8)), 8).ReadUInt64(0);
                if (value != image.Read(slot, 8).ReadUInt64(0))
                {
                    throw new InvalidDataException($"ACE output INT/IAT mismatch at 0x{slot:X}.");
                }
                if (value == 0)
                {
                    if (j == 0 || expected.ContainsKey(slot))
                    {
                        throw new InvalidDataException("ACE output IAT has an early terminator.");
                    }
                    last = Math.Max(last, PeImage.Address(slot + 8UL));
                    terminated = true;
                    break;
                }
                if (
                    !expected.TryGetValue(slot, out ResolvedImport? import)
                    || !seen.Add(slot)
                    || !import.Module.Equals(dll, StringComparison.OrdinalIgnoreCase)
                )
                {
                    throw new InvalidDataException($"ACE output import at 0x{slot:X} is unexpected or duplicated.");
                }
                if (import.Name is string expectedName)
                {
                    if (value > uint.MaxValue || value % 2 != 0 || image.Text(PeImage.Address(value + 2)) != expectedName)
                    {
                        throw new InvalidDataException($"ACE output import at 0x{slot:X} has the wrong symbol name.");
                    }
                }
                else if (value != (ImportRecipeReader.OrdinalFlag | import.Ordinal))
                {
                    throw new InvalidDataException($"ACE output import at 0x{slot:X} has the wrong ordinal.");
                }
            }
            if (!terminated)
            {
                throw new InvalidDataException("ACE output IAT run is unterminated.");
            }
        }
        if (seen.Count != expected.Count || image.Directory(12) != (first, last - first))
        {
            throw new InvalidDataException("ACE output import coverage or IAT directory is incomplete.");
        }
    }
}
