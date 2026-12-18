using BinaryTools.IO;

namespace BinaryTools.ACEWindows;

internal static class TailRestorer
{
    private sealed record Fragment(uint Entry, uint Slot, uint Resume, BinaryData Code);

    internal static void Restore(PeImage image, TailTarget target, BinaryData data, CancellationToken token)
    {
        // Native TVM writer at 0x18114C47C uses an indirect entry stub and a relocated helper pointer.
        BinaryDataReader reader = new(data);
        List<Fragment> records = [];
        while (reader.Remaining != 0)
        {
            token.ThrowIfCancellationRequested();
            uint entry = unchecked((reader.ReadUInt32() ^ 0x64d5e500) + 0x762105df);
            uint slot = unchecked((reader.ReadUInt32() ^ 0x53820949) - 0x26bb8505);
            uint resume = unchecked((reader.ReadUInt32() ^ 0xbf362745) + 0x43734d1f);
            uint length = unchecked((reader.ReadUInt32() ^ 0x9496cc41) + 0x3e817d55);
            records.Add(new(entry, slot, resume, reader.ReadData(length)));
        }
        if (records.Count == 0)
        {
            throw new InvalidDataException("ACE TVM fragment record is empty.");
        }
        PeSection section = image.Section(target.Address) ?? throw new InvalidDataException("ACE TVM tail is outside the module.");
        if (
            section.Address + (ulong)section.RawSize != target.Address
            || section.VirtualSize < section.RawSize
            || section.VirtualSize - section.RawSize != target.Size
            || (section.Flags & 0x20000000) == 0
        )
        {
            throw new InvalidDataException("ACE TVM configuration does not match an executable zero-fill tail.");
        }
        ulong end = target.Address + (ulong)target.Size;
        List<(uint Start, ulong End)> ranges = [];
        foreach (Fragment record in records)
        {
            foreach ((uint address, uint size) in new (uint, uint)[] { (record.Entry, 6), (record.Slot, 8) })
            {
                if (address < target.Address || address + (ulong)size > end)
                {
                    throw new InvalidDataException($"ACE TVM destination 0x{address:X} lies outside the configured tail.");
                }
                ranges.Add((address, address + (ulong)size));
            }
            if (record.Resume != 0 && image.Section(record.Resume) is null)
            {
                throw new InvalidDataException($"ACE TVM continuation 0x{record.Resume:X} lies outside the module.");
            }
        }
        ranges.Sort();
        for (int i = 1; i < ranges.Count; i++)
        {
            if (ranges[i - 1].End > ranges[i].Start)
            {
                throw new InvalidDataException("ACE TVM destination ranges overlap.");
            }
        }
        SortedDictionary<uint, SortedSet<ushort>> relocations = ReadRelocations(image, token);
        image.Materialize(section.Index);
        uint codeRva = image.NextSection();
        using MemoryStream code = new();
        using BinaryDataWriter writer = new(code, leaveOpen: true);
        List<(uint Rva, byte[] Data)> patches = [];
        foreach (Fragment record in records)
        {
            token.ThrowIfCancellationRequested();
            uint entry = PeImage.Address(codeRva + (ulong)code.Length);
            writer.Write([0x48, 0x8d, 0x64, 0x24, 0x08]);
            PeImage.Copy(record.Code, code, token);
            writer.Write([0xff, 0x25, 0, 0, 0, 0]);
            uint pointer = PeImage.Address(codeRva + (ulong)code.Length);
            writer.WriteUInt64(VirtualAddress(image, record.Resume));
            foreach (uint address in new[] { record.Slot, pointer })
            {
                uint page = address & ~0xfffU;
                if (!relocations.TryGetValue(page, out SortedSet<ushort>? entries))
                {
                    entries = [];
                    relocations.Add(page, entries);
                }
                entries.Add((ushort)(0xa000 | (address & 0xfff)));
            }
            byte[] stub = [0xff, 0x25, 0, 0, 0, 0];
            Endian.WriteUInt32(stub.AsSpan(2), unchecked(record.Slot - record.Entry - 6));
            patches.Add((record.Entry, stub));
            byte[] addressBytes = new byte[8];
            Endian.WriteUInt64(addressBytes, VirtualAddress(image, entry));
            patches.Add((record.Slot, addressBytes));
        }
        writer.Align(4);
        uint relocRva = PeImage.Address(codeRva + (ulong)code.Length);
        long relocStart = code.Length;
        foreach ((uint page, SortedSet<ushort> entries) in relocations)
        {
            token.ThrowIfCancellationRequested();
            writer.WriteUInt32(page);
            writer.WriteUInt32(PeImage.Address(8 + ((ulong)(entries.Count + (entries.Count & 1)) * 2)));
            foreach (ushort entry in entries)
            {
                writer.WriteUInt16(entry);
            }
            if (entries.Count % 2 != 0)
            {
                writer.WriteUInt16(0);
            }
        }
        uint relocSize = PeImage.Address((ulong)(code.Length - relocStart));
        image.Append(".acetvm", code.ToArray(), 0x60000020);
        foreach ((uint address, byte[] bytes) in patches)
        {
            image.Write(image.Map(address, bytes.Length), bytes);
        }
        image.SetDirectory(5, relocRva, relocSize);
        image.Write16(image.Optional - 2, (ushort)(image.Data.ReadUInt16(image.Optional - 2) & ~1));
    }

    private static ulong VirtualAddress(PeImage image, uint rva) =>
        image.ImageBase <= ulong.MaxValue - rva ? image.ImageBase + rva : throw new InvalidDataException("ACE TVM virtual address overflows UInt64.");

    private static SortedDictionary<uint, SortedSet<ushort>> ReadRelocations(PeImage image, CancellationToken token)
    {
        SortedDictionary<uint, SortedSet<ushort>> result = [];
        (uint address, uint size) = image.Directory(5);
        if (size == 0)
        {
            return result;
        }
        BinaryDataReader reader = new(image.Read(address, size));
        while (reader.Remaining != 0)
        {
            token.ThrowIfCancellationRequested();
            uint page = reader.ReadUInt32();
            uint length = reader.ReadUInt32();
            if (length < 8 || length % 4 != 0)
            {
                throw new InvalidDataException("ACE TVM relocation block length is invalid.");
            }
            BinaryDataReader block = new(reader.ReadData(length - 8));
            while (block.Remaining != 0)
            {
                ushort entry = block.ReadUInt16();
                if (entry >> 12 == 0)
                {
                    continue;
                }
                if (entry >> 12 != 10)
                {
                    throw new NotSupportedException($"ACE TVM relocation type {entry >> 12} is unsupported for AMD64.");
                }
                if (!result.TryGetValue(page, out SortedSet<ushort>? entries))
                {
                    entries = [];
                    result.Add(page, entries);
                }
                entries.Add(entry);
            }
        }
        return result;
    }
}
