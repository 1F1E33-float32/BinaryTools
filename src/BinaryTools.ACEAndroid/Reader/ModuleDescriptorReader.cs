using BinaryTools.IO;

namespace BinaryTools.ACEAndroid;

internal static class ModuleDescriptorReader
{
    internal static IReadOnlyList<LoaderDescriptor> Read(BinaryData loader, CancellationToken token)
    {
        List<LoaderDescriptor> result = [];
        foreach (long marker in ProtectionReader.Find(loader, "G311ENC12IAI"u8.ToArray(), token))
        {
            long start = marker - 0x437;
            if (start < 0 || start + 0x45c > loader.Length)
            {
                continue;
            }
            try
            {
                BinaryData data = loader.Slice(start, 0x45c);
                string label = ProtectionReader.Text(data, 0, 16);
                if (!label.StartsWith("bm", StringComparison.Ordinal) || label.Length < 3 || !char.IsAsciiHexDigit(label[2]))
                {
                    continue;
                }
                string index = label[2].ToString().ToLowerInvariant();
                if (
                    ProtectionReader.Text(data, 0x434, 16) != $"BB{index}G311ENC12IAI"
                    || ProtectionReader.Text(data, 0x44c, 16) != $"EE{index}G311ENC12IAI"
                )
                {
                    continue;
                }
                uint prologue = data.ReadUInt32(0x54);
                if (prologue is 0 or > 0x100 || prologue % 4 != 0 || data.ReadUInt32(0x5c) != 0x4000)
                {
                    continue;
                }
                RegistryToken registry = ProtectionReader.DecodeToken(ProtectionReader.Text(data, 0x224, 64), start + 0x224);
                List<Region> regions = [];
                for (int i = 0; i < 8; i++)
                {
                    long at = 0x84 + (i * 0x34);
                    uint size = data.ReadUInt32(at + 0x18);
                    if (size == 0)
                    {
                        break;
                    }
                    uint mode = data.ReadUInt32(at + 0x30);
                    if (mode > 2)
                    {
                        throw new InvalidDataException($"ACE loader descriptor at 0x{start:X} has invalid region mode {mode}.");
                    }
                    regions.Add(new(ProtectionReader.Text(data, at, 16), data.ReadUInt32(at + 16), data.ReadUInt32(at + 20), size, mode, true));
                }
                if (regions.Count != 0)
                {
                    result.Add(
                        new(
                            ProtectionReader.Text(data, 0x10, 16),
                            new(registry.Seed, regions, data.ReadUInt32(0x444), data.ReadUInt32(0x448), data.ReadUInt32(0x50), prologue)
                        )
                    );
                }
            }
            catch (InvalidDataException)
            {
                // The loader also contains unused descriptor template slots.
            }
        }
        return result;
    }

    internal static bool MatchesDescriptor(ElfImage image, LoaderDescriptor descriptor)
    {
        Protection candidate = descriptor.Protection;
        if (image.Dynamic(12) != candidate.PrologueAddress)
        {
            return false;
        }
        long offset = image.Map(candidate.PrologueAddress, Math.Max(24, candidate.PrologueSize));
        if (
            image.Data.ReadUInt32(offset) != 0xa9bf7ffe
            || image.Data.ReadUInt32(offset + 16) != 0xd61f0200
            || image.Data.ReadUInt32(offset + 20) != 0
        )
        {
            return false;
        }
        foreach (Region region in candidate.Regions)
        {
            if (image.Map(region.Address, (ulong)region.Size) != region.Offset)
            {
                throw new InvalidDataException($"ACE descriptor region '{region.Name}' disagrees with the ELF mapping.");
            }
        }
        _ = image.Map(candidate.InitAddress, candidate.InitCount * 8UL);
        return true;
    }

    internal static Protection? ReadEmbedded(ElfImage image, CancellationToken token)
    {
        if (image.Dynamic(12) is null or 0)
        {
            return null;
        }
        IReadOnlyList<(long Offset, long Size)> ranges = image.AppendedRanges();
        RegistryToken? registry = ProtectionReader.FindToken(image.Data, ranges, token);
        if (registry is null)
        {
            return null;
        }
        List<Region>? selected = null;
        foreach ((long start, long size) in ranges)
        {
            foreach (ElfSection hint in image.Sections.Where(s => s.Type == 1 && (s.Flags & 2) != 0 && s.Size != 0))
            {
                string name = image.SectionName(hint);
                byte[] pattern = System.Text.Encoding.ASCII.GetBytes(name + '\0');
                foreach (long match in ProtectionReader.Find(image.Data.Slice(start, size), pattern, token))
                {
                    long at = start + match;
                    if (at % 4 != 0)
                    {
                        continue;
                    }
                    foreach (int stride in new[] { 0x34, 0x30 })
                    {
                        List<Region> regions = [];
                        for (int i = 0; i < 8 && at + (i * stride) + stride <= start + size; i++)
                        {
                            long entry = at + (i * stride);
                            uint length = image.Data.ReadUInt32(entry + 24);
                            if (length == 0)
                            {
                                break;
                            }
                            string regionName;
                            try
                            {
                                regionName = ProtectionReader.Text(image.Data, entry, 16);
                            }
                            catch (InvalidDataException)
                            {
                                regions.Clear();
                                break;
                            }
                            uint address = image.Data.ReadUInt32(entry + 16);
                            uint offset = image.Data.ReadUInt32(entry + 20);
                            uint flags = image.Data.ReadUInt32(entry + 40);
                            uint enabled = stride == 0x30 ? 1 : image.Data.ReadUInt32(entry + 48);
                            if (
                                flags is < 1 or > 7
                                || enabled > 1
                                || !image.Sections.Any(s =>
                                    s.Type == 1
                                    && (s.Flags & 2) != 0
                                    && image.SectionName(s) == regionName
                                    && s.Address == address
                                    && s.Offset == offset
                                    && s.Size == length
                                )
                            )
                            {
                                regions.Clear();
                                break;
                            }
                            regions.Add(new(regionName, address, offset, length, 0, enabled != 0));
                        }
                        uint? mode = null;
                        long limit = Math.Min(Math.Min(at + 0x300, start + size), registry.Offset);
                        for (long cursor = at + (regions.Count * stride); cursor + 8 <= limit; cursor += 4)
                        {
                            uint value = image.Data.ReadUInt32(cursor);
                            if (value is 1 or 2 && (image.Data.ReadUInt32(cursor + 4) & 2) != 0)
                            {
                                mode = value;
                            }
                        }
                        if (regions.Count > (selected?.Count ?? 0) && mode is uint activeMode)
                        {
                            selected = [.. regions.Select(r => r with { Mode = activeMode })];
                        }
                    }
                }
            }
        }
        if (selected is null)
        {
            throw new InvalidDataException("ACE module has a key registry but no valid embedded region table.");
        }
        foreach ((long start, long size) in ranges)
        {
            foreach (long match in ProtectionReader.Find(image.Data.Slice(start, size), "BBMG311ENC12IAI"u8.ToArray(), token))
            {
                long at = start + match;
                if (at + 24 > image.Data.Length)
                {
                    continue;
                }
                uint address = image.Data.ReadUInt32(at + 16);
                uint count = image.Data.ReadUInt32(at + 20);
                // A protected module can have no original constructors.
                if (count <= 1000000 && image.TryMap(address, count * 8UL, out _))
                {
                    return new(registry.Seed, selected, address, count, 0, 0);
                }
            }
        }
        throw new InvalidDataException("ACE module has no valid saved constructor array.");
    }
}
