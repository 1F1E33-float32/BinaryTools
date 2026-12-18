using System.Numerics;
using System.Text;
using BinaryTools.IO;

namespace BinaryTools.ACEWindows;

internal sealed class PackedModuleReader(PeImage image, CancellationToken token)
{
    private static ReadOnlySpan<byte> DefaultProperties => [0x5d, 0, 0, 0, 4];

    private static bool Packed(PeSection section) =>
        section.RawSize == 0 && section.Offset == 0 && section.VirtualSize != 0 && (section.Flags & 0x80) == 0;

    internal bool IsPacked()
    {
        (uint address, uint size) = image.Directory(14);
        if ((address != 0 && size != 0) || image.Sections.Count < 3 || (image.Sections.Count == 3 && image.Sections[0].RawSize == 0))
        {
            return false;
        }
        return NamedSections() || EntrySignature() || SectionFlags() || OldLayout() || ModernLayout() || DeepScan() || DuplicateKernel32();
    }

    internal PackedModulePlan Read()
    {
        PeSection[] destinations = [.. image.Sections.Where(Packed)];
        if (destinations.Length == 0)
        {
            return new(DefaultProperties.ToArray(), []);
        }
        return ScanTables(destinations, false)
            ?? ScanTables(destinations, true)
            ?? throw new InvalidDataException("ACE VMP packer information could not be located or validated.");
    }

    private int? SpecialSection(string name, int directory)
    {
        PeSection? section = image.Sections.FirstOrDefault(s => s.Name == name);
        uint address = image.Directory(directory).Address;
        return section?.Index ?? (address != 0 ? image.Section(address)?.Index : null);
    }

    private string? Collision(char first, char second)
    {
        foreach (PeSection section in image.Sections)
        {
            if (section.Name.EndsWith(first) && image.Sections.Any(s => s.Name == section.Name[..^1] + second))
            {
                return section.Name[..^1];
            }
        }
        return null;
    }

    private bool NamedSections()
    {
        int? reloc = SpecialSection(".reloc", 5);
        int? resource = SpecialSection(".rsrc", 2);
        PeSection? last = image.Sections.LastOrDefault(s => s.Index != reloc && s.Index != resource);
        if (last is null)
        {
            return false;
        }
        if (last.Index > 0 && last.Name == ".vmp0")
        {
            return true;
        }
        for (char suffix = '1'; suffix <= '3'; suffix++)
        {
            if (last.Index <= suffix - '0' || !last.Name.EndsWith(suffix) || Collision((char)(suffix - 1), suffix) is not string prefix)
            {
                continue;
            }
            bool complete = true;
            for (char digit = '0'; digit <= suffix; digit++)
            {
                if (!image.Sections.Any(s => s.Name == prefix + digit))
                {
                    complete = false;
                    break;
                }
            }
            if (complete)
            {
                return true;
            }
        }
        return false;
    }

    private bool SectionFlags()
    {
        static bool Flags(PeSection section) => section.Flags is 0x60000060 or 0xe0000060 or 0xe0000040 or 0x68000060 or 0xe2000060;
        if (image.Sections.Any(s => s.Name.StartsWith(".vmp", StringComparison.Ordinal) && Flags(s)))
        {
            return true;
        }
        return Collision('0', '1') is string prefix
            && image.Sections.Any(s => Flags(s) && (s.Name == prefix + '0' || s.Name == prefix + '1' || s.Name == prefix + '2'));
    }

    private bool ModernLayout()
    {
        PeSection? entry = image.Section(image.EntryPoint);
        return entry is not null
            && entry.Index > 0
            && (entry.Flags & 0x60000000) == 0x60000000
            && entry.RawSize != 0
            && image.Sections.Take(entry.Index).Count(Packed) >= 3
            && Entropy(entry) >= 7.0;
    }

    private bool OldLayout()
    {
        int count = image.Sections.Count;
        if (count <= 7)
        {
            return false;
        }
        int? reloc = SpecialSection(".reloc", 5);
        int? resource = SpecialSection(".rsrc", 2);
        int tail = 5;
        if (resource > count - tail)
        {
            tail++;
        }
        if (reloc > count - tail)
        {
            tail++;
        }
        PeSection[] sections = [.. image.Sections.Skip(count - tail).Where(s => s.Index != reloc && s.Index != resource)];
        PeSection? last = sections.LastOrDefault(s => s.RawSize != 0 && s.Offset != 0);
        if (last is null || sections.Count(s => s.Offset == 0 && s.RawSize == 0) < 3 || image.Section(image.EntryPoint)?.Index != last.Index)
        {
            return false;
        }
        if (last.Flags == 0xe0000060 && Entropy(last) > 7.6)
        {
            return true;
        }
        if ((last.Flags & 0x20000000) == 0)
        {
            return false;
        }
        using Stream stream = image.Data.Slice(last.Offset, last.RawSize).OpenRead(0x10000);
        int matches = 0;
        uint previous = 0;
        for (long i = 0; i < last.RawSize; i++)
        {
            if ((i & 0xffff) == 0)
            {
                token.ThrowIfCancellationRequested();
            }
            previous = ((previous << 8) | (byte)stream.ReadByte()) & 0xffffff;
            if (i >= 2 && previous == 0x9c8d64 && ++matches == 2)
            {
                return true;
            }
        }
        return false;
    }

    private double Entropy(PeSection section)
    {
        if (section.RawSize == 0)
        {
            return 0;
        }
        long[] counts = new long[256];
        using Stream stream = image.Data.Slice(section.Offset, section.RawSize).OpenRead();
        byte[] buffer = new byte[0x10000];
        for (int read = stream.Read(buffer); read != 0; read = stream.Read(buffer))
        {
            token.ThrowIfCancellationRequested();
            for (int i = 0; i < read; i++)
            {
                counts[buffer[i]]++;
            }
        }
        double entropy = 0;
        foreach (long count in counts)
        {
            if (count != 0)
            {
                double probability = (double)count / section.RawSize;
                entropy -= probability * Math.Log2(probability);
            }
        }
        return entropy;
    }

    private byte[] EntryBytes(int maximum) =>
        image.TryMap(image.EntryPoint, 1, out long offset) ? image.Data.Slice(offset, Math.Min(maximum, image.Data.Length - offset)).ReadBytes() : [];

    private static bool Matches(ReadOnlySpan<byte> data, string pattern)
    {
        string[] values = pattern.Split(' ', StringSplitOptions.RemoveEmptyEntries);
        if (data.Length < values.Length)
        {
            return false;
        }
        for (int i = 0; i < values.Length; i++)
        {
            if (values[i] is not ("??" or "$$") && data[i] != Convert.ToByte(values[i], 16))
            {
                return false;
            }
        }
        return true;
    }

    private bool EntrySignature()
    {
        byte[] data = EntryBytes(128);
        if (data.Length < 20)
        {
            return false;
        }
        string[] patterns =
        [
            "68 ?? ?? ?? ?? E9",
            "68 ?? ?? ?? ?? E8",
            "54 C7 04 24 ?? ?? ?? ?? 9C 60 C7 44 24 ?? ?? ?? ?? ?? C6 44 24 ?? ?? 88 74 24 ?? 60",
            "E8 $$ $$ $$ $$ E9 $$ $$ $$ $$ 88 04 24 88 1C 24 C7 04 24 ?? ?? ?? ?? 9C E8",
            "9C E8 $$ $$ $$ $$ E8 $$ $$ $$ $$ C7 44 24 ?? ?? ?? ?? ?? E9 $$ $$ $$ $$ E8 $$ $$ $$ $$ C7 44 24 ?? ?? ?? ?? ?? 52 60 68",
            "9C 9C C7 44 24 ?? ?? ?? ?? ?? 9C C7 44 24 ?? ?? ?? ?? ?? 9C 52 8D 64 24 ?? E9",
            "68 ?? ?? ?? ?? E8 $$ $$ $$ $$ 41 57 41 50 44 8A C3 50 41 0F 96 C0 57 41 51 48 C7 C7",
            "9C E9",
            "9C FF",
        ];
        return patterns.Any(p => Matches(data, p));
    }

    private static int InstructionLength(ReadOnlySpan<byte> data)
    {
        if (data.Length < 2)
        {
            return 1;
        }
        if (data[0] == 0x0f)
        {
            return (data[1] & 0xc0) == 0xc0 ? 2 : 3;
        }
        return (data[1] >> 6) switch
        {
            0 => (data[1] & 7) switch
            {
                5 => 6,
                4 => 3,
                _ => 2,
            },
            1 => (data[1] & 7) == 4 ? 4 : 3,
            2 => (data[1] & 7) == 4 ? 7 : 6,
            _ => 2,
        };
    }

    private static (int Length, bool Vm) VmInstruction(ReadOnlySpan<byte> data) =>
        data[0] switch
        {
            0x9c or 0x9d or 0x60 or 0x61 or 0xf8 or 0xf9 or 0xf5 => (1, true),
            0xf6 or 0xf7 => (InstructionLength(data), ((data[1] >> 3) & 7) is 2 or 3),
            >= 0xd0 and <= 0xd3 or >= 0x30 and <= 0x33 => (InstructionLength(data), true),
            0x0f => data[1] switch
            {
                0x31 or >= 0xc8 and <= 0xcf => (2, true),
                0xa3 or 0xab or 0xb3 or 0xbb or 0xbc or 0xbd => (InstructionLength(data), true),
                _ => (0, false),
            },
            _ => (0, false),
        };

    private bool DeepScan()
    {
        byte[] data = EntryBytes(7016);
        if (data.Length < 1000)
        {
            return false;
        }
        int offset = 0;
        int instructions = 0;
        int operations = 0;
        while (instructions < 1000 && offset < data.Length - 15)
        {
            ReadOnlySpan<byte> bytes = data.AsSpan(offset);
            if ((bytes[0] == 0x8b && bytes[1] is 0x14 or 0x1c or 0x0c && bytes[2] == 0x85) || bytes[0] is 0xc2 or 0xc3)
            {
                break;
            }
            if (bytes[0] == 0xff && ((((bytes[1] >> 3) & 7) == 4 && (bytes[1] & 0xc0) == 0xc0) || ((bytes[1] >> 3) & 7) == 2))
            {
                break;
            }
            (int length, bool vm) = VmInstruction(bytes);
            operations += vm ? 1 : 0;
            offset += Math.Max(1, length);
            instructions++;
        }
        return operations > 10 && instructions < 200;
    }

    private bool DuplicateKernel32()
    {
        (uint address, uint size) = image.Directory(1);
        if (!image.Is64 || !image.TryMap(address, size, out long offset))
        {
            return false;
        }
        int count = 0;
        for (long at = offset; at + 20 <= offset + size; at += 20)
        {
            token.ThrowIfCancellationRequested();
            uint name = image.Data.ReadUInt32(at + 12);
            if (
                image.TryMap(name, 13, out long nameOffset)
                && Ascii.EqualsIgnoreCase(image.Data.Slice(nameOffset, 13).ReadBytes(), "kernel32.dll\0"u8)
            )
            {
                count++;
                if (count == 2)
                {
                    return Matches(
                        image.Data.Slice(0, Math.Min(80, image.Data.Length)).ReadBytes(),
                        "4D 5A ?? 00 ?? 00 00 00 04 00 ?? 00 FF FF 00 00 B8 00 00 00 00 00 00 00 40 00 ?? 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 80 00 00 00 ?? ?? ?? 0E ?? B4 09 CD 21 B8 01 4C CD"
                    );
                }
            }
        }
        return false;
    }

    private bool TrySource(uint address, out long offset) => image.TryMap(address, 1, out offset) && image.Data.ReadByte(offset) == 0;

    private bool Probe(byte[] properties, IReadOnlyList<PackedBlock> blocks)
    {
        foreach (PackedBlock block in blocks)
        {
            try
            {
                if (WrapperDecoder.DecodeBlock(image.Data, block.Offset, properties, Stream.Null, 512, token) == 0)
                {
                    return false;
                }
            }
            catch (InvalidDataException)
            {
                return false;
            }
        }
        return true;
    }

    private PackedModulePlan? ScanTables(PeSection[] destinations, bool encoded)
    {
        int span = destinations.Length * 8;
        if (span > image.Data.Length || (encoded && destinations.Length < 2))
        {
            return null;
        }
        HashSet<uint> addresses = [.. destinations.Select(s => s.Address)];
        byte[] buffer = new byte[0x10000 + span];
        long limit = image.Data.Length - span + 1;
        for (long start = encoded ? 0 : 8; start < limit; start += 0x10000)
        {
            token.ThrowIfCancellationRequested();
            int count = (int)Math.Min(0x10000, limit - start);
            image.Data.ReadExactly(start, buffer.AsSpan(0, count + span - 1));
            for (int cursor = 0; cursor < count; cursor++)
            {
                if (!TrySource(Endian.ReadUInt32(buffer.AsSpan(cursor)), out _))
                {
                    continue;
                }
                long at = start + cursor;
                byte[] properties = DefaultProperties.ToArray();
                if (!encoded)
                {
                    bool matches = true;
                    for (int i = 0; i < destinations.Length; i++)
                    {
                        matches &= Endian.ReadUInt32(buffer.AsSpan(cursor + (i * 8) + 4)) == destinations[i].Address;
                    }
                    if (!matches || !image.TryMap(image.Data.ReadUInt32(at - 8), 5, out long propertiesOffset))
                    {
                        continue;
                    }
                    properties = image.Data.Slice(propertiesOffset, 5).ReadBytes();
                }
                foreach (PeSection seed in encoded ? destinations : destinations.Take(1))
                {
                    uint key = Endian.ReadUInt32(buffer.AsSpan(cursor + 4)) ^ seed.Address;
                    HashSet<uint> seen = [];
                    List<PackedBlock> blocks = [];
                    for (int i = 0; i < destinations.Length; i++)
                    {
                        uint destination = Endian.ReadUInt32(buffer.AsSpan(cursor + (i * 8) + 4));
                        if (encoded)
                        {
                            destination ^= BitOperations.RotateLeft(key, 7 * i);
                        }
                        if (
                            !addresses.Contains(destination)
                            || !seen.Add(destination)
                            || !TrySource(Endian.ReadUInt32(buffer.AsSpan(cursor + (i * 8))), out long source)
                        )
                        {
                            break;
                        }
                        blocks.Add(new(source, destination));
                    }
                    if (blocks.Count == destinations.Length && Probe(properties, blocks))
                    {
                        return new(properties, blocks);
                    }
                }
            }
        }
        return null;
    }
}
