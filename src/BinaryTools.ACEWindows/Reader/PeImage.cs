using System.Text;
using BinaryTools.IO;

namespace BinaryTools.ACEWindows;

// Data borrows the caller's source; writable images also borrow their output stream.
internal sealed partial class PeImage
{
    internal BinaryData Data { get; private set; }
    internal List<PeSection> Sections { get; } = [];
    internal long Optional { get; private set; }
    internal long SectionTable { get; private set; }
    internal ushort Machine { get; private set; }
    internal uint EntryPoint => Data.ReadUInt32(Optional + 16);
    internal bool Is64 => Data.ReadUInt16(Optional) == 0x20b;
    internal ulong ImageBase => Is64 ? Data.ReadUInt64(Optional + 24) : Data.ReadUInt32(Optional + 28);
    internal uint FileAlignment => Data.ReadUInt32(Optional + 36);
    private int _directoryCount;
    private int _directoryOffset;
    private readonly CancellationToken _token;

    internal PeImage(BinaryData data, CancellationToken token)
    {
        Data = data;
        _token = token;
        Parse();
    }

    internal PeImage(Stream output, CancellationToken token)
    {
        Output = output;
        _token = token;
        Data = new BinarySourceReader(output, leaveOpen: true).Data;
        Parse();
    }

    private void Refresh()
    {
        Stream output = Output;
        output.Flush();
        Data = new BinarySourceReader(output, leaveOpen: true).Data;
        Parse();
    }

    internal Stream Output => field ?? throw new InvalidOperationException("ACE PE image is read-only.");

    private void Parse()
    {
        Sections.Clear();
        if (Data.Length < 64 || Data.ReadUInt16(0) != 0x5a4d)
        {
            throw new InvalidDataException("ACE PE image is missing its MZ signature.");
        }
        long pe = Data.ReadUInt32(60);
        if (Data.ReadUInt32(pe) != 0x4550)
        {
            throw new InvalidDataException($"ACE PE signature is missing at 0x{pe:X}.");
        }
        Machine = Data.ReadUInt16(pe + 4);
        int count = Data.ReadUInt16(pe + 6);
        int size = Data.ReadUInt16(pe + 20);
        Optional = pe + 24;
        _directoryOffset = Data.ReadUInt16(Optional) switch
        {
            0x20b => 112,
            0x10b => 96,
            _ => throw new NotSupportedException("ACE PE optional header format is unsupported."),
        };
        if (size < _directoryOffset)
        {
            throw new InvalidDataException("ACE PE optional header is truncated.");
        }
        _ = Data.Slice(Optional, size);
        uint directories = Data.ReadUInt32(Optional + _directoryOffset - 4);
        if (directories > (size - _directoryOffset) / 8 || count is 0 or > 96)
        {
            throw new InvalidDataException("ACE PE directory or section count exceeds its header.");
        }
        _directoryCount = (int)directories;
        SectionTable = Optional + size;
        _ = Data.Slice(SectionTable, count * 40);
        for (int i = 0; i < count; i++)
        {
            _token.ThrowIfCancellationRequested();
            long at = SectionTable + (i * 40);
            string name = Encoding.Latin1.GetString(Data.Slice(at, 8).ReadBytes()).Split('\0')[0];
            PeSection section = new(
                i,
                name,
                Data.ReadUInt32(at + 8),
                Data.ReadUInt32(at + 12),
                Data.ReadUInt32(at + 16),
                Data.ReadUInt32(at + 20),
                Data.ReadUInt32(at + 36)
            );
            if (section.RawSize != 0)
            {
                _ = Data.Slice(section.Offset, section.RawSize);
            }
            if (section.Address + (ulong)Math.Max(section.VirtualSize, section.RawSize) > 1UL << 32)
            {
                throw new InvalidDataException($"ACE PE section '{name}' exceeds its RVA address space.");
            }
            Sections.Add(section);
        }
    }

    internal PeSection? Section(uint rva) =>
        Sections.Where(s => rva >= s.Address && (ulong)rva - s.Address < Math.Max(s.VirtualSize, s.RawSize)).MaxBy(s => s.Address);

    internal bool TryMap(uint rva, long size, out long offset)
    {
        uint headers = Data.ReadUInt32(Optional + 60);
        if (rva < headers && size >= 0 && size <= headers - rva && rva + size <= Data.Length)
        {
            offset = rva;
            return true;
        }
        PeSection? section = Section(rva);
        if (section is not null && size >= 0 && rva - section.Address <= section.RawSize && size <= section.RawSize - (rva - section.Address))
        {
            offset = section.Offset + (long)(rva - section.Address);
            return true;
        }
        offset = 0;
        return false;
    }

    internal long Map(uint rva, long size) =>
        TryMap(rva, size, out long offset) ? offset : throw new InvalidDataException($"ACE PE RVA 0x{rva:X}+0x{size:X} is not wholly file-backed.");

    internal BinaryData Read(uint rva, long size) => Data.Slice(Map(rva, size), size);

    internal (uint Address, uint Size) Directory(int index) =>
        index < _directoryCount
            ? (Data.ReadUInt32(Optional + _directoryOffset + (index * 8)), Data.ReadUInt32(Optional + _directoryOffset + 4 + (index * 8)))
            : (0, 0);

    internal void SetDirectory(int index, uint address, uint size)
    {
        if (index >= _directoryCount)
        {
            throw new InvalidDataException($"ACE PE data directory {index} is absent.");
        }
        Write32(Optional + _directoryOffset + (index * 8), address);
        Write32(Optional + _directoryOffset + 4 + (index * 8), size);
    }

    internal void Write(long offset, ReadOnlySpan<byte> bytes)
    {
        if (offset < 0 || offset > Output.Length || bytes.Length > Output.Length - offset)
        {
            throw new InvalidDataException($"ACE PE write at 0x{offset:X}+0x{bytes.Length:X} exceeds the image.");
        }
        Output.Position = offset;
        Output.Write(bytes);
    }

    internal void Write16(long offset, ushort value)
    {
        Span<byte> bytes = stackalloc byte[2];
        Endian.WriteUInt16(bytes, value);
        Write(offset, bytes);
    }

    internal void Write32(long offset, uint value)
    {
        Span<byte> bytes = stackalloc byte[4];
        Endian.WriteUInt32(bytes, value);
        Write(offset, bytes);
    }

    internal void Write64(long offset, ulong value)
    {
        Span<byte> bytes = stackalloc byte[8];
        Endian.WriteUInt64(bytes, value);
        Write(offset, bytes);
    }

    internal static uint Address(ulong value) =>
        value <= uint.MaxValue ? (uint)value : throw new InvalidDataException("ACE PE address exceeds UInt32.");

    internal static uint Align(ulong value, uint alignment)
    {
        if (alignment == 0 || (alignment & (alignment - 1)) != 0 || value > uint.MaxValue - (ulong)(alignment - 1))
        {
            throw new InvalidDataException("ACE PE alignment or aligned address is invalid.");
        }
        return (uint)((value + alignment - 1) & ~(ulong)(alignment - 1));
    }

    internal uint NextSection() =>
        Align(
            Math.Max(Data.ReadUInt32(Optional + 56), Sections.Max(s => s.Address + (ulong)Math.Max(s.VirtualSize, s.RawSize))),
            Data.ReadUInt32(Optional + 32)
        );

    internal string Text(uint rva)
    {
        PeSection section = Section(rva) ?? throw new InvalidDataException($"ACE PE string at RVA 0x{rva:X} is unmapped.");
        long offset = Map(rva, 1);
        long length = Math.Min(0x10000, section.Offset + (long)section.RawSize - offset);
        byte[] bytes = Data.Slice(offset, length).ReadBytes();
        int end = Array.IndexOf(bytes, (byte)0);
        if (end < 0 || bytes.AsSpan(0, end).ContainsAnyExceptInRange((byte)1, (byte)127))
        {
            throw new InvalidDataException($"ACE PE string at RVA 0x{rva:X} is invalid ASCII or unterminated.");
        }
        return Encoding.ASCII.GetString(bytes, 0, end);
    }
}
