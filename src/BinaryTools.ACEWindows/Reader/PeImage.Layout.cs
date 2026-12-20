using System.Text;
using BinaryTools.IO;

namespace BinaryTools.ACEWindows;

internal sealed partial class PeImage
{
    internal static void Copy(BinaryData source, Stream target, CancellationToken token)
    {
        byte[] buffer = new byte[0x20000];
        for (long offset = 0; offset < source.Length; offset += buffer.Length)
        {
            token.ThrowIfCancellationRequested();
            Span<byte> bytes = buffer.AsSpan(0, (int)Math.Min(buffer.Length, source.Length - offset));
            source.ReadExactly(offset, bytes);
            target.Write(bytes);
        }
    }

    internal void Rewrite(Action<Stream> write)
    {
        using MemoryFile stream = new();
        write(stream);
        using BinarySourceReader source = new(stream, leaveOpen: true);
        _ = new PeImage(source.Data, _token);
        _token.ThrowIfCancellationRequested();
        if (Output is MemoryFile file)
        {
            file.ReplaceWith(stream);
        }
        else
        {
            Output.Position = 0;
            Output.SetLength(source.Length);
            Copy(source.Data, Output, _token);
        }
        Refresh();
    }

    internal void Materialize(int index)
    {
        PeSection section = Sections[index];
        uint size = Align(Math.Max(section.VirtualSize, section.RawSize), FileAlignment);
        uint extra = size - section.RawSize;
        if (extra == 0)
        {
            return;
        }
        uint pointer = section.RawSize == 0 && section.Offset == 0 ? Sections.Where(s => s.RawSize != 0).Min(s => s.Offset) : section.Offset;
        uint insertion = Address(pointer + (ulong)section.RawSize);
        uint oldOverlay = Sections.Where(s => s.RawSize != 0).Max(s => Address(s.Offset + (ulong)s.RawSize));
        uint newOverlay = Address(oldOverlay + (ulong)extra);
        PeSection[] old = [.. Sections];
        Rewrite(stream =>
        {
            Copy(Data.Slice(0, insertion), stream, _token);
            stream.SetLength(insertion + (long)extra);
            stream.Position = stream.Length;
            Copy(Data.Slice(insertion, Data.Length - insertion), stream, _token);
            using BinaryDataWriter writer = new(stream, leaveOpen: true);
            foreach (PeSection item in old)
            {
                if (item.Index == index)
                {
                    writer.Position = SectionTable + (item.Index * 40) + 16;
                    writer.WriteUInt32(size);
                    writer.WriteUInt32(pointer);
                }
                else if (item.RawSize != 0 && item.Offset >= insertion)
                {
                    writer.Position = SectionTable + (item.Index * 40) + 20;
                    writer.WriteUInt32(Address(item.Offset + (ulong)extra));
                }
            }
        });
        UpdateSizes();
        RepairPointers(old, oldOverlay, newOverlay);
    }

    internal uint Append(string name, byte[] bytes, uint flags)
    {
        if (name.Length is 0 or > 8 || !Ascii.IsValid(name) || name.Contains('\0') || bytes.Length == 0 || Sections.Count >= 96)
        {
            throw new InvalidDataException("ACE PE appended section has an invalid name, size or count.");
        }
        long header = SectionTable + (Sections.Count * 40);
        uint first = Sections.Where(s => s.RawSize != 0).Min(s => s.Offset);
        if (header + 40 > Math.Min(Data.ReadUInt32(Optional + 60), first) || Data.Slice(header, 40).ReadBytes().Any(b => b != 0))
        {
            throw new InvalidDataException("ACE PE headers have no unused section-table slot.");
        }
        uint rva = NextSection();
        uint rawSize = Align((uint)bytes.Length, FileAlignment);
        uint oldOverlay = Sections.Where(s => s.RawSize != 0).Max(s => Address(s.Offset + (ulong)s.RawSize));
        uint pointer = Align(oldOverlay, FileAlignment);
        uint newOverlay = Address(pointer + (ulong)rawSize);
        uint imageSize = Align(rva + (ulong)rawSize, Data.ReadUInt32(Optional + 32));
        PeSection[] old = [.. Sections];
        Rewrite(stream =>
        {
            Copy(Data.Slice(0, oldOverlay), stream, _token);
            stream.SetLength(newOverlay);
            stream.Position = pointer;
            stream.Write(bytes);
            stream.Position = newOverlay;
            Copy(Data.Slice(oldOverlay, Data.Length - oldOverlay), stream, _token);
            using BinaryDataWriter writer = new(stream, leaveOpen: true);
            writer.Position = header;
            writer.Write(Encoding.ASCII.GetBytes(name.PadRight(8, '\0')));
            writer.WriteUInt32((uint)bytes.Length);
            writer.WriteUInt32(rva);
            writer.WriteUInt32(rawSize);
            writer.WriteUInt32(pointer);
            writer.Position = header + 36;
            writer.WriteUInt32(flags);
            writer.Position = Optional - 18;
            writer.WriteUInt16((ushort)(old.Length + 1));
            writer.Position = Optional + 56;
            writer.WriteUInt32(imageSize);
        });
        UpdateSizes();
        RepairPointers(old, oldOverlay, newOverlay);
        return rva;
    }

    internal void UpdateSizes()
    {
        foreach ((int offset, uint flag, bool virtualSize) in new (int, uint, bool)[] { (4, 0x20, false), (8, 0x40, false), (12, 0x80, true) })
        {
            ulong total = 0;
            foreach (PeSection section in Sections.Where(s => (s.Flags & flag) != 0))
            {
                total += virtualSize ? section.VirtualSize : section.RawSize;
            }
            Write32(Optional + offset, Address(total));
        }
    }

    internal void RepairPointers(PeSection[] old, uint oldOverlay, uint newOverlay)
    {
        uint MapPointer(uint pointer)
        {
            if (pointer == 0)
            {
                return 0;
            }
            ulong mapped;
            if (pointer >= oldOverlay)
            {
                mapped = newOverlay + (ulong)(pointer - oldOverlay);
            }
            else
            {
                PeSection section =
                    old.FirstOrDefault(s => s.RawSize != 0 && pointer >= s.Offset && pointer - s.Offset < s.RawSize)
                    ?? throw new InvalidDataException($"ACE PE file pointer 0x{pointer:X} is unmapped.");
                uint delta = pointer - section.Offset;
                if (delta >= Sections[section.Index].RawSize)
                {
                    throw new InvalidDataException($"ACE PE file pointer 0x{pointer:X} was discarded by layout reconstruction.");
                }
                mapped = Sections[section.Index].Offset + (ulong)delta;
            }
            if (mapped >= (ulong)Data.Length)
            {
                throw new InvalidDataException($"ACE PE relocated file pointer 0x{mapped:X} exceeds the output.");
            }
            return Address(mapped);
        }
        Write32(Optional - 12, MapPointer(Data.ReadUInt32(Optional - 12)));
        (uint rva, uint size) = Directory(6);
        if (rva != 0)
        {
            if (size % 28 != 0)
            {
                throw new InvalidDataException("ACE PE debug directory contains a partial entry.");
            }
            long directory = Map(rva, size);
            for (uint i = 0; i < size; i += 28)
            {
                _token.ThrowIfCancellationRequested();
                long at = directory + i;
                uint length = Data.ReadUInt32(at + 16);
                uint address = Data.ReadUInt32(at + 20);
                uint pointer =
                    length == 0 ? 0
                    : address != 0 ? Address((ulong)Map(address, length))
                    : MapPointer(Data.ReadUInt32(at + 24));
                if (length != 0)
                {
                    _ = Data.Slice(pointer, length);
                    if (pointer == 0)
                    {
                        throw new InvalidDataException("ACE PE debug data has a null file pointer.");
                    }
                }
                Write32(at + 24, pointer);
            }
        }
        if (_directoryCount > 4)
        {
            SetDirectory(4, 0, 0);
        }
        Write32(Optional + 64, 0);
    }
}
