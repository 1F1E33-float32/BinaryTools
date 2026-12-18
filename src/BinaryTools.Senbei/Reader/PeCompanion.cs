using BinaryTools.IO;

namespace BinaryTools.Senbei;

internal static class PeCompanion
{
    internal static bool Matches(BinaryData stub, BinaryData payload)
    {
        const int prefix = WindowsPayloadCipher.HeaderOffset;
        const int size = WindowsPayloadCipher.HeaderSize;
        if (stub.Length < prefix + size || payload.Length < size)
        {
            return false;
        }
        Span<byte> header = stackalloc byte[size];
        Span<byte> other = stackalloc byte[size];
        stub.ReadExactly(prefix, header);
        payload.ReadExactly(0, other);
        return header.SequenceEqual(other);
    }

    internal static bool IsDeclared(BinaryData stub, PeInspection pe, CancellationToken token)
    {
        if (!pe.HasProtectionHeader || !pe.IsPe32Plus || pe.Machine != 0x8664 || pe.Sections.Count == 0)
        {
            return false;
        }
        long header = stub.ReadUInt32(0x3C);
        ushort optional = stub.ReadUInt16(header + 20);
        uint size = stub.ReadUInt32(header + 80);
        uint headers = stub.ReadUInt32(header + 84);
        if (optional < 0xF0 || size == 0 || headers < header + 24 + optional + pe.Sections.Count * 40L || headers > stub.Length)
        {
            return false;
        }
        foreach (PeSection section in pe.Sections)
        {
            token.ThrowIfCancellationRequested();
            if (
                (section.FileSize != 0 && section.FileOffset + (long)section.FileSize > stub.Length)
                || section.VirtualAddress + (long)Math.Max(section.FileSize, section.VirtualSize) > size
            )
            {
                return false;
            }
        }
        const int entrySize = 63;
        if (PeAddressMap.FileOffset(pe, stub, pe.EntryPoint, entrySize) is not long offset)
        {
            return false;
        }
        Span<byte> code = stackalloc byte[entrySize];
        stub.ReadExactly(offset, code);
        long target = pe.EntryPoint + 5L + unchecked((int)Endian.ReadUInt32(code[1..]));
        if (code[0] != 0xE8 || code[5] != 0xC3 || target < 0 || target > uint.MaxValue || PeAddressMap.FileOffset(pe, stub, (uint)target, 1) is null)
        {
            return false;
        }
        for (int index = 0; index < 3; index++)
        {
            int position = 6 + index * 8;
            if (
                code[position] != 0x6A
                || code[position + 1] != index
                || code[position + 2] != 0xE8
                || code[position + 7] != 0xC3
                || pe.EntryPoint + position + 7L + unchecked((int)Endian.ReadUInt32(code[(position + 3)..])) != target
            )
            {
                return false;
            }
        }
        for (int index = 32; index <= 57; index += 5)
        {
            if (code[index] != 0x68)
            {
                return false;
            }
        }
        return code[30] == 0x6A
            && code[31] == 3
            && code[62] == 0xC3
            && unchecked(Endian.ReadUInt32(code[48..]) + pe.EntryPoint + 1) == 0
            && ~Endian.ReadUInt32(code[53..]) == WindowsPayloadCipher.HeaderOffset
            && ~Endian.ReadUInt32(code[58..]) == 0x00005F2E;
    }

    internal sealed class JoinedStream(BinaryData stub, BinaryData payload)
        : ReadOnlySeekableStreamReader(checked(WindowsPayloadCipher.HeaderOffset + payload.Length))
    {
        protected override void ReadAt(long position, Span<byte> buffer)
        {
            const int split = WindowsPayloadCipher.HeaderOffset;
            if (position < split)
            {
                int count = (int)Math.Min(buffer.Length, split - position);
                stub.ReadExactly(position, buffer[..count]);
                position += count;
                buffer = buffer[count..];
            }
            if (!buffer.IsEmpty)
            {
                payload.ReadExactly(position - split, buffer);
            }
        }
    }
}
