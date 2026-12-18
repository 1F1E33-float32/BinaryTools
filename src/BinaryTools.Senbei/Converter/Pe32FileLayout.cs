using BinaryTools.IO;

namespace BinaryTools.Senbei;

internal static class Pe32FileLayout
{
    internal static byte[] Compact(WindowsWorkingImage image, CancellationToken token)
    {
        const int headers = 0x400;
        const int alignment = 0x200;
        long pe = image.PeOffset;
        long table = pe + 24 + image.Read16(pe + 20);
        ushort count = image.Read16(pe + 6);
        if (table + count * 40L > headers)
        {
            throw new InvalidDataException("PE32 section directory exceeds the compact header size.");
        }
        uint exports = image.Read32(pe + 0x78);
        uint exportSize = image.Read32(pe + 0x7C);
        int fileSize = headers;
        RawSection[] sections = new RawSection[count];
        for (int index = 0; index < count; index++)
        {
            token.ThrowIfCancellationRequested();
            long row = table + index * 40L;
            uint address = image.Read32(row + 12);
            uint size = image.Read32(row + 8);
            long available = Math.Min(size, Math.Max(0, image.Bytes.Length - (long)address));
            int meaningful = available == 0 ? 0 : image.Slice(address, available).LastIndexOfAnyExcept((byte)0) + 1;
            if (exportSize != 0 && exports >= address && exports + (long)exportSize - address <= available)
            {
                meaningful = Math.Max(meaningful, (int)(exports + (long)exportSize - address));
            }
            int stored = Math.Min(Align((int)available), size == 0 ? 0 : Math.Max(alignment, Align(meaningful)));
            if (stored > WindowsPayloadCipher.MaximumImageSize - fileSize)
            {
                throw new InvalidDataException("PE32 compact sections exceed the output size limit.");
            }
            sections[index] = new(address, (int)Math.Min(stored, available), stored == 0 ? 0 : fileSize, stored);
            fileSize += stored;
        }
        byte[] output = new byte[fileSize];
        image.Slice(0, headers).CopyTo(output);
        Endian.WriteUInt32(output.AsSpan((int)pe + 60), alignment);
        Endian.WriteUInt32(output.AsSpan((int)pe + 84), headers);
        for (int index = 0; index < sections.Length; index++)
        {
            token.ThrowIfCancellationRequested();
            RawSection section = sections[index];
            int row = (int)table + index * 40;
            Endian.WriteUInt32(output.AsSpan(row + 16), (uint)section.Size);
            Endian.WriteUInt32(output.AsSpan(row + 20), (uint)section.Offset);
            if (section.Available != 0)
            {
                image.Slice(section.Address, section.Available).CopyTo(output.AsSpan(section.Offset));
            }
        }
        return output;

        static int Align(int size) => (size + alignment - 1) & -alignment;
    }

    private readonly record struct RawSection(uint Address, int Available, int Offset, int Size);
}
