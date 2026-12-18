using BinaryTools.IO;

namespace BinaryTools.Senbei;

internal static class PeAddressMap
{
    internal static long? FileOffset(PeInspection pe, BinaryData data, uint address, uint length)
    {
        long header = data.ReadUInt32(0x3C);
        uint headers = data.ReadUInt32(header + 84);
        if (address < headers && address + (long)length <= Math.Min(headers, data.Length))
        {
            return address;
        }
        foreach (PeSection section in pe.Sections)
        {
            long relative = (long)address - section.VirtualAddress;
            long offset = section.FileOffset + relative;
            if (relative >= 0 && relative < section.FileSize && relative + length <= section.FileSize && offset + length <= data.Length)
            {
                return offset;
            }
        }
        return null;
    }

    internal static long? DirectoryOffset(BinaryData data, PeInspection pe, int index)
    {
        long directory = data.ReadUInt32(0x3C) + (pe.IsPe32Plus ? 136L : 120L);
        return index < data.ReadUInt32(directory - 4) ? directory + index * 8L : null;
    }
}
