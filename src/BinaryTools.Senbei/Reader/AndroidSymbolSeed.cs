using BinaryTools.IO;

namespace BinaryTools.Senbei;

internal static class AndroidSymbolSeed
{
    internal static uint Read(ReadOnlySpan<byte> module, CancellationToken cancellationToken)
    {
        HashSet<ulong> references = [];
        // The relocation decoder loads its seed through the GOT and squares it in a W register.
        for (int offset = 0; offset <= module.Length - 16; offset += 4)
        {
            cancellationToken.ThrowIfCancellationRequested();
            ReadOnlySpan<byte> code = module[offset..];
            uint adrp = Endian.ReadUInt32(code);
            uint pointer = Endian.ReadUInt32(code[4..]);
            uint seed = Endian.ReadUInt32(code[8..]);
            uint square = Endian.ReadUInt32(code[12..]);
            uint pageRegister = adrp & 31;
            uint pointerRegister = pointer & 31;
            uint seedRegister = seed & 31;
            if (
                (adrp & 0x9F000000) != 0x90000000
                || pageRegister == 31
                || (pointer & 0xFFC00000) != 0xF9400000
                || ((pointer >> 5) & 31) != pageRegister
                || pointerRegister == 31
                || seed != (0xB9400000 | (pointerRegister << 5) | seedRegister)
                || seedRegister == 31
                || square != (0x1B007C00 | (seedRegister << 16) | (seedRegister << 5) | seedRegister)
            )
            {
                continue;
            }
            long page = PageAddress(adrp, offset);
            long address = page + ((pointer >> 10) & 0xFFF) * 8;
            if (address >= 0 && address <= module.Length - 8)
            {
                references.Add(Endian.ReadUInt64(module[(int)address..]));
            }
        }

        uint? match = null;
        for (int offset = 0x20; offset <= module.Length - 16; offset += 4)
        {
            cancellationToken.ThrowIfCancellationRequested();
            if (!references.Contains((ulong)offset))
            {
                continue;
            }
            ReadOnlySpan<byte> fields = module[(offset - 0x20)..];
            uint size = Endian.ReadUInt32(fields[4..]);
            if (
                Endian.ReadUInt32(fields) == 0x8F
                && size != 0
                && (size & 3) == 0
                && Endian.ReadUInt32(fields[8..]) == 0x81
                && Endian.ReadUInt32(fields[16..]) == 0x81
                && Endian.ReadUInt32(fields[24..]) == 1
                && Endian.ReadUInt32(fields[28..]) == 5
                && Endian.ReadUInt32(fields[36..]) == 0xA54
                && Endian.ReadUInt32(fields[40..]) == 0x12008
                && Endian.ReadUInt32(fields[44..]) == 0
            )
            {
                if (match is not null)
                {
                    throw new InvalidDataException("Android module 0x96 has multiple validated auxiliary symbol seeds.");
                }
                match = Endian.ReadUInt32(fields[32..]);
            }
        }
        return match ?? throw new InvalidDataException("Android module 0x96 has no validated auxiliary symbol seed.");
    }

    internal static long PageAddress(uint instruction, long pc)
    {
        int immediate = (int)(((instruction >> 5) & 0x7FFFF) << 2 | ((instruction >> 29) & 3));
        long pages = (immediate << 11) >> 11;
        return (pc & ~0xFFF) + (pages << 12);
    }
}
