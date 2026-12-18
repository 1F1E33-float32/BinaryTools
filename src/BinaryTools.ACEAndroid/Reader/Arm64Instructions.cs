namespace BinaryTools.ACEAndroid;

internal static class Arm64Instructions
{
    internal static long Sign(uint value, int bits) => (long)((ulong)value << (64 - bits)) >> (64 - bits);

    internal static (int Register, ulong Address)? Adrp(uint word, ulong pc)
    {
        if ((word & 0x9f000000) != 0x90000000)
        {
            return null;
        }
        long immediate = Sign(((word >> 5) & 0x7ffff) << 2 | ((word >> 29) & 3), 21) << 12;
        long address = (long)(pc & ~0xfffUL) + immediate;
        return address < 0 ? null : ((int)(word & 31), (ulong)address);
    }

    internal static (int Destination, int Source, ulong Offset)? Add(uint word) =>
        (word & 0xff800000) == 0x91000000
            ? ((int)(word & 31), (int)((word >> 5) & 31), ((word >> 10) & 0xfffUL) << ((word & 0x400000) != 0 ? 12 : 0))
            : null;

    internal static (int Destination, int Source, ulong Offset)? Load(uint word) =>
        (word & 0xffc00000) == 0xf9400000 ? ((int)(word & 31), (int)((word >> 5) & 31), ((word >> 10) & 0xfffUL) * 8) : null;

    internal static (bool Link, ulong Address)? Branch(uint word, ulong pc)
    {
        if ((word & 0x7c000000) != 0x14000000)
        {
            return null;
        }
        long address = (long)pc + (Sign(word & 0x3ffffff, 26) << 2);
        return address < 0 ? null : ((word & 0x80000000) != 0, (ulong)address);
    }

    internal static int? Br(uint word) => (word & 0xfffffc1f) == 0xd61f0000 ? (int)((word >> 5) & 31) : null;

    internal static int? WrittenRegister(uint word) =>
        (word & 0x1f800000) is 0x11000000 or 0x12000000 or 0x12800000 or 0x13000000 or 0x13800000
        || (word & 0x1f000000) is 0x0b000000 or 0x0a000000
        || (word & 0x3b000000) == 0x38000000
        || (word & 0x3a000000) == 0x28000000
            ? (int)(word & 31)
            : null;

    internal static uint? Relocate(uint word, ulong oldPc, ulong newPc)
    {
        if (oldPc > long.MaxValue || newPc > long.MaxValue)
        {
            return null;
        }
        if ((word & 0x1f000000) == 0x10000000)
        {
            long immediate = Sign((((word >> 5) & 0x7ffff) << 2) | ((word >> 29) & 3), 21);
            long delta =
                (word & 0x80000000) != 0
                    ? (((long)(oldPc & ~0xfffUL) + (immediate << 12) - (long)(newPc & ~0xfffUL)) >> 12)
                    : (long)oldPc + immediate - (long)newPc;
            if (delta < -(1 << 20) || delta >= 1 << 20)
            {
                return null;
            }
            uint encoded = (uint)delta & 0x1fffff;
            return (word & 0x9f00001f) | ((encoded & 3) << 29) | ((encoded >> 2) << 5);
        }
        int bits;
        int shift;
        if ((word & 0x7c000000) == 0x14000000)
        {
            bits = 26;
            shift = 0;
        }
        else if ((word & 0xff000010) == 0x54000000 || (word & 0x7e000000) == 0x34000000)
        {
            bits = 19;
            shift = 5;
        }
        else if ((word & 0x7e000000) == 0x36000000)
        {
            bits = 14;
            shift = 5;
        }
        else
        {
            return (word & 0x3b000000) == 0x18000000 ? null : word;
        }
        uint mask = (1U << bits) - 1;
        long difference = (long)oldPc + (Sign((word >> shift) & mask, bits) * 4) - (long)newPc;
        long words = difference / 4;
        long limit = 1L << (bits - 1);
        return difference % 4 != 0 || words < -limit || words >= limit ? null : (word & ~(mask << shift)) | (((uint)words & mask) << shift);
    }
}
