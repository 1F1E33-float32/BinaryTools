using System.Numerics;
using BinaryTools.IO;

namespace BinaryTools.Senbei;

internal static class WindowsAes
{
    private static readonly byte[] Inverse = MakeInverseSbox();
    private static readonly uint[] Mix = MakeInverseMix();

    internal static void Decode(Span<byte> data, ReadOnlySpan<byte> schedule, CancellationToken token)
    {
        int rounds = (ScheduleSize(schedule) - 4) / 16 - 1;

        Span<uint> key = stackalloc uint[(rounds + 1) * 4];
        for (int index = 0; index < key.Length; index++)
        {
            key[index] = Endian.ReadUInt32(schedule[(4 + index * 4)..]);
        }
        Span<uint> previous = stackalloc uint[4];
        previous.Clear();
        for (int offset = 0; offset <= data.Length - 16; offset += 16)
        {
            if ((offset & 0xFFFF) == 0)
            {
                token.ThrowIfCancellationRequested();
            }
            Span<byte> block = data[offset..];
            uint c0 = Endian.ReadUInt32(block, ByteOrder.BigEndian);
            uint c1 = Endian.ReadUInt32(block[4..], ByteOrder.BigEndian);
            uint c2 = Endian.ReadUInt32(block[8..], ByteOrder.BigEndian);
            uint c3 = Endian.ReadUInt32(block[12..], ByteOrder.BigEndian);
            uint a = c0 ^ key[0];
            uint b = c1 ^ key[1];
            uint c = c2 ^ key[2];
            uint d = c3 ^ key[3];
            for (int round = 4; round < rounds * 4; round += 4)
            {
                (a, b, c, d) = (
                    MixColumn(a, d, c, b) ^ key[round],
                    MixColumn(b, a, d, c) ^ key[round + 1],
                    MixColumn(c, b, a, d) ^ key[round + 2],
                    MixColumn(d, c, b, a) ^ key[round + 3]
                );
            }
            Endian.WriteUInt32(block, LastColumn(a, d, c, b) ^ key[rounds * 4] ^ previous[0], ByteOrder.BigEndian);
            Endian.WriteUInt32(block[4..], LastColumn(b, a, d, c) ^ key[rounds * 4 + 1] ^ previous[1], ByteOrder.BigEndian);
            Endian.WriteUInt32(block[8..], LastColumn(c, b, a, d) ^ key[rounds * 4 + 2] ^ previous[2], ByteOrder.BigEndian);
            Endian.WriteUInt32(block[12..], LastColumn(d, c, b, a) ^ key[rounds * 4 + 3] ^ previous[3], ByteOrder.BigEndian);
            previous[0] = c0;
            previous[1] = c1;
            previous[2] = c2;
            previous[3] = c3;
        }
    }

    internal static int ScheduleSize(ReadOnlySpan<byte> schedule)
    {
        if (schedule.Length < 4)
        {
            throw new InvalidDataException("PE AES schedule header is truncated.");
        }
        int rounds = Endian.ReadUInt16(schedule[2..]);
        int required = 4 + 16 * (rounds + 1);
        if (rounds > 64 || schedule.Length < required)
        {
            throw new InvalidDataException($"PE AES schedule has an invalid round count or extent ({rounds} rounds).");
        }
        return required;
    }

    private static uint MixColumn(uint a, uint b, uint c, uint d) =>
        Mix[a >> 24]
        ^ BitOperations.RotateRight(Mix[(byte)(b >> 16)], 8)
        ^ BitOperations.RotateRight(Mix[(byte)(c >> 8)], 16)
        ^ BitOperations.RotateRight(Mix[(byte)d], 24);

    private static uint LastColumn(uint a, uint b, uint c, uint d) =>
        ((uint)Inverse[a >> 24] << 24) | ((uint)Inverse[(byte)(b >> 16)] << 16) | ((uint)Inverse[(byte)(c >> 8)] << 8) | Inverse[(byte)d];

    private static byte[] MakeInverseSbox()
    {
        byte[] result = new byte[256];
        for (int input = 0; input < result.Length; input++)
        {
            byte reciprocal = input == 0 ? (byte)0 : (byte)1;
            if (input != 0)
            {
                byte basis = (byte)input;
                for (int power = 254; power != 0; power >>= 1)
                {
                    if ((power & 1) != 0)
                    {
                        reciprocal = Multiply(reciprocal, basis);
                    }
                    basis = Multiply(basis, basis);
                }
            }
            byte value = (byte)(
                reciprocal
                ^ WindowsPayloadCipher.Rotate(reciprocal, 1)
                ^ WindowsPayloadCipher.Rotate(reciprocal, 2)
                ^ WindowsPayloadCipher.Rotate(reciprocal, 3)
                ^ WindowsPayloadCipher.Rotate(reciprocal, 4)
                ^ 0x63
            );
            result[value] = (byte)input;
        }
        return result;
    }

    private static uint[] MakeInverseMix()
    {
        uint[] table = new uint[256];
        for (int index = 0; index < table.Length; index++)
        {
            byte value = Inverse[index];
            table[index] =
                ((uint)Multiply(value, 0x0E) << 24)
                | ((uint)Multiply(value, 0x09) << 16)
                | ((uint)Multiply(value, 0x0D) << 8)
                | Multiply(value, 0x0B);
        }
        return table;
    }

    private static byte Multiply(byte left, byte right)
    {
        int product = 0;
        int value = left;
        for (int factor = right; factor != 0; factor >>= 1)
        {
            if ((factor & 1) != 0)
            {
                product ^= value;
            }
            value = (value << 1) ^ ((value & 0x80) != 0 ? 0x11B : 0);
        }
        return (byte)product;
    }
}
