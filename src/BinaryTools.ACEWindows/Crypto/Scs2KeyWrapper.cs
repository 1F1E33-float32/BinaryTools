using System.Numerics;
using BinaryTools.IO;
using Iced.Intel;

namespace BinaryTools.ACEWindows;

internal sealed class Scs2KeyWrapper(byte[] mask, byte xor, int rotation)
{
    private readonly byte[] _mask = mask;
    private readonly byte _xor = xor;
    private readonly int _rotation = rotation;

    internal byte[] Unwrap(ReadOnlySpan<byte> wrapped)
    {
        if (wrapped.Length != 32 || _mask.Length != 32)
        {
            throw new InvalidDataException("ACE SCS2 wrapped key must contain 32 bytes.");
        }
        byte[] key = new byte[32];
        for (int i = 0; i < key.Length; i++)
        {
            byte value = (byte)(wrapped[i] ^ _xor);
            key[i] = (byte)(((value >> _rotation) | (value << (8 - _rotation))) ^ _mask[i]);
        }
        return key;
    }

    internal static IReadOnlyList<Scs2KeyWrapper> Read(PeImage protector, CancellationToken token)
    {
        List<Scs2KeyWrapper> wrappers = [];
        foreach (PeSection section in protector.Sections.Where(s => (s.Flags & 0x20000000) != 0 && s.RawSize != 0))
        {
            byte[] code = protector.Data.Slice(section.Offset, section.RawSize).ReadBytes();
            for (int offset = 0; offset <= code.Length - 4; offset++)
            {
                if ((offset & 0xffff) == 0)
                {
                    token.ThrowIfCancellationRequested();
                }
                if (Endian.ReadUInt32(code.AsSpan(offset)) != 0x31435657)
                {
                    continue;
                }
                for (int back = 2; back <= 8 && back <= offset; back++)
                {
                    Scs2KeyWrapper? wrapper = Extract(code.AsSpan(offset - back, Math.Min(0x1000, code.Length - offset + back)).ToArray());
                    if (
                        wrapper is not null
                        && !wrappers.Any(w =>
                            w._xor == wrapper._xor && w._rotation == wrapper._rotation && w._mask.AsSpan().SequenceEqual(wrapper._mask)
                        )
                    )
                    {
                        wrappers.Add(wrapper);
                    }
                }
            }
        }
        return wrappers.Count != 0 ? wrappers : throw new InvalidDataException("ACE SCS2 native key program was not found in Base.");
    }

    private sealed record Store(Register Base, ulong Offset, uint Value);

    private static Store? ReadStore(Decoder decoder)
    {
        decoder.Decode(out Instruction instruction);
        return
            instruction.Mnemonic == Mnemonic.Mov
            && instruction.Op0Kind == OpKind.Memory
            && instruction.Op1Kind == OpKind.Immediate32
            && instruction.MemoryIndex == Register.None
            && instruction.MemoryBase is Register.RSP or Register.RBP or Register.ESP or Register.EBP
            ? new(instruction.MemoryBase, instruction.MemoryDisplacement64, instruction.Immediate32)
            : null;
    }

    private static uint[]? ReadArray(Store[] stores, int offset, int stride, int count)
    {
        Store first = stores[offset];
        uint[] values = new uint[count];
        for (int i = 0; i < count; i++)
        {
            Store item = stores[offset + (i * stride)];
            if (item.Base != first.Base || item.Offset != unchecked(first.Offset + (uint)(i * 4)))
            {
                return null;
            }
            values[i] = item.Value;
        }
        return values;
    }

    private static Scs2KeyWrapper? Extract(byte[] code)
    {
        Decoder decoder = Decoder.Create(64, new ByteArrayCodeReader(code));
        Store[] stores = new Store[109];
        for (int i = 0; i < stores.Length; i++)
        {
            if (ReadStore(decoder) is not Store item)
            {
                return null;
            }
            stores[i] = item;
        }
        if (stores[0].Value != 0x31435657 || ReadArray(stores, 5, 1, 8) is not uint[] initial)
        {
            return null;
        }
        uint[][] tables = new uint[6][];
        for (int i = 0; i < tables.Length; i++)
        {
            if (ReadArray(stores, 13 + i, 6, 16) is not uint[] table || (i >= 2 && table.Any(v => v > (i < 4 ? 31U : 3U))))
            {
                return null;
            }
            tables[i] = table;
        }
        int rounds = Math.Clamp((int)(byte)stores[4].Value, 8, 16);
        byte[] mask = new byte[32];
        unchecked
        {
            for (int i = 0; i < initial.Length; i++)
            {
                uint value = stores[2].Value ^ initial[i] ^ (stores[1].Value - ((uint)i * 0x61c88647));
                for (int round = 0; round < rounds; round++)
                {
                    int branch = ((stores[3].Value >> (i + round)) & 1) == 0 ? 1 : 0;
                    uint argument = tables[branch][round] + ((uint)i * (branch == 0 ? 0x01010101U : 0x10101010U));
                    value = ((tables[4 + branch][round] & 3) % 3) switch
                    {
                        0 => value ^ argument,
                        1 => value + argument,
                        _ => value - argument,
                    };
                    value = BitOperations.RotateLeft(value, (int)tables[2 + branch][round]);
                }
                Endian.WriteUInt32(mask.AsSpan(i * 4), value);
            }
        }
        while (decoder.IP < (ulong)code.Length)
        {
            decoder.Decode(out Instruction instruction);
            if (instruction.IsInvalid)
            {
                return null;
            }
            if (
                instruction.Mnemonic == Mnemonic.Mov
                && instruction.Op1Kind == OpKind.Immediate32
                && instruction.Immediate32 == 0x4d58524f
                && instruction.Op0Kind == OpKind.Memory
                && instruction.MemoryIndex == Register.None
                && instruction.MemoryBase is Register.RSP or Register.RBP or Register.ESP or Register.EBP
            )
            {
                Store? xor = ReadStore(decoder);
                Store? rotation = ReadStore(decoder);
                return xor is { Value: <= 255 } && rotation is { Value: <= 7 } ? new(mask, (byte)xor.Value, (int)rotation.Value) : null;
            }
        }
        return null;
    }
}
