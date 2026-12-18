using BinaryTools.IO;

namespace BinaryTools.Senbei;

internal readonly record struct AndroidPayloadDescriptor(uint PrimaryOffset, uint PrimarySize, uint AuxiliaryOffset, uint AuxiliarySize)
{
    internal static AndroidPayloadDescriptor Read(BinaryData payload, uint seed)
    {
        const int descriptorSize = 0x5C;
        Span<byte> raw = stackalloc byte[descriptorSize];
        payload.ReadExactly(0, raw);
        Span<uint> words = stackalloc uint[descriptorSize / 4];
        unchecked
        {
            uint basis = (seed + 0xD3E87144) * seed;
            uint mask = basis + seed * 0x0BD9418D;
            for (int index = 0; index < words.Length; index++)
            {
                uint cipher = Endian.ReadUInt32(raw[(index * 4)..]);
                uint subtractor = basis << ((index & 1) * 4);
                words[index] = (cipher - subtractor) ^ (mask >> (int)((seed + (uint)index * 4) & 7));
            }
        }
        if (words[0] != 0x9D || words[2] != descriptorSize || words[4] <= words[2] || words[6..].ContainsAnyExcept(0U))
        {
            throw new InvalidDataException($"Android payload descriptor at 0x{payload.Offset:X} is invalid.");
        }
        return new(words[2], words[3], words[4], words[5]);
    }
}
